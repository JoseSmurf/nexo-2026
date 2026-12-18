const std = @import("std");
const verify_mod = @import("verify.zig");

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const argv = try init.minimal.args.toSlice(alloc);

    if (argv.len < 2) {
        usage();
        std.process.exit(2);
    }

    if (std.mem.eql(u8, argv[1], "verify-policy") or
        std.mem.eql(u8, argv[1], "verify-monitor") or
        std.mem.eql(u8, argv[1], "verify-equivocation"))
    {
        const code = verifyPolicyCommand(alloc, argv[1], argv[2..]) catch {
            std.debug.print("io_error: failed to read policy command files\n", .{});
            std.process.exit(4);
        };
        std.process.exit(code);
    }

    if (std.mem.eql(u8, argv[1], "verify")) {
        const args = parseVerifyArgs(argv[2..]) orelse {
            usage();
            std.process.exit(2);
        };
        const code = verifyFile(alloc, init.minimal.environ, args) catch {
            std.debug.print("io_error: failed to verify file: {s}\n", .{args.path});
            std.process.exit(4);
        };
        std.process.exit(code);
    }

    usage();
    std.process.exit(2);
}

fn usage() void {
    std.debug.print(
        \\nexo-audit (Zig) — forensic verifier for audit.jsonl
        \\
        \\USAGE:
        \\  nexo-audit verify <path/to/audit.jsonl>
        \\  nexo-audit verify --require-chain <path/to/audit.jsonl>
        \\  nexo-audit verify --require-chain <path/to/audit.jsonl> \\
        \\      --anchor <audit.jsonl.anchor.json> --root-key-hex <64 lowercase hex> \\
        \\      [--witness <cosignature.json> --witness-key-hex <64 lowercase hex>]
        \\
        \\  Root and witness keys are trusted from outside the files, never
        \\  read from the anchor or co-signature being checked.
        \\
        \\EXIT CODES:
        \\  0 ok
        \\  2 schema invalid
        \\  3 tampering detected (audit_hash mismatch)
        \\  4 io error
        \\  5 mixed failures (schema + tampering in same file)
        \\
        \\
    , .{});
}

const VerifyArgs = struct {
    path: []const u8,
    require_chain: bool = false,
    anchor_path: ?[]const u8 = null,
    root_key_hex: ?[]const u8 = null,
    witness_path: ?[]const u8 = null,
    witness_key_hex: ?[]const u8 = null,
};

fn parseVerifyArgs(argv: []const []const u8) ?VerifyArgs {
    var args = VerifyArgs{ .path = "" };
    var have_path = false;
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--require-chain")) {
            if (args.require_chain) return null;
            args.require_chain = true;
        } else if (std.mem.eql(u8, arg, "--anchor") or
            std.mem.eql(u8, arg, "--root-key-hex") or
            std.mem.eql(u8, arg, "--witness") or
            std.mem.eql(u8, arg, "--witness-key-hex"))
        {
            i += 1;
            if (i >= argv.len) return null;
            const value = argv[i];
            if (std.mem.eql(u8, arg, "--anchor")) {
                if (args.anchor_path != null) return null;
                args.anchor_path = value;
            } else if (std.mem.eql(u8, arg, "--root-key-hex")) {
                if (args.root_key_hex != null) return null;
                args.root_key_hex = value;
            } else if (std.mem.eql(u8, arg, "--witness")) {
                if (args.witness_path != null) return null;
                args.witness_path = value;
            } else {
                if (args.witness_key_hex != null) return null;
                args.witness_key_hex = value;
            }
        } else if (std.mem.startsWith(u8, arg, "--")) {
            return null;
        } else {
            if (have_path) return null;
            have_path = true;
            args.path = arg;
        }
    }
    if (!have_path) return null;
    // The anchor only proves authorship bound to this file's chain:
    // without --require-chain it could be the tip of another file.
    if (args.anchor_path != null and (!args.require_chain or args.root_key_hex == null)) return null;
    if (args.anchor_path == null and args.root_key_hex != null) return null;
    if (args.witness_path != null and (args.anchor_path == null or args.witness_key_hex == null)) return null;
    if (args.witness_path == null and args.witness_key_hex != null) return null;
    return args;
}

fn verifyFile(
    alloc: std.mem.Allocator,
    environ: std.process.Environ,
    args: VerifyArgs,
) !u8 {
    const options = verifyOptionsFromEnv(environ, alloc);
    const content = try readFileAllocCompat(alloc, args.path, 1024 * 1024 * 32);
    defer alloc.free(content);

    var chain_state = verify_mod.RequireChainState{};
    defer chain_state.deinit(alloc);

    var any_schema = false;
    var any_tamper = false;
    var total: usize = 0;
    var ok: usize = 0;
    var line_no: usize = 0;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |line| {
        line_no += 1;
        const raw = std.mem.trim(u8, line, " \t\r\n");
        if (raw.len == 0) continue;

        total += 1;
        const res = if (args.require_chain)
            verify_mod.verifyLineWithOptionsRequireChain(alloc, raw, options, &chain_state)
        else
            verify_mod.verifyLineWithOptions(alloc, raw, options);
        switch (res) {
            .Ok => ok += 1,
            .SchemaInvalid => {
                any_schema = true;
                std.debug.print("line {d}: schema_invalid\n", .{line_no});
            },
            .Tampering => {
                any_tamper = true;
                std.debug.print("line {d}: tampering\n", .{line_no});
            },
        }
    }

    std.debug.print("verify: total={d} ok={d} schema_invalid={any} tampering={any}\n", .{
        total, ok, any_schema, any_tamper,
    });

    if (any_schema and any_tamper) return 5;
    if (any_tamper) return 3;
    if (any_schema) return 2;

    if (args.anchor_path) |anchor_path| {
        // Chain state holds the tip of the last record verified Ok;
        // an empty file has no tip an anchor could bind to.
        const tip = chain_state.prev_record_hash orelse {
            std.debug.print("anchor: tampering (empty chain)\n", .{});
            return 3;
        };
        const anchor_json = try readFileAllocCompat(alloc, anchor_path, 1024 * 1024);
        defer alloc.free(anchor_json);
        var witness_json: ?[]u8 = null;
        defer if (witness_json) |w| alloc.free(w);
        if (args.witness_path) |witness_path| {
            witness_json = try readFileAllocCompat(alloc, witness_path, 1024 * 1024);
        }
        const sidecar_result = verify_mod.anchor.verifySidecars(
            alloc,
            anchor_json,
            args.root_key_hex.?,
            tip,
            @intCast(total),
            witness_json,
            args.witness_key_hex,
        );
        switch (sidecar_result) {
            .Ok => std.debug.print("anchor: ok witness={any}\n", .{args.witness_path != null}),
            .SchemaInvalid => {
                std.debug.print("anchor: schema_invalid\n", .{});
                return 2;
            },
            .Tampering => {
                std.debug.print("anchor: tampering\n", .{});
                return 3;
            },
        }
    }
    return 0;
}

fn verifyOptionsFromEnv(environ: std.process.Environ, alloc: std.mem.Allocator) verify_mod.VerifyOptions {
    var options = verify_mod.VerifyOptions{};
    const raw = if (@hasDecl(std.process, "getEnvVarOwned"))
        std.process.getEnvVarOwned(alloc, "NEXO_ZIG_LEGACY_SHA3_256") catch return options
    else
        environ.getAlloc(alloc, "NEXO_ZIG_LEGACY_SHA3_256") catch return options;
    defer alloc.free(raw);

    if (std.ascii.eqlIgnoreCase(raw, "1") or
        std.ascii.eqlIgnoreCase(raw, "true") or
        std.ascii.eqlIgnoreCase(raw, "yes"))
    {
        options.allow_legacy_sha3_256 = true;
    }
    return options;
}

fn readFileAllocCompat(alloc: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    if (@hasDecl(std.fs, "cwd")) {
        return std.fs.cwd().readFileAlloc(alloc, path, max_bytes);
    }

    var io_instance: std.Io.Threaded = .init(alloc, .{});
    defer io_instance.deinit();
    const io = io_instance.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(max_bytes));
}

const PolicyArgs = struct {
    policy_path: ?[]const u8 = null,
    state_path: ?[]const u8 = null,
    anchor_path: ?[]const u8 = null,
    tip: ?[]const u8 = null,
    count: ?u64 = null,
    now_utc_ms: ?u64 = null,
    positional: [64][]const u8 = undefined,
    positional_len: usize = 0,
};

fn parsePolicyArgs(argv: []const []const u8) ?PolicyArgs {
    var args = PolicyArgs{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.startsWith(u8, arg, "--")) {
            i += 1;
            if (i >= argv.len) return null;
            const value = argv[i];
            if (std.mem.eql(u8, arg, "--policy")) {
                if (args.policy_path != null) return null;
                args.policy_path = value;
            } else if (std.mem.eql(u8, arg, "--state")) {
                if (args.state_path != null) return null;
                args.state_path = value;
            } else if (std.mem.eql(u8, arg, "--anchor")) {
                if (args.anchor_path != null) return null;
                args.anchor_path = value;
            } else if (std.mem.eql(u8, arg, "--tip")) {
                if (args.tip != null) return null;
                args.tip = value;
            } else if (std.mem.eql(u8, arg, "--count")) {
                if (args.count != null) return null;
                args.count = std.fmt.parseInt(u64, value, 10) catch return null;
            } else if (std.mem.eql(u8, arg, "--now-utc-ms")) {
                if (args.now_utc_ms != null) return null;
                args.now_utc_ms = std.fmt.parseInt(u64, value, 10) catch return null;
            } else return null;
        } else {
            if (args.positional_len >= args.positional.len) return null;
            args.positional[args.positional_len] = arg;
            args.positional_len += 1;
        }
    }
    if (args.policy_path == null) return null;
    return args;
}

fn verifyPolicyCommand(
    alloc: std.mem.Allocator,
    command: []const u8,
    argv: []const []const u8,
) !u8 {
    const args = parsePolicyArgs(argv) orelse {
        usage();
        return 2;
    };
    const policy_json = try readFileAllocCompat(alloc, args.policy_path.?, 1024 * 1024);
    defer alloc.free(policy_json);
    const anchor_mod = verify_mod.anchor;

    if (std.mem.eql(u8, command, "verify-equivocation")) {
        if (args.positional_len != 1 or args.state_path != null or args.anchor_path != null) {
            usage();
            return 2;
        }
        const evidence_json = try readFileAllocCompat(alloc, args.positional[0], 1024 * 1024);
        defer alloc.free(evidence_json);
        return switch (anchor_mod.verifyEquivocationEvidence(alloc, policy_json, evidence_json)) {
            .Ok => blk: {
                std.debug.print("equivocation: ok (evidence verifies under policy)\n", .{});
                break :blk 0;
            },
            .SchemaInvalid => 2,
            .Tampering => 3,
        };
    }

    if (args.anchor_path == null or args.tip == null or args.count == null or
        args.now_utc_ms == null or args.positional_len == 0)
    {
        usage();
        return 2;
    }
    if (std.mem.eql(u8, command, "verify-policy") and args.state_path != null) {
        usage();
        return 2;
    }
    const anchor_json = try readFileAllocCompat(alloc, args.anchor_path.?, 1024 * 1024);
    defer alloc.free(anchor_json);
    var cosig_jsons: [64][]u8 = undefined;
    var cosig_slices: [64][]const u8 = undefined;
    for (args.positional[0..args.positional_len], 0..) |path, i| {
        cosig_jsons[i] = try readFileAllocCompat(alloc, path, 1024 * 1024);
        cosig_slices[i] = cosig_jsons[i];
    }
    defer for (cosig_jsons[0..args.positional_len]) |json| alloc.free(json);
    var state_json: ?[]u8 = null;
    defer if (state_json) |json| alloc.free(json);
    if (args.state_path) |state_path| {
        state_json = try readFileAllocCompat(alloc, state_path, 1024 * 1024);
    }
    const result = if (std.mem.eql(u8, command, "verify-monitor"))
        anchor_mod.verifyMonitorObservation(
            alloc,
            policy_json,
            state_json,
            anchor_json,
            args.tip.?,
            args.count.?,
            cosig_slices[0..args.positional_len],
            args.now_utc_ms.?,
        )
    else
        anchor_mod.verifyWitnessPolicy(
            alloc,
            policy_json,
            anchor_json,
            args.tip.?,
            args.count.?,
            cosig_slices[0..args.positional_len],
            args.now_utc_ms.?,
        );
    return switch (result) {
        .Ok => blk: {
            std.debug.print("{s}: ok\n", .{command});
            break :blk 0;
        },
        .SchemaInvalid => 2,
        .Tampering => 3,
    };
}
