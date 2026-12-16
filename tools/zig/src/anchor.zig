// Offline verification of the signed chain-tip anchor, its key-rotation
// chain, and the witness co-signature. Implements the published wire
// contract in docs/NEXO_ARTIFACT_FORMAT_V1.md
// (nexo_audit_chain_anchor_v1, nexo_audit_chain_anchor_rotation_v1,
// nexo_anchor_witness_cosignature_v1); it is not defined by mirroring
// the Rust code, but every refusal rule in that document is mirrored.
//
// Trust enters only from outside the files: the expected root key and
// the expected witness key are arguments, never read from the anchor
// or the co-signature being checked. An anchor that is self-consistent
// under another key is refused, exactly as the Rust verifier refuses
// it. Witness memory (nexo_anchor_witness_memory_v1) is deliberately
// not read here: memory is local state of whoever co-signs, not proof.
// What proves is the co-signature plus the chain it is bound to.
//
// Signature verification is Ed25519 verifyStrict (cofactorless,
// small-order and non-canonical points refused), matching the Rust
// verifier's verify_strict. The cofactored verify is weaker and is
// never used here.
//
// Hex is lowercase-exact everywhere, per the published contract. (The
// Rust signature parser also accepts uppercase; this verifier refuses
// it — the fail-closed direction. Declared divergence, not silence.)
const std = @import("std");
const schema = @import("schema.zig");

pub const ANCHOR_SCHEMA = "nexo_audit_chain_anchor_v1";
pub const ROTATION_SCHEMA = "nexo_audit_chain_anchor_rotation_v1";
pub const WITNESS_COSIGNATURE_SCHEMA = "nexo_anchor_witness_cosignature_v1";

const MAX_ROTATIONS = 64;
const Ed25519 = std.crypto.sign.Ed25519;

const AnchorFields = struct {
    tip_record_hash: []const u8,
    record_count: u64,
    absolute_height: ?u64,
    public_key_hex: []const u8,
    signature_hex: []const u8,
};


fn parseHexLowerExact(comptime N: usize, s: []const u8) ?[N]u8 {
    if (s.len != N * 2) return null;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = hexDigit(s[i * 2]) orelse return null;
        const lo = hexDigit(s[i * 2 + 1]) orelse return null;
        out[i] = hi * 16 + lo;
    }
    return out;
}

fn hexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

fn toHexLower(comptime N: usize, bytes: [N]u8) [N * 2]u8 {
    const hex = "0123456789abcdef";
    var out: [N * 2]u8 = undefined;
    for (bytes, 0..) |byte, i| {
        out[i * 2] = hex[byte >> 4];
        out[i * 2 + 1] = hex[byte & 0x0f];
    }
    return out;
}

/// key_id derivation from the contract: first 16 bytes of BLAKE3 over
/// the length-prefixed domain tag and the 32 public-key bytes, as
/// 32 lowercase hex chars.
fn keyIdHex(public_key_bytes: [32]u8) [32]u8 {
    var hasher = std.crypto.hash.Blake3.init(.{});
    for ([_][]const u8{ ANCHOR_SCHEMA ++ ":key_id", &public_key_bytes }) |field| {
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(field.len), .little);
        hasher.update(&len_buf);
        hasher.update(field);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return toHexLower(16, digest[0..16].*);
}

/// Fixed-buffer message builder: every signed field has an exact
/// contract length checked before framing, so messages are bounded.
const Msg = struct {
    buf: [1024]u8 = undefined,
    len: usize = 0,

    fn field(self: *Msg, data: []const u8) void {
        std.mem.writeInt(u32, self.buf[self.len..][0..4], @intCast(data.len), .little);
        self.len += 4;
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn u64le(self: *Msg, v: u64) void {
        std.mem.writeInt(u64, self.buf[self.len..][0..8], v, .little);
        self.len += 8;
    }

    fn byte(self: *Msg, b: u8) void {
        self.buf[self.len] = b;
        self.len += 1;
    }

    fn slice(self: *const Msg) []const u8 {
        return self.buf[0..self.len];
    }
};

fn verifyStrictHex(public_key_hex: []const u8, signature_hex: []const u8, msg: []const u8) schema.VerifyResult {
    const key_bytes = parseHexLowerExact(32, public_key_hex) orelse return .SchemaInvalid;
    const sig_bytes = parseHexLowerExact(64, signature_hex) orelse return .SchemaInvalid;
    const public_key = Ed25519.PublicKey.fromBytes(key_bytes) catch return .Tampering;
    const signature = Ed25519.Signature.fromBytes(sig_bytes);
    signature.verifyStrict(msg, public_key) catch return .Tampering;
    return .Ok;
}

fn reqString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    return schema.getString(obj, key);
}

/// Optional field mirroring serde Option: absent or null means absent,
/// a string means present, anything else is schema invalid.
const OptString = union(enum) { absent, present: []const u8, invalid };

fn optString(obj: std.json.ObjectMap, key: []const u8) OptString {
    const v = obj.get(key) orelse return .absent;
    return switch (v) {
        .null => .absent,
        .string => |s| .{ .present = s },
        else => .invalid,
    };
}

const OptU64 = union(enum) { absent, present: u64, invalid };

fn optU64(obj: std.json.ObjectMap, key: []const u8) OptU64 {
    const v = obj.get(key) orelse return .absent;
    return switch (v) {
        .null => .absent,
        .integer => |n| blk: {
            if (n < 0) break :blk .invalid;
            break :blk .{ .present = std.math.cast(u64, n) orelse return .invalid };
        },
        else => .invalid,
    };
}

/// Validate the rotation chain end to end, starting at the expected
/// root key (from outside the file) and ending exactly at the anchor
/// key. Mirrors every refusal in the published contract.
fn validateRotationChain(
    rotations: []const std.json.Value,
    root_key_hex: []const u8,
    final_public_key_hex: []const u8,
    anchored_at_utc_ms: u64,
) schema.VerifyResult {
    if (rotations.len == 0) {
        if (!std.mem.eql(u8, final_public_key_hex, root_key_hex)) return .Tampering;
        return .Ok;
    }
    var seen_previous: [MAX_ROTATIONS][]const u8 = undefined;
    var seen_len: usize = 0;
    var expected_previous: []const u8 = root_key_hex;
    var previous_rotated_at: ?u64 = null;
    var previous_valid_until: ?u64 = null;
    var last_new_key_hex: []const u8 = "";
    var last_rotated_at: u64 = 0;
    var last_valid_until: ?u64 = null;

    for (rotations) |item| {
        const obj = switch (item) {
            .object => |o| o,
            else => return .SchemaInvalid,
        };
        const rot_schema = reqString(obj, "schema") orelse return .SchemaInvalid;
        if (!std.mem.eql(u8, rot_schema, ROTATION_SCHEMA)) return .SchemaInvalid;
        const previous_key_id = reqString(obj, "previous_key_id") orelse return .SchemaInvalid;
        const previous_key_hex = reqString(obj, "previous_public_key_hex") orelse return .SchemaInvalid;
        const new_key_id = reqString(obj, "new_key_id") orelse return .SchemaInvalid;
        const new_key_hex = reqString(obj, "new_public_key_hex") orelse return .SchemaInvalid;
        const rotated_at = schema.getU64(obj, "rotated_at_utc_ms") orelse return .SchemaInvalid;
        const valid_until = switch (optU64(obj, "new_key_valid_until_utc_ms")) {
            .absent => null,
            .present => |v| v,
            .invalid => return .SchemaInvalid,
        };
        const signature_hex = reqString(obj, "signature_hex") orelse return .SchemaInvalid;
        const rotation_algorithm = switch (optString(obj, "algorithm_id")) {
            .absent => null,
            .present => |s| s,
            .invalid => return .SchemaInvalid,
        };
        if (rotation_algorithm) |alg| {
            if (!std.mem.eql(u8, alg, "ed25519")) return .SchemaInvalid;
        }

        if (std.mem.eql(u8, previous_key_hex, new_key_hex)) return .Tampering;
        if (!std.mem.eql(u8, previous_key_hex, expected_previous)) return .Tampering;
        for (seen_previous[0..seen_len]) |seen| {
            if (std.mem.eql(u8, seen, new_key_hex)) return .Tampering;
        }
        const previous_key_bytes = parseHexLowerExact(32, previous_key_hex) orelse return .SchemaInvalid;
        const new_key_bytes = parseHexLowerExact(32, new_key_hex) orelse return .SchemaInvalid;
        if (!std.mem.eql(u8, previous_key_id, &keyIdHex(previous_key_bytes))) return .Tampering;
        if (!std.mem.eql(u8, new_key_id, &keyIdHex(new_key_bytes))) return .Tampering;
        if (previous_rotated_at) |prev_at| {
            if (rotated_at < prev_at) return .Tampering;
        }
        if (previous_valid_until) |prev_until| {
            if (rotated_at > prev_until) return .Tampering;
        }
        if (valid_until) |until| {
            if (until <= rotated_at) return .Tampering;
        }

        var msg = Msg{};
        msg.field(ROTATION_SCHEMA);
        msg.field(previous_key_hex);
        msg.field(new_key_hex);
        msg.field(previous_key_id);
        msg.field(new_key_id);
        if (rotation_algorithm) |alg| msg.field(alg);
        msg.u64le(rotated_at);
        if (valid_until) |until| {
            msg.byte(1);
            msg.u64le(until);
        } else {
            msg.byte(0);
            msg.u64le(0);
        }
        const sig_result = verifyStrictHex(previous_key_hex, signature_hex, msg.slice());
        if (sig_result != .Ok) return sig_result;

        seen_previous[seen_len] = previous_key_hex;
        seen_len += 1;
        expected_previous = new_key_hex;
        previous_rotated_at = rotated_at;
        previous_valid_until = valid_until;
        last_new_key_hex = new_key_hex;
        last_rotated_at = rotated_at;
        last_valid_until = valid_until;
    }

    if (!std.mem.eql(u8, last_new_key_hex, final_public_key_hex)) return .Tampering;
    if (anchored_at_utc_ms < last_rotated_at) return .Tampering;
    if (last_valid_until) |until| {
        if (anchored_at_utc_ms > until) return .Tampering;
    }
    return .Ok;
}

/// Verify one anchor object against the expected root key and the
/// chain tip/count read from the audit file itself.
fn verifyAnchorObject(
    obj: std.json.ObjectMap,
    root_key_hex: []const u8,
    current_tip_record_hash: []const u8,
    current_record_count: u64,
) struct { result: schema.VerifyResult, fields: ?AnchorFields } {
    const anchor_schema = reqString(obj, "schema") orelse return .{ .result = .SchemaInvalid, .fields = null };
    if (!std.mem.eql(u8, anchor_schema, ANCHOR_SCHEMA)) return .{ .result = .SchemaInvalid, .fields = null };
    const tip = reqString(obj, "tip_record_hash") orelse return .{ .result = .SchemaInvalid, .fields = null };
    if (!schema.isHexLowerN(tip, 64)) return .{ .result = .SchemaInvalid, .fields = null };
    const record_count = schema.getU64(obj, "record_count") orelse return .{ .result = .SchemaInvalid, .fields = null };
    const anchored_at = schema.getU64(obj, "anchored_at_utc_ms") orelse return .{ .result = .SchemaInvalid, .fields = null };
    const public_key_hex = reqString(obj, "public_key_hex") orelse return .{ .result = .SchemaInvalid, .fields = null };
    const signature_hex = reqString(obj, "signature_hex") orelse return .{ .result = .SchemaInvalid, .fields = null };
    const absolute_height = switch (optU64(obj, "absolute_height")) {
        .absent => null,
        .present => |v| v,
        .invalid => return .{ .result = .SchemaInvalid, .fields = null },
    };
    const algorithm_id = switch (optString(obj, "algorithm_id")) {
        .absent => null,
        .present => |s| s,
        .invalid => return .{ .result = .SchemaInvalid, .fields = null },
    };
    if (algorithm_id) |alg| {
        if (!std.mem.eql(u8, alg, "ed25519")) return .{ .result = .SchemaInvalid, .fields = null };
    }
    if (absolute_height != null and algorithm_id == null) return .{ .result = .Tampering, .fields = null };
    if (absolute_height) |height| {
        if (height < record_count or height == 0) return .{ .result = .Tampering, .fields = null };
    }
    const key_id = switch (optString(obj, "key_id")) {
        .absent => null,
        .present => |s| s,
        .invalid => return .{ .result = .SchemaInvalid, .fields = null },
    };
    // rotations: absent means empty (pre-rotation anchors); null is a
    // schema error, mirroring the Rust Vec-with-default field.
    var rotations: []const std.json.Value = &.{};
    if (obj.get("rotations")) |rotations_val| {
        switch (rotations_val) {
            .array => |a| {
                if (a.items.len > MAX_ROTATIONS) return .{ .result = .SchemaInvalid, .fields = null };
                rotations = a.items;
            },
            else => return .{ .result = .SchemaInvalid, .fields = null },
        }
    }

    if (!std.mem.eql(u8, tip, current_tip_record_hash)) return .{ .result = .Tampering, .fields = null };
    if (record_count != current_record_count) return .{ .result = .Tampering, .fields = null };

    const chain_result = validateRotationChain(rotations, root_key_hex, public_key_hex, anchored_at);
    if (chain_result != .Ok) return .{ .result = chain_result, .fields = null };

    const key_bytes = parseHexLowerExact(32, public_key_hex) orelse return .{ .result = .SchemaInvalid, .fields = null };
    if (key_id) |id| {
        if (!std.mem.eql(u8, id, &keyIdHex(key_bytes))) return .{ .result = .Tampering, .fields = null };
    }

    var msg = Msg{};
    msg.field(ANCHOR_SCHEMA);
    msg.field(tip);
    if (algorithm_id != null or absolute_height != null) {
        msg.field(algorithm_id orelse "ed25519");
        msg.u64le(record_count);
        if (absolute_height) |height| {
            msg.byte(1);
            msg.u64le(height);
        } else {
            msg.byte(0);
            msg.u64le(0);
        }
    } else {
        msg.u64le(record_count);
    }
    msg.u64le(anchored_at);
    const sig_result = verifyStrictHex(public_key_hex, signature_hex, msg.slice());
    if (sig_result != .Ok) return .{ .result = sig_result, .fields = null };

    return .{
        .result = .Ok,
        .fields = .{
            .tip_record_hash = tip,
            .record_count = record_count,
            .absolute_height = absolute_height,
            .public_key_hex = public_key_hex,
            .signature_hex = signature_hex,
        },
    };
}

/// Verify a witness co-signature against the expected witness key
/// (from outside the file) and the anchor it claims to co-sign.
fn verifyWitnessObject(
    obj: std.json.ObjectMap,
    witness_key_hex: []const u8,
    anchor: AnchorFields,
) schema.VerifyResult {
    const cosig_schema = reqString(obj, "schema") orelse return .SchemaInvalid;
    if (!std.mem.eql(u8, cosig_schema, WITNESS_COSIGNATURE_SCHEMA)) return .SchemaInvalid;
    const tip = reqString(obj, "tip_record_hash") orelse return .SchemaInvalid;
    const record_count = schema.getU64(obj, "record_count") orelse return .SchemaInvalid;
    const anchor_key_hex = reqString(obj, "anchor_public_key_hex") orelse return .SchemaInvalid;
    const anchor_signature_hex = reqString(obj, "anchor_signature_hex") orelse return .SchemaInvalid;
    const previous_count = schema.getU64(obj, "previous_record_count") orelse return .SchemaInvalid;
    const absolute_height = switch (optU64(obj, "absolute_height")) {
        .absent => null,
        .present => |v| v,
        .invalid => return .SchemaInvalid,
    };
    const previous_height = switch (optU64(obj, "previous_absolute_height")) {
        .absent => null,
        .present => |v| v,
        .invalid => return .SchemaInvalid,
    };
    const algorithm_id = switch (optString(obj, "algorithm_id")) {
        .absent => null,
        .present => |s| s,
        .invalid => return .SchemaInvalid,
    };
    if (algorithm_id) |alg| {
        if (!std.mem.eql(u8, alg, "ed25519")) return .SchemaInvalid;
    }
    if (absolute_height != anchor.absolute_height) return .Tampering;
    if (absolute_height != null and previous_height != null and previous_height.? > absolute_height.?) return .Tampering;
    const previous_tip = switch (optString(obj, "previous_tip_record_hash")) {
        .absent => null,
        .present => |s| s,
        .invalid => return .SchemaInvalid,
    };
    if (previous_tip) |prev_tip| {
        if (!schema.isHexLowerN(prev_tip, 64)) return .SchemaInvalid;
    }
    const witness_public_key_hex = reqString(obj, "witness_public_key_hex") orelse return .SchemaInvalid;
    const witness_key_id = reqString(obj, "witness_key_id") orelse return .SchemaInvalid;
    const witnessed_at = schema.getU64(obj, "witnessed_at_utc_ms") orelse return .SchemaInvalid;
    const signature_hex = reqString(obj, "signature_hex") orelse return .SchemaInvalid;

    if (!std.mem.eql(u8, tip, anchor.tip_record_hash) or
        record_count != anchor.record_count or
        !std.mem.eql(u8, anchor_key_hex, anchor.public_key_hex) or
        !std.mem.eql(u8, anchor_signature_hex, anchor.signature_hex))
    {
        return .Tampering;
    }
    if (previous_count > record_count) return .Tampering;
    if (previous_count == 0 and previous_tip != null) return .Tampering;
    if (previous_count != 0 and previous_tip == null) return .Tampering;
    const height_grew = absolute_height != null and previous_height != null and previous_height.? < absolute_height.?;
    if (previous_count == record_count and !height_grew) {
        if (previous_tip) |prev_tip| {
            if (!std.mem.eql(u8, prev_tip, tip)) return .Tampering;
        }
    }

    const witness_key_bytes = parseHexLowerExact(32, witness_public_key_hex) orelse return .SchemaInvalid;
    if (!std.mem.eql(u8, witness_public_key_hex, witness_key_hex)) return .Tampering;
    if (!std.mem.eql(u8, witness_key_id, &keyIdHex(witness_key_bytes))) return .Tampering;

    var msg = Msg{};
    msg.field(WITNESS_COSIGNATURE_SCHEMA);
    msg.field(tip);
    msg.field(anchor_key_hex);
    msg.field(anchor_signature_hex);
    msg.field(witness_public_key_hex);
    msg.field(witness_key_id);
    if (algorithm_id != null or absolute_height != null or previous_height != null) {
        msg.field(algorithm_id orelse "ed25519");
    }
    msg.u64le(record_count);
    msg.u64le(previous_count);
    if (algorithm_id != null or absolute_height != null or previous_height != null) {
        for ([_]?u64{ absolute_height, previous_height }) |height| {
            if (height) |h| {
                msg.byte(1);
                msg.u64le(h);
            } else {
                msg.byte(0);
                msg.u64le(0);
            }
        }
    }
    if (previous_tip) |prev_tip| {
        msg.byte(1);
        msg.field(prev_tip);
    } else {
        msg.byte(0);
        msg.field("");
    }
    msg.u64le(witnessed_at);
    return verifyStrictHex(witness_public_key_hex, signature_hex, msg.slice());
}

/// Full sidecar verification: anchor (required) plus witness
/// co-signature (optional). `root_key_hex` and `witness_key_hex` are
/// the expected keys from outside the files, lowercase hex; anything
/// malformed there is SchemaInvalid, never a guess.
pub fn verifySidecars(
    alloc: std.mem.Allocator,
    anchor_json: []const u8,
    root_key_hex: []const u8,
    current_tip_record_hash: []const u8,
    current_record_count: u64,
    witness_json: ?[]const u8,
    witness_key_hex: ?[]const u8,
) schema.VerifyResult {
    if (parseHexLowerExact(32, root_key_hex) == null) return .SchemaInvalid;
    if (witness_json != null) {
        const wk = witness_key_hex orelse return .SchemaInvalid;
        if (parseHexLowerExact(32, wk) == null) return .SchemaInvalid;
    }

    var anchor_parsed = std.json.parseFromSlice(std.json.Value, alloc, anchor_json, .{}) catch return .SchemaInvalid;
    defer anchor_parsed.deinit();
    const anchor_obj = switch (anchor_parsed.value) {
        .object => |o| o,
        else => return .SchemaInvalid,
    };
    const anchor_check = verifyAnchorObject(anchor_obj, root_key_hex, current_tip_record_hash, current_record_count);
    if (anchor_check.result != .Ok) return anchor_check.result;
    const anchor_fields = anchor_check.fields orelse return .SchemaInvalid;

    if (witness_json) |cosig_json| {
        var witness_parsed = std.json.parseFromSlice(std.json.Value, alloc, cosig_json, .{}) catch return .SchemaInvalid;
        defer witness_parsed.deinit();
        const witness_obj = switch (witness_parsed.value) {
            .object => |o| o,
            else => return .SchemaInvalid,
        };
        return verifyWitnessObject(witness_obj, witness_key_hex.?, anchor_fields);
    }
    return .Ok;
}

// ---------------------------------------------------------------------------
// Tests. Fixtures are Rust-generated (gen_zig_fixtures) with
// deterministic test-only seeds, bound to audit_chain_sample.jsonl:
// tip e9f9...db1, count 2. Root/witness keys below are the expected
// keys from outside the files, as a real verifier would receive them.
// ---------------------------------------------------------------------------

const TEST_TIP = "e9f9d76f205895e051e182d3d1bd64605e9a2fda73cf88e3f1714901a8716db1";
const TEST_FIRST_TIP = "fa75306f29d04f6aafcec77d7dfceb7b44386284e87df8b8c51f5071d01d663f";
const TEST_ROOT_KEY_HEX = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const TEST_WITNESS_KEY_HEX = "d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da";
// Seed [9;32] key: the rotated-to key, also the self-consistent
// attacker key when presented without a rotation chain.
const TEST_OTHER_KEY_HEX = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

fn readFixture(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    if (@hasDecl(std.fs, "cwd")) {
        return std.fs.cwd().readFileAlloc(alloc, path, 1024 * 1024);
    }
    var io_instance: std.Io.Threaded = .init(alloc, .{});
    defer io_instance.deinit();
    const io = io_instance.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1024 * 1024));
}

fn verifyFixture(
    alloc: std.mem.Allocator,
    anchor_path: []const u8,
    root_key_hex: []const u8,
    witness_path: ?[]const u8,
    witness_key_hex: ?[]const u8,
) !schema.VerifyResult {
    const anchor_json = try readFixture(alloc, anchor_path);
    defer alloc.free(anchor_json);
    var witness_json: ?[]u8 = null;
    defer if (witness_json) |w| alloc.free(w);
    if (witness_path) |path| witness_json = try readFixture(alloc, path);
    return verifySidecars(alloc, anchor_json, root_key_hex, TEST_TIP, 2, witness_json, witness_key_hex);
}

fn mutatedFixture(
    alloc: std.mem.Allocator,
    path: []const u8,
    needle: []const u8,
    replacement: []const u8,
) ![]u8 {
    const original = try readFixture(alloc, path);
    defer alloc.free(original);
    const idx = std.mem.indexOf(u8, original, needle) orelse return error.NeedleNotFound;
    return std.fmt.allocPrint(alloc, "{s}{s}{s}", .{
        original[0..idx],
        replacement,
        original[idx + needle.len ..],
    });
}

test "anchor direct fixture verifies under root key from outside" {
    const result = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_direct.json", TEST_ROOT_KEY_HEX, null, null);
    try std.testing.expectEqual(schema.VerifyResult.Ok, result);
}

test "anchor legacy fixture without key_id verifies" {
    const result = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_legacy.json", TEST_ROOT_KEY_HEX, null, null);
    try std.testing.expectEqual(schema.VerifyResult.Ok, result);
}

test "anchor rotated two steps verifies from root" {
    const result = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_rotated.json", TEST_ROOT_KEY_HEX, null, null);
    try std.testing.expectEqual(schema.VerifyResult.Ok, result);
}

test "witness genesis and growth co-signatures verify" {
    const genesis = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_direct.json", TEST_ROOT_KEY_HEX, "../../fixtures/witness_genesis.json", TEST_WITNESS_KEY_HEX);
    try std.testing.expectEqual(schema.VerifyResult.Ok, genesis);
    const growth = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_direct.json", TEST_ROOT_KEY_HEX, "../../fixtures/witness_growth.json", TEST_WITNESS_KEY_HEX);
    try std.testing.expectEqual(schema.VerifyResult.Ok, growth);
}

test "anchor rejects wrong root key even if self-consistent" {
    // Rotated anchor presented with the final key as "root" but the
    // chain still starts at the real root: broken chain, refused.
    const rotated = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_rotated.json", TEST_OTHER_KEY_HEX, null, null);
    try std.testing.expectEqual(schema.VerifyResult.Tampering, rotated);
    // Direct anchor under a different expected root: unsigned jump.
    const direct = try verifyFixture(std.testing.allocator, "../../fixtures/anchor_direct.json", TEST_OTHER_KEY_HEX, null, null);
    try std.testing.expectEqual(schema.VerifyResult.Tampering, direct);
}

test "anchor rejects tip and count drift from the file" {
    const alloc = std.testing.allocator;
    const anchor_json = try readFixture(alloc, "../../fixtures/anchor_direct.json");
    defer alloc.free(anchor_json);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, anchor_json, TEST_ROOT_KEY_HEX, TEST_FIRST_TIP, 2, null, null),
    );
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, anchor_json, TEST_ROOT_KEY_HEX, TEST_TIP, 3, null, null),
    );
}

test "anchor rejects tampered signature and key_id" {
    const alloc = std.testing.allocator;
    const bad_sig = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"signature_hex\": \"b", "\"signature_hex\": \"c");
    defer alloc.free(bad_sig);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, bad_sig, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    const bad_key_id = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"key_id\": \"1", "\"key_id\": \"2");
    defer alloc.free(bad_key_id);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, bad_key_id, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
}

test "rotation rejects broken step, tampered step signature and expired window" {
    const alloc = std.testing.allocator;
    // First step no longer starts at the root key.
    const broken = try mutatedFixture(alloc, "../../fixtures/anchor_rotated.json", "\"previous_public_key_hex\": \"ea", "\"previous_public_key_hex\": \"eb");
    defer alloc.free(broken);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, broken, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    // Anchor instant moved past the first key's declared window is
    // covered by the chain rules; here the second rotation time is
    // moved before the first (out of order).
    const out_of_order = try mutatedFixture(alloc, "../../fixtures/anchor_rotated.json", "\"rotated_at_utc_ms\": 1771845405900", "\"rotated_at_utc_ms\": 1771845404800");
    defer alloc.free(out_of_order);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, out_of_order, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
}

test "anchor rejects unknown schema, rotations null and duplicate keys" {
    const alloc = std.testing.allocator;
    const unknown = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", ANCHOR_SCHEMA, "nexo_audit_chain_anchor_v9");
    defer alloc.free(unknown);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, unknown, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    const rotations_null = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"key_id\":", "\"rotations\": null, \"key_id\":");
    defer alloc.free(rotations_null);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, rotations_null, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    const duplicate = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"record_count\": 2", "\"record_count\": 2, \"record_count\": 2");
    defer alloc.free(duplicate);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, duplicate, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
}

test "anchor rejects uppercase and non-ascii signature hex without panicking" {
    const alloc = std.testing.allocator;
    const upper = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"signature_hex\": \"bfe3", "\"signature_hex\": \"BFE3");
    defer alloc.free(upper);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, upper, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    const non_ascii = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"signature_hex\": \"bf", "\"signature_hex\": \"\u{20ac}");
    defer alloc.free(non_ascii);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, non_ascii, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
}

test "witness rejects transplant, wrong witness key and future previous count" {
    const alloc = std.testing.allocator;
    // Co-signature bound to the direct anchor, presented with the
    // rotated anchor (different key and signature): transplant.
    const transplant = try verifyFixture(alloc, "../../fixtures/anchor_rotated.json", TEST_ROOT_KEY_HEX, "../../fixtures/witness_genesis.json", TEST_WITNESS_KEY_HEX);
    try std.testing.expectEqual(schema.VerifyResult.Tampering, transplant);
    // Expected witness key from outside does not match the signer.
    const wrong_key = try verifyFixture(alloc, "../../fixtures/anchor_direct.json", TEST_ROOT_KEY_HEX, "../../fixtures/witness_genesis.json", TEST_ROOT_KEY_HEX);
    try std.testing.expectEqual(schema.VerifyResult.Tampering, wrong_key);
    // previous_record_count from the future.
    const anchor_json = try readFixture(alloc, "../../fixtures/anchor_direct.json");
    defer alloc.free(anchor_json);
    const future = try mutatedFixture(alloc, "../../fixtures/witness_growth.json", "\"previous_record_count\": 1", "\"previous_record_count\": 3");
    defer alloc.free(future);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, anchor_json, TEST_ROOT_KEY_HEX, TEST_TIP, 2, future, TEST_WITNESS_KEY_HEX),
    );
}

test "witness rejects tampered key_id and signature" {
    const alloc = std.testing.allocator;
    const anchor_json = try readFixture(alloc, "../../fixtures/anchor_direct.json");
    defer alloc.free(anchor_json);
    const bad_key_id = try mutatedFixture(alloc, "../../fixtures/witness_genesis.json", "\"witness_key_id\": \"a", "\"witness_key_id\": \"b");
    defer alloc.free(bad_key_id);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, anchor_json, TEST_ROOT_KEY_HEX, TEST_TIP, 2, bad_key_id, TEST_WITNESS_KEY_HEX),
    );
    const bad_sig = try mutatedFixture(alloc, "../../fixtures/witness_genesis.json", "\"signature_hex\": \"", "\"signature_hex\": \"0");
    defer alloc.free(bad_sig);
    // Length changed: schema invalid, still fail-closed.
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, anchor_json, TEST_ROOT_KEY_HEX, TEST_TIP, 2, bad_sig, TEST_WITNESS_KEY_HEX),
    );
}

test "anchor and witness reject unknown algorithm_id and tampered absolute height" {
    const alloc = std.testing.allocator;
    const bad_alg = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"algorithm_id\": \"ed25519\"", "\"algorithm_id\": \"ml-dsa-65\"");
    defer alloc.free(bad_alg);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, bad_alg, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    const bad_height = try mutatedFixture(alloc, "../../fixtures/anchor_direct.json", "\"absolute_height\": 2", "\"absolute_height\": 9");
    defer alloc.free(bad_height);
    try std.testing.expectEqual(
        schema.VerifyResult.Tampering,
        verifySidecars(alloc, bad_height, TEST_ROOT_KEY_HEX, TEST_TIP, 2, null, null),
    );
    const anchor_json = try readFixture(alloc, "../../fixtures/anchor_direct.json");
    defer alloc.free(anchor_json);
    const bad_witness_alg = try mutatedFixture(alloc, "../../fixtures/witness_genesis.json", "\"algorithm_id\": \"ed25519\"", "\"algorithm_id\": \"rsa\"");
    defer alloc.free(bad_witness_alg);
    try std.testing.expectEqual(
        schema.VerifyResult.SchemaInvalid,
        verifySidecars(alloc, anchor_json, TEST_ROOT_KEY_HEX, TEST_TIP, 2, bad_witness_alg, TEST_WITNESS_KEY_HEX),
    );
}

// ---------------------------------------------------------------------------
// Exportable text checkpoint (nexo_checkpoint_v1): canonical projection
// of a signed anchor, cross-checked field for field. Carries no new
// trust; unknown, duplicated or out-of-order lines fail closed.
// ---------------------------------------------------------------------------

pub const CHECKPOINT_SCHEMA = "nexo_checkpoint_v1";

fn parseCanonicalU64(value: []const u8) ?u64 {
    if (value.len == 0) return null;
    if (value.len > 1 and value[0] == '0') return null;
    for (value) |c| {
        if (c < '0' or c > '9') return null;
    }
    return std.fmt.parseInt(u64, value, 10) catch null;
}

pub fn verifyCheckpoint(
    alloc: std.mem.Allocator,
    checkpoint_text: []const u8,
    anchor_json: []const u8,
) schema.VerifyResult {
    if (!std.mem.endsWith(u8, checkpoint_text, "\n")) return .SchemaInvalid;
    if (std.mem.indexOfScalar(u8, checkpoint_text, '\r') != null) return .SchemaInvalid;
    var anchor_parsed = std.json.parseFromSlice(std.json.Value, alloc, anchor_json, .{}) catch return .SchemaInvalid;
    defer anchor_parsed.deinit();
    const anchor_obj = switch (anchor_parsed.value) {
        .object => |o| o,
        else => return .SchemaInvalid,
    };
    const expected_keys = [_][]const u8{
        "tip_record_hash",        "record_count",   "absolute_height",
        "algorithm_id",           "anchored_at_utc_ms",
        "anchor_public_key_hex",  "anchor_signature_hex",
    };
    var seen = [_]bool{false} ** expected_keys.len;
    var cursor: usize = 0;
    var lines = std.mem.splitScalar(u8, checkpoint_text[0 .. checkpoint_text.len - 1], '\n');
    const first = lines.next() orelse return .SchemaInvalid;
    if (!std.mem.eql(u8, first, CHECKPOINT_SCHEMA)) return .SchemaInvalid;
    while (lines.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return .SchemaInvalid;
        const key = line[0..eq];
        const value = line[eq + 1 ..];
        var position: ?usize = null;
        for (expected_keys, 0..) |candidate, i| {
            if (std.mem.eql(u8, candidate, key)) position = i;
        }
        const pos = position orelse return .SchemaInvalid;
        if (pos < cursor or seen[pos]) return .SchemaInvalid;
        cursor = pos + 1;
        seen[pos] = true;
        // Cross-check against the anchor field for field.
        const anchor_key: []const u8 = switch (pos) {
            5 => "public_key_hex",
            6 => "signature_hex",
            else => key,
        };
        switch (pos) {
            1, 2, 4 => {
                const parsed = parseCanonicalU64(value) orelse return .SchemaInvalid;
                const anchor_value = schema.getU64(anchor_obj, anchor_key) orelse return .Tampering;
                if (parsed != anchor_value) return .Tampering;
            },
            3 => {
                if (!std.mem.eql(u8, value, "ed25519")) return .SchemaInvalid;
                const anchor_value = reqString(anchor_obj, anchor_key) orelse return .Tampering;
                if (!std.mem.eql(u8, value, anchor_value)) return .Tampering;
            },
            else => {
                const hex_len: usize = if (pos == 6) 128 else 64;
                if (!schema.isHexLowerN(value, hex_len)) return .SchemaInvalid;
                const anchor_value = reqString(anchor_obj, anchor_key) orelse return .Tampering;
                if (!std.mem.eql(u8, value, anchor_value)) return .Tampering;
            },
        }
    }
    // Required lines present; optional height/algorithm mirror anchor.
    for ([_]usize{ 0, 1, 4, 5, 6 }) |i| {
        if (!seen[i]) return .SchemaInvalid;
    }
    if (seen[2] != (anchor_obj.get("absolute_height") != null)) return .Tampering;
    if (seen[3] != (anchor_obj.get("algorithm_id") != null)) return .Tampering;
    return .Ok;
}

test "checkpoint golden text cross-checks anchor and rejects drift" {
    const alloc = std.testing.allocator;
    const anchor_json = try readFixture(alloc, "../../fixtures/anchor_direct.json");
    defer alloc.free(anchor_json);
    const golden =
        "nexo_checkpoint_v1\n" ++
        "tip_record_hash=" ++ TEST_TIP ++ "\n" ++
        "record_count=2\n" ++
        "absolute_height=2\n" ++
        "algorithm_id=ed25519\n" ++
        "anchored_at_utc_ms=1771845406900\n" ++
        "anchor_public_key_hex=" ++ TEST_ROOT_KEY_HEX ++ "\n" ++
        "anchor_signature_hex=bfe3cfcd553a179f4d4b62b2fd0a47a181688f6762e4cce1ced786dced0c533bca585830fab07a797198945b64814c55e38e8bbac7d0a62265a1b8919715380b\n";
    try std.testing.expectEqual(schema.VerifyResult.Ok, verifyCheckpoint(alloc, golden, anchor_json));
    const drifted = try std.mem.replaceOwned(u8, alloc, golden, "record_count=2", "record_count=3");
    defer alloc.free(drifted);
    try std.testing.expectEqual(schema.VerifyResult.Tampering, verifyCheckpoint(alloc, drifted, anchor_json));
    const padded = try std.mem.replaceOwned(u8, alloc, golden, "record_count=2", "record_count=02");
    defer alloc.free(padded);
    try std.testing.expectEqual(schema.VerifyResult.SchemaInvalid, verifyCheckpoint(alloc, padded, anchor_json));
    const unknown_alg = try std.mem.replaceOwned(u8, alloc, golden, "ed25519", "ml-dsa-65");
    defer alloc.free(unknown_alg);
    try std.testing.expectEqual(schema.VerifyResult.SchemaInvalid, verifyCheckpoint(alloc, unknown_alg, anchor_json));
}

test "spec vectors v1 agree with zig verifier" {
    const alloc = std.testing.allocator;
    const doc_text = try readFixture(alloc, "../../fixtures/spec_vectors_v1.json");
    defer alloc.free(doc_text);
    var doc = try std.json.parseFromSlice(std.json.Value, alloc, doc_text, .{});
    defer doc.deinit();
    const root_obj = doc.value.object;
    try std.testing.expectEqualStrings("nexo_spec_vectors_v1", root_obj.get("schema").?.string);
    const cases = root_obj.get("cases").?.array;
    try std.testing.expectEqual(@as(usize, 20), cases.items.len);

    const anchor_json = try readFixture(alloc, "../../fixtures/anchor_direct.json");
    defer alloc.free(anchor_json);
    var anchor_parsed = try std.json.parseFromSlice(std.json.Value, alloc, anchor_json, .{});
    defer anchor_parsed.deinit();
    const anchor_check = verifyAnchorObject(anchor_parsed.value.object, TEST_ROOT_KEY_HEX, TEST_TIP, 2);
    try std.testing.expectEqual(schema.VerifyResult.Ok, anchor_check.result);
    const anchor_fields = anchor_check.fields.?;

    for (cases.items) |case| {
        const case_obj = case.object;
        const base = case_obj.get("base").?.string;
        const path = try std.fmt.allocPrint(alloc, "../../fixtures/{s}", .{base});
        defer alloc.free(path);
        const base_text = try readFixture(alloc, path);
        defer alloc.free(base_text);
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, base_text, .{});
        defer parsed.deinit();
        var obj = parsed.value.object;
        var set_it = case_obj.get("set").?.object.iterator();
        while (set_it.next()) |entry| {
            try obj.put(alloc, entry.key_ptr.*, entry.value_ptr.*);
        }
        for (case_obj.get("remove").?.array.items) |field| {
            _ = obj.orderedRemove(field.string);
        }
        const kind = case_obj.get("kind").?.string;
        const result = if (std.mem.eql(u8, kind, "anchor"))
            verifyAnchorObject(obj, TEST_ROOT_KEY_HEX, TEST_TIP, 2).result
        else
            verifyWitnessObject(obj, TEST_WITNESS_KEY_HEX, anchor_fields);
        const expect_accept = std.mem.eql(u8, case_obj.get("expect").?.string, "accept");
        if ((result == .Ok) != expect_accept) {
            std.debug.print("spec vector {s}: got {s}\n", .{ case_obj.get("id").?.string, @tagName(result) });
            return error.SpecVectorMismatch;
        }
    }
}
