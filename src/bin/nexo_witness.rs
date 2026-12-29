//! `nexo-witness`: one co-signature run of the independent anchor
//! witness, as a separate binary with its own key.
//!
//! Why a separate binary and not an API endpoint: a witness inside
//! the operator's own API would be independence in costume — same
//! operator, same machine, same hand. This binary is meant to run
//! under a different operator (or at least a different key and
//! schedule, e.g. cron/systemd timer) than the API that appends and
//! anchors. One run: read the audit chain and the anchor sidecar,
//! restore witness memory, prove consistency from the remembered
//! state, co-sign, write the co-signature sidecar atomically, then
//! persist the advanced memory. Any break exits non-zero and signs
//! nothing.
//!
//! Cadence is a rule, not a hope: growth since the last co-signature
//! must stay within `--max-gap` (default: half the retention window,
//! 2,500 of 5,000), well before retention trims the records that
//! prove descent. If trimming already removed genesis or the
//! remembered tip, the run refuses with a named cut-chain error.
//!
//! Keys come from the environment, never the command line:
//! `NEXO_WITNESS_SIGNING_KEY_HEX` or `NEXO_WITNESS_SIGNING_KEY_FILE`
//! (exactly one, 64 hex chars), and
//! `NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX` (the anchor root key the
//! witness trusts out of band; rotation is followed from there).
//!
//! `nexo-witness pubkey` prints only the witness public identity
//! (`witness_public_key_hex` and `witness_key_id`) derived from the
//! signing key, so an operator can register in a verifier's witness
//! policy before the first co-signature. It needs no audit chain and
//! no anchor root, signs nothing, and never prints the seed.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use syntax_engine::audit::anchor::{key_id_for, to_hex, ChainAnchor};
use syntax_engine::audit::witness::{check_cadence, extension_for, AnchorWitness};
use syntax_engine::audit_store::AuditRecord;

const DEFAULT_RETENTION: u64 = 5_000;

struct Config {
    audit_path: PathBuf,
    anchor_path: PathBuf,
    memory_path: PathBuf,
    cosignature_path: PathBuf,
    retention: u64,
    max_gap: u64,
    now_utc_ms: Option<u64>,
}

fn usage() -> &'static str {
    "usage: nexo-witness pubkey\n       \
     nexo-witness --audit <path> [--anchor <path>] [--memory <path>] \
     [--cosignature <path>] [--retention <n>] [--max-gap <n>] [--now-utc-ms <n>]\n\
     keys via env: NEXO_WITNESS_SIGNING_KEY_HEX | NEXO_WITNESS_SIGNING_KEY_FILE, \
     NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX (co-signature only)"
}

fn sidecar(audit_path: &Path, suffix: &str) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut audit_path: Option<PathBuf> = env::var_os("NEXO_WITNESS_AUDIT_PATH").map(PathBuf::from);
    let mut anchor_path = None;
    let mut memory_path = None;
    let mut cosignature_path = None;
    let mut retention = DEFAULT_RETENTION;
    let mut max_gap = None;
    let mut now_utc_ms = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} requires a value\n{}", usage()))
        };
        match arg.as_str() {
            "--audit" => audit_path = Some(PathBuf::from(value("--audit")?)),
            "--anchor" => anchor_path = Some(PathBuf::from(value("--anchor")?)),
            "--memory" => memory_path = Some(PathBuf::from(value("--memory")?)),
            "--cosignature" => cosignature_path = Some(PathBuf::from(value("--cosignature")?)),
            "--retention" => {
                retention = value("--retention")?
                    .parse()
                    .map_err(|_| "--retention must be a positive integer".to_string())?;
            }
            "--max-gap" => {
                max_gap = Some(
                    value("--max-gap")?
                        .parse()
                        .map_err(|_| "--max-gap must be a positive integer".to_string())?,
                );
            }
            "--now-utc-ms" => {
                now_utc_ms = Some(
                    value("--now-utc-ms")?
                        .parse()
                        .map_err(|_| "--now-utc-ms must be an integer".to_string())?,
                );
            }
            "--help" | "-h" => return Err(usage().to_string()),
            other => return Err(format!("unknown argument: {other}\n{}", usage())),
        }
    }

    let audit_path = audit_path.ok_or_else(|| format!("--audit is required\n{}", usage()))?;
    if retention == 0 {
        return Err("--retention must be a positive integer".to_string());
    }
    let max_gap = max_gap.unwrap_or(retention / 2);
    if max_gap == 0 || max_gap >= retention {
        return Err(format!(
            "--max-gap must be between 1 and retention-1 ({retention}); \
             cadence must close well before the retention window"
        ));
    }
    Ok(Config {
        anchor_path: anchor_path.unwrap_or_else(|| sidecar(&audit_path, ".anchor.json")),
        memory_path: memory_path.unwrap_or_else(|| sidecar(&audit_path, ".witness-memory.json")),
        cosignature_path: cosignature_path.unwrap_or_else(|| sidecar(&audit_path, ".witness.json")),
        audit_path,
        retention,
        max_gap,
        now_utc_ms,
    })
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let raw = raw.trim();
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in raw.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).ok()?;
        out[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

fn load_signing_key() -> Result<SigningKey, String> {
    let hex = env::var("NEXO_WITNESS_SIGNING_KEY_HEX")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let file = env::var("NEXO_WITNESS_SIGNING_KEY_FILE")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let (name, raw) = match (hex, file) {
        (Some(_), Some(_)) => {
            return Err("set only one of NEXO_WITNESS_SIGNING_KEY_HEX or \
                 NEXO_WITNESS_SIGNING_KEY_FILE"
                .to_string())
        }
        (Some(value), None) => ("NEXO_WITNESS_SIGNING_KEY_HEX", value),
        (None, Some(path)) => (
            "NEXO_WITNESS_SIGNING_KEY_FILE",
            fs::read_to_string(&path)
                .map_err(|err| format!("NEXO_WITNESS_SIGNING_KEY_FILE cannot be read: {err}"))?,
        ),
        (None, None) => {
            return Err(
                "witness signing key required: NEXO_WITNESS_SIGNING_KEY_HEX or \
                 NEXO_WITNESS_SIGNING_KEY_FILE"
                    .to_string(),
            )
        }
    };
    let seed = decode_hex_32(&raw)
        .ok_or_else(|| format!("{name} must be 64 hex characters (32-byte Ed25519 seed)"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_anchor_root() -> Result<VerifyingKey, String> {
    let raw = env::var("NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            "NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX is required (anchor root \
             key trusted out of band)"
                .to_string()
        })?;
    let bytes = decode_hex_32(&raw).ok_or_else(|| {
        "NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX must be 64 hex characters".to_string()
    })?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| "NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX is not a valid Ed25519 key".into())
}

fn run_pubkey() -> Result<String, String> {
    let signing_key = load_signing_key()?;
    let verifying_key = signing_key.verifying_key();
    Ok(format!(
        "witness_public_key_hex={}\nwitness_key_id={}",
        to_hex(verifying_key.as_bytes()),
        key_id_for(&verifying_key)
    ))
}

fn read_records(path: &Path) -> Result<Vec<AuditRecord>, String> {
    let content = fs::read_to_string(path)
        .map_err(|err| format!("audit file cannot be read ({}): {err}", path.display()))?;
    let mut records = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(line)
            .map_err(|err| format!("audit line {} is malformed: {err}", index + 1))?;
        records.push(record);
    }
    Ok(records)
}

fn write_atomic(path: &Path, body: &str) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).map_err(|err| format!("write failed ({}): {err}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|err| format!("rename failed ({}): {err}", path.display()))
}

fn run(config: &Config) -> Result<String, String> {
    let signing_key = load_signing_key()?;
    let anchor_root = load_anchor_root()?;
    if signing_key.verifying_key() == anchor_root {
        return Err(
            "witness key equals the anchor root key; a witness co-signing \
             itself is independence in costume"
                .to_string(),
        );
    }

    let records = read_records(&config.audit_path)?;
    let anchor_body = fs::read_to_string(&config.anchor_path).map_err(|err| {
        format!(
            "anchor sidecar cannot be read ({}): {err}",
            config.anchor_path.display()
        )
    })?;
    let anchor: ChainAnchor = serde_json::from_str(&anchor_body)
        .map_err(|err| format!("anchor sidecar is malformed: {err}"))?;

    let mut witness = AnchorWitness::new(signing_key, anchor_root);
    witness.restore_memory(&config.memory_path)?;
    // Extension first, cadence second: a chain already cut by
    // retention is named as a cut, not masked as a cadence error.
    let extension = extension_for(&records, &anchor, witness.memory(), config.retention)?;
    check_cadence(witness.memory(), &anchor, config.max_gap)?;

    let now_utc_ms = config.now_utc_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    });
    let cosignature = witness.cosign(&anchor, &extension, now_utc_ms)?;

    // Co-signature first, memory second: a crash between the two is
    // recovered by re-co-signing from the older memory, never by
    // forgetting a state already published.
    let body = serde_json::to_string_pretty(&cosignature)
        .map_err(|err| format!("co-signature does not serialize: {err}"))?;
    write_atomic(&config.cosignature_path, &body)?;
    witness.persist_memory(&config.memory_path)?;

    let remaining = config.retention.saturating_sub(anchor.record_count);
    Ok(format!(
        "witness co-signed height {} (previous {}, retained {}), tip {}, \
         retention window remaining {remaining} records; co-signature at {}",
        cosignature
            .absolute_height
            .unwrap_or(cosignature.record_count),
        cosignature
            .previous_absolute_height
            .unwrap_or(cosignature.previous_record_count),
        cosignature.record_count,
        cosignature.tip_record_hash,
        config.cosignature_path.display()
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = if args.first().map(String::as_str) == Some("pubkey") {
        if args.len() == 1 {
            run_pubkey()
        } else {
            Err(format!("pubkey takes no arguments\n{}", usage()))
        }
    } else {
        parse_args(&args).and_then(|config| run(&config))
    };
    match result {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("nexo-witness refused: {reason}");
            ExitCode::from(2)
        }
    }
}
