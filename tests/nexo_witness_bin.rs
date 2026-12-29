//! End-to-end proof of the `nexo-witness` binary: a real chain and
//! anchor built through `AuditStore::append_signed`, co-signed by the
//! separate binary with its own key; rewritten history and a chain
//! cut by retention are refused with a non-zero exit and no signature.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ed25519_dalek::SigningKey;
use syntax_engine::audit::anchor::{key_id_for, to_hex, ChainAnchor};
use syntax_engine::audit::witness::{verify_witness_cosignature, WitnessCosignature};
use syntax_engine::audit_store::{AuditRecord, AuditStore};
use syntax_engine::FinalDecision;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn record(index: u64) -> AuditRecord {
    AuditRecord {
        request_id: format!("witness-bin-request-{index}"),
        calc_version: None,
        profile_name: "br_default_v1".to_string(),
        profile_version: "2026.02".to_string(),
        timestamp_utc_ms: 1_700_000_000_000 + index,
        user_id: "witness_bin_user".to_string(),
        amount_cents: 1_000 + index,
        risk_bps: 100,
        final_decision: FinalDecision::Approved,
        trace: serde_json::json!([]),
        audit_hash: "a".repeat(64),
        hash_algo: "blake3".to_string(),
        sha3_shadow: None,
        prev_record_hash: None,
        record_hash: None,
        absolute_height: None,
    }
}

struct Fixture {
    dir: PathBuf,
    audit: PathBuf,
    operator: SigningKey,
    witness: SigningKey,
}

impl Fixture {
    fn new(name: &str, retention: usize) -> Self {
        let dir =
            std::env::temp_dir().join(format!("nexo-witness-bin-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        Self {
            audit: dir.join("audit.jsonl"),
            dir,
            operator: SigningKey::from_bytes(&[7; 32]),
            witness: SigningKey::from_bytes(&[21; 32]),
        }
        .with_retention(retention)
    }

    fn with_retention(self, retention: usize) -> Self {
        let store = AuditStore::new(self.audit.clone(), retention);
        store.ready().expect("store ready");
        self
    }

    fn append(&self, retention: usize, index: u64) {
        let store = AuditStore::new(self.audit.clone(), retention);
        store
            .append_signed(&record(index), &self.operator)
            .expect("append signed");
    }

    fn run_witness(&self, extra: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_nexo-witness"))
            .arg("--audit")
            .arg(&self.audit)
            .args(extra)
            .env("NEXO_WITNESS_SIGNING_KEY_HEX", hex(&[21; 32]))
            .env(
                "NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX",
                hex(self.operator.verifying_key().as_bytes()),
            )
            .output()
            .expect("run nexo-witness")
    }

    fn cosignature_path(&self) -> PathBuf {
        let mut os = self.audit.as_os_str().to_os_string();
        os.push(".witness.json");
        PathBuf::from(os)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn witness_binary_cosigns_growth_and_refuses_rewrite_and_cut() {
    // Happy path: first contact from genesis, then growth from memory.
    let fixture = Fixture::new("happy", 5_000);
    fixture.append(5_000, 0);
    fixture.append(5_000, 1);
    let output = fixture.run_witness(&["--now-utc-ms", "2000000000000"]);
    assert!(
        output.status.success(),
        "first co-sign failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cosignature: WitnessCosignature =
        serde_json::from_str(&fs::read_to_string(fixture.cosignature_path()).expect("cosig file"))
            .expect("cosig parses");
    assert_eq!(cosignature.record_count, 2);
    assert_eq!(cosignature.previous_record_count, 0);
    let anchor: ChainAnchor = serde_json::from_str(
        &fs::read_to_string(fixture.audit.with_extension("jsonl.anchor.json")).unwrap_or_else(
            |_| {
                let mut os = fixture.audit.as_os_str().to_os_string();
                os.push(".anchor.json");
                fs::read_to_string(PathBuf::from(os)).expect("anchor file")
            },
        ),
    )
    .expect("anchor parses");
    verify_witness_cosignature(&cosignature, &fixture.witness.verifying_key(), &anchor)
        .expect("co-signature verifies against the anchor");

    fixture.append(5_000, 2);
    let output = fixture.run_witness(&["--now-utc-ms", "2000000001000"]);
    assert!(
        output.status.success(),
        "growth co-sign failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cosignature: WitnessCosignature =
        serde_json::from_str(&fs::read_to_string(fixture.cosignature_path()).expect("cosig file"))
            .expect("cosig parses");
    assert_eq!(cosignature.record_count, 3);
    assert_eq!(cosignature.previous_record_count, 2);

    // Rewritten history: same height, different records, honestly
    // re-anchored by the operator. The witness memory refuses.
    let rewritten = Fixture::new("rewritten", 5_000);
    // Point the rewritten chain at the happy fixture's memory by
    // copying the memory sidecar next to the new audit file.
    let mut memory_os = fixture.audit.as_os_str().to_os_string();
    memory_os.push(".witness-memory.json");
    let mut target_os = rewritten.audit.as_os_str().to_os_string();
    target_os.push(".witness-memory.json");
    fs::copy(PathBuf::from(memory_os), PathBuf::from(target_os)).expect("copy memory");
    for index in 0..3 {
        let mut other = record(index);
        other.request_id = format!("rewritten-{index}");
        let store = AuditStore::new(rewritten.audit.clone(), 5_000);
        store
            .append_signed(&other, &rewritten.operator)
            .expect("append rewritten");
    }
    let output = rewritten.run_witness(&["--now-utc-ms", "2000000002000"]);
    assert!(!output.status.success(), "rewrite must be refused");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("rewritten history"),
        "unexpected refusal: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !rewritten.cosignature_path().exists(),
        "refusal must not write a co-signature"
    );

    // Chain cut by retention: window of 3, five appends, genesis gone
    // before first contact. Named refusal, no signature.
    let cut = Fixture::new("cut", 3);
    for index in 0..5 {
        cut.append(3, index);
    }
    let output = cut.run_witness(&[
        "--retention",
        "3",
        "--max-gap",
        "2",
        "--now-utc-ms",
        "2000000003000",
    ]);
    assert!(!output.status.success(), "cut chain must be refused");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cut by retention"),
        "unexpected refusal: {stderr}"
    );
    assert!(!cut.cosignature_path().exists());
}

#[test]
fn witness_binary_pubkey_prints_public_identity_without_seed_or_anchor() {
    let witness = SigningKey::from_bytes(&[21; 32]);
    let output = Command::new(env!("CARGO_BIN_EXE_nexo-witness"))
        .arg("pubkey")
        .env("NEXO_WITNESS_SIGNING_KEY_HEX", hex(&[21; 32]))
        .env_remove("NEXO_WITNESS_SIGNING_KEY_FILE")
        .env_remove("NEXO_WITNESS_ANCHOR_ROOT_PUBLIC_KEY_HEX")
        .env_remove("NEXO_WITNESS_AUDIT_PATH")
        .output()
        .expect("run nexo-witness pubkey");
    assert!(
        output.status.success(),
        "pubkey failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("pubkey stdout is utf8");
    assert_eq!(
        stdout,
        format!(
            "witness_public_key_hex={}\nwitness_key_id={}\n",
            to_hex(witness.verifying_key().as_bytes()),
            key_id_for(&witness.verifying_key())
        )
    );
    assert!(
        !stdout.contains(&hex(&[21; 32])),
        "pubkey must never print the seed"
    );

    // No signing key: named refusal, nothing printed as identity.
    let output = Command::new(env!("CARGO_BIN_EXE_nexo-witness"))
        .arg("pubkey")
        .env_remove("NEXO_WITNESS_SIGNING_KEY_HEX")
        .env_remove("NEXO_WITNESS_SIGNING_KEY_FILE")
        .output()
        .expect("run nexo-witness pubkey without key");
    assert!(!output.status.success(), "pubkey without key must refuse");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("witness signing key required"),
        "unexpected refusal: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());

    // Extra arguments are refused by name instead of ignored.
    let output = Command::new(env!("CARGO_BIN_EXE_nexo-witness"))
        .args(["pubkey", "--audit", "audit.jsonl"])
        .env("NEXO_WITNESS_SIGNING_KEY_HEX", hex(&[21; 32]))
        .output()
        .expect("run nexo-witness pubkey with extra args");
    assert!(!output.status.success(), "pubkey extra args must refuse");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("pubkey takes no arguments"),
        "unexpected refusal: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
