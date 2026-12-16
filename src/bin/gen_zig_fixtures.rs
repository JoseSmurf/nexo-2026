use std::fs;
use std::path::Path;

use ed25519_dalek::SigningKey;
use syntax_engine::audit::anchor::{
    sign_chain_tip, sign_chain_tip_agile, sign_chain_tip_with_rotations_at_height,
    sign_key_rotation,
};
use syntax_engine::audit::witness::AnchorWitness;
use syntax_engine::audit_store::AuditRecord;
use syntax_engine::{audit_hash_with_algo, AuditHashAlgo, Decision, FinalDecision, Severity};

fn flagged_trace() -> Vec<Decision> {
    vec![
        Decision::Approved,
        Decision::Approved,
        Decision::FlaggedForReview {
            rule_id: "AML-FATF-REVIEW-001",
            reason: "Transaction requires AML review.",
            severity: Severity::Alta,
            measured: 150_000,
            threshold: 5_000_000,
        },
    ]
}

fn write_fixture(
    path: &Path,
    request_id: &str,
    hash_algo: AuditHashAlgo,
    timestamp_utc_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let trace = flagged_trace();
    let audit_hash = audit_hash_with_algo(&trace, hash_algo);
    let record = AuditRecord {
        request_id: request_id.to_string(),
        calc_version: Some("fixture_rust_v1".to_string()),
        profile_name: "br_default_v1".to_string(),
        profile_version: "2026.02".to_string(),
        timestamp_utc_ms,
        user_id: "rust_fixture_user".to_string(),
        amount_cents: 150_000,
        risk_bps: 9_999,
        final_decision: FinalDecision::Flagged,
        trace: serde_json::to_value(&trace)?,
        audit_hash,
        hash_algo: hash_algo.as_str().to_string(),
        sha3_shadow: None,
        prev_record_hash: None,
        record_hash: None,
        absolute_height: None,
    };

    let line = serde_json::to_string(&record)?;
    fs::write(path, format!("{line}\n"))?;
    Ok(())
}

/// Anchor/witness fixtures for the offline Zig verifier, bound to
/// `fixtures/audit_chain_sample.jsonl` (2 records). Deterministic
/// test-only seeds ([7;32] root, [8;32]/[9;32] rotations, [21;32]
/// witness — the same seeds the Rust unit tests use); Ed25519 is
/// deterministic, so the bytes are stable and drift-checkable.
/// These keys sign fixtures only and must never anchor real chains.
fn write_anchor_fixtures(fixtures_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let chain = fs::read_to_string(fixtures_dir.join("audit_chain_sample.jsonl"))?;
    let records: Vec<AuditRecord> = chain
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    if records.len() != 2 {
        return Err("audit_chain_sample.jsonl must hold exactly 2 records".into());
    }
    let tip = records[1]
        .record_hash
        .clone()
        .ok_or("chain sample tip has no record_hash")?;
    let first_tip = records[0]
        .record_hash
        .clone()
        .ok_or("chain sample first record has no record_hash")?;

    let root = SigningKey::from_bytes(&[7u8; 32]);
    let rotated_once = SigningKey::from_bytes(&[8u8; 32]);
    let rotated_twice = SigningKey::from_bytes(&[9u8; 32]);
    let witness_key = SigningKey::from_bytes(&[21u8; 32]);
    let anchored_at = 1_771_845_406_900u64;

    let direct = sign_chain_tip_agile(&root, &tip, 2, Some(2), anchored_at);
    fs::write(
        fixtures_dir.join("anchor_direct.json"),
        format!("{}\n", serde_json::to_string_pretty(&direct)?),
    )?;

    // Pre-seam shape: legacy message, no key_id/algorithm/height.
    let mut legacy = sign_chain_tip(&root, &tip, 2, anchored_at);
    legacy.key_id = None;
    fs::write(
        fixtures_dir.join("anchor_legacy.json"),
        format!("{}\n", serde_json::to_string_pretty(&legacy)?),
    )?;

    let rotations = vec![
        sign_key_rotation(
            &root,
            &rotated_once.verifying_key(),
            anchored_at - 2_000,
            Some(anchored_at + 60_000),
        )?,
        sign_key_rotation(
            &rotated_once,
            &rotated_twice.verifying_key(),
            anchored_at - 1_000,
            None,
        )?,
    ];
    let rotated = sign_chain_tip_with_rotations_at_height(
        &rotated_twice,
        rotations,
        &tip,
        2,
        Some(2),
        anchored_at,
    )?;
    fs::write(
        fixtures_dir.join("anchor_rotated.json"),
        format!("{}\n", serde_json::to_string_pretty(&rotated)?),
    )?;

    // Genesis co-signature: first contact over the whole chain.
    let mut witness = AnchorWitness::new(witness_key.clone(), root.verifying_key());
    let genesis = witness.cosign(&direct, &records, anchored_at + 1_000)?;
    fs::write(
        fixtures_dir.join("witness_genesis.json"),
        format!("{}\n", serde_json::to_string_pretty(&genesis)?),
    )?;

    // Growth co-signature: memory at height 1, extension is record 2.
    let first_anchor = sign_chain_tip_agile(&root, &first_tip, 1, Some(1), anchored_at - 500);
    let mut witness = AnchorWitness::new(witness_key, root.verifying_key());
    witness.cosign(&first_anchor, &records[..1], anchored_at - 400)?;
    let growth = witness.cosign(&direct, &records[1..], anchored_at + 1_000)?;
    fs::write(
        fixtures_dir.join("witness_growth.json"),
        format!("{}\n", serde_json::to_string_pretty(&growth)?),
    )?;

    for name in [
        "anchor_direct.json",
        "anchor_legacy.json",
        "anchor_rotated.json",
        "witness_genesis.json",
        "witness_growth.json",
    ] {
        println!("generated fixtures/{name}");
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures_dir = Path::new("fixtures");
    fs::create_dir_all(fixtures_dir)?;

    write_fixture(
        &fixtures_dir.join("audit_rust_blake3.jsonl"),
        "a9c90815-5b55-4af3-b6df-315da4d211a1",
        AuditHashAlgo::Blake3,
        1_771_845_406_862,
    )?;
    write_fixture(
        &fixtures_dir.join("audit_rust_shake512.jsonl"),
        "14781ecf-c0af-432f-b0d3-1f11f168438a",
        AuditHashAlgo::Shake256_512,
        1_771_845_406_863,
    )?;
    write_fixture(
        &fixtures_dir.join("audit_rust_hybrid.jsonl"),
        "98c57e1f-a391-4146-af1f-0e4fb7ae5a17",
        AuditHashAlgo::HybridShake512Blake3_256,
        1_771_845_406_864,
    )?;

    println!("generated fixtures/audit_rust_blake3.jsonl");
    println!("generated fixtures/audit_rust_shake512.jsonl");
    println!("generated fixtures/audit_rust_hybrid.jsonl");
    write_anchor_fixtures(fixtures_dir)?;
    Ok(())
}
