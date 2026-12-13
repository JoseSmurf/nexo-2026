//! Minimal anchor witness (co-signature with memory).
//!
//! The anchor proves authorship of one chain tip; it does not prove the
//! operator never showed a different history to someone else. A witness
//! closes that gap the way transparency-log witnesses do (C2SP/Sigsum
//! model), at NEXO's scale: an independent key remembers the last state
//! it co-signed and only co-signs a new anchor when the presenter proves
//! consistency from that remembered state — the records between the
//! remembered tip and the new tip, each recomputed and hash-linked.
//! A rewritten history (same or lower height, different tip) and a
//! forked history (greater height that does not descend from the
//! remembered tip) are both refused, fail-closed, with distinct errors.
//!
//! This is the minimal witness that stays in NEXO, linked to the anchor.
//! It is not consensus, not global truth, and not a quorum system: one
//! witness is one independent memory. Recovery/sync contracts from the
//! mesh are deliberately not here; they belong to the web (NexoIA) and
//! are documented, not moved, in this step.
//!
//! The wire contract is `docs/NEXO_ARTIFACT_FORMAT_V1.md`
//! (`nexo_anchor_witness_cosignature_v1`,
//! `nexo_anchor_witness_memory_v1`); this module implements it.

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::anchor::{
    key_id_for, parse_public_key_hex, parse_signature_hex, to_hex, verify_chain_anchor, ChainAnchor,
};
use super::record::compute_record_hash;
use crate::audit_store::AuditRecord;

pub const WITNESS_COSIGNATURE_SCHEMA: &str = "nexo_anchor_witness_cosignature_v1";
pub const WITNESS_MEMORY_SCHEMA: &str = "nexo_anchor_witness_memory_v1";

/// What the witness remembers: the last state it co-signed, bound to
/// the anchor root key it watches and to its own key, so a memory file
/// cannot be adopted by a different witness or pointed at a different
/// anchor root in silence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessMemory {
    pub schema: String,
    pub anchor_root_public_key_hex: String,
    pub witness_public_key_hex: String,
    pub last_record_count: u64,
    pub last_tip_record_hash: String,
    pub last_witnessed_at_utc_ms: u64,
}

/// One co-signature: the witness states it saw this anchor and proved
/// consistency from `previous_record_count`/`previous_tip_record_hash`
/// (genesis when the previous count is 0) to the anchored tip.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessCosignature {
    pub schema: String,
    pub tip_record_hash: String,
    pub record_count: u64,
    pub anchor_public_key_hex: String,
    pub anchor_signature_hex: String,
    pub previous_record_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_tip_record_hash: Option<String>,
    pub witness_public_key_hex: String,
    pub witness_key_id: String,
    pub witnessed_at_utc_ms: u64,
    pub signature_hex: String,
}

/// Domain-separated message that gets signed. Length-prefixed fields,
/// same framing discipline as the anchor, so no field-boundary
/// ambiguity. The previous tip is encoded as a presence byte plus the
/// value (empty when absent), so genesis can never be confused with a
/// remembered tip.
fn cosignature_message(cosignature: &WitnessCosignature) -> Vec<u8> {
    let mut msg = Vec::new();
    for field in [
        WITNESS_COSIGNATURE_SCHEMA.as_bytes(),
        cosignature.tip_record_hash.as_bytes(),
        cosignature.anchor_public_key_hex.as_bytes(),
        cosignature.anchor_signature_hex.as_bytes(),
        cosignature.witness_public_key_hex.as_bytes(),
        cosignature.witness_key_id.as_bytes(),
    ] {
        msg.extend_from_slice(&(field.len() as u32).to_le_bytes());
        msg.extend_from_slice(field);
    }
    msg.extend_from_slice(&cosignature.record_count.to_le_bytes());
    msg.extend_from_slice(&cosignature.previous_record_count.to_le_bytes());
    match &cosignature.previous_tip_record_hash {
        Some(previous_tip) => {
            msg.push(1);
            msg.extend_from_slice(&(previous_tip.len() as u32).to_le_bytes());
            msg.extend_from_slice(previous_tip.as_bytes());
        }
        None => {
            msg.push(0);
            msg.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    msg.extend_from_slice(&cosignature.witnessed_at_utc_ms.to_le_bytes());
    msg
}

/// Verify a hash-linked extension: starting after `expected_prev`
/// (`None` means genesis, so the first record must declare no
/// predecessor), every record's stored hash must recompute exactly and
/// link to its predecessor, and the last record must be the anchored
/// tip. Returns Err on any break; never Ok on ambiguity.
fn verify_extension(
    extension: &[AuditRecord],
    expected_prev: Option<&str>,
    expected_tip: &str,
) -> Result<(), String> {
    let mut prev: Option<String> = expected_prev.map(str::to_string);
    for record in extension {
        if record.prev_record_hash != prev {
            return Err(
                "witness extension does not descend from the last witnessed tip".to_string(),
            );
        }
        let stored = record
            .record_hash
            .as_deref()
            .ok_or_else(|| "witness extension record has no record_hash".to_string())?;
        if compute_record_hash(record) != stored {
            return Err("witness extension record hash does not recompute".to_string());
        }
        prev = Some(stored.to_string());
    }
    if prev.as_deref() != Some(expected_tip) {
        return Err("witness extension does not end at the anchored tip".to_string());
    }
    Ok(())
}

/// An independent witness: its own signing key, the anchor root key it
/// expects (out of band, like any anchor verifier), and the memory of
/// the last state it co-signed.
pub struct AnchorWitness {
    signing_key: SigningKey,
    expected_anchor_root: VerifyingKey,
    memory: Option<WitnessMemory>,
}

impl AnchorWitness {
    pub fn new(signing_key: SigningKey, expected_anchor_root: VerifyingKey) -> Self {
        Self {
            signing_key,
            expected_anchor_root,
            memory: None,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn memory(&self) -> Option<&WitnessMemory> {
        self.memory.as_ref()
    }

    /// Co-sign `anchor` after proving consistency from memory.
    ///
    /// `extension` is the consistency proof: the records after the
    /// remembered tip, in order, ending at the anchored tip. On first
    /// contact (no memory) it must be the whole chain from genesis —
    /// a witness never blesses a tip whose history it has not seen.
    /// Re-co-signing the exact remembered state needs an empty
    /// extension. Anything else — rollback, rewritten tip at the same
    /// height, or growth that does not descend from the remembered
    /// tip — is refused and memory does not move.
    pub fn cosign(
        &mut self,
        anchor: &ChainAnchor,
        extension: &[AuditRecord],
        witnessed_at_utc_ms: u64,
    ) -> Result<WitnessCosignature, String> {
        if anchor.record_count == 0 {
            return Err("witness refuses to co-sign an empty chain".to_string());
        }
        // The anchor itself must verify under the expected root
        // (rotation chain included) before consistency is even asked.
        verify_chain_anchor(
            anchor,
            &self.expected_anchor_root,
            &anchor.tip_record_hash,
            anchor.record_count,
        )?;
        if witnessed_at_utc_ms < anchor.anchored_at_utc_ms {
            return Err("witness time predates the anchor it co-signs".to_string());
        }

        let (previous_record_count, previous_tip_record_hash) = match &self.memory {
            None => {
                if extension.len() as u64 != anchor.record_count {
                    return Err(
                        "witness first contact requires the full chain from genesis".to_string()
                    );
                }
                verify_extension(extension, None, &anchor.tip_record_hash)?;
                (0, None)
            }
            Some(memory) => {
                if witnessed_at_utc_ms < memory.last_witnessed_at_utc_ms {
                    return Err("witness time moves backwards".to_string());
                }
                if anchor.record_count < memory.last_record_count {
                    return Err(format!(
                        "witness refuses rewritten history: anchor height {} is below \
                         the last witnessed height {}",
                        anchor.record_count, memory.last_record_count
                    ));
                }
                if anchor.record_count == memory.last_record_count {
                    if anchor.tip_record_hash != memory.last_tip_record_hash {
                        return Err("witness refuses rewritten history: different tip at the \
                             last witnessed height"
                            .to_string());
                    }
                    if !extension.is_empty() {
                        return Err("witness extension must be empty when re-co-signing the \
                             remembered state"
                            .to_string());
                    }
                } else {
                    let expected_len = anchor.record_count - memory.last_record_count;
                    if extension.len() as u64 != expected_len {
                        return Err(format!(
                            "witness refuses forked history: extension of {} records \
                             does not cover growth from {} to {}",
                            extension.len(),
                            memory.last_record_count,
                            anchor.record_count
                        ));
                    }
                    verify_extension(
                        extension,
                        Some(&memory.last_tip_record_hash),
                        &anchor.tip_record_hash,
                    )
                    .map_err(|reason| {
                        if reason.contains("does not descend") {
                            format!("witness refuses forked history: {reason}")
                        } else {
                            reason
                        }
                    })?;
                }
                (
                    memory.last_record_count,
                    Some(memory.last_tip_record_hash.clone()),
                )
            }
        };

        let mut cosignature = WitnessCosignature {
            schema: WITNESS_COSIGNATURE_SCHEMA.to_string(),
            tip_record_hash: anchor.tip_record_hash.clone(),
            record_count: anchor.record_count,
            anchor_public_key_hex: anchor.public_key_hex.clone(),
            anchor_signature_hex: anchor.signature_hex.clone(),
            previous_record_count,
            previous_tip_record_hash,
            witness_public_key_hex: to_hex(self.verifying_key().as_bytes()),
            witness_key_id: key_id_for(&self.verifying_key()),
            witnessed_at_utc_ms,
            signature_hex: String::new(),
        };
        let signature = self.signing_key.sign(&cosignature_message(&cosignature));
        cosignature.signature_hex = to_hex(&signature.to_bytes());

        self.memory = Some(WitnessMemory {
            schema: WITNESS_MEMORY_SCHEMA.to_string(),
            anchor_root_public_key_hex: to_hex(self.expected_anchor_root.as_bytes()),
            witness_public_key_hex: to_hex(self.verifying_key().as_bytes()),
            last_record_count: anchor.record_count,
            last_tip_record_hash: anchor.tip_record_hash.clone(),
            last_witnessed_at_utc_ms: witnessed_at_utc_ms,
        });
        Ok(cosignature)
    }

    /// Persist memory as one JSON object, written to a sibling temp
    /// file and renamed over the target so a crash mid-write cannot
    /// leave a torn memory the next start would have to guess at.
    pub fn persist_memory(&self, path: &Path) -> Result<(), String> {
        let memory = self
            .memory
            .as_ref()
            .ok_or_else(|| "witness has no memory to persist".to_string())?;
        let body = serde_json::to_string_pretty(memory)
            .map_err(|err| format!("witness memory does not serialize: {err}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body).map_err(|err| format!("witness memory write failed: {err}"))?;
        fs::rename(&tmp, path).map_err(|err| format!("witness memory rename failed: {err}"))
    }

    /// Restore memory from disk. A missing file means first contact
    /// (`Ok(false)`); a present but malformed, foreign, or
    /// wrong-schema file fails closed — the witness must never
    /// silently forget what it already co-signed.
    pub fn restore_memory(&mut self, path: &Path) -> Result<bool, String> {
        let body = match fs::read_to_string(path) {
            Ok(body) => body,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(format!("witness memory read failed: {err}")),
        };
        let memory: WitnessMemory = serde_json::from_str(&body)
            .map_err(|err| format!("witness memory is malformed: {err}"))?;
        if memory.schema != WITNESS_MEMORY_SCHEMA {
            return Err(format!("unknown witness memory schema: {}", memory.schema));
        }
        if memory.anchor_root_public_key_hex != to_hex(self.expected_anchor_root.as_bytes()) {
            return Err("witness memory belongs to a different anchor root key".to_string());
        }
        if memory.witness_public_key_hex != to_hex(self.verifying_key().as_bytes()) {
            return Err("witness memory belongs to a different witness key".to_string());
        }
        if memory.last_record_count == 0 {
            return Err("witness memory remembers an empty chain".to_string());
        }
        self.memory = Some(memory);
        Ok(true)
    }
}

/// Fail-closed verification of a co-signature against the expected
/// witness key and the anchor it claims to co-sign. The co-signature
/// is bound to the anchor's tip, height, key, and signature, so it
/// cannot be transplanted onto a different anchor.
pub fn verify_witness_cosignature(
    cosignature: &WitnessCosignature,
    expected_witness_key: &VerifyingKey,
    anchor: &ChainAnchor,
) -> Result<(), String> {
    if cosignature.schema != WITNESS_COSIGNATURE_SCHEMA {
        return Err(format!(
            "unknown witness cosignature schema: {}",
            cosignature.schema
        ));
    }
    if cosignature.tip_record_hash != anchor.tip_record_hash
        || cosignature.record_count != anchor.record_count
        || cosignature.anchor_public_key_hex != anchor.public_key_hex
        || cosignature.anchor_signature_hex != anchor.signature_hex
    {
        return Err("witness cosignature does not match the anchor".to_string());
    }
    if cosignature.previous_record_count > cosignature.record_count {
        return Err("witness cosignature claims consistency from the future".to_string());
    }
    match (
        cosignature.previous_record_count,
        &cosignature.previous_tip_record_hash,
    ) {
        (0, None) => {}
        (0, Some(_)) => {
            return Err("witness cosignature names a tip before genesis".to_string());
        }
        (_, None) => {
            return Err("witness cosignature is missing its previous tip".to_string());
        }
        (previous, Some(previous_tip))
            if previous == cosignature.record_count
                && previous_tip != &cosignature.tip_record_hash =>
        {
            return Err(
                "witness cosignature claims same-height consistency to a different tip".to_string(),
            );
        }
        _ => {}
    }
    let witness_key = parse_public_key_hex(&cosignature.witness_public_key_hex)
        .map_err(|reason| reason.replace("anchor public key", "witness public key"))?;
    if witness_key != *expected_witness_key {
        return Err("witness cosignature signed by unexpected public key".to_string());
    }
    if cosignature.witness_key_id != key_id_for(&witness_key) {
        return Err("witness key_id does not match its public key".to_string());
    }
    let signature = parse_signature_hex(&cosignature.signature_hex)
        .map_err(|reason| reason.replace("anchor signature", "witness signature"))?;
    witness_key
        .verify_strict(&cosignature_message(cosignature), &signature)
        .map_err(|_| "witness cosignature verification failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::anchor::sign_chain_tip;
    use crate::FinalDecision;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// Build a hash-linked chain of `count` records; `salt` makes a
    /// different history at the same heights.
    fn chain(salt: &str, count: u64) -> Vec<AuditRecord> {
        let mut records = Vec::new();
        let mut prev: Option<String> = None;
        for index in 0..count {
            let mut record = AuditRecord {
                request_id: format!("{salt}-request-{index}"),
                calc_version: None,
                profile_name: "br_default_v1".to_string(),
                profile_version: "2026.02".to_string(),
                timestamp_utc_ms: 1_700_000_000_000 + index,
                user_id: "witness_test_user".to_string(),
                amount_cents: 1_000 + index,
                risk_bps: 100,
                final_decision: FinalDecision::Approved,
                trace: serde_json::json!([]),
                audit_hash: "a".repeat(64),
                hash_algo: "blake3".to_string(),
                sha3_shadow: None,
                prev_record_hash: prev.clone(),
                record_hash: None,
            };
            let hash = compute_record_hash(&record);
            record.record_hash = Some(hash.clone());
            prev = Some(hash);
            records.push(record);
        }
        records
    }

    fn anchor_for(operator: &SigningKey, records: &[AuditRecord], at: u64) -> ChainAnchor {
        let tip = records
            .last()
            .and_then(|record| record.record_hash.clone())
            .expect("non-empty chain");
        sign_chain_tip(operator, &tip, records.len() as u64, at)
    }

    #[test]
    fn witness_cosigns_growth_with_consistency_from_memory() {
        let (operator, witness_key) = (key(7), key(21));
        let records = chain("honest", 3);
        let mut witness = AnchorWitness::new(witness_key.clone(), operator.verifying_key());

        // First contact: the whole chain from genesis.
        let anchor = anchor_for(&operator, &records[..2], 1_000);
        let cosig = witness
            .cosign(&anchor, &records[..2], 1_100)
            .expect("first co-signature");
        assert_eq!(cosig.previous_record_count, 0);
        assert_eq!(cosig.previous_tip_record_hash, None);
        verify_witness_cosignature(&cosig, &witness_key.verifying_key(), &anchor)
            .expect("co-signature verifies");

        // Growth: only the extension after the remembered tip.
        let anchor = anchor_for(&operator, &records, 2_000);
        let cosig = witness
            .cosign(&anchor, &records[2..], 2_100)
            .expect("growth co-signature");
        assert_eq!(cosig.previous_record_count, 2);
        assert_eq!(
            cosig.previous_tip_record_hash,
            records[1].record_hash.clone()
        );
        verify_witness_cosignature(&cosig, &witness_key.verifying_key(), &anchor)
            .expect("growth co-signature verifies");
        assert_eq!(
            witness.memory().map(|memory| memory.last_record_count),
            Some(3)
        );

        // Re-co-signing the remembered state needs no extension.
        witness
            .cosign(&anchor, &[], 2_200)
            .expect("re-co-sign remembered state");
    }

    #[test]
    fn witness_refuses_rewritten_history() {
        let (operator, witness_key) = (key(7), key(21));
        let honest = chain("honest", 3);
        let mut witness = AnchorWitness::new(witness_key, operator.verifying_key());
        let anchor = anchor_for(&operator, &honest, 1_000);
        witness.cosign(&anchor, &honest, 1_100).expect("co-sign");

        // Same height, different tip: rewritten.
        let rewritten = chain("rewritten", 3);
        let anchor = anchor_for(&operator, &rewritten, 2_000);
        let err = witness
            .cosign(&anchor, &[], 2_100)
            .expect_err("rewritten tip must be refused");
        assert!(err.contains("rewritten history"), "unexpected error: {err}");

        // Lower height: rollback is a rewrite too.
        let anchor = anchor_for(&operator, &honest[..2], 2_000);
        let err = witness
            .cosign(&anchor, &[], 2_100)
            .expect_err("rollback must be refused");
        assert!(err.contains("rewritten history"), "unexpected error: {err}");

        // Memory did not move under either refusal.
        assert_eq!(
            witness.memory().map(|memory| memory.last_record_count),
            Some(3)
        );
    }

    #[test]
    fn witness_refuses_forked_history() {
        let (operator, witness_key) = (key(7), key(21));
        let honest = chain("honest", 2);
        let mut witness = AnchorWitness::new(witness_key, operator.verifying_key());
        let anchor = anchor_for(&operator, &honest, 1_000);
        witness.cosign(&anchor, &honest, 1_100).expect("co-sign");

        // Taller, but grown from a different history: a fork, even
        // though the anchor itself is honestly signed by the operator.
        let forked = chain("forked", 4);
        let anchor = anchor_for(&operator, &forked, 2_000);
        let err = witness
            .cosign(&anchor, &forked[2..], 2_100)
            .expect_err("fork must be refused");
        assert!(err.contains("forked history"), "unexpected error: {err}");

        // A tampered extension record does not recompute: refused.
        let grown = chain("honest", 3);
        let mut tampered = grown[2..].to_vec();
        tampered[0].amount_cents += 1;
        let anchor = anchor_for(&operator, &grown, 2_000);
        let err = witness
            .cosign(&anchor, &tampered, 2_100)
            .expect_err("tampered extension must be refused");
        assert!(
            err.contains("does not recompute"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn witness_memory_persists_across_restart() {
        let (operator, witness_key) = (key(7), key(21));
        let honest = chain("honest", 3);
        let dir =
            std::env::temp_dir().join(format!("nexo-witness-memory-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("witness-memory.json");

        let mut witness = AnchorWitness::new(witness_key.clone(), operator.verifying_key());
        assert!(!witness.restore_memory(&path).expect("first contact"));
        let anchor = anchor_for(&operator, &honest[..2], 1_000);
        witness
            .cosign(&anchor, &honest[..2], 1_100)
            .expect("co-sign");
        witness.persist_memory(&path).expect("persist memory");

        // A restarted witness with the same keys remembers: honest
        // growth still co-signs, a fork is still refused.
        let mut restarted = AnchorWitness::new(witness_key.clone(), operator.verifying_key());
        assert!(restarted.restore_memory(&path).expect("restore memory"));
        let forked = chain("forked", 3);
        let anchor = anchor_for(&operator, &forked, 2_000);
        let err = restarted
            .cosign(&anchor, &forked[2..], 2_100)
            .expect_err("fork after restart must be refused");
        assert!(err.contains("forked history"), "unexpected error: {err}");
        let anchor = anchor_for(&operator, &honest, 2_000);
        restarted
            .cosign(&anchor, &honest[2..], 2_100)
            .expect("honest growth after restart");

        // Foreign or corrupt memory fails closed, never silently resets.
        let mut foreign = AnchorWitness::new(key(22), operator.verifying_key());
        assert!(foreign.restore_memory(&path).is_err());
        fs::write(&path, "{not json").expect("corrupt memory");
        let mut witness = AnchorWitness::new(witness_key, operator.verifying_key());
        assert!(witness.restore_memory(&path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_refuses_foreign_anchor_and_transplanted_cosignature() {
        let (operator, attacker, witness_key) = (key(7), key(9), key(21));
        let records = chain("honest", 2);
        let mut witness = AnchorWitness::new(witness_key.clone(), operator.verifying_key());

        // Self-consistent anchor under the wrong root: refused before
        // consistency is even asked.
        let anchor = anchor_for(&attacker, &records, 1_000);
        assert!(witness.cosign(&anchor, &records, 1_100).is_err());

        // First contact without the full chain: refused.
        let anchor = anchor_for(&operator, &records, 1_000);
        assert!(witness.cosign(&anchor, &records[1..], 1_100).is_err());

        let cosig = witness.cosign(&anchor, &records, 1_100).expect("co-sign");
        // Transplant onto a later anchor, and tampering, both fail.
        let grown = chain("honest", 3);
        let later = anchor_for(&operator, &grown, 2_000);
        assert!(verify_witness_cosignature(&cosig, &witness_key.verifying_key(), &later).is_err());
        let mut tampered = cosig.clone();
        tampered.witnessed_at_utc_ms += 1;
        assert!(
            verify_witness_cosignature(&tampered, &witness_key.verifying_key(), &anchor).is_err()
        );
        assert!(verify_witness_cosignature(&cosig, &key(22).verifying_key(), &anchor).is_err());
    }
}
