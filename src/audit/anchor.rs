//! Signed chain-tip anchor (sidecar).
//!
//! The audit chain hash proves internal consistency, not authorship: anyone
//! who can rewrite the whole JSONL can recompute every hash. This module
//! anchors the chain tip with an Ed25519 signature kept in a sidecar file
//! (`<audit>.anchor.json`), so the protected record schema
//! (`audit_record_v2`) and the offline Zig verifier stay untouched.
//! Verification is fail-closed and requires the expected public key: an
//! anchor signed by a different key is rejected even if self-consistent.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const ANCHOR_SCHEMA: &str = "nexo_audit_chain_anchor_v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainAnchor {
    pub schema: String,
    pub tip_record_hash: String,
    pub record_count: u64,
    pub anchored_at_utc_ms: u64,
    pub public_key_hex: String,
    pub signature_hex: String,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Domain-separated message that gets signed. Length-prefixed fields, same
/// framing discipline as `audit_record_v2`, so no field-boundary ambiguity.
fn anchor_message(tip_record_hash: &str, record_count: u64, anchored_at_utc_ms: u64) -> Vec<u8> {
    let mut msg = Vec::new();
    for field in [ANCHOR_SCHEMA.as_bytes(), tip_record_hash.as_bytes()] {
        msg.extend_from_slice(&(field.len() as u32).to_le_bytes());
        msg.extend_from_slice(field);
    }
    msg.extend_from_slice(&record_count.to_le_bytes());
    msg.extend_from_slice(&anchored_at_utc_ms.to_le_bytes());
    msg
}

pub fn sign_chain_tip(
    signing_key: &SigningKey,
    tip_record_hash: &str,
    record_count: u64,
    anchored_at_utc_ms: u64,
) -> ChainAnchor {
    let msg = anchor_message(tip_record_hash, record_count, anchored_at_utc_ms);
    let signature = signing_key.sign(&msg);
    ChainAnchor {
        schema: ANCHOR_SCHEMA.to_string(),
        tip_record_hash: tip_record_hash.to_string(),
        record_count,
        anchored_at_utc_ms,
        public_key_hex: to_hex(signing_key.verifying_key().as_bytes()),
        signature_hex: to_hex(&signature.to_bytes()),
    }
}

/// Fail-closed verification against the expected key and the current tip.
/// Returns Err with a reason on any mismatch; never Ok on ambiguity.
pub fn verify_chain_anchor(
    anchor: &ChainAnchor,
    expected_public_key: &VerifyingKey,
    current_tip_record_hash: &str,
    current_record_count: u64,
) -> Result<(), String> {
    if anchor.schema != ANCHOR_SCHEMA {
        return Err(format!("unknown anchor schema: {}", anchor.schema));
    }
    if anchor.public_key_hex != to_hex(expected_public_key.as_bytes()) {
        return Err("anchor signed by unexpected public key".to_string());
    }
    if anchor.tip_record_hash != current_tip_record_hash {
        return Err("anchor tip does not match current chain tip".to_string());
    }
    if anchor.record_count != current_record_count {
        return Err("anchor record_count does not match current chain".to_string());
    }
    let sig_bytes = from_hex(&anchor.signature_hex)
        .ok_or_else(|| "anchor signature is not valid hex".to_string())?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "anchor signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_array);
    let msg = anchor_message(
        &anchor.tip_record_hash,
        anchor.record_count,
        anchor.anchored_at_utc_ms,
    );
    expected_public_key
        .verify(&msg, &signature)
        .map_err(|_| "anchor signature verification failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn anchor_roundtrip_verifies() {
        let k = key(7);
        let anchor = sign_chain_tip(&k, &"a".repeat(64), 3, 1_700_000_000_000);
        assert!(verify_chain_anchor(&anchor, &k.verifying_key(), &"a".repeat(64), 3).is_ok());
    }

    #[test]
    fn anchor_rejects_wrong_key_even_if_self_consistent() {
        let attacker = key(9);
        let anchor = sign_chain_tip(&attacker, &"b".repeat(64), 3, 1);
        let err = verify_chain_anchor(&anchor, &key(7).verifying_key(), &"b".repeat(64), 3)
            .expect_err("wrong key must fail closed");
        assert!(err.contains("unexpected public key"));
    }

    #[test]
    fn anchor_rejects_tip_and_count_drift() {
        let k = key(7);
        let anchor = sign_chain_tip(&k, &"a".repeat(64), 3, 1);
        assert!(verify_chain_anchor(&anchor, &k.verifying_key(), &"c".repeat(64), 3).is_err());
        assert!(verify_chain_anchor(&anchor, &k.verifying_key(), &"a".repeat(64), 4).is_err());
    }

    #[test]
    fn anchor_rejects_tampered_signature() {
        let k = key(7);
        let mut anchor = sign_chain_tip(&k, &"a".repeat(64), 3, 1);
        anchor.signature_hex.replace_range(0..2, "ff");
        if anchor.signature_hex.starts_with("ffff") {
            anchor.signature_hex.replace_range(0..2, "00");
        }
        assert!(verify_chain_anchor(&anchor, &k.verifying_key(), &"a".repeat(64), 3).is_err());
    }
}
