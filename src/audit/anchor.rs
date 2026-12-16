//! Signed chain-tip anchor (sidecar).
//!
//! The audit chain hash proves internal consistency, not authorship: anyone
//! who can rewrite the whole JSONL can recompute every hash. This module
//! anchors the chain tip with an Ed25519 signature kept in a sidecar file
//! (`<audit>.anchor.json`), so the protected record schema
//! (`audit_record_v2`) and the offline Zig verifier stay untouched.
//! Verification is fail-closed and requires the expected public key: an
//! anchor signed by a different key is rejected even if self-consistent.
//!
//! Key rotation is an additive evolution of the same schema: the anchor
//! carries a `key_id` derived from its public key and, after a rotation, a
//! `rotations` chain in which each step is signed by the previous key and
//! names the next one. Verification then starts from the expected
//! (root) key and only accepts the anchor's key if the signed chain
//! reaches it. Anchors written before rotation existed carry neither
//! field and keep verifying exactly as before.
//!
//! The wire contract is `docs/NEXO_ARTIFACT_FORMAT_V1.md`
//! (`nexo_audit_chain_anchor_v1`); this module implements that document.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const ANCHOR_SCHEMA: &str = "nexo_audit_chain_anchor_v1";
/// The only signature algorithm this seam accepts today. The field is
/// the agility point: a future algorithm (for example a post-quantum
/// one) enters by naming itself here and teaching both verifiers,
/// never by silently reinterpreting Ed25519 bytes. Absent means a
/// legacy object signed before the seam existed, which is Ed25519 by
/// definition of the legacy message. Present and anything else is
/// refused fail-closed, even if the signature would verify.
pub const SIGNATURE_ALGORITHM_ED25519: &str = "ed25519";

/// Fail-closed algorithm gate shared by anchor, rotation and witness.
pub fn validate_algorithm_id(algorithm_id: Option<&str>) -> Result<(), String> {
    match algorithm_id {
        None | Some(SIGNATURE_ALGORITHM_ED25519) => Ok(()),
        Some(other) => Err(format!("unknown signature algorithm_id: {other}")),
    }
}
pub const ROTATION_SCHEMA: &str = "nexo_audit_chain_anchor_rotation_v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainAnchor {
    pub schema: String,
    pub tip_record_hash: String,
    pub record_count: u64,
    /// Absolute height of the tip: records ever appended, independent
    /// of the retention window `record_count` counts. Optional only
    /// for legacy anchors; the current writer emits it whenever the
    /// height is known (genesis retained or carried by the previous
    /// record) and omits it rather than inventing a number when a
    /// pre-height chain was already trimmed. When present it is
    /// inside the signed message and must be >= `record_count`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_height: Option<u64>,
    /// Signature algorithm seam (see [`SIGNATURE_ALGORITHM_ED25519`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_id: Option<String>,
    pub anchored_at_utc_ms: u64,
    pub public_key_hex: String,
    /// Derived from `public_key_hex` (see [`key_id_for`]). Optional only
    /// for backward compatibility: anchors written before rotation have
    /// no `key_id`. When present it must match the derivation exactly;
    /// a mismatched `key_id` fails closed even though it is not itself
    /// inside the signed message, because the derivation binds it to
    /// the signed-for key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Signed rotation steps from the expected root key to
    /// `public_key_hex`. Empty (and omitted on the wire) when the anchor
    /// is signed directly by the root key, as every pre-rotation anchor
    /// is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotations: Vec<AnchorKeyRotation>,
    pub signature_hex: String,
}

/// One signed key-rotation step: the previous key names its successor.
/// The signature covers every field below except itself, so no field
/// can be altered after signing without failing verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorKeyRotation {
    pub schema: String,
    pub previous_key_id: String,
    pub previous_public_key_hex: String,
    pub new_key_id: String,
    pub new_public_key_hex: String,
    /// When the rotation takes effect. An anchor signed by the new key
    /// must not be anchored before this instant.
    pub rotated_at_utc_ms: u64,
    /// Optional end of the new key's validity window. When present, an
    /// anchor signed by the new key must not be anchored after it, and
    /// a further rotation must happen no later than it. Absent means
    /// the rotation declares no expiry; it never means "already
    /// expired" or "valid forever by policy" — cadence stays an
    /// operator decision outside this format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_key_valid_until_utc_ms: Option<u64>,
    /// Algorithm that signed this step; same seam as the anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_id: Option<String>,
    /// Ed25519 signature by the *previous* key over the rotation
    /// message (see `docs/NEXO_ARTIFACT_FORMAT_V1.md`).
    pub signature_hex: String,
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    // Byte-wise on purpose: `signature_hex` is attacker-controlled, and
    // slicing the string at even byte offsets panics when a multi-byte
    // UTF-8 character straddles the offset. Verification must fail
    // closed with Err, never panic (found by contract property tests).
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = char::from(pair[0]).to_digit(16)?;
            let lo = char::from(pair[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// Identifier of an anchor key, derived from the public key alone so
/// any verifier can recompute it and no registry can disagree with it:
/// the first 16 bytes (128 bits, 32 lowercase hex chars) of BLAKE3 over
/// the length-prefixed domain tag and the 32 public-key bytes.
pub fn key_id_for(public_key: &VerifyingKey) -> String {
    key_id_for_bytes(public_key.as_bytes())
}

fn key_id_for_bytes(public_key_bytes: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    for field in [
        b"nexo_audit_chain_anchor_v1:key_id".as_slice(),
        public_key_bytes.as_slice(),
    ] {
        hasher.update(&(field.len() as u32).to_le_bytes());
        hasher.update(field);
    }
    to_hex(&hasher.finalize().as_bytes()[..16])
}

/// Parse a canonical (lowercase hex, 32-byte) Ed25519 public key.
/// Anything else — uppercase, wrong length, non-hex, invalid point —
/// is an error, never a guess.
pub(crate) fn parse_public_key_hex(public_key_hex: &str) -> Result<VerifyingKey, String> {
    let bytes =
        from_hex(public_key_hex).ok_or_else(|| "anchor public key is not valid hex".to_string())?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "anchor public key must be 32 bytes".to_string())?;
    if to_hex(&array) != public_key_hex {
        return Err("anchor public key hex must be lowercase".to_string());
    }
    VerifyingKey::from_bytes(&array)
        .map_err(|_| "anchor public key is not a valid Ed25519 key".to_string())
}

pub(crate) fn parse_signature_hex(signature_hex: &str) -> Result<Signature, String> {
    let sig_bytes =
        from_hex(signature_hex).ok_or_else(|| "anchor signature is not valid hex".to_string())?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "anchor signature must be 64 bytes".to_string())?;
    Ok(Signature::from_bytes(&sig_array))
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

/// Agile anchor message: used exactly when `algorithm_id` or
/// `absolute_height` is present, so both fields are signature-bound
/// and cannot be altered or stripped without failing verification.
/// Legacy anchors (neither field) keep the byte-identical legacy
/// message above.
fn anchor_message_agile(anchor: &ChainAnchor) -> Vec<u8> {
    let mut msg = Vec::new();
    for field in [
        ANCHOR_SCHEMA.as_bytes(),
        anchor.tip_record_hash.as_bytes(),
        anchor
            .algorithm_id
            .as_deref()
            .unwrap_or(SIGNATURE_ALGORITHM_ED25519)
            .as_bytes(),
    ] {
        msg.extend_from_slice(&(field.len() as u32).to_le_bytes());
        msg.extend_from_slice(field);
    }
    msg.extend_from_slice(&anchor.record_count.to_le_bytes());
    match anchor.absolute_height {
        Some(height) => {
            msg.push(1);
            msg.extend_from_slice(&height.to_le_bytes());
        }
        None => {
            msg.push(0);
            msg.extend_from_slice(&0u64.to_le_bytes());
        }
    }
    msg.extend_from_slice(&anchor.anchored_at_utc_ms.to_le_bytes());
    msg
}

fn anchor_signed_message(anchor: &ChainAnchor) -> Vec<u8> {
    if anchor.algorithm_id.is_some() || anchor.absolute_height.is_some() {
        anchor_message_agile(anchor)
    } else {
        anchor_message(
            &anchor.tip_record_hash,
            anchor.record_count,
            anchor.anchored_at_utc_ms,
        )
    }
}

/// Domain-separated rotation message, signed by the previous key. The
/// validity window is encoded as a presence byte plus the value (zero
/// when absent) so "no expiry declared" can never be confused with an
/// expiry at any instant.
fn rotation_message(rotation: &AnchorKeyRotation) -> Vec<u8> {
    let mut msg = Vec::new();
    for field in [
        ROTATION_SCHEMA.as_bytes(),
        rotation.previous_public_key_hex.as_bytes(),
        rotation.new_public_key_hex.as_bytes(),
        rotation.previous_key_id.as_bytes(),
        rotation.new_key_id.as_bytes(),
    ] {
        msg.extend_from_slice(&(field.len() as u32).to_le_bytes());
        msg.extend_from_slice(field);
    }
    if let Some(algorithm_id) = &rotation.algorithm_id {
        msg.extend_from_slice(&(algorithm_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(algorithm_id.as_bytes());
    }
    msg.extend_from_slice(&rotation.rotated_at_utc_ms.to_le_bytes());
    match rotation.new_key_valid_until_utc_ms {
        Some(valid_until) => {
            msg.push(1);
            msg.extend_from_slice(&valid_until.to_le_bytes());
        }
        None => {
            msg.push(0);
            msg.extend_from_slice(&0u64.to_le_bytes());
        }
    }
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
        absolute_height: None,
        algorithm_id: None,
        anchored_at_utc_ms,
        public_key_hex: to_hex(signing_key.verifying_key().as_bytes()),
        key_id: Some(key_id_for(&signing_key.verifying_key())),
        rotations: Vec::new(),
        signature_hex: to_hex(&signature.to_bytes()),
    }
}

/// Sign the chain tip with the agility seam declared: `algorithm_id`
/// is always emitted and `absolute_height` is bound into the signed
/// message when known. This is what the production writer uses.
pub fn sign_chain_tip_agile(
    signing_key: &SigningKey,
    tip_record_hash: &str,
    record_count: u64,
    absolute_height: Option<u64>,
    anchored_at_utc_ms: u64,
) -> ChainAnchor {
    let mut anchor = ChainAnchor {
        schema: ANCHOR_SCHEMA.to_string(),
        tip_record_hash: tip_record_hash.to_string(),
        record_count,
        absolute_height,
        algorithm_id: Some(SIGNATURE_ALGORITHM_ED25519.to_string()),
        anchored_at_utc_ms,
        public_key_hex: to_hex(signing_key.verifying_key().as_bytes()),
        key_id: Some(key_id_for(&signing_key.verifying_key())),
        rotations: Vec::new(),
        signature_hex: String::new(),
    };
    let signature = signing_key.sign(&anchor_message_agile(&anchor));
    anchor.signature_hex = to_hex(&signature.to_bytes());
    anchor
}

/// Sign one rotation step with the previous key, naming the new key.
/// Refuses a self-rotation and an empty validity window: both would be
/// statements no verifier should ever have to interpret.
pub fn sign_key_rotation(
    previous_signing_key: &SigningKey,
    new_public_key: &VerifyingKey,
    rotated_at_utc_ms: u64,
    new_key_valid_until_utc_ms: Option<u64>,
) -> Result<AnchorKeyRotation, String> {
    if previous_signing_key.verifying_key() == *new_public_key {
        return Err("anchor key rotation must name a different key".to_string());
    }
    if let Some(valid_until) = new_key_valid_until_utc_ms {
        if valid_until <= rotated_at_utc_ms {
            return Err("anchor key validity window must end after the rotation".to_string());
        }
    }
    let mut rotation = AnchorKeyRotation {
        schema: ROTATION_SCHEMA.to_string(),
        previous_key_id: key_id_for(&previous_signing_key.verifying_key()),
        previous_public_key_hex: to_hex(previous_signing_key.verifying_key().as_bytes()),
        new_key_id: key_id_for(new_public_key),
        new_public_key_hex: to_hex(new_public_key.as_bytes()),
        rotated_at_utc_ms,
        new_key_valid_until_utc_ms,
        algorithm_id: Some(SIGNATURE_ALGORITHM_ED25519.to_string()),
        signature_hex: String::new(),
    };
    let signature = previous_signing_key.sign(&rotation_message(&rotation));
    rotation.signature_hex = to_hex(&signature.to_bytes());
    Ok(rotation)
}

/// Validate a rotation chain end to end. With `expected_root`, the
/// chain must start at that key (this is the verifier's trust anchor);
/// without it, the chain must still be internally signed, ordered and
/// end at `final_public_key_hex` (used when carrying a chain forward
/// on append, where the root is the verifier's business, not the
/// writer's). An empty chain is valid only when the final key is the
/// root itself.
pub(crate) fn validate_rotation_chain(
    rotations: &[AnchorKeyRotation],
    expected_root: Option<&VerifyingKey>,
    final_public_key_hex: &str,
    anchored_at_utc_ms: u64,
) -> Result<(), String> {
    if rotations.is_empty() {
        if let Some(root) = expected_root {
            if final_public_key_hex != to_hex(root.as_bytes()) {
                return Err("anchor signed by unexpected public key".to_string());
            }
        }
        return Ok(());
    }
    let mut seen_public_keys: Vec<&str> = Vec::new();
    let mut expected_previous_hex: Option<String> =
        expected_root.map(|root| to_hex(root.as_bytes()));
    let mut previous_rotated_at: Option<u64> = None;
    let mut previous_valid_until: Option<u64> = None;
    for rotation in rotations {
        validate_algorithm_id(rotation.algorithm_id.as_deref())?;
        if rotation.schema != ROTATION_SCHEMA {
            return Err(format!(
                "unknown anchor rotation schema: {}",
                rotation.schema
            ));
        }
        if rotation.previous_public_key_hex == rotation.new_public_key_hex {
            return Err("anchor key rotation must name a different key".to_string());
        }
        if let Some(expected) = &expected_previous_hex {
            if &rotation.previous_public_key_hex != expected {
                return Err(
                    "anchor rotation chain is broken: step does not start at the previous key"
                        .to_string(),
                );
            }
        }
        if seen_public_keys.contains(&rotation.new_public_key_hex.as_str()) {
            return Err("anchor rotation chain reuses a previous key".to_string());
        }
        let previous_key = parse_public_key_hex(&rotation.previous_public_key_hex)?;
        let new_key = parse_public_key_hex(&rotation.new_public_key_hex)?;
        if rotation.previous_key_id != key_id_for(&previous_key)
            || rotation.new_key_id != key_id_for(&new_key)
        {
            return Err("anchor rotation key_id does not match its public key".to_string());
        }
        if let Some(previous_at) = previous_rotated_at {
            if rotation.rotated_at_utc_ms < previous_at {
                return Err("anchor rotation chain is out of order".to_string());
            }
        }
        if let Some(valid_until) = previous_valid_until {
            if rotation.rotated_at_utc_ms > valid_until {
                return Err("anchor key rotated after its declared validity window".to_string());
            }
        }
        if let Some(valid_until) = rotation.new_key_valid_until_utc_ms {
            if valid_until <= rotation.rotated_at_utc_ms {
                return Err("anchor key validity window must end after the rotation".to_string());
            }
        }
        let signature = parse_signature_hex(&rotation.signature_hex)
            .map_err(|reason| reason.replace("anchor signature", "anchor rotation signature"))?;
        previous_key
            .verify_strict(&rotation_message(rotation), &signature)
            .map_err(|_| "anchor rotation signature verification failed".to_string())?;
        seen_public_keys.push(&rotation.previous_public_key_hex);
        expected_previous_hex = Some(rotation.new_public_key_hex.clone());
        previous_rotated_at = Some(rotation.rotated_at_utc_ms);
        previous_valid_until = rotation.new_key_valid_until_utc_ms;
    }
    let last = rotations.last().expect("non-empty chain checked above");
    if last.new_public_key_hex != final_public_key_hex {
        return Err("anchor rotation chain does not end at the anchor public key".to_string());
    }
    if anchored_at_utc_ms < last.rotated_at_utc_ms {
        return Err("anchor predates the key rotation that introduced its key".to_string());
    }
    if let Some(valid_until) = last.new_key_valid_until_utc_ms {
        if anchored_at_utc_ms > valid_until {
            return Err("anchor signed after its key's declared validity window".to_string());
        }
    }
    Ok(())
}

/// Sign the chain tip with a rotated key, carrying the signed rotation
/// chain in the anchor. Fails closed before signing if the chain does
/// not end at the signing key or the anchor instant is outside the
/// key's declared window, so the writer never emits an anchor its own
/// verifier would refuse.
pub fn sign_chain_tip_with_rotations(
    signing_key: &SigningKey,
    rotations: Vec<AnchorKeyRotation>,
    tip_record_hash: &str,
    record_count: u64,
    anchored_at_utc_ms: u64,
) -> Result<ChainAnchor, String> {
    sign_chain_tip_with_rotations_at_height(
        signing_key,
        rotations,
        tip_record_hash,
        record_count,
        None,
        anchored_at_utc_ms,
    )
}

/// As [`sign_chain_tip_with_rotations`], binding the absolute height
/// into the signed agile message when it is known.
pub fn sign_chain_tip_with_rotations_at_height(
    signing_key: &SigningKey,
    rotations: Vec<AnchorKeyRotation>,
    tip_record_hash: &str,
    record_count: u64,
    absolute_height: Option<u64>,
    anchored_at_utc_ms: u64,
) -> Result<ChainAnchor, String> {
    validate_rotation_chain(
        &rotations,
        None,
        &to_hex(signing_key.verifying_key().as_bytes()),
        anchored_at_utc_ms,
    )?;
    let mut anchor = sign_chain_tip_agile(
        signing_key,
        tip_record_hash,
        record_count,
        absolute_height,
        anchored_at_utc_ms,
    );
    anchor.rotations = rotations;
    Ok(anchor)
}

/// The root key an anchor's rotation chain claims to start from: the
/// first step's previous key, or the anchor's own key when there is no
/// chain. This only names the claim; [`verify_chain_anchor`] against
/// that root is what proves it. Used when rotating again, where the
/// current key is known but the original root may predate it.
pub(crate) fn anchor_root_public_key(anchor: &ChainAnchor) -> Result<VerifyingKey, String> {
    match anchor.rotations.first() {
        Some(first) => parse_public_key_hex(&first.previous_public_key_hex),
        None => parse_public_key_hex(&anchor.public_key_hex),
    }
}

/// Fail-closed verification against the expected root key and the
/// current tip. The anchor's own key must either be the root key or be
/// reached from it by the signed rotation chain the anchor carries; a
/// jump to a new key without that chain is refused even when the
/// anchor is self-consistent. Returns Err with a reason on any
/// mismatch; never Ok on ambiguity.
pub fn verify_chain_anchor(
    anchor: &ChainAnchor,
    expected_public_key: &VerifyingKey,
    current_tip_record_hash: &str,
    current_record_count: u64,
) -> Result<(), String> {
    if anchor.schema != ANCHOR_SCHEMA {
        return Err(format!("unknown anchor schema: {}", anchor.schema));
    }
    validate_algorithm_id(anchor.algorithm_id.as_deref())?;
    if anchor.absolute_height.is_some() && anchor.algorithm_id.is_none() {
        return Err("anchor absolute_height requires algorithm_id".to_string());
    }
    if let Some(height) = anchor.absolute_height {
        if height < anchor.record_count || height == 0 {
            return Err("anchor absolute_height is below its retained record_count".to_string());
        }
    }
    if anchor.tip_record_hash != current_tip_record_hash {
        return Err("anchor tip does not match current chain tip".to_string());
    }
    if anchor.record_count != current_record_count {
        return Err("anchor record_count does not match current chain".to_string());
    }
    validate_rotation_chain(
        &anchor.rotations,
        Some(expected_public_key),
        &anchor.public_key_hex,
        anchor.anchored_at_utc_ms,
    )?;
    let anchor_key = parse_public_key_hex(&anchor.public_key_hex)?;
    if let Some(key_id) = &anchor.key_id {
        if *key_id != key_id_for(&anchor_key) {
            return Err("anchor key_id does not match its public key".to_string());
        }
    }
    let signature = parse_signature_hex(&anchor.signature_hex)?;
    let msg = anchor_signed_message(anchor);
    anchor_key
        .verify_strict(&msg, &signature)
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
        assert_eq!(
            anchor.key_id.as_deref(),
            Some(key_id_for(&k.verifying_key()).as_str())
        );
        assert_eq!(anchor.key_id.as_ref().map(String::len), Some(32));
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
    fn anchor_rejects_non_ascii_signature_hex_without_panicking() {
        // Regression: the hex decoder used to slice `signature_hex` at
        // even byte offsets, panicking when a multi-byte UTF-8
        // character straddled an offset instead of failing closed.
        let k = key(7);
        for forged in ["€a", "a€", "ab€a", "á€", "€€€a"] {
            let mut anchor = sign_chain_tip(&k, &"a".repeat(64), 3, 1);
            anchor.signature_hex = forged.to_string();
            let err = verify_chain_anchor(&anchor, &k.verifying_key(), &"a".repeat(64), 3)
                .expect_err("non-ASCII signature_hex must fail closed");
            assert!(err.contains("not valid hex"), "unexpected error: {err}");
        }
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

    #[test]
    fn rotation_chain_verifies_and_old_key_still_verifies_the_past() {
        let (old, mid, new) = (key(7), key(8), key(9));
        let tip = "a".repeat(64);
        // The past: an anchor signed by the old key before any rotation
        // keeps verifying against the old key afterwards.
        let past = sign_chain_tip(&old, &tip, 3, 1_000);
        assert!(verify_chain_anchor(&past, &old.verifying_key(), &tip, 3).is_ok());
        // Two signed steps, old -> mid -> new; the verifier only ever
        // trusts the old (root) key out of band.
        let rotations = vec![
            sign_key_rotation(&old, &mid.verifying_key(), 2_000, None).expect("rotate 1"),
            sign_key_rotation(&mid, &new.verifying_key(), 3_000, None).expect("rotate 2"),
        ];
        let anchor =
            sign_chain_tip_with_rotations(&new, rotations, &tip, 5, 4_000).expect("re-anchor");
        assert!(verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 5).is_ok());
        // The new key is not a root: trusting mid directly must refuse,
        // because the chain does not start there.
        assert!(verify_chain_anchor(&anchor, &mid.verifying_key(), &tip, 5).is_err());
        // And the past still verifies after the rotation exists.
        assert!(verify_chain_anchor(&past, &old.verifying_key(), &tip, 3).is_ok());
    }

    #[test]
    fn unsigned_key_jump_is_refused() {
        let (old, new) = (key(7), key(9));
        let tip = "a".repeat(64);
        // Self-consistent anchor under the new key, no rotation chain:
        // exactly the jump rotation exists to forbid.
        let anchor = sign_chain_tip(&new, &tip, 3, 4_000);
        let err = verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3)
            .expect_err("unsigned jump must fail closed");
        assert!(
            err.contains("unexpected public key"),
            "unexpected error: {err}"
        );
        // A chain that ends at a third key does not bless this anchor.
        let other = key(10);
        let rotations =
            vec![sign_key_rotation(&old, &other.verifying_key(), 2_000, None).expect("rotate")];
        let mut anchor = sign_chain_tip(&new, &tip, 3, 4_000);
        anchor.rotations = rotations;
        assert!(verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3).is_err());
    }

    #[test]
    fn rotation_signed_by_the_wrong_key_is_refused() {
        let (old, new, attacker) = (key(7), key(9), key(11));
        let tip = "a".repeat(64);
        // Attacker signs a step naming the new key, then rewrites the
        // previous-key fields to impersonate the old key. The signature
        // covers those fields, so verification must refuse.
        let mut forged =
            sign_key_rotation(&attacker, &new.verifying_key(), 2_000, None).expect("forge");
        forged.previous_public_key_hex = to_hex(old.verifying_key().as_bytes());
        forged.previous_key_id = key_id_for(&old.verifying_key());
        let mut anchor = sign_chain_tip(&new, &tip, 3, 4_000);
        anchor.rotations = vec![forged];
        let err = verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3)
            .expect_err("wrong-key rotation must fail closed");
        assert!(
            err.contains("rotation signature"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn broken_rotation_order_is_refused() {
        let (old, mid, new) = (key(7), key(8), key(9));
        let tip = "a".repeat(64);
        let first = sign_key_rotation(&old, &mid.verifying_key(), 2_000, None).expect("rotate 1");
        let second = sign_key_rotation(&mid, &new.verifying_key(), 3_000, None).expect("rotate 2");
        // Swapped steps: the chain no longer starts at the root.
        let mut anchor = sign_chain_tip(&new, &tip, 3, 4_000);
        anchor.rotations = vec![second.clone(), first.clone()];
        assert!(verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3).is_err());
        // A dropped middle step is a broken chain, not a shortcut.
        anchor.rotations = vec![second];
        assert!(verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3).is_err());
        // Rotating back to a previous key is reuse, refused even when
        // every step is honestly signed.
        let back = sign_key_rotation(&new, &old.verifying_key(), 4_000, None).expect("rotate back");
        let mut anchor = sign_chain_tip(&old, &tip, 3, 5_000);
        anchor.rotations = vec![
            first,
            sign_key_rotation(&mid, &new.verifying_key(), 3_000, None).expect("rotate 2"),
            back,
        ];
        let err = verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3)
            .expect_err("key reuse must fail closed");
        assert!(err.contains("reuses"), "unexpected error: {err}");
        // Self-rotation is refused at signing time.
        assert!(sign_key_rotation(&old, &old.verifying_key(), 2_000, None).is_err());
    }

    #[test]
    fn tampered_rotation_and_key_id_are_refused() {
        let (old, new) = (key(7), key(9));
        let tip = "a".repeat(64);
        let rotation =
            sign_key_rotation(&old, &new.verifying_key(), 2_000, Some(9_000)).expect("rotate");
        let base =
            sign_chain_tip_with_rotations(&new, vec![rotation], &tip, 3, 4_000).expect("re-anchor");
        assert!(verify_chain_anchor(&base, &old.verifying_key(), &tip, 3).is_ok());
        // Every signed rotation field is load-bearing.
        let mut tampered = base.clone();
        tampered.rotations[0].rotated_at_utc_ms = 2_001;
        assert!(verify_chain_anchor(&tampered, &old.verifying_key(), &tip, 3).is_err());
        let mut tampered = base.clone();
        tampered.rotations[0].new_key_valid_until_utc_ms = Some(99_000);
        assert!(verify_chain_anchor(&tampered, &old.verifying_key(), &tip, 3).is_err());
        let mut tampered = base.clone();
        tampered.rotations[0].new_key_valid_until_utc_ms = None;
        assert!(verify_chain_anchor(&tampered, &old.verifying_key(), &tip, 3).is_err());
        let mut tampered = base.clone();
        tampered.rotations[0].new_key_id = "0".repeat(32);
        assert!(verify_chain_anchor(&tampered, &old.verifying_key(), &tip, 3).is_err());
        let mut tampered = base.clone();
        tampered.key_id = Some("0".repeat(32));
        let err = verify_chain_anchor(&tampered, &old.verifying_key(), &tip, 3)
            .expect_err("tampered key_id must fail closed");
        assert!(err.contains("key_id"), "unexpected error: {err}");
        let mut tampered = base;
        tampered.rotations[0].signature_hex = "€a".repeat(32);
        assert!(verify_chain_anchor(&tampered, &old.verifying_key(), &tip, 3).is_err());
    }

    #[test]
    fn validity_window_is_enforced() {
        let (old, new) = (key(7), key(9));
        let tip = "a".repeat(64);
        let rotation =
            sign_key_rotation(&old, &new.verifying_key(), 2_000, Some(9_000)).expect("rotate");
        // Inside the window: accepted.
        let anchor = sign_chain_tip_with_rotations(&new, vec![rotation.clone()], &tip, 3, 9_000)
            .expect("re-anchor at window end");
        assert!(verify_chain_anchor(&anchor, &old.verifying_key(), &tip, 3).is_ok());
        // The writer refuses to emit an anchor before the rotation or
        // after the window, and the verifier refuses one forged by hand.
        assert!(
            sign_chain_tip_with_rotations(&new, vec![rotation.clone()], &tip, 3, 1_999).is_err()
        );
        assert!(
            sign_chain_tip_with_rotations(&new, vec![rotation.clone()], &tip, 3, 9_001).is_err()
        );
        let mut forged = sign_chain_tip(&new, &tip, 3, 9_001);
        forged.rotations = vec![rotation];
        let err = verify_chain_anchor(&forged, &old.verifying_key(), &tip, 3)
            .expect_err("expired key must fail closed");
        assert!(err.contains("validity window"), "unexpected error: {err}");
        // An empty window is refused at signing time.
        assert!(sign_key_rotation(&old, &new.verifying_key(), 2_000, Some(2_000)).is_err());
    }

    #[test]
    fn agile_anchor_binds_algorithm_and_absolute_height() {
        let k = key(7);
        let tip = "a".repeat(64);
        // Retained window of 3, absolute height 9: retention trimmed 6.
        let anchor = sign_chain_tip_agile(&k, &tip, 3, Some(9), 1_000);
        assert_eq!(anchor.algorithm_id.as_deref(), Some("ed25519"));
        assert!(verify_chain_anchor(&anchor, &k.verifying_key(), &tip, 3).is_ok());
        // Unknown algorithm refused even though signature is valid.
        let mut forged = anchor.clone();
        forged.algorithm_id = Some("ml-dsa-65".to_string());
        let err = verify_chain_anchor(&forged, &k.verifying_key(), &tip, 3)
            .expect_err("unknown algorithm must fail closed");
        assert!(err.contains("algorithm_id"), "unexpected error: {err}");
        // Height is signature-bound: altering or stripping it fails.
        let mut forged = anchor.clone();
        forged.absolute_height = Some(10);
        assert!(verify_chain_anchor(&forged, &k.verifying_key(), &tip, 3).is_err());
        let mut forged = anchor.clone();
        forged.absolute_height = None;
        assert!(verify_chain_anchor(&forged, &k.verifying_key(), &tip, 3).is_err());
        let mut forged = anchor;
        forged.algorithm_id = None;
        assert!(verify_chain_anchor(&forged, &k.verifying_key(), &tip, 3).is_err());
        // Height below retained count is incoherent, refused by name.
        let incoherent = sign_chain_tip_agile(&k, &tip, 3, Some(2), 1_000);
        let err = verify_chain_anchor(&incoherent, &k.verifying_key(), &tip, 3)
            .expect_err("height below count must fail closed");
        assert!(err.contains("absolute_height"), "unexpected error: {err}");
        // Rotation steps carry the seam too; unknown is refused.
        let new = key(9);
        let mut rotation =
            sign_key_rotation(&k, &new.verifying_key(), 2_000, None).expect("rotate");
        assert_eq!(rotation.algorithm_id.as_deref(), Some("ed25519"));
        rotation.algorithm_id = Some("rsa".to_string());
        let mut anchor = sign_chain_tip_agile(&new, &tip, 3, Some(9), 3_000);
        anchor.rotations = vec![rotation];
        assert!(verify_chain_anchor(&anchor, &k.verifying_key(), &tip, 3).is_err());
    }

    #[test]
    fn legacy_anchor_without_key_id_or_rotations_still_verifies() {
        let (old, new) = (key(7), key(9));
        let tip = "a".repeat(64);
        // Rebuild the exact pre-rotation wire shape: no key_id, no
        // rotations field at all.
        let anchor = sign_chain_tip(&old, &tip, 3, 1_000);
        let mut wire = serde_json::to_value(&anchor).expect("serialize");
        let object = wire.as_object_mut().expect("anchor object");
        assert!(object.contains_key("key_id"), "new anchors declare key_id");
        assert!(!object.contains_key("rotations"), "empty chain is omitted");
        object.remove("key_id");
        let legacy: ChainAnchor = serde_json::from_value(wire).expect("legacy anchor parses");
        assert_eq!(legacy.key_id, None);
        assert!(legacy.rotations.is_empty());
        assert!(verify_chain_anchor(&legacy, &old.verifying_key(), &tip, 3).is_ok());
        // Compatibility is not a bypass: a legacy-shaped anchor under a
        // new key is still an unsigned jump against the old root.
        let anchor = sign_chain_tip(&new, &tip, 3, 4_000);
        let mut wire = serde_json::to_value(&anchor).expect("serialize");
        wire.as_object_mut()
            .expect("anchor object")
            .remove("key_id");
        let legacy: ChainAnchor = serde_json::from_value(wire).expect("legacy anchor parses");
        assert!(verify_chain_anchor(&legacy, &old.verifying_key(), &tip, 3).is_err());
    }
}
