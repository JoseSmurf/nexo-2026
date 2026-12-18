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
    key_id_for, parse_public_key_hex, parse_signature_hex, to_hex, validate_algorithm_id,
    verify_chain_anchor, ChainAnchor, SIGNATURE_ALGORITHM_ED25519,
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
    /// Absolute height last co-signed, when known. Legacy memory has
    /// none; growth then falls back to retained-count semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_absolute_height: Option<u64>,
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
    /// Absolute height co-signed (mirrors the anchor), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_height: Option<u64>,
    /// Algorithm seam, same rule as the anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_id: Option<String>,
    pub anchor_public_key_hex: String,
    pub anchor_signature_hex: String,
    pub previous_record_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_absolute_height: Option<u64>,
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
    if cosignature.algorithm_id.is_some()
        || cosignature.absolute_height.is_some()
        || cosignature.previous_absolute_height.is_some()
    {
        let algorithm_id = cosignature
            .algorithm_id
            .as_deref()
            .unwrap_or(SIGNATURE_ALGORITHM_ED25519);
        msg.extend_from_slice(&(algorithm_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(algorithm_id.as_bytes());
    }
    msg.extend_from_slice(&cosignature.record_count.to_le_bytes());
    msg.extend_from_slice(&cosignature.previous_record_count.to_le_bytes());
    if cosignature.algorithm_id.is_some()
        || cosignature.absolute_height.is_some()
        || cosignature.previous_absolute_height.is_some()
    {
        for height in [
            cosignature.absolute_height,
            cosignature.previous_absolute_height,
        ] {
            match height {
                Some(height) => {
                    msg.push(1);
                    msg.extend_from_slice(&height.to_le_bytes());
                }
                None => {
                    msg.push(0);
                    msg.extend_from_slice(&0u64.to_le_bytes());
                }
            }
        }
    }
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

        // Effective height: absolute when known, retained count for
        // legacy anchors/memory. This is what lets growth be proved
        // across a saturated retention window, where record_count
        // stops moving but absolute height does not.
        let anchor_height = anchor.absolute_height.unwrap_or(anchor.record_count);
        let (previous_record_count, previous_absolute_height, previous_tip_record_hash) =
            match &self.memory {
                None => {
                    if anchor
                        .absolute_height
                        .is_some_and(|h| h > anchor.record_count)
                    {
                        return Err(
                        "witness first contact requires the full chain from genesis;                          absolute height exceeds the retained window"
                            .to_string(),
                    );
                    }
                    if extension.len() as u64 != anchor.record_count {
                        return Err("witness first contact requires the full chain from genesis"
                            .to_string());
                    }
                    verify_extension(extension, None, &anchor.tip_record_hash)?;
                    (0, anchor.absolute_height.map(|_| 0), None)
                }
                Some(memory) => {
                    if witnessed_at_utc_ms < memory.last_witnessed_at_utc_ms {
                        return Err("witness time moves backwards".to_string());
                    }
                    let memory_height = memory
                        .last_absolute_height
                        .unwrap_or(memory.last_record_count);
                    if anchor_height < memory_height {
                        return Err(format!(
                            "witness refuses rewritten history: anchor height {} is below \
                         the last witnessed height {}",
                            anchor_height, memory_height
                        ));
                    }
                    if anchor_height == memory_height {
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
                        let expected_len = anchor_height - memory_height;
                        if extension.len() as u64 != expected_len {
                            return Err(format!(
                                "witness refuses forked history: extension of {} records \
                             does not cover growth from {} to {}",
                                extension.len(),
                                memory_height,
                                anchor_height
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
                        memory.last_absolute_height,
                        Some(memory.last_tip_record_hash.clone()),
                    )
                }
            };

        let mut cosignature = WitnessCosignature {
            schema: WITNESS_COSIGNATURE_SCHEMA.to_string(),
            tip_record_hash: anchor.tip_record_hash.clone(),
            record_count: anchor.record_count,
            absolute_height: anchor.absolute_height,
            algorithm_id: Some(SIGNATURE_ALGORITHM_ED25519.to_string()),
            anchor_public_key_hex: anchor.public_key_hex.clone(),
            anchor_signature_hex: anchor.signature_hex.clone(),
            previous_record_count,
            previous_absolute_height,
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
            last_absolute_height: anchor.absolute_height,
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

/// Build the consistency extension for `anchor` from the records
/// currently in the audit file, given the witness memory (`None` on
/// first contact). This is where retention becomes visible: the audit
/// store trims the chain to a window (5,000 records by default in the
/// API), and `record_count` counts retained records, not absolute
/// height. If trimming already removed the genesis (first contact) or
/// the remembered tip, descent can no longer be proved from the file
/// and this refuses with a named cut-chain error — never a silent
/// signature over a history the witness did not see. Rewritten and
/// forked histories are left to [`AnchorWitness::cosign`], which owns
/// those refusals; this only assembles the proof or names the cut.
pub fn extension_for(
    records: &[AuditRecord],
    anchor: &ChainAnchor,
    memory: Option<&WitnessMemory>,
    retention: u64,
) -> Result<Vec<AuditRecord>, String> {
    if records.is_empty() {
        return Err("witness refuses an empty audit file".to_string());
    }
    if records.len() as u64 != anchor.record_count {
        return Err(format!(
            "anchor count {} does not match the {} records in the audit file; \
             the anchor is stale or belongs to another chain",
            anchor.record_count,
            records.len()
        ));
    }
    let file_tip = records
        .last()
        .and_then(|record| record.record_hash.as_deref())
        .ok_or_else(|| "audit file tip record has no record_hash".to_string())?;
    if file_tip != anchor.tip_record_hash {
        return Err(
            "anchor tip does not match the audit file tip; the anchor is stale \
             or belongs to another chain"
                .to_string(),
        );
    }

    match memory {
        None => {
            if records[0].prev_record_hash.is_some() {
                return Err(format!(
                    "witness refuses a chain cut by retention: genesis is missing \
                     from the audit file (retention window {retention}), so first \
                     contact cannot prove the full history"
                ));
            }
            Ok(records.to_vec())
        }
        Some(memory) => {
            // Absolute height present on both sides: growth is
            // expressible even when the retained count is saturated.
            if let (Some(height), Some(memory_height)) =
                (anchor.absolute_height, memory.last_absolute_height)
            {
                if height <= memory_height {
                    return Ok(Vec::new());
                }
                return match records.iter().position(|record| {
                    record.record_hash.as_deref() == Some(&memory.last_tip_record_hash)
                }) {
                    Some(index) => {
                        let extension = records[index + 1..].to_vec();
                        if extension.len() as u64 != height - memory_height {
                            Err(format!(
                                "witness refuses a chain cut by retention: extension of \
                                 {} records does not cover absolute growth from {} to {} \
                                 (retention window {retention})",
                                extension.len(),
                                memory_height,
                                height
                            ))
                        } else {
                            Ok(extension)
                        }
                    }
                    None => Err(format!(
                        "witness refuses a chain cut by retention: the last witnessed \
                         tip is no longer in the audit file (retention window \
                         {retention}); co-signing cadence fell behind the window"
                    )),
                };
            }
            if anchor.record_count <= memory.last_record_count {
                // Rollback, rewritten tip, or re-co-signing the
                // remembered state: cosign() owns the verdict. The one
                // case named here is the retention window already full
                // with a moved tip, where count semantics can no longer
                // express growth at all.
                if anchor.record_count >= retention
                    && anchor.tip_record_hash != memory.last_tip_record_hash
                {
                    return Err(format!(
                        "witness refuses a chain cut by retention: the window \
                         ({retention} records) is full and the tip moved past the \
                         last witnessed state; descent is unprovable until the \
                         format carries absolute height"
                    ));
                }
                return Ok(Vec::new());
            }
            match records.iter().position(|record| {
                record.record_hash.as_deref() == Some(&memory.last_tip_record_hash)
            }) {
                Some(index) => Ok(records[index + 1..].to_vec()),
                None if records[0].prev_record_hash.is_some() => Err(format!(
                    "witness refuses a chain cut by retention: the last witnessed \
                     tip is no longer in the audit file (retention window \
                     {retention}); co-signing cadence fell behind the window"
                )),
                None => Err("witness refuses forked history: the last witnessed tip is \
                     absent from a chain that still starts at genesis"
                    .to_string()),
            }
        }
    }
}

/// Cadence rule, written in code: growth since the last co-signature
/// must stay well inside the retention window, so the records proving
/// descent still exist when the witness runs. `max_gap` defaults to
/// half the retention window in the binary; exceeding it refuses
/// fail-closed instead of blessing a cadence that is about to lose
/// its proof. An operator who consciously accepts a larger gap raises
/// it explicitly — the refusal is the reminder, not a wall.
pub fn check_cadence(
    memory: Option<&WitnessMemory>,
    anchor: &ChainAnchor,
    max_gap: u64,
) -> Result<(), String> {
    let previous = memory.map_or(0, |memory| {
        memory
            .last_absolute_height
            .unwrap_or(memory.last_record_count)
    });
    let height = anchor.absolute_height.unwrap_or(anchor.record_count);
    let gap = height.saturating_sub(previous);
    if gap > max_gap {
        return Err(format!(
            "witness cadence broken: growth of {gap} records since the last \
             co-signature exceeds the max gap of {max_gap}; co-sign well \
             before the retention window closes, or raise the max gap \
             explicitly if the descent proof is still in the file"
        ));
    }
    Ok(())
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
    validate_algorithm_id(cosignature.algorithm_id.as_deref())?;
    if cosignature.absolute_height != anchor.absolute_height {
        return Err("witness cosignature absolute_height does not match the anchor".to_string());
    }
    if cosignature.previous_record_count > cosignature.record_count {
        return Err("witness cosignature claims consistency from the future".to_string());
    }
    if let (Some(height), Some(previous)) = (
        cosignature.absolute_height,
        cosignature.previous_absolute_height,
    ) {
        if previous > height {
            return Err("witness cosignature claims consistency from the future".to_string());
        }
        if previous == 0 && cosignature.previous_tip_record_hash.is_some() {
            return Err("witness cosignature names a tip before genesis".to_string());
        }
        if previous > 0 && cosignature.previous_tip_record_hash.is_none() {
            return Err("witness cosignature is missing its previous tip".to_string());
        }
        if previous == height
            && cosignature.previous_tip_record_hash.as_deref()
                != Some(cosignature.tip_record_hash.as_str())
        {
            return Err(
                "witness cosignature claims same-height consistency to a different tip".to_string(),
            );
        }
    }
    // Legacy same-height rules apply only without absolute heights:
    // across a saturated retention window previous_count can equal
    // record_count while absolute height honestly grew.
    let height_grew = matches!(
        (
            cosignature.absolute_height,
            cosignature.previous_absolute_height
        ),
        (Some(height), Some(previous)) if previous < height
    );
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
            if !height_grew
                && previous == cosignature.record_count
                && previous_tip != &cosignature.tip_record_hash =>
        {
            return Err(
                "witness cosignature claims same-height consistency to a different tip".to_string(),
            );
        }
        _ => {}
    }
    verify_witness_cosignature_signature(cosignature, expected_witness_key)
}

/// Verify only the co-signature's own signature and internal shape
/// (schema, algorithm seam, previous-state rules, key_id) against the
/// expected witness key, without an anchor to bind to. This is what
/// portable equivocation evidence needs: each conflicting statement
/// must be attributable to the witness key on its own. It does not
/// prove the co-signature belongs to any presented anchor; that
/// binding is [`verify_witness_cosignature`].
pub fn verify_witness_cosignature_signature(
    cosignature: &WitnessCosignature,
    expected_witness_key: &VerifyingKey,
) -> Result<(), String> {
    if cosignature.schema != WITNESS_COSIGNATURE_SCHEMA {
        return Err(format!(
            "unknown witness cosignature schema: {}",
            cosignature.schema
        ));
    }
    validate_algorithm_id(cosignature.algorithm_id.as_deref())?;
    if cosignature.record_count == 0 {
        return Err("witness cosignature names an empty chain".to_string());
    }
    if cosignature.previous_record_count > cosignature.record_count {
        return Err("witness cosignature claims consistency from the future".to_string());
    }
    if let (Some(height), Some(previous)) = (
        cosignature.absolute_height,
        cosignature.previous_absolute_height,
    ) {
        if previous > height {
            return Err("witness cosignature claims consistency from the future".to_string());
        }
        if previous == 0 && cosignature.previous_tip_record_hash.is_some() {
            return Err("witness cosignature names a tip before genesis".to_string());
        }
        if previous > 0 && cosignature.previous_tip_record_hash.is_none() {
            return Err("witness cosignature is missing its previous tip".to_string());
        }
        if previous == height
            && cosignature.previous_tip_record_hash.as_deref()
                != Some(cosignature.tip_record_hash.as_str())
        {
            return Err(
                "witness cosignature claims same-height consistency to a different tip".to_string(),
            );
        }
    }
    let height_grew = matches!(
        (
            cosignature.absolute_height,
            cosignature.previous_absolute_height
        ),
        (Some(height), Some(previous)) if previous < height
    );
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
            if !height_grew
                && previous == cosignature.record_count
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
    use crate::audit::anchor::{sign_chain_tip, sign_chain_tip_agile};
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
                absolute_height: Some(index + 1),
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
        sign_chain_tip_agile(
            operator,
            &tip,
            records.len() as u64,
            records.last().and_then(|record| record.absolute_height),
            at,
        )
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

    #[test]
    fn extension_for_builds_proof_and_names_the_retention_cut() {
        let operator = key(7);
        let records = chain("honest", 5);
        let anchor = anchor_for(&operator, &records, 1_000);

        // First contact with genesis present: the whole chain.
        let extension = extension_for(&records, &anchor, None, 5_000).expect("extension");
        assert_eq!(extension.len(), 5);

        // First contact after retention trimmed genesis: named cut.
        let trimmed = &records[2..];
        let trimmed_anchor = sign_chain_tip(
            &operator,
            trimmed.last().unwrap().record_hash.as_deref().unwrap(),
            trimmed.len() as u64,
            1_000,
        );
        let err = extension_for(trimmed, &trimmed_anchor, None, 3)
            .expect_err("cut genesis must be refused");
        assert!(err.contains("cut by retention"), "unexpected error: {err}");

        // Growth with the remembered tip still in the file.
        let memory = WitnessMemory {
            schema: WITNESS_MEMORY_SCHEMA.to_string(),
            anchor_root_public_key_hex: to_hex(operator.verifying_key().as_bytes()),
            witness_public_key_hex: to_hex(key(21).verifying_key().as_bytes()),
            last_record_count: 3,
            last_absolute_height: None,
            last_tip_record_hash: records[2].record_hash.clone().unwrap(),
            last_witnessed_at_utc_ms: 900,
        };
        let extension =
            extension_for(&records, &anchor, Some(&memory), 5_000).expect("growth extension");
        assert_eq!(extension.len(), 2);

        // Remembered tip trimmed away: named cut, never silent.
        let err = extension_for(trimmed, &trimmed_anchor, Some(&memory), 3)
            .expect_err("trimmed remembered tip must be refused");
        assert!(err.contains("cut by retention"), "unexpected error: {err}");

        // Stale anchor against this file: refused before any proof.
        let stale = anchor_for(&operator, &records[..4], 1_000);
        assert!(extension_for(&records, &stale, None, 5_000).is_err());
    }

    #[test]
    fn witness_grows_across_saturated_retention_window_by_absolute_height() {
        let (operator, witness_key) = (key(7), key(21));
        let records = chain("honest", 5);
        let mut witness = AnchorWitness::new(witness_key.clone(), operator.verifying_key());
        // Witness at height 3, retained window of 3 (records 1..=3).
        let anchor = anchor_for(&operator, &records[..3], 1_000);
        witness
            .cosign(&anchor, &records[..3], 1_100)
            .expect("first co-signature");
        // Window saturated at 3 retained (records 3..=5), count no
        // longer moves, absolute height 3 -> 5: growth still proves.
        let retained = &records[2..];
        let tip = retained.last().unwrap().record_hash.clone().unwrap();
        let anchor = sign_chain_tip_agile(&operator, &tip, 3, Some(5), 2_000);
        let extension = extension_for(retained, &anchor, witness.memory(), 3)
            .expect("extension across saturated window");
        assert_eq!(extension.len(), 2);
        let cosig = witness
            .cosign(&anchor, &extension, 2_100)
            .expect("growth across saturated window");
        assert_eq!(cosig.absolute_height, Some(5));
        assert_eq!(cosig.previous_absolute_height, Some(3));
        assert_eq!(cosig.algorithm_id.as_deref(), Some("ed25519"));
        verify_witness_cosignature(&cosig, &witness_key.verifying_key(), &anchor)
            .expect("co-signature verifies");
        // Unknown witness algorithm and height tamper both refuse.
        let mut forged = cosig.clone();
        forged.algorithm_id = Some("ml-dsa-65".to_string());
        assert!(
            verify_witness_cosignature(&forged, &witness_key.verifying_key(), &anchor).is_err()
        );
        let mut forged = cosig;
        forged.absolute_height = Some(6);
        assert!(
            verify_witness_cosignature(&forged, &witness_key.verifying_key(), &anchor).is_err()
        );
    }

    #[test]
    fn cadence_refuses_growth_beyond_max_gap() {
        let operator = key(7);
        let records = chain("honest", 5);
        let anchor = anchor_for(&operator, &records, 1_000);
        assert!(check_cadence(None, &anchor, 5).is_ok());
        let err = check_cadence(None, &anchor, 2).expect_err("gap must be refused");
        assert!(err.contains("cadence broken"), "unexpected error: {err}");
    }
}
