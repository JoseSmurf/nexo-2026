//! Verifier-chosen witness policy, quorum, freshness, portable
//! equivocation evidence, and a stranger-operable monitor.
//!
//! The operator may propose a policy; the verifier's policy decides.
//! A policy names the anchor root key, the witness keys it accepts,
//! the quorum `k` of `n`, maximum co-signature age, tolerated future
//! clock skew, and acceptable algorithm identifiers. Nothing in a
//! policy creates independence: with 0 independent witnesses in
//! production today, quorum is mechanism, not social proof. The wire
//! contract is `docs/NEXO_ARTIFACT_FORMAT_V1.md`
//! (`nexo_witness_policy_v1`, `nexo_witness_equivocation_v1`,
//! `nexo_witness_monitor_state_v1`); this module implements it.

use std::fs;
use std::path::Path;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use super::anchor::{
    key_id_for, parse_public_key_hex, to_hex, validate_algorithm_id, verify_chain_anchor,
    ChainAnchor,
};
use super::witness::{
    verify_witness_cosignature, verify_witness_cosignature_signature, WitnessCosignature,
};

pub const WITNESS_POLICY_SCHEMA: &str = "nexo_witness_policy_v1";
pub const WITNESS_EQUIVOCATION_SCHEMA: &str = "nexo_witness_equivocation_v1";
pub const WITNESS_MONITOR_STATE_SCHEMA: &str = "nexo_witness_monitor_state_v1";

const MAX_WITNESSES: usize = 64;
const MAX_WITNESS_NAME_BYTES: usize = 128;

/// One witness as named by the verifier. The name is the verifier's
/// local label for the key, not a claim the witness makes about
/// itself; independence is organizational and cannot be read from it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WitnessIdentity {
    pub name: String,
    pub public_key_hex: String,
    pub key_id: String,
}

/// Verification policy as data chosen by the verifier. Fields are
/// private and every construction path runs the same validation, so
/// an invalid policy (quorum above the set, duplicate keys, the
/// anchor root listed as its own witness, unknown algorithms) cannot
/// be built or parsed into existence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessPolicy {
    anchor_root_public_key_hex: String,
    threshold: u64,
    witnesses: Vec<WitnessIdentity>,
    max_cosignature_age_ms: u64,
    max_future_skew_ms: u64,
    accepted_algorithm_ids: Vec<String>,
    allow_legacy_cosignatures: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessPolicyWire {
    schema: String,
    anchor_root_public_key_hex: String,
    threshold: u64,
    witnesses: Vec<WitnessIdentity>,
    max_cosignature_age_ms: u64,
    max_future_skew_ms: u64,
    accepted_algorithm_ids: Vec<String>,
    allow_legacy_cosignatures: bool,
}

impl WitnessPolicy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        anchor_root_public_key_hex: String,
        threshold: u64,
        witnesses: Vec<WitnessIdentity>,
        max_cosignature_age_ms: u64,
        max_future_skew_ms: u64,
        accepted_algorithm_ids: Vec<String>,
        allow_legacy_cosignatures: bool,
    ) -> Result<Self, String> {
        let policy = Self {
            anchor_root_public_key_hex,
            threshold,
            witnesses,
            max_cosignature_age_ms,
            max_future_skew_ms,
            accepted_algorithm_ids,
            allow_legacy_cosignatures,
        };
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<(), String> {
        let root = parse_public_key_hex(&self.anchor_root_public_key_hex)
            .map_err(|reason| reason.replace("anchor public key", "policy anchor root key"))?;
        if self.witnesses.is_empty() || self.witnesses.len() > MAX_WITNESSES {
            return Err(format!(
                "witness policy must name between 1 and {MAX_WITNESSES} witnesses"
            ));
        }
        if self.threshold == 0 || self.threshold > self.witnesses.len() as u64 {
            return Err(
                "witness policy threshold must be between 1 and the witness count".to_string(),
            );
        }
        if self.max_cosignature_age_ms == 0 {
            return Err("witness policy max_cosignature_age_ms must be positive".to_string());
        }
        if self.max_future_skew_ms > self.max_cosignature_age_ms {
            return Err(
                "witness policy max_future_skew_ms must not exceed max_cosignature_age_ms"
                    .to_string(),
            );
        }
        if self.accepted_algorithm_ids.is_empty() {
            return Err("witness policy must accept at least one algorithm_id".to_string());
        }
        let mut algorithms: Vec<&str> = Vec::new();
        for algorithm_id in &self.accepted_algorithm_ids {
            validate_algorithm_id(Some(algorithm_id))?;
            if algorithms.contains(&algorithm_id.as_str()) {
                return Err(format!(
                    "witness policy repeats accepted algorithm_id: {algorithm_id}"
                ));
            }
            algorithms.push(algorithm_id);
        }
        let mut names: Vec<&str> = Vec::new();
        let mut keys: Vec<&str> = Vec::new();
        for witness in &self.witnesses {
            if witness.name.is_empty()
                || witness.name.len() > MAX_WITNESS_NAME_BYTES
                || witness.name.chars().any(char::is_control)
            {
                return Err(format!(
                    "witness policy name is empty, overlong, or has control characters: {:?}",
                    witness.name
                ));
            }
            if names.contains(&witness.name.as_str()) {
                return Err(format!(
                    "witness policy repeats witness name: {}",
                    witness.name
                ));
            }
            names.push(&witness.name);
            let key = parse_public_key_hex(&witness.public_key_hex)
                .map_err(|reason| reason.replace("anchor public key", "witness public key"))?;
            if key == root {
                return Err("witness policy lists the anchor root as its own witness".to_string());
            }
            if keys.contains(&witness.public_key_hex.as_str()) {
                return Err("witness policy repeats a witness public key".to_string());
            }
            keys.push(&witness.public_key_hex);
            if witness.key_id != key_id_for(&key) {
                return Err(format!(
                    "witness policy key_id does not match its public key for {}",
                    witness.name
                ));
            }
        }
        Ok(())
    }

    pub fn anchor_root_public_key_hex(&self) -> &str {
        &self.anchor_root_public_key_hex
    }

    pub fn anchor_root_key(&self) -> VerifyingKey {
        parse_public_key_hex(&self.anchor_root_public_key_hex)
            .expect("validated policy root key parses")
    }

    pub fn threshold(&self) -> u64 {
        self.threshold
    }

    pub fn witnesses(&self) -> &[WitnessIdentity] {
        &self.witnesses
    }

    pub fn max_cosignature_age_ms(&self) -> u64 {
        self.max_cosignature_age_ms
    }

    pub fn max_future_skew_ms(&self) -> u64 {
        self.max_future_skew_ms
    }

    pub fn accepted_algorithm_ids(&self) -> &[String] {
        &self.accepted_algorithm_ids
    }

    pub fn allow_legacy_cosignatures(&self) -> bool {
        self.allow_legacy_cosignatures
    }

    /// Canonical fingerprint binding a monitor state to exactly this
    /// policy. Witness order in the file is presentation, not policy,
    /// so witnesses and algorithms are sorted before hashing.
    pub fn fingerprint(&self) -> String {
        let mut witnesses: Vec<&WitnessIdentity> = self.witnesses.iter().collect();
        witnesses.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let mut algorithms: Vec<&str> = self
            .accepted_algorithm_ids
            .iter()
            .map(String::as_str)
            .collect();
        algorithms.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        let mut field = |data: &[u8]| {
            hasher.update(&(data.len() as u32).to_le_bytes());
            hasher.update(data);
        };
        field(b"nexo_witness_policy_v1:fingerprint");
        field(self.anchor_root_public_key_hex.as_bytes());
        field(&self.threshold.to_le_bytes());
        for witness in witnesses {
            field(witness.name.as_bytes());
            field(witness.public_key_hex.as_bytes());
            field(witness.key_id.as_bytes());
        }
        field(&self.max_cosignature_age_ms.to_le_bytes());
        field(&self.max_future_skew_ms.to_le_bytes());
        for algorithm_id in algorithms {
            field(algorithm_id.as_bytes());
        }
        field(&[u8::from(self.allow_legacy_cosignatures)]);
        to_hex(hasher.finalize().as_bytes())
    }

    fn witness_by_key_hex(&self, public_key_hex: &str) -> Option<&WitnessIdentity> {
        self.witnesses
            .iter()
            .find(|witness| witness.public_key_hex == public_key_hex)
    }

    fn check_algorithm(&self, algorithm_id: Option<&str>, what: &str) -> Result<(), String> {
        match algorithm_id {
            None if self.allow_legacy_cosignatures => Ok(()),
            None => Err(format!(
                "witness policy refuses legacy {what} without algorithm_id"
            )),
            Some(algorithm_id)
                if self
                    .accepted_algorithm_ids
                    .iter()
                    .any(|a| a == algorithm_id) =>
            {
                Ok(())
            }
            Some(algorithm_id) => Err(format!(
                "witness policy does not accept algorithm_id {algorithm_id} for {what}"
            )),
        }
    }

    fn check_freshness(&self, witnessed_at_utc_ms: u64, now_utc_ms: u64) -> Result<(), String> {
        if witnessed_at_utc_ms > now_utc_ms.saturating_add(self.max_future_skew_ms) {
            return Err(format!(
                "witness co-signature is from the future beyond policy skew: \
                 witnessed_at {witnessed_at_utc_ms}, now {now_utc_ms}, \
                 max_future_skew_ms {}",
                self.max_future_skew_ms
            ));
        }
        if now_utc_ms.saturating_sub(witnessed_at_utc_ms) > self.max_cosignature_age_ms {
            return Err(format!(
                "witness co-signature is stale under policy freshness: \
                 witnessed_at {witnessed_at_utc_ms}, now {now_utc_ms}, \
                 max_cosignature_age_ms {}",
                self.max_cosignature_age_ms
            ));
        }
        Ok(())
    }
}

impl Serialize for WitnessPolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WitnessPolicyWire {
            schema: WITNESS_POLICY_SCHEMA.to_string(),
            anchor_root_public_key_hex: self.anchor_root_public_key_hex.clone(),
            threshold: self.threshold,
            witnesses: self.witnesses.clone(),
            max_cosignature_age_ms: self.max_cosignature_age_ms,
            max_future_skew_ms: self.max_future_skew_ms,
            accepted_algorithm_ids: self.accepted_algorithm_ids.clone(),
            allow_legacy_cosignatures: self.allow_legacy_cosignatures,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WitnessPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WitnessPolicyWire::deserialize(deserializer)?;
        if wire.schema != WITNESS_POLICY_SCHEMA {
            return Err(serde::de::Error::custom(format!(
                "unknown witness policy schema: {}",
                wire.schema
            )));
        }
        Self::new(
            wire.anchor_root_public_key_hex,
            wire.threshold,
            wire.witnesses,
            wire.max_cosignature_age_ms,
            wire.max_future_skew_ms,
            wire.accepted_algorithm_ids,
            wire.allow_legacy_cosignatures,
        )
        .map_err(serde::de::Error::custom)
    }
}

/// What a satisfied quorum proved, in verifier terms: how many
/// distinct policy witnesses co-signed this exact anchor freshly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumReport {
    pub threshold: u64,
    pub distinct_valid: u64,
    pub witness_names: Vec<String>,
    pub witness_key_ids: Vec<String>,
    pub oldest_witnessed_at_utc_ms: u64,
    pub newest_witnessed_at_utc_ms: u64,
}

/// Verify `anchor` and a set of co-signatures under the verifier's
/// policy at `now_utc_ms`. Fail-closed and named on every refusal:
/// anchor under a different root, algorithm the policy does not
/// accept, legacy co-signature the policy refuses, witness outside
/// the policy, the same witness presented twice, stale or
/// future-dated co-signature, co-signature predating its anchor, or
/// fewer distinct valid witnesses than the threshold. Extra valid
/// co-signatures beyond the threshold are counted, not refused.
pub fn verify_witness_quorum(
    policy: &WitnessPolicy,
    anchor: &ChainAnchor,
    cosignatures: &[WitnessCosignature],
    now_utc_ms: u64,
) -> Result<QuorumReport, String> {
    policy.check_algorithm(anchor.algorithm_id.as_deref(), "anchor")?;
    verify_chain_anchor(
        anchor,
        &policy.anchor_root_key(),
        &anchor.tip_record_hash,
        anchor.record_count,
    )?;
    if cosignatures.len() > MAX_WITNESSES {
        return Err(format!(
            "too many witness co-signatures presented: {} over the {MAX_WITNESSES} cap",
            cosignatures.len()
        ));
    }
    let mut seen_keys: Vec<&str> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut key_ids: Vec<String> = Vec::new();
    let mut oldest = u64::MAX;
    let mut newest = 0u64;
    for cosignature in cosignatures {
        let witness = policy
            .witness_by_key_hex(&cosignature.witness_public_key_hex)
            .ok_or_else(|| {
                "witness co-signature signed by a key outside the verifier policy".to_string()
            })?;
        if seen_keys.contains(&cosignature.witness_public_key_hex.as_str()) {
            return Err(format!(
                "witness {} presented more than once; duplicates never count toward quorum",
                witness.name
            ));
        }
        seen_keys.push(&cosignature.witness_public_key_hex);
        policy.check_algorithm(cosignature.algorithm_id.as_deref(), "co-signature")?;
        if cosignature.witnessed_at_utc_ms < anchor.anchored_at_utc_ms {
            return Err("witness co-signature predates the anchor it co-signs".to_string());
        }
        policy.check_freshness(cosignature.witnessed_at_utc_ms, now_utc_ms)?;
        let witness_key = parse_public_key_hex(&witness.public_key_hex)
            .expect("validated policy witness key parses");
        verify_witness_cosignature(cosignature, &witness_key, anchor)?;
        names.push(witness.name.clone());
        key_ids.push(witness.key_id.clone());
        oldest = oldest.min(cosignature.witnessed_at_utc_ms);
        newest = newest.max(cosignature.witnessed_at_utc_ms);
    }
    let distinct_valid = names.len() as u64;
    if distinct_valid < policy.threshold {
        return Err(format!(
            "witness quorum not met: {distinct_valid} distinct valid co-signatures \
             under policy, threshold is {} of {}",
            policy.threshold,
            policy.witnesses.len()
        ));
    }
    Ok(QuorumReport {
        threshold: policy.threshold,
        distinct_valid,
        witness_names: names,
        witness_key_ids: key_ids,
        oldest_witnessed_at_utc_ms: oldest,
        newest_witnessed_at_utc_ms: newest,
    })
}

fn effective_height(cosignature: &WitnessCosignature) -> u64 {
    cosignature
        .absolute_height
        .unwrap_or(cosignature.record_count)
}

fn effective_previous_height(cosignature: &WitnessCosignature) -> u64 {
    cosignature
        .previous_absolute_height
        .unwrap_or(cosignature.previous_record_count)
}

/// Two co-signatures by one witness key are incompatible when they
/// name different tips at the same effective height, or when one's
/// claimed previous tip at a height contradicts the tip the other
/// co-signed at that height. Anything else may be honest growth the
/// evidence holder simply did not collect the middle of.
fn cosignatures_conflict(first: &WitnessCosignature, second: &WitnessCosignature) -> bool {
    if effective_height(first) == effective_height(second)
        && first.tip_record_hash != second.tip_record_hash
    {
        return true;
    }
    let previous_contradicts = |later: &WitnessCosignature, earlier: &WitnessCosignature| {
        effective_previous_height(later) == effective_height(earlier)
            && effective_previous_height(later) > 0
            && later.previous_tip_record_hash.as_deref() != Some(earlier.tip_record_hash.as_str())
    };
    previous_contradicts(first, second) || previous_contradicts(second, first)
}

/// Portable equivocation evidence: two incompatible co-signatures
/// under one witness key, in canonical order, verifiable by anyone
/// holding the verifier's policy. Freshness is deliberately not
/// required — old evidence of misbehavior stays evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EquivocationEvidence {
    pub schema: String,
    pub witness_public_key_hex: String,
    pub witness_key_id: String,
    pub first: WitnessCosignature,
    pub second: WitnessCosignature,
}

/// Build evidence from two co-signatures, refusing pairs that do not
/// actually conflict — evidence that proves nothing must not be
/// mintable by accident.
pub fn build_equivocation_evidence(
    first: WitnessCosignature,
    second: WitnessCosignature,
) -> Result<EquivocationEvidence, String> {
    if first.witness_public_key_hex != second.witness_public_key_hex {
        return Err(
            "equivocation evidence needs two co-signatures by the same witness".to_string(),
        );
    }
    if !cosignatures_conflict(&first, &second) {
        return Err(
            "co-signatures do not conflict; there is no equivocation to evidence".to_string(),
        );
    }
    let order = |c: &WitnessCosignature| {
        (
            effective_height(c),
            c.tip_record_hash.clone(),
            c.signature_hex.clone(),
        )
    };
    let (first, second) = if order(&first) <= order(&second) {
        (first, second)
    } else {
        (second, first)
    };
    Ok(EquivocationEvidence {
        schema: WITNESS_EQUIVOCATION_SCHEMA.to_string(),
        witness_public_key_hex: first.witness_public_key_hex.clone(),
        witness_key_id: first.witness_key_id.clone(),
        first,
        second,
    })
}

/// Verify evidence under the verifier's policy: the witness must be
/// one the policy names, both signatures must verify strictly, and
/// the pair must actually conflict. A valid result proves the
/// witness key signed incompatible histories; it does not prove
/// which history, if either, is the honest one.
pub fn verify_equivocation_evidence(
    policy: &WitnessPolicy,
    evidence: &EquivocationEvidence,
) -> Result<(), String> {
    if evidence.schema != WITNESS_EQUIVOCATION_SCHEMA {
        return Err(format!(
            "unknown witness equivocation schema: {}",
            evidence.schema
        ));
    }
    let witness = policy
        .witness_by_key_hex(&evidence.witness_public_key_hex)
        .ok_or_else(|| {
            "equivocation evidence names a witness outside the verifier policy".to_string()
        })?;
    if evidence.witness_key_id != witness.key_id {
        return Err("equivocation evidence key_id does not match the policy witness".to_string());
    }
    for cosignature in [&evidence.first, &evidence.second] {
        if cosignature.witness_public_key_hex != evidence.witness_public_key_hex
            || cosignature.witness_key_id != evidence.witness_key_id
        {
            return Err("equivocation evidence co-signature names a different witness".to_string());
        }
        policy.check_algorithm(cosignature.algorithm_id.as_deref(), "co-signature")?;
        let witness_key = parse_public_key_hex(&witness.public_key_hex)
            .expect("validated policy witness key parses");
        verify_witness_cosignature_signature(cosignature, &witness_key)?;
    }
    if !cosignatures_conflict(&evidence.first, &evidence.second) {
        return Err("equivocation evidence co-signatures do not conflict".to_string());
    }
    Ok(())
}

/// What a monitor remembers: the highest state it accepted under one
/// policy, bound to that policy's fingerprint so state cannot be
/// adopted by a different policy in silence. Monitor memory is local
/// state, not proof; the co-signatures are the proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WitnessMonitorState {
    pub schema: String,
    pub policy_fingerprint: String,
    pub anchor_root_public_key_hex: String,
    pub last_tip_record_hash: String,
    pub last_record_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_absolute_height: Option<u64>,
    pub last_observed_at_utc_ms: u64,
    pub quorum_witness_key_ids: Vec<String>,
}

/// A stranger-operable monitor: it holds only the verifier's policy
/// and the last accepted state, and refuses rollback, same-height
/// tip conflict, and anything that fails quorum or freshness. It
/// detects split views presented to it; it cannot prove descent
/// between distant tips without the records, and does not claim to —
/// descent is what the witnesses' co-signatures attest.
pub struct WitnessMonitor {
    policy: WitnessPolicy,
    state: Option<WitnessMonitorState>,
}

impl WitnessMonitor {
    pub fn new(policy: WitnessPolicy) -> Self {
        Self {
            policy,
            state: None,
        }
    }

    pub fn from_state(policy: WitnessPolicy, state: WitnessMonitorState) -> Result<Self, String> {
        if state.schema != WITNESS_MONITOR_STATE_SCHEMA {
            return Err(format!(
                "unknown witness monitor state schema: {}",
                state.schema
            ));
        }
        if state.policy_fingerprint != policy.fingerprint()
            || state.anchor_root_public_key_hex != policy.anchor_root_public_key_hex
        {
            return Err("witness monitor state belongs to a different policy".to_string());
        }
        if state.last_record_count == 0 {
            return Err("witness monitor state remembers an empty chain".to_string());
        }
        if state
            .last_absolute_height
            .is_some_and(|height| height < state.last_record_count)
        {
            return Err("witness monitor state height is below its record count".to_string());
        }
        let mut seen: Vec<&str> = Vec::new();
        for key_id in &state.quorum_witness_key_ids {
            if !policy.witnesses.iter().any(|w| &w.key_id == key_id) {
                return Err("witness monitor state names a witness outside the policy".to_string());
            }
            if seen.contains(&key_id.as_str()) {
                return Err("witness monitor state repeats a quorum witness".to_string());
            }
            seen.push(key_id);
        }
        if (seen.len() as u64) < policy.threshold {
            return Err("witness monitor state quorum is below the policy threshold".to_string());
        }
        Ok(Self {
            policy,
            state: Some(state),
        })
    }

    pub fn state(&self) -> Option<&WitnessMonitorState> {
        self.state.as_ref()
    }

    /// Observe one anchored state with its co-signatures. Quorum and
    /// freshness are verified first, so an invalid proof never moves
    /// the monitor; then monotonicity against memory is enforced.
    pub fn observe(
        &mut self,
        anchor: &ChainAnchor,
        cosignatures: &[WitnessCosignature],
        now_utc_ms: u64,
    ) -> Result<QuorumReport, String> {
        let report = verify_witness_quorum(&self.policy, anchor, cosignatures, now_utc_ms)?;
        let height = anchor.absolute_height.unwrap_or(anchor.record_count);
        if let Some(state) = &self.state {
            if now_utc_ms < state.last_observed_at_utc_ms {
                return Err("witness monitor observation time moves backwards".to_string());
            }
            let last_height = state
                .last_absolute_height
                .unwrap_or(state.last_record_count);
            if height < last_height {
                return Err(format!(
                    "witness monitor refuses rollback: observed height {height} is below \
                     the last accepted height {last_height}"
                ));
            }
            if height == last_height && anchor.tip_record_hash != state.last_tip_record_hash {
                return Err(
                    "witness monitor refuses conflicting tip at the last accepted height; \
                     collect both co-signature sets as equivocation evidence"
                        .to_string(),
                );
            }
        }
        let mut quorum_witness_key_ids = report.witness_key_ids.clone();
        quorum_witness_key_ids.sort();
        self.state = Some(WitnessMonitorState {
            schema: WITNESS_MONITOR_STATE_SCHEMA.to_string(),
            policy_fingerprint: self.policy.fingerprint(),
            anchor_root_public_key_hex: self.policy.anchor_root_public_key_hex.clone(),
            last_tip_record_hash: anchor.tip_record_hash.clone(),
            last_record_count: anchor.record_count,
            last_absolute_height: anchor.absolute_height,
            last_observed_at_utc_ms: now_utc_ms,
            quorum_witness_key_ids,
        });
        Ok(report)
    }

    /// Persist state atomically (sibling temp file, then rename), so
    /// a crash mid-write cannot leave a torn state to guess at.
    pub fn persist_state(&self, path: &Path) -> Result<(), String> {
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| "witness monitor has no state to persist".to_string())?;
        let body = serde_json::to_string_pretty(state)
            .map_err(|err| format!("witness monitor state does not serialize: {err}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body)
            .map_err(|err| format!("witness monitor state write failed: {err}"))?;
        fs::rename(&tmp, path).map_err(|err| format!("witness monitor state rename failed: {err}"))
    }

    /// Restore state from disk. Missing file means first observation
    /// (`Ok(false)`); present but malformed or foreign state fails
    /// closed — the monitor must never silently forget.
    pub fn restore_state(&mut self, path: &Path) -> Result<bool, String> {
        let body = match fs::read_to_string(path) {
            Ok(body) => body,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(format!("witness monitor state read failed: {err}")),
        };
        let state: WitnessMonitorState = serde_json::from_str(&body)
            .map_err(|err| format!("witness monitor state is malformed: {err}"))?;
        let restored = Self::from_state(self.policy.clone(), state)?;
        self.state = restored.state;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::anchor::sign_chain_tip_agile;
    use crate::audit::record::compute_record_hash;
    use crate::audit::witness::AnchorWitness;
    use crate::audit_store::AuditRecord;
    use crate::FinalDecision;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn identity(name: &str, seed: u8) -> WitnessIdentity {
        let verifying = key(seed).verifying_key();
        WitnessIdentity {
            name: name.to_string(),
            public_key_hex: to_hex(verifying.as_bytes()),
            key_id: key_id_for(&verifying),
        }
    }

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
                user_id: "policy_test_user".to_string(),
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

    fn cosign(
        seed: u8,
        operator: &SigningKey,
        anchor: &ChainAnchor,
        records: &[AuditRecord],
        at: u64,
    ) -> WitnessCosignature {
        let mut witness = AnchorWitness::new(key(seed), operator.verifying_key());
        witness.cosign(anchor, records, at).expect("co-sign")
    }

    fn policy(threshold: u64) -> WitnessPolicy {
        WitnessPolicy::new(
            to_hex(key(7).verifying_key().as_bytes()),
            threshold,
            vec![
                identity("witness-a", 21),
                identity("witness-b", 22),
                identity("witness-c", 23),
            ],
            60_000,
            5_000,
            vec!["ed25519".to_string()],
            false,
        )
        .expect("valid policy")
    }

    #[test]
    fn policy_validation_refuses_invalid_shapes() {
        let root_hex = to_hex(key(7).verifying_key().as_bytes());
        let base = |threshold, witnesses| {
            WitnessPolicy::new(
                root_hex.clone(),
                threshold,
                witnesses,
                60_000,
                5_000,
                vec!["ed25519".to_string()],
                false,
            )
        };
        assert!(base(0, vec![identity("a", 21)]).is_err(), "zero threshold");
        assert!(
            base(2, vec![identity("a", 21)]).is_err(),
            "threshold over set"
        );
        assert!(
            base(1, vec![identity("a", 21), identity("b", 21)]).is_err(),
            "duplicate key"
        );
        assert!(
            base(1, vec![identity("a", 21), identity("a", 22)]).is_err(),
            "duplicate name"
        );
        assert!(
            base(1, vec![identity("root", 7)]).is_err(),
            "root as witness"
        );
        let mut bad_key_id = identity("a", 21);
        bad_key_id.key_id = "0".repeat(32);
        assert!(base(1, vec![bad_key_id]).is_err(), "key_id drift");
        // Unknown algorithm and zero freshness refuse at construction.
        assert!(WitnessPolicy::new(
            root_hex.clone(),
            1,
            vec![identity("a", 21)],
            60_000,
            5_000,
            vec!["ml-dsa-65".to_string()],
            false,
        )
        .is_err());
        assert!(WitnessPolicy::new(
            root_hex,
            1,
            vec![identity("a", 21)],
            0,
            0,
            vec!["ed25519".to_string()],
            false,
        )
        .is_err());
        // Parse runs the same validation; unknown schema/field refuse.
        let json = serde_json::to_string(&policy(2)).expect("policy serializes");
        let parsed: WitnessPolicy = serde_json::from_str(&json).expect("policy parses");
        assert_eq!(parsed.fingerprint(), policy(2).fingerprint());
        assert!(serde_json::from_str::<WitnessPolicy>(
            &json.replace(WITNESS_POLICY_SCHEMA, "nexo_witness_policy_v9")
        )
        .is_err());
        assert!(serde_json::from_str::<WitnessPolicy>(
            &json.replace("\"threshold\":2", "\"threshold\":2,\"extra\":1")
        )
        .is_err());
    }

    #[test]
    fn quorum_counts_distinct_fresh_policy_witnesses_only() {
        let operator = key(7);
        let records = chain("honest", 2);
        let anchor = anchor_for(&operator, &records, 1_000);
        let a = cosign(21, &operator, &anchor, &records, 1_100);
        let b = cosign(22, &operator, &anchor, &records, 1_200);

        let report = verify_witness_quorum(&policy(2), &anchor, &[a.clone(), b.clone()], 2_000)
            .expect("2-of-3 quorum");
        assert_eq!(report.distinct_valid, 2);
        assert_eq!(report.witness_names, vec!["witness-a", "witness-b"]);

        // Below threshold, duplicate presentation, and a witness
        // outside the policy all refuse by name.
        let err = verify_witness_quorum(&policy(2), &anchor, std::slice::from_ref(&a), 2_000)
            .expect_err("below threshold");
        assert!(err.contains("quorum not met"), "unexpected: {err}");
        let err = verify_witness_quorum(&policy(2), &anchor, &[a.clone(), a.clone()], 2_000)
            .expect_err("duplicate witness");
        assert!(err.contains("more than once"), "unexpected: {err}");
        let outsider = cosign(24, &operator, &anchor, &records, 1_100);
        let err = verify_witness_quorum(&policy(2), &anchor, &[a.clone(), outsider], 2_000)
            .expect_err("outsider witness");
        assert!(
            err.contains("outside the verifier policy"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn quorum_refuses_stale_future_legacy_and_unknown_algorithm() {
        let operator = key(7);
        let records = chain("honest", 2);
        let anchor = anchor_for(&operator, &records, 1_000);
        let a = cosign(21, &operator, &anchor, &records, 1_100);

        let err = verify_witness_quorum(
            &policy(1),
            &anchor,
            std::slice::from_ref(&a),
            1_100 + 60_001,
        )
        .expect_err("stale co-signature");
        assert!(err.contains("stale"), "unexpected: {err}");
        let future = cosign(21, &operator, &anchor, &records, 100_000);
        let err = verify_witness_quorum(&policy(1), &anchor, &[future], 2_000)
            .expect_err("future co-signature");
        assert!(err.contains("from the future"), "unexpected: {err}");

        let mut legacy = a.clone();
        legacy.algorithm_id = None;
        let err = verify_witness_quorum(&policy(1), &anchor, &[legacy], 2_000)
            .expect_err("legacy refused by policy");
        assert!(err.contains("legacy"), "unexpected: {err}");
        let mut unknown = a;
        unknown.algorithm_id = Some("ml-dsa-65".to_string());
        let err = verify_witness_quorum(&policy(1), &anchor, &[unknown], 2_000)
            .expect_err("unknown algorithm refused by policy");
        assert!(
            err.contains("does not accept algorithm_id"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn equivocation_evidence_is_portable_and_refuses_non_conflicts() {
        let operator = key(7);
        let honest = chain("honest", 2);
        let forked = chain("forked", 2);
        let honest_anchor = anchor_for(&operator, &honest, 1_000);
        let forked_anchor = anchor_for(&operator, &forked, 1_000);
        let first = cosign(21, &operator, &honest_anchor, &honest, 1_100);
        let second = cosign(21, &operator, &forked_anchor, &forked, 1_200);

        let evidence = build_equivocation_evidence(second.clone(), first.clone())
            .expect("conflicting pair evidences");
        verify_equivocation_evidence(&policy(1), &evidence).expect("evidence verifies");
        // Portable: JSON roundtrip still verifies under the policy.
        let json = serde_json::to_string(&evidence).expect("evidence serializes");
        let parsed: EquivocationEvidence = serde_json::from_str(&json).expect("evidence parses");
        verify_equivocation_evidence(&policy(1), &parsed).expect("parsed evidence verifies");

        // Honest growth is not equivocation and cannot be minted.
        let grown = chain("honest", 3);
        let grown_anchor = anchor_for(&operator, &grown, 2_000);
        let mut witness = AnchorWitness::new(key(21), operator.verifying_key());
        witness
            .cosign(&honest_anchor, &honest, 1_100)
            .expect("first co-sign");
        let growth = witness
            .cosign(&grown_anchor, &grown[2..], 2_100)
            .expect("growth co-sign");
        assert!(build_equivocation_evidence(first.clone(), growth).is_err());

        // Tampered evidence and a policy that does not name the
        // witness both refuse.
        let mut tampered = evidence.clone();
        tampered.first.witnessed_at_utc_ms += 1;
        assert!(verify_equivocation_evidence(&policy(1), &tampered).is_err());
        let other_policy = WitnessPolicy::new(
            to_hex(key(7).verifying_key().as_bytes()),
            1,
            vec![identity("witness-b", 22)],
            60_000,
            5_000,
            vec!["ed25519".to_string()],
            false,
        )
        .expect("other policy");
        assert!(verify_equivocation_evidence(&other_policy, &evidence).is_err());
    }

    #[test]
    fn monitor_accepts_growth_and_refuses_rollback_conflict_and_stale() {
        let operator = key(7);
        let records = chain("honest", 3);
        let mut monitor = WitnessMonitor::new(policy(2));

        let anchor = anchor_for(&operator, &records[..2], 1_000);
        let cosigs = vec![
            cosign(21, &operator, &anchor, &records[..2], 1_100),
            cosign(22, &operator, &anchor, &records[..2], 1_100),
        ];
        monitor
            .observe(&anchor, &cosigs, 1_200)
            .expect("first observation");

        // Growth under quorum moves the monitor.
        let grown_anchor = anchor_for(&operator, &records, 2_000);
        let grown_cosigs = vec![
            cosign(21, &operator, &grown_anchor, &records, 2_100),
            cosign(23, &operator, &grown_anchor, &records, 2_100),
        ];
        monitor
            .observe(&grown_anchor, &grown_cosigs, 2_200)
            .expect("growth observation");
        assert_eq!(
            monitor.state().map(|state| state.last_record_count),
            Some(3)
        );

        // Rollback and same-height conflict refuse; state does not move.
        let err = monitor
            .observe(&anchor, &cosigs, 2_300)
            .expect_err("rollback refused");
        assert!(err.contains("rollback"), "unexpected: {err}");
        let forked = chain("forked", 3);
        let forked_anchor = anchor_for(&operator, &forked, 2_400);
        let forked_cosigs = vec![
            cosign(21, &operator, &forked_anchor, &forked, 2_500),
            cosign(22, &operator, &forked_anchor, &forked, 2_500),
        ];
        let err = monitor
            .observe(&forked_anchor, &forked_cosigs, 2_600)
            .expect_err("conflict refused");
        assert!(err.contains("conflicting tip"), "unexpected: {err}");
        assert_eq!(
            monitor
                .state()
                .map(|state| state.last_tip_record_hash.clone()),
            records[2].record_hash.clone()
        );

        // Stale quorum never moves the monitor either.
        let err = monitor
            .observe(&grown_anchor, &grown_cosigs, 2_100 + 60_001)
            .expect_err("stale refused");
        assert!(err.contains("stale"), "unexpected: {err}");
    }

    #[test]
    fn monitor_state_persists_and_refuses_foreign_policy() {
        let operator = key(7);
        let records = chain("honest", 2);
        let anchor = anchor_for(&operator, &records, 1_000);
        let cosigs = vec![
            cosign(21, &operator, &anchor, &records, 1_100),
            cosign(22, &operator, &anchor, &records, 1_100),
        ];
        let dir =
            std::env::temp_dir().join(format!("nexo-witness-monitor-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("monitor-state.json");

        let mut monitor = WitnessMonitor::new(policy(2));
        assert!(!monitor.restore_state(&path).expect("first observation"));
        monitor.observe(&anchor, &cosigs, 1_200).expect("observe");
        monitor.persist_state(&path).expect("persist state");

        let mut restarted = WitnessMonitor::new(policy(2));
        assert!(restarted.restore_state(&path).expect("restore state"));
        assert_eq!(restarted.state(), monitor.state());

        // A different policy cannot adopt the state in silence.
        let mut foreign = WitnessMonitor::new(policy(1));
        assert!(foreign.restore_state(&path).is_err());
        fs::write(&path, "{not json").expect("corrupt state");
        let mut monitor = WitnessMonitor::new(policy(2));
        assert!(monitor.restore_state(&path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
