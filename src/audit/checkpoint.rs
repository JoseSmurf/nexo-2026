//! Exportable text checkpoint (`nexo_checkpoint_v1`).
//!
//! A checkpoint is a canonical, line-oriented projection of a signed
//! anchor, meant to be copied through channels that mangle JSON
//! (chat, e-mail, paper) and cross-checked against the anchor sidecar.
//! It carries no new trust: every field must equal the anchor it
//! claims to project, and the anchor signature is verified as usual.
//! A checkpoint that disagrees with its anchor, names an unknown
//! line, repeats a line, or breaks the fixed line order is refused
//! fail-closed. The wire contract is
//! `docs/NEXO_ARTIFACT_FORMAT_V1.md`.

use super::anchor::{validate_algorithm_id, ChainAnchor};

pub const CHECKPOINT_SCHEMA: &str = "nexo_checkpoint_v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub tip_record_hash: String,
    pub record_count: u64,
    pub absolute_height: Option<u64>,
    pub algorithm_id: Option<String>,
    pub anchored_at_utc_ms: u64,
    pub anchor_public_key_hex: String,
    pub anchor_signature_hex: String,
}

/// Canonical export: fixed line order, `key=value`, lowercase hex as
/// stored in the anchor, decimal integers without sign or padding,
/// one trailing newline. Optional lines are omitted, never blank.
pub fn export_checkpoint(anchor: &ChainAnchor) -> String {
    let mut out = String::new();
    out.push_str(CHECKPOINT_SCHEMA);
    out.push('\n');
    out.push_str(&format!("tip_record_hash={}\n", anchor.tip_record_hash));
    out.push_str(&format!("record_count={}\n", anchor.record_count));
    if let Some(height) = anchor.absolute_height {
        out.push_str(&format!("absolute_height={height}\n"));
    }
    if let Some(algorithm_id) = &anchor.algorithm_id {
        out.push_str(&format!("algorithm_id={algorithm_id}\n"));
    }
    out.push_str(&format!(
        "anchored_at_utc_ms={}\n",
        anchor.anchored_at_utc_ms
    ));
    out.push_str(&format!(
        "anchor_public_key_hex={}\n",
        anchor.public_key_hex
    ));
    out.push_str(&format!("anchor_signature_hex={}\n", anchor.signature_hex));
    out
}

fn parse_u64_canonical(value: &str) -> Result<u64, String> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(format!("non-canonical checkpoint integer: {value}"));
    }
    value
        .parse::<u64>()
        .map_err(|_| format!("checkpoint integer out of range: {value}"))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict parse: exact schema line, fixed order, no unknown, missing,
/// duplicated or blank lines, canonical integers, lowercase hex.
pub fn parse_checkpoint(text: &str) -> Result<Checkpoint, String> {
    let body = text
        .strip_suffix('\n')
        .ok_or("checkpoint must end with a newline")?;
    if body.contains('\r') {
        return Err("checkpoint must use LF line endings".to_string());
    }
    let mut lines = body.lines();
    if lines.next() != Some(CHECKPOINT_SCHEMA) {
        return Err("unknown checkpoint schema".to_string());
    }
    let rest: Vec<&str> = lines.collect();
    // Fixed order with two optional lines; walk expected keys in order.
    let expected = [
        "tip_record_hash",
        "record_count",
        "absolute_height",
        "algorithm_id",
        "anchored_at_utc_ms",
        "anchor_public_key_hex",
        "anchor_signature_hex",
    ];
    let mut values: Vec<Option<&str>> = vec![None; expected.len()];
    let mut cursor = 0usize;
    for line in &rest {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("malformed checkpoint line: {line}"))?;
        let position = expected
            .iter()
            .position(|candidate| *candidate == key)
            .ok_or_else(|| format!("unknown checkpoint line: {key}"))?;
        if position < cursor || values[position].is_some() {
            return Err(format!("checkpoint line out of order or duplicated: {key}"));
        }
        cursor = position + 1;
        values[position] = Some(value);
    }
    let required = |index: usize| -> Result<&str, String> {
        values[index].ok_or_else(|| format!("missing checkpoint line: {}", expected[index]))
    };
    let tip_record_hash = required(0)?.to_string();
    if !is_lower_hex(&tip_record_hash, 64) {
        return Err("checkpoint tip_record_hash is not lowercase hex(64)".to_string());
    }
    let record_count = parse_u64_canonical(required(1)?)?;
    let absolute_height = values[2].map(parse_u64_canonical).transpose()?;
    let algorithm_id = values[3].map(str::to_string);
    validate_algorithm_id(algorithm_id.as_deref())?;
    if absolute_height.is_some() && algorithm_id.is_none() {
        return Err("checkpoint absolute_height requires algorithm_id".to_string());
    }
    if let Some(height) = absolute_height {
        if height < record_count || height == 0 {
            return Err("checkpoint absolute_height is below record_count".to_string());
        }
    }
    let anchored_at_utc_ms = parse_u64_canonical(required(4)?)?;
    let anchor_public_key_hex = required(5)?.to_string();
    if !is_lower_hex(&anchor_public_key_hex, 64) {
        return Err("checkpoint anchor_public_key_hex is not lowercase hex(64)".to_string());
    }
    let anchor_signature_hex = required(6)?.to_string();
    if !is_lower_hex(&anchor_signature_hex, 128) {
        return Err("checkpoint anchor_signature_hex is not lowercase hex(128)".to_string());
    }
    Ok(Checkpoint {
        tip_record_hash,
        record_count,
        absolute_height,
        algorithm_id,
        anchored_at_utc_ms,
        anchor_public_key_hex,
        anchor_signature_hex,
    })
}

/// Cross-check: a checkpoint proves nothing alone; it must project
/// exactly this anchor, field for field.
pub fn verify_checkpoint_against_anchor(
    checkpoint: &Checkpoint,
    anchor: &ChainAnchor,
) -> Result<(), String> {
    if checkpoint.tip_record_hash != anchor.tip_record_hash
        || checkpoint.record_count != anchor.record_count
        || checkpoint.absolute_height != anchor.absolute_height
        || checkpoint.algorithm_id != anchor.algorithm_id
        || checkpoint.anchored_at_utc_ms != anchor.anchored_at_utc_ms
        || checkpoint.anchor_public_key_hex != anchor.public_key_hex
        || checkpoint.anchor_signature_hex != anchor.signature_hex
    {
        return Err("checkpoint does not match the anchor it projects".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_anchor() -> ChainAnchor {
        serde_json::from_str(include_str!("../../fixtures/anchor_direct.json"))
            .expect("anchor fixture parses")
    }

    #[test]
    fn checkpoint_golden_export_roundtrips_and_rejects_drift() {
        let anchor = fixture_anchor();
        let text = export_checkpoint(&anchor);
        assert_eq!(
            text,
            "nexo_checkpoint_v1\n\
             tip_record_hash=e9f9d76f205895e051e182d3d1bd64605e9a2fda73cf88e3f1714901a8716db1\n\
             record_count=2\n\
             absolute_height=2\n\
             algorithm_id=ed25519\n\
             anchored_at_utc_ms=1771845406900\n\
             anchor_public_key_hex=ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c\n\
             anchor_signature_hex=bfe3cfcd553a179f4d4b62b2fd0a47a181688f6762e4cce1ced786dced0c533bca585830fab07a797198945b64814c55e38e8bbac7d0a62265a1b8919715380b\n"
        );
        let parsed = parse_checkpoint(&text).expect("golden checkpoint parses");
        verify_checkpoint_against_anchor(&parsed, &anchor).expect("golden checkpoint matches");
        // Unknown line, duplicate, non-canonical integer, unknown
        // algorithm and field drift all fail closed.
        assert!(parse_checkpoint(&text.replace("record_count=2", "record_count=02")).is_err());
        assert!(parse_checkpoint(&format!("{text}extra=1\n")).is_err());
        assert!(parse_checkpoint(&text.replace("ed25519", "ml-dsa-65")).is_err());
        let drifted = parse_checkpoint(&text.replace(
            "anchored_at_utc_ms=1771845406900",
            "anchored_at_utc_ms=1771845406901",
        ))
        .expect("drifted checkpoint still parses");
        assert!(verify_checkpoint_against_anchor(&drifted, &anchor).is_err());
    }
}
