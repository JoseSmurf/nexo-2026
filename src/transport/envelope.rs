use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::{Uuid, Version};

use crate::message::validate_persistable_timestamp_ms;

pub const TRANSPORT_ENVELOPE_SCHEMA_V1: &str = "nexo_transport_envelope_v1";
const PAYLOAD_HASH_HEX_LEN: usize = 64;
const MAX_KEY_ID_LEN: usize = 64;
const MAX_SIGNATURE_LEN: usize = 1024;
const MAX_REQUEST_ID_LEN: usize = 128;

/// A transport envelope with private fields: construction and
/// deserialization both run the same validation (exact schema, UUID v4
/// request id, persistable timestamp, bounded key id, lowercase hex
/// payload hash, bounded ASCII signature), so a parsed envelope is a
/// validated envelope and the schema in the signing message cannot be
/// swapped after the fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransportEnvelope {
    schema: String,
    request_id: String,
    timestamp_utc_ms: u64,
    nonce: u64,
    key_id: String,
    payload_hash: String,
    signature: String,
}

impl<'de> Deserialize<'de> for TransportEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            schema: String,
            request_id: String,
            timestamp_utc_ms: u64,
            nonce: u64,
            key_id: String,
            payload_hash: String,
            signature: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.schema != TRANSPORT_ENVELOPE_SCHEMA_V1 {
            return Err(serde::de::Error::custom(
                "REJECTED: invalid envelope schema",
            ));
        }
        Self::new(
            wire.request_id,
            wire.timestamp_utc_ms,
            wire.nonce,
            wire.key_id,
            wire.payload_hash,
            wire.signature,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl TransportEnvelope {
    pub fn new(
        request_id: impl Into<String>,
        timestamp_utc_ms: u64,
        nonce: u64,
        key_id: impl Into<String>,
        payload_hash: impl Into<String>,
        signature: impl Into<String>,
    ) -> Result<Self> {
        let request_id = request_id.into();
        let key_id = key_id.into();
        let payload_hash = payload_hash.into();
        let signature = signature.into();

        validate_request_id(&request_id)?;
        validate_persistable_timestamp_ms(timestamp_utc_ms).map_err(|err| anyhow::anyhow!(err))?;
        validate_key_id(&key_id)?;
        validate_payload_hash(&payload_hash)?;
        validate_signature(&signature)?;

        Ok(Self {
            schema: TRANSPORT_ENVELOPE_SCHEMA_V1.to_string(),
            request_id,
            timestamp_utc_ms,
            nonce,
            key_id,
            payload_hash,
            signature,
        })
    }

    pub fn from_payload_bytes(
        request_id: impl Into<String>,
        timestamp_utc_ms: u64,
        nonce: u64,
        key_id: impl Into<String>,
        signature: impl Into<String>,
        payload_bytes: &[u8],
    ) -> Result<Self> {
        let payload_hash = payload_hash_hex(payload_bytes);
        Self::new(
            request_id,
            timestamp_utc_ms,
            nonce,
            key_id,
            payload_hash,
            signature,
        )
    }

    pub fn from_payload_json(
        request_id: impl Into<String>,
        timestamp_utc_ms: u64,
        nonce: u64,
        key_id: impl Into<String>,
        signature: impl Into<String>,
        payload: &Value,
    ) -> Result<Self> {
        let payload_hash = payload_hash_hex_from_json(payload)?;
        Self::new(
            request_id,
            timestamp_utc_ms,
            nonce,
            key_id,
            payload_hash,
            signature,
        )
    }

    pub fn verify_payload_bytes(&self, payload_bytes: &[u8]) -> bool {
        self.payload_hash == payload_hash_hex(payload_bytes)
    }

    pub fn verify_payload_json(&self, payload: &Value) -> Result<bool> {
        Ok(self.payload_hash == payload_hash_hex_from_json(payload)?)
    }

    pub fn schema(&self) -> &str {
        &self.schema
    }
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
    pub fn timestamp_utc_ms(&self) -> u64 {
        self.timestamp_utc_ms
    }
    pub fn nonce(&self) -> u64 {
        self.nonce
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn payload_hash(&self) -> &str {
        &self.payload_hash
    }
    pub fn signature(&self) -> &str {
        &self.signature
    }

    pub fn signing_message_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        push_part(&mut out, self.schema.as_bytes());
        push_part(&mut out, self.request_id.as_bytes());
        push_part(&mut out, self.timestamp_utc_ms.to_string().as_bytes());
        push_part(&mut out, self.nonce.to_string().as_bytes());
        push_part(&mut out, self.key_id.as_bytes());
        push_part(&mut out, self.payload_hash.as_bytes());
        out
    }
}

pub fn payload_hash_hex(payload_bytes: &[u8]) -> String {
    blake3::hash(payload_bytes).to_hex().to_string()
}

pub fn payload_hash_hex_from_json(payload: &Value) -> Result<String> {
    let canonical = canonical_json_bytes(payload)?;
    Ok(payload_hash_hex(&canonical))
}

pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut out = String::new();
    write_canonical_json(value, &mut out)?;
    Ok(out.into_bytes())
}

fn write_canonical_json(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(v) => {
            if *v {
                out.push_str("true");
            } else {
                out.push_str("false");
            }
        }
        Value::Number(v) => {
            let text = v.to_string();
            // Fail closed on numbers whose canonical text does not
            // round-trip: a long integer literal that overflows u64 is
            // held as f64, and its shortest text can reparse to a
            // different f64, so canonicalizing twice would change the
            // bytes (and the payload hash) silently. Found by fuzzing
            // (`fuzz/corpus/transport_envelope/crash-canonical-number-roundtrip.json`).
            // Stable numbers keep their exact previous canonical form.
            if let Some(original) = v.as_f64() {
                let reparsed = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|value| value.as_f64());
                if reparsed.map(f64::to_bits) != Some(original.to_bits()) {
                    bail!("REJECTED: number does not round-trip through canonical JSON");
                }
            }
            out.push_str(&text);
        }
        Value::String(v) => out.push_str(&serde_json::to_string(v)?),
        Value::Array(values) => {
            out.push('[');
            for (idx, item) in values.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            for (idx, (key, item)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical_json(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn validate_request_id(request_id: &str) -> Result<()> {
    if request_id.is_empty() || request_id.len() > MAX_REQUEST_ID_LEN {
        bail!("REJECTED: invalid request_id (expected UUID v4)");
    }
    let parsed = Uuid::parse_str(request_id)
        .map_err(|_| anyhow::anyhow!("REJECTED: invalid request_id (expected UUID v4)"))?;
    if parsed.get_version() != Some(Version::Random) {
        bail!("REJECTED: invalid request_id (expected UUID v4)");
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<()> {
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_LEN {
        bail!("REJECTED: invalid key_id");
    }
    if !key_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("REJECTED: invalid key_id");
    }
    Ok(())
}

fn validate_payload_hash(payload_hash: &str) -> Result<()> {
    if payload_hash.len() != PAYLOAD_HASH_HEX_LEN {
        bail!("REJECTED: invalid payload_hash");
    }
    if !payload_hash
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("REJECTED: invalid payload_hash");
    }
    Ok(())
}

fn validate_signature(signature: &str) -> Result<()> {
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_LEN {
        bail!("REJECTED: invalid signature");
    }
    if !signature.is_ascii() {
        bail!("REJECTED: invalid signature");
    }
    Ok(())
}

fn push_part(buf: &mut Vec<u8>, part: &[u8]) {
    buf.extend_from_slice(&(part.len() as u32).to_le_bytes());
    buf.extend_from_slice(part);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request_id_v4() -> &'static str {
        "564a7218-13e5-46c9-84f6-bf4c53ff533f"
    }

    #[test]
    fn canonical_json_sorts_object_keys_recursively() {
        let value = json!({
            "z": 1,
            "a": {
                "b": 2,
                "a": 1
            }
        });

        let canonical = canonical_json_bytes(&value).expect("canonical bytes");
        assert_eq!(canonical, br#"{"a":{"a":1,"b":2},"z":1}"#);
    }

    #[test]
    fn canonical_json_rejects_number_that_does_not_roundtrip() {
        // Regression (fuzz crash, minimized): this 38-digit integer
        // overflows u64, is held as f64, and its canonical text used
        // to reparse to a different f64, so canonicalizing twice
        // changed the payload hash silently.
        let unstable: Value =
            serde_json::from_str("666666666666666666616666666666666616661").expect("parses");
        assert!(canonical_json_bytes(&unstable).is_err());
        assert!(payload_hash_hex_from_json(&unstable).is_err());

        // Stable numbers keep canonicalizing, idempotently.
        for literal in [
            "150000",
            "2.5",
            "1.1",
            "-0.0",
            "1e90",
            "18446744073709551615",
            "-9223372036854775808",
        ] {
            let value: Value = serde_json::from_str(literal).expect("parses");
            let canonical = canonical_json_bytes(&value).expect("canonicalizes");
            let reparsed: Value = serde_json::from_slice(&canonical).expect("reparses");
            assert_eq!(
                canonical_json_bytes(&reparsed).expect("recanonicalizes"),
                canonical,
                "canonical form not idempotent for {literal}"
            );
        }
    }

    #[test]
    fn payload_hash_from_json_is_order_independent_for_objects() {
        let left = json!({
            "request_id": request_id_v4(),
            "amount_cents": 150000,
            "risk_bps": 1234
        });
        let right = json!({
            "risk_bps": 1234,
            "amount_cents": 150000,
            "request_id": request_id_v4()
        });

        let left_hash = payload_hash_hex_from_json(&left).expect("left hash");
        let right_hash = payload_hash_hex_from_json(&right).expect("right hash");
        assert_eq!(left_hash, right_hash);
    }

    #[test]
    fn envelope_from_json_verifies_payload_json() {
        let payload = json!({
            "request_id": request_id_v4(),
            "timestamp_utc_ms": 1_772_000_000_000u64,
            "amount_cents": 150000
        });
        let env = TransportEnvelope::from_payload_json(
            request_id_v4(),
            1_772_000_000_000,
            7,
            "active",
            "dummy-signature-v1",
            &payload,
        )
        .expect("envelope");

        assert!(env.verify_payload_json(&payload).expect("verify"));
    }

    #[test]
    fn envelope_rejects_invalid_payload_hash() {
        let err = TransportEnvelope::new(
            request_id_v4(),
            1_772_000_000_000,
            7,
            "active",
            "ABC",
            "dummy-signature-v1",
        )
        .expect_err("must fail");
        assert!(err.to_string().contains("invalid payload_hash"));
    }

    #[test]
    fn envelope_rejects_non_v4_request_id() {
        let err = TransportEnvelope::new(
            "4a6cbef7-2f34-1d7b-8cf5-b92724a63e9b",
            1_772_000_000_000,
            7,
            "active",
            "0ea6af9f5f76dbeb0f0aaf77f02102a3134628f5486103f0c73fd6e6cf03b9f1",
            "dummy-signature-v1",
        )
        .expect_err("must fail");
        assert!(err.to_string().contains("UUID v4"));
    }

    #[test]
    fn signing_message_bytes_is_deterministic() {
        let env = TransportEnvelope::new(
            request_id_v4(),
            1_772_000_000_000,
            7,
            "active",
            "0ea6af9f5f76dbeb0f0aaf77f02102a3134628f5486103f0c73fd6e6cf03b9f1",
            "dummy-signature-v1",
        )
        .expect("envelope");

        let a = env.signing_message_bytes();
        let b = env.signing_message_bytes();
        assert_eq!(a, b);
    }

    #[test]
    fn deserialize_rejects_invalid_envelope_and_roundtrips_valid() {
        // Parse is not a bypass: wrong schema, non-v4 request id and a
        // malformed payload hash are refused at deserialization, so the
        // schema inside the signing message cannot be swapped by JSON.
        let valid = TransportEnvelope::new(
            request_id_v4(),
            1_772_000_000_000,
            7,
            "active",
            "0ea6af9f5f76dbeb0f0aaf77f02102a3134628f5486103f0c73fd6e6cf03b9f1",
            "dummy-signature-v1",
        )
        .expect("valid envelope");
        let parsed: TransportEnvelope =
            serde_json::from_str(&serde_json::to_string(&valid).expect("serialize"))
                .expect("valid envelope roundtrips");
        assert_eq!(parsed, valid);
        assert_eq!(parsed.schema(), TRANSPORT_ENVELOPE_SCHEMA_V1);

        for (field, value) in [
            ("schema", serde_json::json!("nexo_transport_envelope_v2")),
            (
                "request_id",
                serde_json::json!("4a6cbef7-2f34-1d7b-8cf5-b92724a63e9b"),
            ),
            ("payload_hash", serde_json::json!("ABC")),
            ("key_id", serde_json::json!("bad key!")),
            ("signature", serde_json::json!("")),
        ] {
            let mut wire = serde_json::to_value(&valid).expect("to value");
            wire[field] = value;
            assert!(
                serde_json::from_value::<TransportEnvelope>(wire).is_err(),
                "must reject invalid {field}"
            );
        }
    }
}
