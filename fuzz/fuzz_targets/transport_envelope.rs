#![no_main]
//! Transport envelope parser (`nexo_transport_envelope_v1`) plus the
//! canonical-JSON payload hashing it signs over.
//!
//! Contract under attack: malformed bytes never panic; an envelope
//! that parses is revalidated through the same constructor the
//! producer uses; canonical JSON is idempotent (canonicalizing the
//! canonical form changes nothing), because cross-platform payload
//! hashes depend on it.

use libfuzzer_sys::fuzz_target;
use syntax_engine::transport::envelope::{
    canonical_json_bytes, payload_hash_hex_from_json, TransportEnvelope,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = serde_json::from_slice::<TransportEnvelope>(data) {
        // Revalidation through the producer constructor: parse success
        // alone must never imply a valid envelope.
        if let Ok(rebuilt) = TransportEnvelope::new(
            envelope.request_id.clone(),
            envelope.timestamp_utc_ms,
            envelope.nonce,
            envelope.key_id.clone(),
            envelope.payload_hash.clone(),
            envelope.signature.clone(),
        ) {
            assert_eq!(rebuilt.signing_message_bytes(), {
                let again = TransportEnvelope::new(
                    envelope.request_id.clone(),
                    envelope.timestamp_utc_ms,
                    envelope.nonce,
                    envelope.key_id.clone(),
                    envelope.payload_hash.clone(),
                    envelope.signature.clone(),
                )
                .expect("same inputs must rebuild");
                again.signing_message_bytes()
            });
            let _ = rebuilt.verify_payload_bytes(data);
        }
        let _ = envelope.signing_message_bytes();
        let _ = envelope.verify_payload_bytes(data);
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Ok(canonical) = canonical_json_bytes(&value) {
            let reparsed: serde_json::Value =
                serde_json::from_slice(&canonical).expect("canonical JSON must reparse");
            let recanonical =
                canonical_json_bytes(&reparsed).expect("canonical JSON must recanonicalize");
            assert_eq!(recanonical, canonical);
            let hash = payload_hash_hex_from_json(&value).expect("hash of parsed value");
            let rehash = payload_hash_hex_from_json(&reparsed).expect("hash of reparsed value");
            assert_eq!(rehash, hash);
        }
    }
});
