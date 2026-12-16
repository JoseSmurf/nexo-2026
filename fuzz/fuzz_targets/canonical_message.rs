#![no_main]
//! Canonical message parser (`msg_v2`) and its signed-envelope hash.
//!
//! Contract under attack: malformed bytes never panic; a parsed
//! message is revalidated through the producer constructor (sender,
//! persistable timestamp, 32-byte content cap) before any hash is
//! trusted; signature verification over attacker bytes returns a
//! boolean, never a panic.

use libfuzzer_sys::fuzz_target;
use syntax_engine::message::{
    event_hash, signed_envelope_hash_bytes, verify_event_hash_signature, CanonicalMessage,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = serde_json::from_slice::<CanonicalMessage>(data) {
        if let Ok(rebuilt) = CanonicalMessage::new_with_nonce(
            message.sender_id(),
            message.timestamp_utc_ms(),
            message.nonce(),
            message.content(),
        ) {
            assert_eq!(event_hash(&rebuilt), event_hash(&message));
            let origin = syntax_engine::message::event_hash_bytes(&rebuilt);
            let content_hash = syntax_engine::message::content_hash_bytes(rebuilt.content());
            let _ = signed_envelope_hash_bytes(
                rebuilt.sender_id(),
                rebuilt.timestamp_utc_ms(),
                rebuilt.nonce(),
                &content_hash,
                &origin,
                data.first().copied().unwrap_or(0),
            );
        }
    }

    // Raw path: arbitrary sender/content through the constructor.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CanonicalMessage::new_with_nonce(text, data.len() as u64, 0, data);
    }

    // Signature verification over fully attacker-controlled bytes.
    if data.len() >= 96 {
        let mut event = [0u8; 32];
        let mut pubkey = [0u8; 32];
        let mut signature = [0u8; 64];
        event.copy_from_slice(&data[0..32]);
        pubkey.copy_from_slice(&data[32..64]);
        signature.copy_from_slice(&data[32..96]);
        let _ = verify_event_hash_signature(&event, &pubkey, &signature);
    }
});
