//! Property tests for the contract parsers (frente 2: fuzzing dos
//! contratos).
//!
//! Deliberately dependency-free: a fixed-seed xorshift generator keeps
//! every run byte-identical in CI and adds nothing to the supply-chain
//! surface. The trade-off is no automatic shrinking; a failure names
//! the iteration, and the same seed reproduces the exact input. The
//! coverage-guided layer lives in `fuzz/` (cargo-fuzz/libFuzzer) and
//! attacks the same parsers with malformed bytes.
//!
//! Properties: malformed input never panics and fails closed;
//! serialize -> parse round-trips preserve hashes; canonical JSON is
//! idempotent; a valid signature verifies and a tampered one does not.
//!
//! Iteration counts are sized for debug builds: parser properties run
//! thousands of cases, while the Ed25519 sign/verify properties run
//! fewer because each operation costs milliseconds unoptimized. The
//! coverage-guided fuzz layer carries the volume.

use ed25519_dalek::SigningKey;
use syntax_engine::audit::anchor::{
    sign_chain_tip, sign_chain_tip_with_rotations, sign_key_rotation, verify_chain_anchor,
    ChainAnchor,
};
use syntax_engine::audit::record::compute_record_hash;
use syntax_engine::audit_store::AuditRecord;
use syntax_engine::message::{
    event_hash, event_hash_bytes, sign_event_hash, verify_event_hash_signature, CanonicalMessage,
};
use syntax_engine::transport::envelope::{
    canonical_json_bytes, payload_hash_hex_from_json, TransportEnvelope,
};

/// xorshift64* with a fixed seed: same inputs on every machine, every run.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Mutate a real fixture: byte flips, truncation, insertion, deletion.
fn mutate(rng: &mut Rng, original: &[u8]) -> Vec<u8> {
    let mut data = original.to_vec();
    for _ in 0..=rng.below(8) {
        if data.is_empty() {
            break;
        }
        match rng.below(4) {
            0 => {
                let at = rng.below(data.len());
                data[at] = (rng.next_u64() & 0xff) as u8;
            }
            1 => data.truncate(rng.below(data.len() + 1)),
            2 => {
                let at = rng.below(data.len() + 1);
                data.insert(at, (rng.next_u64() & 0xff) as u8);
            }
            _ => {
                let at = rng.below(data.len());
                data.remove(at);
            }
        }
    }
    data
}

const CHAIN_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/fixtures/audit_chain_sample.jsonl"
));

#[test]
fn audit_record_mutations_never_panic_and_roundtrip_hash() {
    let lines: Vec<&str> = CHAIN_FIXTURE
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(lines.len(), 2);
    let mut rng = Rng::new(0x000A_0D17);
    let mut parsed_ok = 0usize;
    for iteration in 0..4_000 {
        let seed = lines[iteration % lines.len()].as_bytes();
        let data = mutate(&mut rng, seed);
        if let Ok(record) = serde_json::from_slice::<AuditRecord>(&data) {
            parsed_ok += 1;
            let hash = compute_record_hash(&record);
            let bytes = serde_json::to_vec(&record).expect("own record serializes");
            let reparsed: AuditRecord =
                serde_json::from_slice(&bytes).expect("own serialization reparses");
            assert_eq!(
                compute_record_hash(&reparsed),
                hash,
                "round-trip changed record hash at iteration {iteration}"
            );
        }
        // Raw garbage, not just mutations.
        let len = rng.below(256);
        let garbage = rng.bytes(len);
        let _ = serde_json::from_slice::<AuditRecord>(&garbage);
    }
    // The mutation rate must still reach the parser's success path,
    // otherwise this property proves nothing about round-tripping.
    assert!(
        parsed_ok > 0,
        "no mutation ever parsed; property is vacuous"
    );
}

#[test]
fn chain_anchor_signature_hex_never_panics_and_fails_closed() {
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let expected = signing.verifying_key();
    let tip = "a".repeat(64);
    // Alphabet deliberately mixes hex, ASCII junk and multi-byte UTF-8:
    // a hex decoder that slices the string by byte offsets panics on
    // inputs like a 3-byte character followed by one ASCII byte.
    let alphabet: Vec<char> = "0123456789abcdefABCDEFxyz €áé\0\n\"{}".chars().collect();
    let mut rng = Rng::new(0x00A1_1C40);
    let base = sign_chain_tip(&signing, &tip, 3, 1_700_000_000_000);
    let valid_signature = base.signature_hex.clone();
    for iteration in 0..4_000 {
        let len = rng.below(140);
        let signature_hex: String = (0..len).map(|_| *rng.pick(&alphabet)).collect();
        let mut anchor = base.clone();
        anchor.signature_hex = signature_hex;
        let result = verify_chain_anchor(&anchor, &expected, &tip, 3);
        if anchor.signature_hex != valid_signature {
            assert!(
                result.is_err(),
                "forged signature_hex accepted at iteration {iteration}"
            );
        }
        // Whole-anchor JSON mutations never panic either.
        let seed = serde_json::to_vec(&anchor).expect("anchor serializes");
        let data = mutate(&mut rng, &seed);
        if let Ok(parsed) = serde_json::from_slice::<ChainAnchor>(&data) {
            let _ = verify_chain_anchor(
                &parsed,
                &expected,
                &parsed.tip_record_hash.clone(),
                parsed.record_count,
            );
        }
    }
}

#[test]
fn chain_anchor_roundtrip_and_drift_always_rejected() {
    let signing = SigningKey::from_bytes(&[11u8; 32]);
    let expected = signing.verifying_key();
    let mut rng = Rng::new(0x000D_21F7);
    for _ in 0..150 {
        let tip_len = rng.below(80);
        let tip: String = (0..tip_len)
            .map(|_| *rng.pick(&"0123456789abcdef".chars().collect::<Vec<_>>()))
            .collect();
        let count = rng.next_u64() % 1_000_000;
        let anchored_at = rng.next_u64() % (i64::MAX as u64);
        let anchor = sign_chain_tip(&signing, &tip, count, anchored_at);
        assert!(verify_chain_anchor(&anchor, &expected, &tip, count).is_ok());
        assert!(verify_chain_anchor(&anchor, &expected, &tip, count.wrapping_add(1)).is_err());
        let other_tip = format!("{tip}x");
        assert!(verify_chain_anchor(&anchor, &expected, &other_tip, count).is_err());
        let bytes = serde_json::to_vec(&anchor).expect("anchor serializes");
        let reparsed: ChainAnchor = serde_json::from_slice(&bytes).expect("anchor reparses");
        assert_eq!(reparsed, anchor);
    }
}

#[test]
fn rotated_anchor_mutations_never_panic_and_fail_closed() {
    // Frente 3: the rotation chain is attacker-controlled JSON like
    // the rest of the anchor. Mutating any byte of a rotated anchor
    // must never panic, and a mutated anchor that still parses must
    // not verify unless the mutation left it byte-identical in every
    // field the verifier checks.
    let old = SigningKey::from_bytes(&[7u8; 32]);
    let new = SigningKey::from_bytes(&[9u8; 32]);
    let tip = "a".repeat(64);
    let rotation =
        sign_key_rotation(&old, &new.verifying_key(), 2_000, Some(9_000)).expect("rotate");
    let base =
        sign_chain_tip_with_rotations(&new, vec![rotation], &tip, 3, 4_000).expect("re-anchor");
    assert!(verify_chain_anchor(&base, &old.verifying_key(), &tip, 3).is_ok());
    let seed = serde_json::to_vec(&base).expect("anchor serializes");
    let mut rng = Rng::new(0x00F3_07A7);
    let mut parsed_ok = 0usize;
    for _ in 0..4_000 {
        let data = mutate(&mut rng, &seed);
        if let Ok(parsed) = serde_json::from_slice::<ChainAnchor>(&data) {
            parsed_ok += 1;
            let result = verify_chain_anchor(&parsed, &old.verifying_key(), &tip, 3);
            // One mutation class stays valid by design: losing the
            // `key_id` field name turns the anchor into the legacy
            // shape, which must keep verifying (compatibility rule).
            // Every other difference must fail closed.
            let mut legacy_shape = base.clone();
            legacy_shape.key_id = None;
            if parsed != base && parsed != legacy_shape {
                assert!(
                    result.is_err(),
                    "mutated rotated anchor verified: {parsed:?}"
                );
            }
        }
    }
    assert!(
        parsed_ok > 0,
        "no mutation ever parsed; property is vacuous"
    );
}

#[test]
fn transport_envelope_revalidation_never_panics() {
    let seed = br#"{"schema":"nexo_transport_envelope_v1","request_id":"564a7218-13e5-46c9-84f6-bf4c53ff533f","timestamp_utc_ms":1772000000000,"nonce":7,"key_id":"active","payload_hash":"c8b8ca5f45fce2891ad702b00a78a1ddc507c5806851bbfd582e090748b82509","signature":"contract-signature-v1"}"#;
    let mut rng = Rng::new(0x00E1_1E10);
    for _ in 0..4_000 {
        let data = mutate(&mut rng, seed);
        if let Ok(envelope) = serde_json::from_slice::<TransportEnvelope>(&data) {
            // Parse success is not validity: the producer constructor
            // is the gate, and it must answer, never panic.
            if let Ok(rebuilt) = TransportEnvelope::new(
                envelope.request_id.clone(),
                envelope.timestamp_utc_ms,
                envelope.nonce,
                envelope.key_id.clone(),
                envelope.payload_hash.clone(),
                envelope.signature.clone(),
            ) {
                assert_eq!(rebuilt.schema, "nexo_transport_envelope_v1");
                assert_eq!(
                    rebuilt.signing_message_bytes(),
                    rebuilt.signing_message_bytes()
                );
                assert!(
                    rebuilt.verify_payload_bytes(b"")
                        == (rebuilt.payload_hash
                            == syntax_engine::transport::envelope::payload_hash_hex(b""))
                );
            }
        }
    }
}

#[test]
fn canonical_json_is_idempotent_for_mutated_payloads() {
    let seed = br#"{"request_id":"564a7218-13e5-46c9-84f6-bf4c53ff533f","user_id":"contract_user","amount_cents":150000,"risk_bps":1234,"timestamp_utc_ms":1772000000000,"has_active_kyc":true,"nested":{"z":[1,2.5,"x"],"a":null}}"#;
    let mut rng = Rng::new(0x00CA_1011);
    let mut checked = 0usize;
    for _ in 0..4_000 {
        let data = mutate(&mut rng, seed);
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&data) {
            // Numbers that do not round-trip through canonical text
            // are rejected fail-closed; accepted values must be
            // idempotent under canonicalization.
            let Ok(canonical) = canonical_json_bytes(&value) else {
                continue;
            };
            let reparsed: serde_json::Value =
                serde_json::from_slice(&canonical).expect("canonical reparses");
            assert_eq!(
                canonical_json_bytes(&reparsed).expect("recanonicalizes"),
                canonical
            );
            assert_eq!(
                payload_hash_hex_from_json(&reparsed).expect("rehashes"),
                payload_hash_hex_from_json(&value).expect("hashes")
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no mutation ever parsed; property is vacuous");
}

#[test]
fn canonical_message_bounds_and_signature_roundtrip() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let keypair = signing.to_keypair_bytes();
    let pubkey = signing.verifying_key().to_bytes();
    let mut rng = Rng::new(0x03E5_5A6E);
    for iteration in 0..200 {
        let sender_len = rng.below(12);
        let sender: String = (0..sender_len)
            .map(|_| *rng.pick(&"abcXYZ019 _-á€".chars().collect::<Vec<_>>()))
            .collect();
        let content_len = rng.below(40);
        let content = rng.bytes(content_len);
        let timestamp = if iteration % 7 == 0 {
            rng.next_u64()
        } else {
            rng.next_u64() % (i64::MAX as u64)
        };
        let nonce = rng.next_u64();
        match CanonicalMessage::new_with_nonce(&sender, timestamp, nonce, &content) {
            Ok(message) => {
                assert!(!sender.trim().is_empty());
                assert!(timestamp <= i64::MAX as u64);
                assert!(!content.is_empty() && content.len() <= 32);
                assert_eq!(event_hash(&message), event_hash(&message));
                let hash = event_hash_bytes(&message);
                let signature = sign_event_hash(&hash, &keypair).expect("signs");
                assert!(verify_event_hash_signature(&hash, &pubkey, &signature));
                let mut tampered = signature;
                tampered[rng.below(64)] ^= 1;
                assert!(!verify_event_hash_signature(&hash, &pubkey, &tampered));
            }
            Err(_) => {
                assert!(
                    sender.trim().is_empty()
                        || timestamp > i64::MAX as u64
                        || content.is_empty()
                        || content.len() > 32,
                    "valid message rejected at iteration {iteration}"
                );
            }
        }
    }
}
