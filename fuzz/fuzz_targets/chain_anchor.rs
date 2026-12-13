#![no_main]
//! Chain anchor parser + verifier (`nexo_audit_chain_anchor_v1`).
//!
//! Contract under attack: malformed anchor bytes never panic and
//! verification fails closed. The second and third paths exist so the
//! attacker-controlled `signature_hex` string actually reaches the hex
//! decoder: with a wrong schema/key/tip the verifier rejects before
//! decoding, which would leave that parser unfuzzed.

use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;
use syntax_engine::audit::anchor::{
    sign_chain_tip, sign_chain_tip_with_rotations, sign_key_rotation, verify_chain_anchor,
    ChainAnchor, ANCHOR_SCHEMA,
};

fn expected_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fuzz_target!(|data: &[u8]| {
    let signing = expected_key();
    let expected = signing.verifying_key();

    if let Ok(anchor) = serde_json::from_slice::<ChainAnchor>(data) {
        // As-is: any schema/key/tip/count combination, fail closed.
        let _ = verify_chain_anchor(
            &anchor,
            &expected,
            &anchor.tip_record_hash.clone(),
            anchor.record_count,
        );

        // Driven: every early check passes, so verification reaches
        // signature hex decoding with the attacker's string intact.
        let mut driven = anchor.clone();
        driven.schema = ANCHOR_SCHEMA.to_string();
        driven.public_key_hex = to_hex(expected.as_bytes());
        let _ = verify_chain_anchor(
            &driven,
            &expected,
            &driven.tip_record_hash.clone(),
            driven.record_count,
        );

        // Round-trip: own serialization reparses to the same anchor.
        let bytes = serde_json::to_vec(&anchor).expect("own anchor must serialize");
        let reparsed: ChainAnchor =
            serde_json::from_slice(&bytes).expect("own serialization must reparse");
        assert_eq!(reparsed, anchor);
    }

    // Raw path: the whole input is the signature_hex of an otherwise
    // valid anchor, so arbitrary strings hit the hex decoder directly.
    if let Ok(text) = std::str::from_utf8(data) {
        let tip = "a".repeat(64);
        let mut anchor = sign_chain_tip(&signing, &tip, 3, 1_700_000_000_000);
        anchor.signature_hex = text.to_string();
        let _ = verify_chain_anchor(&anchor, &expected, &tip, 3);

        // Rotation path: the whole input is the rotation step's
        // signature_hex of an otherwise valid rotated anchor, so
        // arbitrary strings reach the rotation verifier's hex decoder
        // and signature check.
        let new_key = SigningKey::from_bytes(&[9u8; 32]);
        if let Ok(rotation) = sign_key_rotation(&signing, &new_key.verifying_key(), 2_000, None)
        {
            if let Ok(mut anchor) =
                sign_chain_tip_with_rotations(&new_key, vec![rotation], &tip, 3, 4_000)
            {
                anchor.rotations[0].signature_hex = text.to_string();
                let _ = verify_chain_anchor(&anchor, &expected, &tip, 3);
            }
        }
    }
});
