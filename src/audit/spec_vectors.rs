//! Shared specification vectors (`fixtures/spec_vectors_v1.json`).
//!
//! One committed file of positive/negative cases, Wycheproof-inspired
//! (named cases, expected accept/reject, no dependency), executed by
//! both the Rust verifier here and the offline Zig verifier
//! (`tools/zig/src/anchor.zig`). A case mutates a committed fixture
//! (`set` / `remove` top-level fields); root key, witness key, tip and
//! count come from outside the artifact, as a real verifier receives
//! them. If the two implementations ever disagree on a case, one of
//! them is wrong against `docs/NEXO_ARTIFACT_FORMAT_V1.md`.

#[cfg(test)]
mod tests {
    use super::super::anchor::{verify_chain_anchor, ChainAnchor};
    use super::super::witness::{verify_witness_cosignature, WitnessCosignature};
    use ed25519_dalek::VerifyingKey;
    use serde_json::Value;

    fn fixture(name: &str) -> Value {
        let text = match name {
            "anchor_direct.json" => include_str!("../../fixtures/anchor_direct.json"),
            "anchor_legacy.json" => include_str!("../../fixtures/anchor_legacy.json"),
            "anchor_rotated.json" => include_str!("../../fixtures/anchor_rotated.json"),
            "witness_genesis.json" => include_str!("../../fixtures/witness_genesis.json"),
            "witness_growth.json" => include_str!("../../fixtures/witness_growth.json"),
            other => panic!("unknown spec-vector base fixture: {other}"),
        };
        serde_json::from_str(text).expect("base fixture parses")
    }

    fn key_from_hex(hex: &str) -> VerifyingKey {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("vector key hex"))
            .collect();
        VerifyingKey::from_bytes(bytes.as_slice().try_into().expect("32-byte key"))
            .expect("vector key is a valid point")
    }

    #[test]
    fn spec_vectors_v1_agree_with_rust_verifier() {
        let doc: Value = serde_json::from_str(include_str!("../../fixtures/spec_vectors_v1.json"))
            .expect("spec vectors parse");
        assert_eq!(doc["schema"], "nexo_spec_vectors_v1");
        let root = key_from_hex(doc["root_key_hex"].as_str().expect("root key"));
        let witness = key_from_hex(doc["witness_key_hex"].as_str().expect("witness key"));
        let tip = doc["tip_record_hash"].as_str().expect("tip");
        let count = doc["record_count"].as_u64().expect("count");
        let anchor: ChainAnchor =
            serde_json::from_value(fixture(doc["anchor_fixture"].as_str().expect("anchor")))
                .expect("anchor fixture deserializes");
        let cases = doc["cases"].as_array().expect("cases array");
        assert_eq!(
            cases.len(),
            20,
            "vector count is pinned; update both runners"
        );
        for case in cases {
            let id = case["id"].as_str().expect("case id");
            let mut value = fixture(case["base"].as_str().expect("case base"));
            let object = value.as_object_mut().expect("fixture object");
            for (field, replacement) in case["set"].as_object().expect("set object") {
                object.insert(field.clone(), replacement.clone());
            }
            for field in case["remove"].as_array().expect("remove array") {
                object.remove(field.as_str().expect("remove field"));
            }
            let accepted = match case["kind"].as_str().expect("case kind") {
                "anchor" => serde_json::from_value::<ChainAnchor>(value)
                    .map_err(|e| e.to_string())
                    .and_then(|candidate| verify_chain_anchor(&candidate, &root, tip, count))
                    .is_ok(),
                "witness" => serde_json::from_value::<WitnessCosignature>(value)
                    .map_err(|e| e.to_string())
                    .and_then(|candidate| verify_witness_cosignature(&candidate, &witness, &anchor))
                    .is_ok(),
                other => panic!("unknown spec-vector kind: {other}"),
            };
            let expect_accept = match case["expect"].as_str().expect("expect") {
                "accept" => true,
                "reject" => false,
                other => panic!("unknown spec-vector expectation: {other}"),
            };
            assert_eq!(accepted, expect_accept, "spec vector {id}");
        }
    }
}
