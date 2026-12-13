#![no_main]
//! Audit artifact parser (`audit_record_v2` JSONL line).
//!
//! Contract under attack: malformed bytes never panic; a record that
//! parses must survive serialize -> reparse with the identical record
//! hash (round-trip), because the offline verifier and the chain
//! continuity check both trust that equivalence.

use libfuzzer_sys::fuzz_target;
use syntax_engine::audit::record::compute_record_hash;
use syntax_engine::audit_store::AuditRecord;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = serde_json::from_slice::<AuditRecord>(data) {
        let hash = compute_record_hash(&record);
        let bytes = serde_json::to_vec(&record).expect("own record must serialize");
        let reparsed: AuditRecord =
            serde_json::from_slice(&bytes).expect("own serialization must reparse");
        assert_eq!(compute_record_hash(&reparsed), hash);
    }

    // JSONL framing, the way audit_store reads the artifact: every
    // non-empty line is parsed on its own and must fail closed.
    if let Ok(text) = std::str::from_utf8(data) {
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() {
                let _ = serde_json::from_str::<AuditRecord>(line);
            }
        }
    }
});
