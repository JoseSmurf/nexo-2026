# Contract fuzzing (cargo-fuzz / libFuzzer)

Narrow targets over the parsers an attacker can reach with malformed
bytes. The contract under attack is always the same: never panic,
fail closed, and round-trips preserve hashes.

| Target | Parser | Extra property |
|---|---|---|
| `audit_record` | `AuditRecord` JSONL line (`audit_record_v2`) | serialize -> reparse keeps `compute_record_hash` |
| `chain_anchor` | `ChainAnchor` + `verify_chain_anchor` (`nexo_audit_chain_anchor_v1`) | attacker `signature_hex` reaches the hex decoder; round-trip identity |
| `transport_envelope` | `TransportEnvelope` (`nexo_transport_envelope_v1`) + canonical JSON | revalidation via producer constructor; canonical JSON idempotent |
| `canonical_message` | `CanonicalMessage` (`msg_v2`) | revalidation via producer constructor; signature check over raw bytes |

The fuzz crate is detached from the root package (`[workspace]` in
`fuzz/Cargo.toml`) and depends on the light core
(`default-features = false`), so fuzzing dependencies never enter the
production lockfile, `cargo deny`, or the supply-chain surface.

## Run

Requires nightly (libFuzzer) and cargo-fuzz:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz

# Short session per target (what the work cycle runs):
cargo +nightly fuzz run audit_record -- -max_total_time=60 -print_final_stats=1
cargo +nightly fuzz run chain_anchor -- -max_total_time=60 -print_final_stats=1
cargo +nightly fuzz run transport_envelope -- -max_total_time=60 -print_final_stats=1
cargo +nightly fuzz run canonical_message -- -max_total_time=60 -print_final_stats=1
```

Long sessions belong on a schedule, not in the edit loop: raise
`-max_total_time` (e.g. `3600`) and keep the grown corpus.

## Corpus and crashes

- `corpus/<target>/seed-*` are real inputs: fixture audit lines, an
  anchor signed over the fixture chain tip, the cross-platform
  envelope fixture values. `corpus/<target>/crash-*` are minimized
  inputs that once crashed the target; they stay as regression seeds.
- A crash writes an artifact under `artifacts/<target>/` (gitignored).
  Every crash becomes a regression test in the owning module before
  the fix is accepted, and the crashing input joins the corpus.
  First catches, both fixed with regression tests:
  `crash-signature-hex-utf8` — the anchor hex decoder sliced
  `signature_hex` at even byte offsets and panicked on multi-byte
  UTF-8 instead of failing closed. Fixed byte-wise in
  `src/audit/anchor.rs`, regression test
  `anchor_rejects_non_ascii_signature_hex_without_panicking`.
  `crash-canonical-number-roundtrip` — a 38-digit integer held as
  f64 canonicalized to text that reparsed to a different f64, so
  canonicalizing twice changed the payload hash silently. Canonical
  JSON now rejects numbers that do not round-trip, fail-closed, in
  `src/transport/envelope.rs`, regression test
  `canonical_json_rejects_number_that_does_not_roundtrip`.

The deterministic property layer over the same parsers lives in
`tests/contract_properties.rs` and runs in the normal test suite.
