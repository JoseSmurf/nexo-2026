# NEXO Reproducibility Report

## Purpose

This document shows how to reproduce the central NEXO evidence path locally.
It is intended to help a reviewer run, inspect, and independently verify the current repository center.

## Reproducible Center

signed request -> deterministic evaluate -> final_decision -> trace -> audit artifact -> offline Zig verification

For cross-language boundary rules (what may treat evidence as authority), see `docs/NEXO_CROSS_LANGUAGE_EVIDENCE_BOUNDARY.md`.

## Required Tools

- Rust/Cargo
- Zig
- Bash-compatible shell
- Julia only for observer/tests, not required for the central verification path unless running Julia tests

## What The Reproduction Should Demonstrate

A reviewer should be able to:

- run a signed decision flow
- inspect the emitted final_decision and trace
- locate the persisted audit artifact
- verify the artifact offline with Zig
- confirm the path is local and deterministic

## Primary Reproduction Path

```bash
cargo test -q evaluate_success_persists_audit_record_with_chain_fields
```

This path should generate a decision, persist a temporary audit artifact, run Zig verification, and print exact follow-up inspection commands for that artifact.

## Flagged Scenario Reproduction

```bash
cargo test -q aml_trace_contract_flagged
```

This path helps review a non-approved scenario and confirm that the same central artifact and verification flow still applies.

## Trace Tampering Proof (Audit Hash Mismatch)

```bash
(cd tools/zig && zig build test)
```

This proof shows two outcomes using the same central artifact format:

- the original audit artifact is accepted by the Zig verifier
- a tampered copy (same `audit_hash` / record fields, but an altered `trace`) is rejected as tampering

Expected verifier output includes:

- `verify: total=1 ok=1 schema_invalid=false tampering=false`
- `verify: total=1 ok=0 schema_invalid=false tampering=true`

Important limit: this proof demonstrates semantic `trace` tampering detection against `audit_hash`.
It must not be read as a claim of complete `record_hash` / `prev_record_hash` chain validation.

## Record Chain Verification Proof (`--require-chain`)

```bash
(cd tools/zig && zig build run -- verify --require-chain ../../fixtures/audit_chain_sample.jsonl)
```

This is a reproducible proof of the offline Zig verifier's optional `--require-chain` mode.
It demonstrates:

- a valid 2-record JSONL artifact with chained `record_hash` / `prev_record_hash` passes
- a broken `prev_record_hash` on the second line fails as tampering
- a non-trace field changed while keeping the old `record_hash` fails as tampering
- Zig verification runs offline with `--require-chain`

Important limit: this proof is fixture-driven.
It proves offline verifier behavior, not end-to-end Rust `AuditStore` generation.
Its intended review value is cheap-to-recompute evidence and expensive-to-hide tampering.

## Persistent Chained Fixture (`--require-chain`)

This repo also includes a persistent 2-line chained audit fixture:

```bash
cd tools/zig
zig build run -- verify --require-chain ../../fixtures/audit_chain_sample.jsonl
```

This proves the offline Zig verifier's `--require-chain` behavior against a persistent, chained JSONL artifact.
It does not claim to prove all deployment/storage/runtime conditions.

## Artifact Inspection

```bash
bash scripts/inspect_audit_artifact.sh
```

To inspect a persisted artifact, pass its explicit path to `scripts/inspect_audit_artifact.sh`, rather than assuming the default path.

## Historical Artifact Lookup

```bash
bash scripts/find_audit_artifact.sh <request_id-or-hash>
```

This searches by `request_id`, `audit_hash`, or `record_hash`.

## Offline Zig Verification

```bash
cd tools/zig
zig build run -- verify /path/to/audit_records.jsonl
```

Zig revalidates schema, trace semantics, final_decision consistency, and stored hash values.

## Expected Evidence Fields

- request_id
- final_decision
- trace
- audit_hash
- hash_algo
- prev_record_hash
- record_hash

## What Counts As Success

- proof completes without error
- audit artifact is produced
- final_decision and trace are visible
- Zig verifier accepts the artifact
- no unsupported global/AI/Bitcoin authority claim is needed

## What Counts As Failure

- proof fails before artifact creation
- artifact cannot be inspected
- Zig verifier rejects the artifact
- final_decision conflicts with trace semantics
- audit_hash or record_hash mismatch
- reviewer must trust runtime claims without artifact verification

## Non-Claims

- This does not prove global truth.
- This does not prove external real-world facts are true.
- This does not prove consensus.
- This does not prove Bitcoin mining/profitability/PoW/ASIC advantage.
- This does not make Julia, Ruby UI, Witness, mesh, or Bitcoin authoritative.

## Summary

NEXO becomes strongest when a reviewer can clone, run, inspect, and independently verify the decision evidence.
The core path is narrow enough to reproduce locally.
The artifact path is concrete enough to inspect directly.
The Zig verifier is independent enough to check the persisted result without trusting the runtime alone.
This is a reproducibility advantage, not a claim of global truth or broad platform authority.
