# NEXO Threat Model

## Purpose

This document models threats against the current central path of NEXO:

signed request -> deterministic evaluate -> final_decision -> trace -> audit artifact -> offline Zig verification

It is intentionally narrow and focused on the repository center that reviewers can inspect today.

## Scope

In scope:

- signed request intake
- API auth/security checks
- deterministic Rust decision
- trace and final_decision semantics
- audit artifact persistence
- audit hash and record hash
- offline Zig verification

Out of scope:

- global truth
- consensus
- CRDT/runtime sync
- Bitcoin mining/profitability/PoW/ASIC claims
- AI judgment
- proving that external real-world facts are true

## Trust Boundaries

- client/request boundary
- API security boundary
- Rust deterministic decision boundary
- audit persistence boundary
- offline verifier boundary
- UI/observer boundary
- experimental tracks boundary

## Threats And Controls

| Threat | Risk | Existing Control | Evidence / Files | Remaining Risk |
| --- | --- | --- | --- | --- |
| unsigned or forged request | unauthorized decision request accepted | HMAC validation, key id validation, fail-closed auth path | `src/api/auth.rs`, `src/api.rs` | key compromise or bad secret handling outside the repo |
| duplicate or ambiguous auth headers | header confusion or auth bypass | duplicate auth headers rejected explicitly | `src/api/auth.rs` | proxy/header normalization mistakes outside app boundary |
| spoofed forwarded identity headers | rate-limit evasion or misleading operator attribution | proxy headers not trusted by default; optional trusted-proxy mode gated by `NEXO_TRUST_PROXY_HEADERS` | `src/api.rs`, `docs/SECURITY_OPERATIONS.md` | requires correct ingress posture (service must not be directly reachable; proxy must sanitize forwarded headers) |
| replayed request (including after restart) | repeated execution of old signed request | request id replay cache; optional distributed replay guard; persistent replay can be required via `NEXO_REQUIRE_PERSISTENT_REPLAY`; `request_id` is consumed as a one-time signed nonce before audit persistence | `src/api/auth.rs`, `src/api/replay.rs`, `src/api.rs`, `docs/SECURITY_OPERATIONS.md` | local in-memory replay does not survive restart; production posture depends on requiring a persistent backend; same `request_id` retry after append failure is intentionally rejected |
| stale timestamp | delayed request accepted as fresh | bounded timestamp window, request timeout rejection | `src/api/auth.rs`, `src/api.rs` | clock drift between clients and server |
| abusive request volume | service degradation or abuse | rate limiting, optional distributed rate limiting | `src/api/rate_limit.rs`, `src/api.rs` | edge posture and deployment tuning still matter |
| exposed or abused `/api/chat/send` ingress | operator-noise spam or avoidable request-memory pressure on non-authoritative surface | loopback-only gate, explicit 4 KiB body cap, explicit JSON content-type validation with duplicate header rejection | `src/api.rs`, `docs/SECURITY_OPERATIONS.md` | route is intentionally not signed/replay-protected like `/evaluate`; hostile deployments must keep it private/local-only |
| decision drift | same input produces different result | deterministic evaluate path, fixed rule order, tests | `src/engine/evaluate.rs`, `tests/engine_boundaries.rs` | careless future refactors can still break determinism |
| trace reordering | forensic hash mismatch or semantic drift | fixed trace order contract, hash framing tied to ordered semantics | `src/engine/evaluate.rs`, `src/audit/hash.rs`, `tools/zig/src/verify.zig` | any casual reordering is breaking and must be reviewed |
| audit hash tampering | modified trace accepted as original | independent recomputation of `audit_hash` in Zig | `src/audit/hash.rs`, `tools/zig/src/verify.zig` | only detectable if artifacts are actually re-verified |
| audit record tampering | altered persisted record appears valid | `record_hash` recomputation over persisted fields | `src/audit/record.rs`, `src/audit_store.rs` | records outside protected storage can still be edited before review |
| broken record chain | deletion or continuity break in audit log | `prev_record_hash` and `record_hash` chain, state exposure and inspection path | `src/audit_store.rs`, `docs/OPERATIONAL_FLOW.md`, `src/api/state.rs` | partial file loss or archive mishandling remains possible |
| service starts with pre-existing audit artifact incident | startup/ready signal may not reflect existing lock/temp/chain corruption | optional fail-closed startup preflight via `NEXO_REQUIRE_AUDIT_PREFLIGHT=true` validates persisted artifact integrity snapshot before serving traffic | `src/api.rs`, `src/audit_store.rs`, `docs/SECURITY_OPERATIONS.md` | opt-in control; startup snapshot does not prove never-persisted events and is not a distributed lock model |
| multi-process writes to same audit path | lost update or inconsistent continuity due to writer races | fail-closed lock-file guard (`<audit_path>.lock`) and documented single-writer contract per `NEXO_AUDIT_PATH` | `src/audit_store.rs`, `docs/SECURITY_OPERATIONS.md`, `docs/OPERATIONAL_FLOW.md` | lock file is local/process-level only; shared-filesystem/replica deployments still require external coordination |
| operator recovery mistakes during audit incidents | evidence corruption, unverifiable claims, or unsafe resume | preservation-first quarantine checklist, explicit forbidden actions, offline verification role, and persistence-outcome decision table | `docs/SECURITY_OPERATIONS.md`, `docs/OPERATIONAL_FLOW.md` | docs guide operator action but cannot enforce every manual recovery step in code |
| dependency/build-script/proc-macro/CI supply-chain compromise | build-time or CI trust boundary may introduce unreviewed execution paths into release artifacts | `cargo deny check`, lockfile source restrictions, and local regression guard (`scripts/check_supply_chain_surface.sh`) that rejects repo `build.rs` and local unsafe/FFI/process-exec patterns in sensitive paths | `deny.toml`, `.github/workflows/rust.yml`, `scripts/check_supply_chain_surface.sh` | transitive dependencies can still execute build scripts; external CI actions/tool installers remain external trust; duplicate versions are currently warn-level triage; regression checks are guardrails, not formal proof |
| runtime/process compromise after artifact creation | live process untrusted after decision emission | offline verifier checks persisted artifact independently of runtime | `tools/zig/src/verify.zig`, `docs/NEXO_ARCHITECTURE_EVIDENCE.md` | does not prove runtime was never compromised before persistence |
| UI misrepresenting authority | operators trust presentation more than core evidence | Interface V0 keeps core center explicit and labels secondary context | `nexo_ui/views/index.erb`, `docs/NEXO_REVIEWER_START_HERE.md` | UI wording can still drift if not reviewed carefully |
| Julia being treated as decision authority | observer surface mistaken for trust core | Julia documented as secondary and non-authoritative | `docs/NEXO_REVIEWER_START_HERE.md`, `docs/NEXO_ARCHITECTURE_EVIDENCE.md` | humans can still overread observer output |
| Witness being treated as global truth | local evidence mistaken for universal authority | Witness docs explicitly deny global truth semantics | `README.md`, `docs/NEXO_WITNESS_LAYER.md` | documentation drift or superficial reading |
| Bitcoin experiment being treated as product center | research track mistaken for product claim | reviewer/docs non-claims, explicit experimental framing | `docs/NEXO_REVIEWER_START_HERE.md`, `docs/NEXO_ARCHITECTURE_EVIDENCE.md` | narrative confusion if experimental docs are read in isolation |

## Fail-Closed Posture

NEXO should reject instead of guess when it encounters:

- invalid/missing auth context
- replay conflict
- expired/stale timestamp
- rate-limit breach
- unsupported verifier/hash contract
- malformed audit artifact

This posture matters because the repository center is about reproducible evidence, not permissive inference.

## What The Threat Model Proves

- NEXO reduces ambiguity in sensitive decision review.
- NEXO makes decision evidence inspectable.
- NEXO supports independent offline verification.
- NEXO helps detect tampering or contract drift.

## What The Threat Model Does Not Prove

- It does not prove external facts are true.
- It does not prove global consensus.
- It does not prove the runtime was never compromised.
- It does not prove Bitcoin profitability or mining advantage.
- It does not make UI, Julia, Witness, mesh, or Bitcoin authoritative.

## Reviewer Checklist

- inspect auth path
- inspect replay/rate-limit behavior
- inspect deterministic evaluate
- inspect trace/hash contract
- inspect audit record chain
- inspect Zig verifier
- run automated proofs and verify artifact offline

## Summary

NEXO is strongest when threats are modeled around its actual center rather than around imagined platform scope.
Its main control surface is fail-closed request validation plus deterministic decision evidence.
Its main review surface is the trace, the hash contract, and the persisted record chain.
Its strongest independent check is the offline Zig verifier.
This does not create global truth or consensus.
It creates a narrower, more inspectable decision system with better tamper visibility and lower ambiguity in review.
