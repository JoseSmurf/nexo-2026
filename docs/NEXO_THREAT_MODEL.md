# NEXO Threat Model

## First Page: The Number That Matters

**Independent witnesses in production today: 0.**

The witness mechanism exists, is tested, and co-signs with its own key
and memory. No independent organization operates a witness for a
production NEXO deployment today, with its own infrastructure, key
custody, and schedule. Until that changes, NEXO is contestation
infrastructure operated by its operator: the mechanism that would let
a stranger detect rewritten history is proved, the independence that
would make that detection socially load-bearing is not. Any sentence
that upgrades the system beyond that while this number is 0 is excess.
This number changes only when a named independent operator runs a
witness under its own custody, not when code ships.

Proof in NEXO is for contesting power, not a prerequisite for
legitimate action. A proof must be cheap to verify, expensive to
forge, and optional for whoever acts outside the system of power.
An anchor that becomes a precondition for social existence is a
prison, not a road. Capture cannot be designed away; it can only be
made visibly expensive and reversible by whoever stands outside.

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


## Named Adversaries And Capabilities

Adversaries are named so controls can be falsified against a specific
capability, not against "attackers" in general. Capabilities are
assumed, not alleged about any real party.

| Adversary | Assumed capability | What they want | Primary surface |
| --- | --- | --- | --- |
| Operator (honest-but-curious or captured) | Runs the API, holds anchor signing key, chooses what enters the log, controls publication timing | Present a history that never happened, omit an event, or soften a decision after the fact | audit store, anchor sidecar, publication path |
| Operator + witness collusion | Above, plus the witness key or its operator | Co-sign a rewritten or forked history so it verifies cleanly | witness co-signature, witness memory |
| Key thief (anchor) | Anchor private key, no witness key | Sign a competing history (equivocation) under a legitimate key | anchor, rotation chain |
| Key thief (witness) | Witness private key, no anchor key | Co-sign states the real witness never accepted | co-signature, quorum policy |
| Input manipulator | Controls or poisons data before it reaches the engine; no keys | A technically valid proof of a semantically false decision ("signed garbage") | request boundary, upstream data |
| Identity faker | Many cheap identities, no keys of others | Appear as many independent witnesses or submitters | witness set selection, admission policy |
| Downgrade attacker | Can present old artifacts, old keys, or unknown/legacy algorithm identifiers | Make a verifier silently accept a weaker or revoked scheme | `algorithm_id`, rotation windows |
| Supply-chain attacker | Compromised dependency, build script, CI action, or verifier binary | Make the verifier itself accept forged proof; the verifier is the root of trust | build, CI, Zig binary distribution |
| Narrative attacker | No technical access; a real case of a proved-but-wrong decision | Collapse "registered and unrewritten" into "proved true" in public, then refute the inflated claim | docs, README, operator statements |
| Coercive authority | Legal or physical pressure on operator or witness | Force omission, forced inclusion, or key surrender without visible trace | custody, jurisdiction, quorum diversity |
| Future cryptanalyst | Breaks Ed25519 or SHA-256-class assumptions after artifacts are published | Forge historical anchors retroactively | `algorithm_id` seam, migration bridge |

Out of model, explicitly: an adversary who breaks the hash and
signature primitives *today* without detection, and an adversary who
controls the verifier's machine and keys. No document defeats those;
pretending otherwise is narrative attack surface.

## Trust Hypotheses (What Must Still Be Trusted)

NEXO does not eliminate trust. It names the residue:

1. **Root key provenance.** The verifier's anchor root key and witness
   keys come from outside the artifact. If the channel that delivered
   them was compromised, verification proves consistency with the
   wrong root. The format cannot fix key distribution.
2. **Witness independence is organizational.** Separate keys under
   one operator, one cloud account, or one jurisdiction are one
   witness wearing two hats. Independence = separate organization,
   infrastructure, custody, and schedule. Today: 0 (see first page).
3. **Input provenance is external.** Integrity (unrewritten),
   authenticity (who signed), provenance (where input came from),
   and correctness (rules followed) admit technical mechanisms.
   Factual truth of the input does not. NEXO must never promise to
   prove what it does not observe.
4. **Clock honesty is bounded, not proved.** Timestamps order claims;
   they do not prove wall-clock truth. Rotation windows and witness
   times inherit this limit.
5. **Verifier integrity.** A compromised Zig binary or build chain
   can accept anything. Reproducible build is a later front; until
   then, building from source is the stated mitigation, not a proof.
6. **Availability is not verification.** Offline verification proves
   what a presented artifact says. It does not prove the operator
   published everything, on time, or at all. Omission is detectable
   only against a witness memory or a quorum that saw the state.

## Invariants

Each invariant is a falsifiable claim. A counterexample artifact that
verifies while breaking one is a security bug, not a doc bug.

- **I1 Append-only descent.** A co-signed state descends from the
  witness's remembered state by an ordered, hash-linked extension, or
  the witness refuses by name. No silent rebase.
- **I2 No equivocation without evidence.** Two incompatible histories
  under one anchor key, or two co-signatures over incompatible tips
  under one witness key, are themselves portable evidence of
  misbehavior when both artifacts are presented.
- **I3 Height never renumbers.** `absolute_height`, when present, is
  hash-bound per record and monotonic across retention trimming.
  Absent height on a legacy cut chain stays absent; it is never
  invented retroactively.
- **I4 Algorithm is explicit and fail-closed.** `algorithm_id`
  absent means legacy Ed25519 byte-identically; present must name a
  taught algorithm (`ed25519` today) inside the signed message.
  Unknown or downgraded identifiers refuse in Rust and Zig, even
  with an otherwise valid signature.
- **I5 Rotation is a chain, not a claim.** A signing key is trusted
  only if reached from the verifier's root by a signed rotation
  chain inside its validity windows. Absence of a chain is never a
  rotation. Rotation does not retroactively re-anchor old history.
- **I6 Witness memory is not proof.** Verifiers do not read witness
  memory. Co-signature plus chain is the proof; memory only decides
  what the witness will sign next.
- **I7 Fail closed on ambiguity.** Malformed, duplicate-key,
  unknown-schema, or out-of-window artifacts refuse with a named
  reason. The verifier never guesses, repairs, or downgrades.
- **I8 Minimal payload.** Artifacts carry commitments and decision
  evidence, not personal data by design (see LGPD below). Metadata
  (timing, volume, height) still leaks; that leak is declared, not
  denied.

## Verification Policy (Quorum Is Verifier Data)

The witness set and quorum threshold are **policy chosen by the
verifier**, never embedded as the operator's gift:

- A verification policy names: anchor root key, the witness keys it
  accepts, the quorum `k` of `n` required, maximum co-signature age
  (freshness), and which algorithm identifiers are acceptable.
- The operator may *propose* a policy; the auditor's policy decides.
  A proof that verifies only under the operator's policy has proved
  consistency, not independence.
- With 0 independent witnesses, every quorum statement today is
  vacuous in production and meaningful only as mechanism. Docs must
  say so wherever quorum is mentioned.
- Freshness: a co-signature proves the witness saw that tip at
  `witnessed_at_utc_ms` under its clock hypothesis. It does not
  prove no newer tip exists. Stale-proof presentation is a policy
  failure if the verifier sets no maximum age.
- Equivocation handling: presenting two incompatible co-signed tips
  must surface as conflict evidence, never as "pick the newer". The
  portable form is `nexo_witness_equivocation_v1`, verifiable under
  the verifier's policy in Rust and Zig; pairs that do not conflict
  cannot be minted as evidence.
- Implemented mechanism (this front): the policy itself is a
  validated artifact (`nexo_witness_policy_v1` — threshold, named
  witness keys, freshness window, future skew, accepted algorithms,
  legacy stance; root-as-own-witness and duplicate keys are schema
  errors), quorum/freshness verification refuses stale, future,
  duplicate and out-of-policy co-signatures by name in both
  verifiers, and a stranger-operable monitor
  (`nexo_witness_monitor_state_v1`, bound to the policy fingerprint)
  refuses rollback and same-height conflict. None of this changes
  the number on the first page: mechanism proved, independence not
  yet social.

## Equivocation, Downgrade, And Migration

- **Equivocation** (two signed histories) cannot be prevented by
  signatures alone; both can be cryptographically legitimate. The
  defense is detection: witness memory, quorum diversity, and
  portable conflict evidence. One witness operated by the operator
  detects nothing the operator does not want detected.
- **Downgrade**: stripping `algorithm_id` from an agile artifact,
  presenting a revoked/expired rotation step, or replaying a legacy
  anchor as current must refuse or be visibly legacy. The agile
  signed message binds the identifier so removal breaks verification
  where height is present; purely legacy artifacts remain verifiable
  as legacy and must be labeled as such by policy, not upgraded by
  silence.
- **Migration bridge**: when a post-quantum signer is taught, the
  transition event must be signed under the old scheme, name the new
  algorithm and key, be co-signed by witnesses under the verifier's
  policy, and keep historical artifacts verifiable under their
  original scheme. A migration that invalidates history retroactively,
  or that only the operator attests, is a narrative and technical
  failure. No post-quantum signature is claimed today: the seam is
  ready, available Rust signers are unaudited or heavy enough to
  break the light core, and that limit is declared in the format doc.

## LGPD And Data Minimization

Immutable history collides with erasure rights. The design answer is
minimization before anchoring, not deletion after:

- Never anchor personal data directly. Anchor commitments
  (salted hashes) and decision evidence; keep personal data in
  systems where LGPD erasure, correction, and access rights work.
- A hash is not anonymization: predictable inputs are dictionary-
  attackable. Salt/keyed commitments and payload review are operator
  duties; the format does not magically anonymize.
- Correction is a new event at a new height that supersedes, never a
  secret rewrite. The superseded record's *personal payload* lives
  outside the anchor, so erasure there does not break the chain.
- Metadata remains: height, timing, and volume are visible to anyone
  holding artifacts. Deployments where that itself is sensitive must
  treat artifact distribution as disclosure.
- This section is engineering posture, not legal advice. A pilot
  handling personal data needs its own LGPD review; NEXO does not
  certify compliance by existing.

## Security Manifesto

### Guaranteed (mechanism, tested today)

- Deterministic decision reproduction from signed input under the
  declared rules, with trace/hash contract checked in Rust and Zig.
- Tamper evidence: altered record, trace, anchor, rotation, or
  co-signature refuses offline verification against keys supplied
  from outside the artifact.
- Witness refusal, by name, of rewritten, forked, retention-cut, or
  out-of-cadence histories presented for co-signature.
- Unknown algorithm identifiers refuse fail-closed in both verifiers.
- Verifier-policy quorum and freshness refuse duplicate, stale,
  future-dated and out-of-policy co-signatures by name in both
  verifiers; equivocation evidence and monitor rollback/conflict
  refusal are likewise implemented and tested offline.
- Absolute height, when present, survives retention trimming and is
  co-signed across a saturated window.

### Conditional (true only under named hypotheses)

- "History was not rewritten" — conditional on witness independence
  (today 0 in production), witness memory integrity, and the
  verifier actually holding the co-signed artifacts.
- "This key was authorized then" — conditional on root-key
  provenance and clock hypotheses for rotation windows.
- "No newer state exists" — conditional on freshness policy and
  witness availability; never guaranteed by a single artifact.
- "Input was genuine" — conditional on upstream provenance controls
  outside this repository.

### Explicitly not guaranteed

- Factual truth of inputs or justice of decisions. Registered and
  unrewritten is not right.
- Independent witnessing in production today (0).
- Post-quantum security today. Seam only; Ed25519 is the only taught
  signature algorithm.
- Availability, timely publication, or completeness of what the
  operator chose to log.
- Anonymity. Metadata leaks; hashes of predictable data leak more.
- LGPD compliance of any deployment, global truth, consensus, or
  AI judgment.

## Falsification Criteria

This model is wrong, and must be revised in public, if any of these
is demonstrated against the current format and verifiers:

1. An artifact set that verifies offline in Zig while breaking
   I1–I7, with keys supplied from outside the artifacts.
2. A witness co-signature obtained for a history that does not
   descend from its remembered state, without key compromise.
3. An unknown or stripped `algorithm_id` accepted as current by
   either verifier.
4. A rotation accepted without a signed chain from the verifier's
   root, or outside its validity window.
5. Two incompatible co-signed tips that a verifier following the
   stated policy accepts silently instead of surfacing conflict.
6. Personal data recoverable from anchored artifacts alone in a
   deployment that followed the minimization section.

Each criterion names the evidence that would change our mind. A
threat model without falsification criteria is marketing with tables.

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
