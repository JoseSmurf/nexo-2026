# NEXO Artifact Format v1

## Status and authority

This document is the published, versioned contract for the NEXO audit
artifact and its signed chain-tip anchor. It is the source of truth for
third-party readers and verifiers: the Rust writer/verifier and the
offline Zig verifier implement this document, not each other. If code and
this document disagree, that is a defect in one of them; it must be
reported and fixed in the same change, never silently tolerated.

This document describes the format as implemented today. It does not
change runtime, storage, or verifier behavior. Sections marked
**rule** are binding on future format changes; sections marked
**today** describe current behavior, including its known gaps.

Related context:

- [Audit Contract Baseline v1](NEXO_AUDIT_CONTRACT_BASELINE_V1.md) — what
  the evidence proves and does not prove
- [Operational Flow](OPERATIONAL_FLOW.md)
- [Security Operations](SECURITY_OPERATIONS.md)
- [README](../README.md)

Non-claims: this format proves integrity and (with the anchor) authorship
of persisted records. It does not prove global truth, consensus, that
external facts are true, that no event was lost before persistence, or
full replay of the original request.

## The two files

| File | Content | Version identifier |
| --- | --- | --- |
| `<audit>.jsonl` | One audit record per line, UTF-8 JSON, lines separated by `\n` | `audit_record_v2` (record hash framing) and `trace_v4` (trace hash framing) |
| `<audit>.jsonl.anchor.json` | One JSON object: the signed chain-tip anchor sidecar | `nexo_audit_chain_anchor_v1` in its `schema` field |
| witness co-signature (sidecar, operator-chosen name) | One JSON object: an independent witness co-signing the anchor with memory of the last state it accepted | `nexo_anchor_witness_cosignature_v1` in its `schema` field |
| witness memory (witness-local file) | One JSON object: the last state the witness co-signed | `nexo_anchor_witness_memory_v1` in its `schema` field |
| witness policy (verifier-local file) | One JSON object: the verifier's own quorum/freshness/algorithm policy | `nexo_witness_policy_v1` in its `schema` field |
| equivocation evidence (portable file) | One JSON object: two incompatible co-signatures under one witness key | `nexo_witness_equivocation_v1` in its `schema` field |
| monitor state (monitor-local file) | One JSON object: the highest state a monitor accepted under one policy | `nexo_witness_monitor_state_v1` in its `schema` field |

Blank lines in the JSONL file are skipped by both verifiers. The Rust
writer terminates the file with a trailing newline.

**Today (known gap):** a record line carries no explicit `schema` field.
Its version is identified by the framing tags inside its hashes
(`audit_record_v2`, `trace_v4`) and by the `hash_algo` field. A reader
therefore identifies a v1 record by shape plus successful hash
recomputation, not by a declared version.

**Rule:** every future file or record format in this family declares its
version explicitly in the file itself, as the anchor already does with
`schema`. A reader that meets a version it does not implement must fail
closed with an explicit "unknown version" error. It must never guess,
never fall back to a similar version, and never read the data under
wrong semantics in silence.

## Audit record (`audit_record_v2`)

One JSON object per line. Field order in the line is the writer's
serialization order shown below; readers must not depend on JSON object
key order except for `trace_json` hashing (see below).

| Field | JSON type | Presence | Meaning |
| --- | --- | --- | --- |
| `request_id` | string | required | Request identifier / replay nonce |
| `calc_version` | string or null | optional | Calculation version; missing/null hashes as `""` |
| `profile_name` | string | required | Selected rule profile name |
| `profile_version` | string | required | Selected rule profile version |
| `timestamp_utc_ms` | unsigned integer | required | Auth/header timestamp, milliseconds since Unix epoch |
| `user_id` | string | required | Request user identifier |
| `amount_cents` | unsigned integer | required | Amount in cents |
| `risk_bps` | unsigned integer, fits `u16` | required | Risk score in basis points |
| `final_decision` | string | required | One of `Approved`, `Flagged`, `Blocked` |
| `trace` | array | required, non-empty | Persisted decision trace (below) |
| `audit_hash` | lowercase hex string | required | Hash of the trace under `trace_v4` framing |
| `hash_algo` | string | required in practice; Rust reader defaults a missing field to `blake3` | Algorithm of `audit_hash` (below) |
| `sha3_shadow` | string or null | optional, omitted when null | Legacy-named shadow hash; protected by `record_hash`, not recomputed by Zig today |
| `prev_record_hash` | lowercase hex string (64) or null | present on the current append path | Previous record's `record_hash`; null on the first record |
| `record_hash` | lowercase hex string (64) or null | present on the current append path | Hash of this record under `audit_record_v2` framing |

### Trace shape

`trace` is an ordered array; order is semantic and must never be
rearranged. Each item is one of:

- the string `"Approved"`, or
- a single-key object `{"FlaggedForReview": {…}}` or
  `{"Blocked": {…}}` whose payload has exactly the semantic fields
  `rule_id` (string), `reason` (string), `severity` (one of `Baixa`,
  `Alta`, `Grave`, `Critica`), `measured` (unsigned integer), and
  `threshold` (unsigned integer).

`final_decision` must agree with the trace: `Blocked` if any item is
`Blocked`, else `Flagged` if any item is `FlaggedForReview`, else
`Approved`. A verifier must reject a record where they disagree.

### Framing primitive

Both hashes use the same length-prefixed field framing, so no field
boundary is ambiguous:

```text
hash_field(tag, data) = u32_le(len(tag)) || tag || u32_le(len(data)) || data
```

`u32_le` / `u64_le` / `u16_le` are little-endian encodings. Strings are
hashed as their UTF-8 bytes.

### `audit_hash` — `trace_v4` framing

Feed into the hash named by `hash_algo`, in this exact order:

1. `hash_field("schema", "trace_v4")`
2. For each trace item, in order:
   - `Approved` → `hash_field("D:A", "")`
   - `FlaggedForReview` → `hash_field("D:F", rule_id)`,
     `hash_field("R", reason)`, severity rank as one byte
     (`Baixa=0`, `Alta=1`, `Grave=2`, `Critica=3`),
     `u64_le(measured)`, `u64_le(threshold)`
   - `Blocked` → same, with `hash_field("D:B", rule_id)`

Supported `hash_algo` values and `audit_hash` hex lengths:

| `hash_algo` | Output | Hex length | Status |
| --- | --- | --- | --- |
| `blake3` | BLAKE3, 32 bytes | 64 | Emitted by runtime |
| `shake256-256` | SHAKE256, 32 bytes | 64 | Emitted by runtime |
| `shake256-384` | SHAKE256, 48 bytes | 96 | Emitted by runtime |
| `shake256-512` | SHAKE256, 64 bytes | 128 | Emitted by runtime |
| `shake256-512+blake3-256` | SHAKE256 64 bytes ‖ BLAKE3 32 bytes, concatenated in that order | 192 | Emitted by runtime |
| `sha3-256` | SHA3-256, 32 bytes | 64 | Legacy: verifier-only, never emitted; Zig rejects it unless `NEXO_ZIG_LEGACY_SHA3_256` is set |
| `blake3-256` | BLAKE3, 32 bytes | 64 | Accepted by the Zig verifier only; never emitted by Rust |

An unknown `hash_algo`, or an `audit_hash` that is not lowercase hex of
the algorithm's length, is a schema error: fail closed.

### `record_hash` — `audit_record_v2` framing

Always BLAKE3, 32 bytes, lowercase hex (64 chars). Feed in this exact
order:

1. `hash_field("schema", "audit_record_v2")`
2. `hash_field("request_id", request_id)`
3. `hash_field("profile_name", profile_name)`
4. `hash_field("profile_version", profile_version)`
5. `hash_field("calc_version", calc_version or "")`
6. `hash_field("user_id", user_id)`
7. `hash_field("audit_hash", audit_hash)`
8. `hash_field("hash_algo", hash_algo)`
9. `hash_field("sha3_shadow", sha3_shadow or "")`
10. `hash_field("final_decision", final_decision)`
11. `hash_field("trace_json", trace_json)` where `trace_json` is the
    minified JSON serialization of the `trace` value with object keys
    in lexicographic (sorted) order, as the Rust writer emits it
12. `hash_field("prev_record_hash", prev_record_hash or "")`
13. Only when `absolute_height` is present (additive, below):
    `hash_field("absolute_height", u64_le(absolute_height))`
14. `u64_le(timestamp_utc_ms)`
15. `u64_le(amount_cents)`
16. `u16_le(risk_bps)`

`record_hash` does not cover itself. Optional string fields hash as the
empty string when missing or null; any other JSON type for them is a
schema error.

**Today (known sharp edge):** the Rust verifier re-serializes `trace`
with sorted keys, while the Zig verifier re-serializes it preserving
the key order found in the file. For artifacts written by Rust the two
agree, because the writer emits sorted keys. A third-party writer must
emit trace payload keys in sorted order (`measured`, `reason`,
`rule_id`, `severity`, `threshold`) so both verifiers recompute the
same `record_hash`.

### Chain rules

- The first record has `prev_record_hash` null.
- Every later record's `prev_record_hash` equals the previous record's
  `record_hash`.
- `absolute_height` (optional, additive) is the 1-based count of
  records ever appended, assigned by the store when known: genesis
  is 1, a tail carrying a height increments it, a legacy chain still
  holding genesis counts retained records. A legacy chain already
  trimmed has an unknown offset, so height stays absent rather than
  invented. When present it is bound into `record_hash` (step 13),
  so retention cannot renumber what remains; absent hashes
  byte-identically to legacy.
- Retention may truncate old records from the head of the file; the
  first retained record then points at a record no longer in the file.
  A truncated file still verifies record-by-record, but chain
  verification from the head proves continuity only within the retained
  window.

**Today:** Rust startup preflight enforces all chain rules including
first-record null. Zig base mode checks `record_hash` only when present
and non-null (legacy fixtures without it still verify); Zig
`--require-chain` requires `record_hash` and continuity, but is more
permissive than Rust about the first record's `prev_record_hash`
(missing/null/valid-hex all accepted). Closing that difference is an
open contract decision, recorded in the baseline document.

**Today:** Zig also accepts an optional `trace_bytes` field (base64)
that Rust never emits; when present, Zig requires its hash to equal the
semantic trace hash. It is not part of the writer contract.

## Signed anchor (`nexo_audit_chain_anchor_v1`)

The hash chain proves internal consistency, not authorship: anyone who
can rewrite the whole JSONL can recompute every hash. The anchor binds
the chain tip to an operator Ed25519 key. It lives in the sidecar file
`<audit>.jsonl.anchor.json`, one JSON object:

| Field | JSON type | Meaning |
| --- | --- | --- |
| `schema` | string | Exactly `nexo_audit_chain_anchor_v1` |
| `tip_record_hash` | lowercase hex string (64) | `record_hash` of the last record in the file |
| `record_count` | unsigned integer | Number of records currently in the file (retained window, after any truncation) |
| `absolute_height` | unsigned integer, optional | Records ever appended, independent of retention. Current writer emits it when known; absent on legacy anchors or unknown-offset chains. When present: inside the signed agile message, must be >= `record_count`, and requires `algorithm_id` |
| `algorithm_id` | string, optional | Signature algorithm seam. Absent = legacy Ed25519. Present must be exactly `ed25519` today; anything else (for example a future post-quantum id) is refused fail-closed by both verifiers until they are taught it — never reinterpreted. This is a seam, not a post-quantum claim: no ML-DSA signature is produced or accepted today, because the available Rust signers are unaudited or heavy enough to break the light core |
| `anchored_at_utc_ms` | unsigned integer | Anchor time; on the append path, the appended record's `timestamp_utc_ms` |
| `public_key_hex` | lowercase hex string (64) | Ed25519 verifying key, 32 bytes |
| `key_id` | lowercase hex string (32) | Identifier derived from `public_key_hex` (below). Optional only for compatibility: anchors written before key rotation have no `key_id`. The current writer always emits it |
| `rotations` | array of rotation objects | Signed key-rotation chain from the verifier's root key to `public_key_hex` (below). Omitted when empty, as in every pre-rotation anchor |
| `signature_hex` | lowercase hex string (128) | Ed25519 signature, 64 bytes |

`key_id` and `rotations` are an additive evolution within
`nexo_audit_chain_anchor_v1` under compatibility rule 2: no existing
field, framing, or hash changed, and the signed message below is
byte-identical to the pre-rotation format. An old reader ignores both
fields; it then accepts an anchor only under the exact key it expects,
so a rotated anchor presented to an old reader expecting the root key
fails closed, and one expecting the new key directly verifies as
before. A new reader must keep accepting anchors with neither field
(legacy shape) under the root key, and must refuse a legacy-shaped
anchor under any other key: absence of a rotation chain is never a
rotation.

### `key_id` derivation

`key_id` is derived from the public key alone, so any verifier can
recompute it and no registry can disagree with it: the first 16 bytes
(128 bits, 32 lowercase hex chars) of BLAKE3 over

```text
u32_le(len("nexo_audit_chain_anchor_v1:key_id")) || "nexo_audit_chain_anchor_v1:key_id"
|| u32_le(32) || public_key_bytes
```

When `key_id` is present it must equal this derivation from
`public_key_hex` exactly; a mismatch is a verification failure, even
though `key_id` is not itself inside the signed message, because the
derivation binds it to the key the signature is checked against.

The signed message is domain-separated and length-prefixed. Legacy
anchors (neither `algorithm_id` nor `absolute_height`) use:

```text
u32_le(len("nexo_audit_chain_anchor_v1")) || "nexo_audit_chain_anchor_v1"
|| u32_le(len(tip_record_hash)) || tip_record_hash   (hex text bytes)
|| u64_le(record_count)
|| u64_le(anchored_at_utc_ms)
```

Agile anchors (either field present) bind both fields:

```text
u32_le(len("nexo_audit_chain_anchor_v1")) || "nexo_audit_chain_anchor_v1"
|| u32_le(len(tip_record_hash)) || tip_record_hash
|| u32_le(len(algorithm_id)) || algorithm_id
|| u64_le(record_count)
|| presence byte (1 if absolute_height present, else 0)
|| u64_le(absolute_height or 0)
|| u64_le(anchored_at_utc_ms)
```

Verification is fail-closed and requires the expected public key (the
root key) from outside the file. A verifier must reject, with an
explicit error, when: the `schema` is anything else;
`tip_record_hash` or `record_count` differs from the current file;
`key_id` is present and does not match its derivation; the signature
is not 64 bytes of valid hex; or Ed25519 verification (strict:
non-canonical or small-order components are refused) fails. There is
no partial or best-effort acceptance.

The anchor's own key is accepted only if it *is* the root key or is
reached from the root key by the signed rotation chain below. A
self-consistent anchor signed by another key with no chain — an
unsigned jump — is rejected.

### Key rotation (`nexo_audit_chain_anchor_rotation_v1`)

Rotation replaces the signing key without replacing the verifier's
trust: the verifier keeps expecting the original root key out of band,
and the anchor carries the proof that each successor was named by its
predecessor. Each element of `rotations` is one step:

| Field | JSON type | Meaning |
| --- | --- | --- |
| `schema` | string | Exactly `nexo_audit_chain_anchor_rotation_v1` |
| `previous_key_id` | lowercase hex string (32) | `key_id` derivation of `previous_public_key_hex` |
| `previous_public_key_hex` | lowercase hex string (64) | The key signing this step |
| `new_key_id` | lowercase hex string (32) | `key_id` derivation of `new_public_key_hex` |
| `new_public_key_hex` | lowercase hex string (64) | The successor key being named |
| `rotated_at_utc_ms` | unsigned integer | When the rotation takes effect |
| `new_key_valid_until_utc_ms` | unsigned integer, optional | End of the new key's declared validity window; omitted means the rotation declares no expiry |
| `algorithm_id` | string, optional | Same seam as the anchor; when present it is inside the signed rotation message (after `new_key_id`) and must be `ed25519` today |
| `signature_hex` | lowercase hex string (128) | Ed25519 signature by the *previous* key |

The signed rotation message is domain-separated and length-prefixed:

```text
u32_le(len("nexo_audit_chain_anchor_rotation_v1")) || "nexo_audit_chain_anchor_rotation_v1"
|| u32_le(len(previous_public_key_hex)) || previous_public_key_hex   (hex text bytes)
|| u32_le(len(new_public_key_hex)) || new_public_key_hex             (hex text bytes)
|| u32_le(len(previous_key_id)) || previous_key_id
|| u32_le(len(new_key_id)) || new_key_id
|| u64_le(rotated_at_utc_ms)
|| presence byte (1 if new_key_valid_until_utc_ms present, else 0)
|| u64_le(new_key_valid_until_utc_ms or 0)
```

A verifier must reject the anchor, with an explicit error, when any
step: has another `schema`; does not start at the previous step's new
key (the first step must start at the root key — a dropped, swapped,
or foreign step breaks the chain); names its own previous key or
reuses any earlier key in the chain; carries a `key_id` that does not
match its derivation; is out of time order (`rotated_at_utc_ms`
decreasing along the chain); declares a validity window ending at or
before its own rotation; rotates after the previous key's declared
window ended; or has a signature that is not 64 bytes of valid hex or
fails strict Ed25519 verification under the previous key. The chain
must end exactly at the anchor's `public_key_hex`; the anchor must
not be anchored before the last rotation took effect, nor after the
last key's declared window ends.

Anchors signed by an old key before rotation keep verifying under
that key as root, with no chain: rotation does not retroactively
invalidate the past, and the past does not bless the future without
the signed steps.

**Today (writer behavior):** the production append path carries the
existing sidecar's rotation chain into every refreshed anchor, and
refuses the append — before writing the record — if the configured
signing key differs from the key that signed the existing anchor or
the existing sidecar is malformed. Swapping the configured key is
therefore never an unsigned jump; the only way across is an explicit
signed re-anchoring of the current tip under the new key
(`AuditStore::rotate_anchor`), which first requires the existing
anchor to verify against the current tip under the previous key.
There is no HTTP endpoint or new configuration for rotation: the
operator performs it with both keys in hand, then configures the new
key through the existing anchor-key configuration. Losing the old
key before rotating means the chain cannot be extended; re-bootstrapping
trust under a new root is an out-of-band operator decision, never
something the format does silently.

**Today (known gaps):** the root key is still supplied by the
operator out of band, and rotation cadence and expiry policy are
operator decisions the format records but does not impose. Both are
recorded limits, not silent behavior. The Zig verifier verifies the
anchor and its rotation chain offline (`--anchor` with
`--root-key-hex`, strict Ed25519), so authorship no longer depends on
trusting the Rust implementation. One declared divergence: the Zig
verifier requires lowercase hex everywhere, while the Rust signature
parser also accepts uppercase; Zig refusing is the fail-closed
direction.

### Anchor witness (`nexo_anchor_witness_cosignature_v1`)

The anchor binds one tip to the operator key; it does not prove the
operator never showed a different history to someone else. An
independent witness closes that gap with memory, the way
transparency-log witnesses do (C2SP/Sigsum model) at this scale: the
witness remembers the last state it co-signed and only co-signs a new
anchor when the presenter proves consistency from that remembered
state. One witness is one independent memory — not consensus, not a
quorum, not global truth. A client that wants k-of-n collects
co-signatures from n witnesses and decides its own k; the format
records each co-signature separately; quorum is verifier policy
(next section), never an operator-imposed constant in the format.

The consistency proof is the extension itself: the records after the
remembered tip, in order, ending at the anchored tip. The witness
recomputes every `record_hash` (`audit_record_v2` framing), requires
each `prev_record_hash` to link to its predecessor, and requires the
first extension record to descend from the remembered tip. On first
contact (no memory) the extension must be the whole chain from
genesis (first record with `prev_record_hash` null); a witness never
blesses a tip whose history it has not seen. Re-co-signing the exact
remembered state takes an empty extension. The witness refuses,
fail-closed and without moving its memory, when: the anchor does not
verify under the expected root key (rotation chain included); the
anchor height is below the remembered height, or equal with a
different tip (rewritten history); the height is greater but the
extension does not descend from the remembered tip or does not cover
the growth (forked history); any extension record does not recompute
or link; the chain is empty; or witness time predates the anchor or
moves backwards against memory.

A co-signature is one JSON object:

| Field | JSON type | Meaning |
| --- | --- | --- |
| `schema` | string | Exactly `nexo_anchor_witness_cosignature_v1` |
| `tip_record_hash` | lowercase hex string (64) | The co-signed anchor's tip |
| `record_count` | unsigned integer | Retained records in the co-signed anchor |
| `absolute_height` | unsigned integer, optional | Absolute height co-signed; must equal the anchor's |
| `algorithm_id` | string, optional | Same seam as the anchor; present must be `ed25519` today |
| `anchor_public_key_hex` | lowercase hex string (64) | The anchor's signing key (after any rotation) |
| `anchor_signature_hex` | lowercase hex string (128) | The anchor's signature, binding this co-signature to that exact anchor |
| `previous_record_count` | unsigned integer | Retained count consistency was proved from; 0 means genesis |
| `previous_absolute_height` | unsigned integer, optional | Absolute height consistency was proved from; 0 means genesis |
| `previous_tip_record_hash` | lowercase hex string (64), optional | Remembered tip consistency was proved from; omitted exactly when `previous_record_count` is 0 |
| `witness_public_key_hex` | lowercase hex string (64) | The witness's Ed25519 verifying key |
| `witness_key_id` | lowercase hex string (32) | Same `key_id` derivation as the anchor, applied to the witness key |
| `witnessed_at_utc_ms` | unsigned integer | When the witness co-signed |
| `signature_hex` | lowercase hex string (128) | Ed25519 signature by the witness key |

The signed message is domain-separated and length-prefixed:

```text
u32_le(len("nexo_anchor_witness_cosignature_v1")) || "nexo_anchor_witness_cosignature_v1"
|| u32_le(len(tip_record_hash)) || tip_record_hash           (hex text bytes)
|| u32_le(len(anchor_public_key_hex)) || anchor_public_key_hex
|| u32_le(len(anchor_signature_hex)) || anchor_signature_hex
|| u32_le(len(witness_public_key_hex)) || witness_public_key_hex
|| u32_le(len(witness_key_id)) || witness_key_id
|| (agile only) u32_le(len(algorithm_id)) || algorithm_id
|| u64_le(record_count)
|| u64_le(previous_record_count)
|| (agile only) presence byte + u64_le(absolute_height or 0)
|| (agile only) presence byte + u64_le(previous_absolute_height or 0)
|| presence byte (1 if previous_tip_record_hash present, else 0)
|| u32_le(len(previous_tip_record_hash or "")) || previous_tip_record_hash or ""
|| u64_le(witnessed_at_utc_ms)
```

Verification is fail-closed and requires the expected witness key
from outside the file: schema, tip, height, anchor key and anchor
signature must match the anchor presented; `previous_record_count`
must not exceed `record_count`, must carry a previous tip exactly
when it is non-zero, and at equal height that tip must be the
anchored tip; `witness_key_id` must match its derivation; strict
Ed25519 verification must pass. A co-signature cannot be transplanted
onto a different anchor.

Witness memory is one JSON object (`nexo_anchor_witness_memory_v1`):
`schema`, `anchor_root_public_key_hex` (the root key watched),
`witness_public_key_hex` (the witness's own key),
`last_record_count`, `last_absolute_height` (optional, legacy
memory has none), `last_tip_record_hash`, and
`last_witnessed_at_utc_ms`. It is written to a sibling temp file and
renamed over the target. Restoring a missing file means first
contact; a present but malformed, wrong-schema, or foreign memory
(different witness key or anchor root) fails closed — the witness
never silently forgets what it already co-signed.

**Production wiring:** the separate `nexo-witness` binary (own key,
anchor root trusted out of band) performs one co-signature run per
invocation (`nexo-witness pubkey` prints only the witness public
key hex and key_id for policy registration before the first
co-signature; it signs nothing and never prints the seed) and is
meant to run under a different operator/schedule
than the API that appends and anchors; there is deliberately no HTTP
endpoint, because a witness inside the operator's own API would be
independence in costume. Cadence rule: growth since the last
co-signature must stay within a max gap (default half the retention
window, 2,500 of 5,000 records), well before retention trims the
records proving descent; a chain already cut by retention (genesis
or the remembered tip trimmed away) is refused with a named error,
never signed. With absolute height on anchor and memory, growth is
proved across a saturated retention window where `record_count`
stops moving; without it (legacy), the old retained-count semantics
and named cut apply. A witness whose remembered tip was trimmed
away still cannot recover from the file alone.

**Today (known gaps):** the algorithm seam accepts only `ed25519`;
post-quantum signing waits for an audited, light signer, declared
here rather than faked. The Zig verifier
verifies co-signatures offline (`--witness` with
`--witness-key-hex`, strict Ed25519) against the expected witness key
from outside the file; it deliberately does not read witness memory,
because memory is local state of whoever co-signs, not proof.

### Witness verification policy, equivocation evidence, monitor

Quorum is verifier data. A policy (`nexo_witness_policy_v1`) is one
JSON object chosen by whoever verifies — the operator may propose
one, the auditor's policy decides. Fields, all required, no unknown
fields: `schema`, `anchor_root_public_key_hex` (lowercase hex 64),
`threshold` (quorum `k`), `witnesses` (1 to 64 objects with `name`
— the verifier's local label, non-empty, at most 128 bytes, no
control characters — `public_key_hex` and derived `key_id`),
`max_cosignature_age_ms` (positive), `max_future_skew_ms` (not above
the max age), `accepted_algorithm_ids` (non-empty, no repeats, each
a taught algorithm: `ed25519` today) and
`allow_legacy_cosignatures` (boolean). A policy is invalid — and
both verifiers refuse it — when the threshold is 0 or above the
witness count, a name or key repeats, a `key_id` drifts from its
derivation, or the anchor root is listed as its own witness:
independence in costume is a schema error, not a quorum of one.
The policy fingerprint is BLAKE3 over length-prefixed fields under
domain `nexo_witness_policy_v1:fingerprint`, witnesses sorted by
`key_id` and algorithms sorted, so file order is presentation, not
policy.

Quorum verification under a policy, at a verifier-supplied
`now_utc_ms`, refuses by name: anchor under a different root or with
an algorithm the policy does not accept; legacy co-signature when
the policy refuses legacy; witness key outside the policy; the same
witness presented twice (duplicates never count); co-signature
predating its anchor; stale co-signature
(`now - witnessed_at > max_cosignature_age_ms`); future-dated
co-signature beyond `max_future_skew_ms`; and fewer distinct valid
witnesses than `threshold`. Extra valid co-signatures beyond the
threshold are counted, not refused. Freshness proves the witness
saw that tip then, under its clock hypothesis; it never proves no
newer tip exists.

Equivocation evidence (`nexo_witness_equivocation_v1`) is one JSON
object: `schema`, `witness_public_key_hex`, `witness_key_id`, and
`first`/`second` co-signatures in canonical order (effective
height, tip, signature). Two co-signatures conflict when they name
different tips at the same effective height (absolute height when
present, else retained count), or when one's claimed previous tip
contradicts the tip the other co-signed at that height. Evidence
verifies under a policy when the witness is named by that policy,
both signatures verify strictly on their own, and the pair actually
conflicts; freshness is not required, because old evidence of
misbehavior stays evidence. Valid evidence proves the witness key
signed incompatible histories; it does not prove which history, if
either, is honest. Pairs that do not conflict cannot be minted as
evidence.

A monitor is stranger-operable state, not a service: it holds only
a policy and the highest state it accepted
(`nexo_witness_monitor_state_v1`: `schema`, `policy_fingerprint`,
`anchor_root_public_key_hex`, `last_tip_record_hash`,
`last_record_count`, optional `last_absolute_height`,
`last_observed_at_utc_ms`, `quorum_witness_key_ids`). Observation
verifies quorum and freshness first — an invalid proof never moves
the monitor — then refuses observation time moving backwards,
rollback below the accepted height, and a conflicting tip at the
accepted height, naming equivocation-evidence collection as the
next step. State bound to a different policy fingerprint refuses
adoption. Monitor memory is local state, not proof, and a monitor
cannot prove descent between distant tips without the records:
descent is what the witnesses' co-signatures attest. With 0
independent witnesses in production today, all of this is proved
mechanism, not social independence; that number changes only when
a named independent operator runs a witness under its own custody.

Both verifiers implement this section offline: Rust
`audit::witness_policy`, Zig `verifyWitnessPolicy`,
`verifyEquivocationEvidence` and `verifyMonitorObservation`, with
CLI forms `verify-policy`, `verify-monitor` and
`verify-equivocation` in the Zig verifier. Fixtures
`fixtures/witness_policy.json`, `fixtures/witness_equivocation.json`
and `fixtures/witness_monitor_state.json` pin the shapes with
test-only keys.

## Canonical form, grammar, and the unknown (rule)

A stranger must be able to implement a verifier from this document
alone. The rules below are binding; where today's implementations
diverge, the divergence is named in place, never silently tolerated.

### Grammar (ABNF, RFC 5234 style)

```abnf
audit-file      = *( record-line LF )
record-line     = json-object            ; audit_record_v2 shape above
anchor-file     = json-object            ; nexo_audit_chain_anchor_v1
witness-file    = json-object            ; nexo_anchor_witness_cosignature_v1
policy-file     = json-object            ; nexo_witness_policy_v1
evidence-file   = json-object            ; nexo_witness_equivocation_v1
monitor-file    = json-object            ; nexo_witness_monitor_state_v1
checkpoint-file = "nexo_checkpoint_v1" LF
                  "tip_record_hash=" hex64 LF
                  "record_count=" uint LF
                  [ "absolute_height=" uint LF ]
                  [ "algorithm_id=" algorithm-id LF ]
                  "anchored_at_utc_ms=" uint LF
                  "anchor_public_key_hex=" hex64 LF
                  "anchor_signature_hex=" hex128 LF
hex64           = 64( DIGIT / %x61-66 )  ; lowercase only
hex128          = 128( DIGIT / %x61-66 )
uint            = "0" / ( %x31-39 *DIGIT ) ; no sign, no leading zero
algorithm-id    = "ed25519"              ; only value accepted today
json-object     = <one JSON object, UTF-8, no duplicate keys>
```

### Canonicality rules

1. **Hex is lowercase-exact** in every hash, key, key_id and
   signature field. Uppercase is not an alternative spelling.
   Declared divergence: the Rust signature parser also accepts
   uppercase; the Zig verifier and the checkpoint refuse it — the
   fail-closed direction. Writers must emit lowercase.
2. **Integers** are JSON numbers with no fraction, exponent, sign or
   leading zero, inside the field's range (`u64`, `risk_bps` fits
   `u16`). A float spelling of an integer is a schema error, not a
   rounding opportunity. Declared divergence: integers above the
   signed 64-bit maximum are refused by the Zig JSON parser while
   Rust accepts the full `u64` range — again fail-closed.
3. **Duplicate JSON keys are a schema error** in anchor and witness
   sidecars (both verifiers refuse); a reader must never pick the
   first or last copy by habit.
4. **`trace_json` hashing** uses minified JSON with object keys in
   lexicographic order (see the sharp edge above). Array order is
   semantic everywhere; object key order is not, except there.
5. **Optional means absent**, never `null`, for `rotations`,
   `absolute_height`, `algorithm_id` and checkpoint optional lines.
   `null` where absence is meant is a schema error, except the
   legacy record fields documented as nullable above.
6. **Strings hash as UTF-8 bytes** under length-prefixed framing;
   no Unicode normalization is applied or permitted to change bytes.

### Signature domains (complete list)

Every signed or hashed message starts with exactly one domain tag,
length-prefixed. No tag is reused across purposes; a signature made
for one purpose can never verify for another.

| Domain tag | Purpose | Signed by |
| --- | --- | --- |
| `trace_v4` | trace hash (`audit_hash`) | — (hash) |
| `audit_record_v2` | record hash | — (hash) |
| `nexo_audit_chain_anchor_v1` | anchor message | anchor key |
| `nexo_audit_chain_anchor_v1:key_id` | key_id derivation | — (hash) |
| `nexo_audit_chain_anchor_rotation_v1` | rotation step | previous key |
| `nexo_anchor_witness_cosignature_v1` | witness co-signature | witness key |
| `nexo_witness_policy_v1:fingerprint` | policy fingerprint | — (hash) |

The checkpoint adds no domain and no signature: it is a projection
of the anchor, cross-checked field for field (below).

### The unknown: refusal table (rule)

Anything not listed as accepted is refused explicitly. There is no
best-effort mode.

| Unknown thing | Verdict |
| --- | --- |
| `schema` other than the exact identifier | reject, schema error |
| `algorithm_id` present and not `ed25519` (e.g. `ml-dsa-65`) | reject, even if the signature would verify |
| `absolute_height` without `algorithm_id` | reject (downgrade strip) |
| `hash_algo` not in the table above | reject, schema error |
| trace variant, severity or `final_decision` not listed | reject, schema error |
| duplicate JSON key in a sidecar | reject, schema error |
| `rotations: null` | reject, schema error |
| uppercase or non-hex characters in hex fields | reject (Zig/checkpoint); declared Rust divergence above |
| unknown JSON field outside the hash contract | ignore for verification; preserve exactly or refuse on rewrite |
| unknown checkpoint line, duplicate or out of order | reject, schema error |
| checkpoint field disagreeing with its anchor | reject, tampering |
| policy threshold 0 or above witness count, duplicate witness name/key, root listed as witness | reject, schema error |
| witness key outside the verifier policy, or same witness presented twice | reject, tampering |
| co-signature stale, future-dated beyond skew, or predating its anchor | reject, tampering |
| legacy co-signature under a policy that refuses legacy | reject, tampering |
| equivocation evidence whose pair does not conflict, or witness outside policy | reject, tampering |
| monitor state bound to a different policy fingerprint | reject, tampering |
| observed height below accepted height, or conflicting tip at accepted height | reject, tampering (rollback / conflict) |

### Exportable checkpoint (`nexo_checkpoint_v1`)

A canonical text projection of a signed anchor, for channels that
mangle JSON. Fixed line order per the grammar above, `key=value`,
LF endings, one trailing newline, optional lines omitted never
blank. It carries no new trust: a verifier parses it strictly
(unknown, duplicated, out-of-order or non-canonical lines refused)
and cross-checks every field against the anchor sidecar, whose
signature is verified as usual. A checkpoint alone proves nothing;
a checkpoint disagreeing with its anchor is tampering. Both
verifiers implement it (Rust `audit::checkpoint`, Zig
`verifyCheckpoint`) against the same golden text for
`fixtures/anchor_direct.json`.

### Shared specification vectors (`nexo_spec_vectors_v1`)

`fixtures/spec_vectors_v1.json` is one committed file of named
positive/negative cases — Wycheproof-inspired in shape (case id,
expected accept/reject), with no dependency on that project. Each
case mutates a committed fixture (`set`/`remove` top-level fields);
root key, witness key, tip and count come from outside the artifact.
The same 20 cases execute in the Rust verifier
(`audit::spec_vectors`) and the offline Zig verifier
(`tools/zig/src/anchor.zig`); disagreement between them is a defect
against this document. Fixture keys sign fixtures only.


## Compatibility rules

These rules bind every future change to this format family.

1. **Version in every file.** New formats declare an explicit version
   identifier in the file. Existing identifiers (`audit_record_v2`,
   `trace_v4`, `nexo_audit_chain_anchor_v1`) are immutable: their
   framing, field set, field order, types, and semantics never change.
2. **Additive evolution only, within a version.** A compatible change
   may add an optional field that old readers can ignore without
   changing the meaning of existing fields or hashes. Anything else —
   removing or renaming a field, changing a type, changing framing,
   order, hash, or semantics — is a new version with a new identifier.
3. **Unknown version fails closed.** A reader that meets a schema,
   `hash_algo`, trace variant, severity, or `final_decision` it does
   not implement rejects the artifact explicitly. It never guesses and
   never reads wrong in silence.
4. **Unknown fields.** Today both verifiers ignore unknown JSON fields
   (the Rust writer preserves existing lines verbatim on append, so
   unknown fields in old records survive; it does not invent or carry
   them into new records). **Rule:** a tool that rewrites an artifact
   must either preserve unknown fields exactly or refuse to rewrite.
   Ignoring a field for verification is allowed only when the field is
   outside the hash contract; a field inside a hash is never ignorable.
5. **Backward compatibility.** A new reader must keep verifying
   artifacts written under every version it claims to support,
   including legacy fixtures. Dropping a version is an explicit,
   documented decision, never a side effect.
6. **Forward compatibility.** A writer must not emit a version or field
   that deployed verifiers would misread. When in doubt, emit the older
   version.
7. **One change, all surfaces.** A format change updates this document,
   the Rust implementation, the Zig verifier, and the fixtures in the
   same change, with golden hashes proving the new behavior. The
   docs-consistency check fails if the schema identifiers in this
   document and in the code drift apart.

## Golden vectors

Committed fixtures pin this contract; a conforming verifier must accept
them and recompute these hashes:

- `fixtures/audit_chain_sample.jsonl` — two chained records;
  `audit_hash` `bf5cfda1e218837d2f8a597f8011b4096a38e8578db23ef6aeeede292b4649f3`
  (`blake3`), first `record_hash`
  `fa75306f29d04f6aafcec77d7dfceb7b44386284e87df8b8c51f5071d01d663f`,
  second record's `prev_record_hash` equal to it.
- `fixtures/audit_sample.jsonl`, `fixtures/audit_sample_blocked.jsonl` —
  base-mode records without chain fields.
- `fixtures/spec_vectors_v1.json` — 20 shared accept/reject cases
  executed by both verifiers (above).
- `fixtures/audit_rust_blake3.jsonl`, `fixtures/audit_rust_shake512.jsonl`,
  `fixtures/audit_rust_hybrid.jsonl` — Rust-generated records per
  algorithm family.

Verification commands:

```bash
cd tools/zig
zig build run -- verify ../../fixtures/audit_sample.jsonl
zig build run -- verify --require-chain ../../fixtures/audit_chain_sample.jsonl
```

Zig exit codes: `0` ok, `2` schema invalid, `3` tampering detected,
`4` I/O error, `5` mixed schema and tampering failures.
