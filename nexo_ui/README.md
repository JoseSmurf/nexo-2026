# NEXO UI v1 (Ruby + Sinatra)

Operator cover over the real Rust core. The cover reads the core's
`/api/state`, declares the age and origin of every datum it shows, and
degrades honestly when the core dies. Simulated state is never dressed as
real: it exists only behind the explicit demo endpoint, labelled simulated.

## Run locally

```bash
# 1. Rust core (from repo root; needs its HMAC secret configured)
NEXO_HTTP_BIND=127.0.0.1:3000 cargo run --bin syntax-engine

# 2. Ruby cover
cd nexo_ui
ruby app.rb   # http://127.0.0.1:4567
```

Or both together: `scripts/run_interface_v0_online.sh` from the repo root.

## Configuration (env)

| Variable | Default | Meaning |
|---|---|---|
| `NEXO_CORE_STATE_URL` | `http://127.0.0.1:3000/api/state` | Rust core state endpoint |
| `NEXO_CORE_CHAT_SEND_URL` | derived from state URL | Rust chat-send endpoint |
| `NEXO_CORE_TIMEOUT_MS` | `1000` (50-10000) | Open/read timeout per core call; invalid value is a declared config error, never a silent default |
| `NEXO_CORE_STALE_MAX_SECONDS` | `300` | How long the last good core state may be served after the core dies |
| `NEXO_CORE_CIRCUIT_FAILURES` | `3` | Consecutive core failures that open the circuit breaker |
| `NEXO_CORE_CIRCUIT_COOLDOWN_SECONDS` | `5` | Breaker cooldown; during it the cover does not wait on a dead core |
| `NEXO_UI_BIND` / `NEXO_UI_PORT` | `0.0.0.0` / `4567` | Cover bind |
| `NEXO_UI_STATE_PATH` | `./state.json` | Declared offline local state (JSON) |
| `NEXO_UI_SQLITE_PATH` | `./state.db` | Declared offline local state (SQLite `nexo_state`) |

## Degradation ladder

Every `/api/status` and `/api/health` response carries
`degradation_level`, `origin`, `fetched_at`, `age_seconds`, `checked_at`,
`core_error`, and a `provenance` map giving origin + age for each state
field (Julia observation fields carry their own file origin).

1. **live** (`data_source: real`, `source_type: core`) — fresh `/api/state`
   from the Rust core. Core fields are verbatim, including audit-chain
   status and state schema; missing fields stay missing, never invented.
2. **stale_last_good** (`real_stale` / `core_stale`) — core unreachable, but
   a previous live snapshot exists within `NEXO_CORE_STALE_MAX_SECONDS`.
   Served with its real age declared; chat/write claim is forced read-only.
3. **degraded_offline** (`degraded_offline` / `file`|`sqlite`) — no usable
   core snapshot; declared offline local state, aged by file mtime,
   read-only.
4. **unavailable** (`unavailable` / `unavailable`, HTTP 503 on
   `/api/status` and `/api/health`) — nothing honest to show. The body
   still carries the ladder payload with a clear `error`; state fields are
   `unknown`/empty, never simulated.

Timeout + circuit breaker keep a hung or dead core from stalling the cover:
after `NEXO_CORE_CIRCUIT_FAILURES` failures the breaker opens for the
cooldown and `core_error` reports `core_circuit_open` with retry-after.

## Demo mode (simulated, labelled)

`POST /api/simulate` is the only simulated path. It returns
`data_source: fallback_simulated`, `source_type: demo`,
`degradation_level: simulated`, `origin: ui_simulator`, and provenance
saying so per field. Chat send in live mode with a dead core is a clear
503, never a simulated success; simulated chat exists only inside demo
mode. `chat_message` action text is limited to <= 32 bytes.

## Tests

```bash
for t in nexo_ui/test/*_test.rb; do ruby -Inexo_ui "$t"; done
```

`degradation_ladder_test.rb` proves the ladder against a real HTTP server:
live core, dead core serving last-good with declared age, stale expiry to
clear unavailable, declared offline file with mtime age, circuit breaker,
timeout bound, invalid-config declaration, garbage-200 rejection.
