#[cfg(feature = "network")]
use std::sync::Arc;

#[cfg(feature = "network")]
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
#[cfg(feature = "network")]
use rusqlite::{params, Connection};
#[cfg(feature = "network")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "network")]
use serde_json::Value;
#[cfg(feature = "network")]
use syntax_engine::message::{
    event_hash_bytes_from_parts, signed_envelope_hash_bytes, validate_persistable_timestamp_ms,
    verify_event_hash_signature,
};
#[cfg(feature = "network")]
use syntax_engine::network_udp::SignedEvent;
#[cfg(feature = "network")]
use syntax_engine::relay_client::signed_event_from_json_value;
#[cfg(all(feature = "network", test))]
use syntax_engine::relay_client::signed_event_to_json_value;

/// Hard cap on items per push, mirroring the pull limit: one request
/// must not be able to stuff unbounded rows into the relay.
#[cfg(feature = "network")]
const MAX_PUSH_ITEMS: usize = 200;

#[cfg(feature = "network")]
#[derive(Clone)]
struct RelayState {
    db_path: Arc<String>,
    /// Bearer token required on /push and /pull when set. Mandatory
    /// for non-loopback binds (enforced at startup); optional on
    /// loopback so local demos keep working.
    token: Option<Arc<String>>,
}

#[cfg(feature = "network")]
impl RelayState {
    #[cfg(test)]
    fn new(db_path: String) -> Self {
        Self::with_token(db_path, None)
    }

    fn with_token(db_path: String, token: Option<String>) -> Self {
        Self {
            db_path: Arc::new(db_path),
            token: token.map(Arc::new),
        }
    }
}

/// Fail closed on exposure: a relay bound beyond loopback without a
/// token would accept and serve signed-event history to anyone.
#[cfg(feature = "network")]
fn validate_bind_auth(bind: &str, token: Option<&str>) -> Result<(), String> {
    let addr: std::net::SocketAddr = bind
        .parse()
        .map_err(|_| format!("invalid --bind socket addr: {bind}"))?;
    let has_token = token.is_some_and(|t| !t.trim().is_empty());
    if !addr.ip().is_loopback() && !has_token {
        return Err("refusing non-loopback relay bind without NEXO_RELAY_TOKEN set".to_string());
    }
    Ok(())
}

#[cfg(feature = "network")]
fn is_authorized(state: &RelayState, headers: &HeaderMap) -> bool {
    let Some(expected) = state.token.as_deref() else {
        return true;
    };
    let mut values = headers.get_all("authorization").iter();
    let (Some(raw), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(raw) = raw.to_str() else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    // Digest compare: no length/prefix leak through early exit.
    let provided_digest = blake3::hash(provided.as_bytes());
    let expected_digest = blake3::hash(expected.as_bytes());
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= provided_digest.as_bytes()[i] ^ expected_digest.as_bytes()[i];
    }
    diff == 0
}

#[cfg(feature = "network")]
#[derive(Debug, Deserialize)]
struct PushRequest {
    items: Vec<Value>,
}

#[cfg(feature = "network")]
#[derive(Debug, Serialize, Deserialize)]
struct PushResponse {
    inserted: usize,
    duplicates: usize,
}

#[cfg(feature = "network")]
#[derive(Debug, Deserialize)]
struct PullQuery {
    since_ms: Option<u64>,
    limit: Option<usize>,
}

#[cfg(feature = "network")]
#[derive(Debug, Serialize, Deserialize)]
struct PullResponse {
    items: Vec<Value>,
}

#[cfg(feature = "network")]
#[derive(Debug)]
enum RelayError {
    BadRequest(String),
    Internal(String),
}

#[cfg(feature = "network")]
impl RelayError {
    fn into_status(self) -> StatusCode {
        match self {
            RelayError::BadRequest(_) => StatusCode::BAD_REQUEST,
            RelayError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[cfg(feature = "network")]
#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let token = std::env::var("NEXO_RELAY_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if let Err(e) = validate_bind_auth(&cfg.bind, token.as_deref()) {
        eprintln!("{e}");
        std::process::exit(2);
    }

    let listener = match tokio::net::TcpListener::bind(&cfg.bind).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("bind failed: {e}");
            std::process::exit(2);
        }
    };
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| cfg.bind.clone());
    println!("nexo_relay listening on http://{local} db={}", cfg.db);

    let state = RelayState::with_token(cfg.db, token);
    if let Err(e) = axum::serve(listener, app(state)).await {
        eprintln!("server error: {e}");
        std::process::exit(2);
    }
}

#[cfg(not(feature = "network"))]
fn main() {
    eprintln!("nexo_relay requires --features network");
    std::process::exit(2);
}

#[cfg(feature = "network")]
struct RelayArgs {
    bind: String,
    db: String,
}

#[cfg(feature = "network")]
fn parse_args(args: &[String]) -> Result<RelayArgs, String> {
    let mut bind = "127.0.0.1:9100".to_string();
    let mut db = "/tmp/nexo_relay.db".to_string();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --bind".to_string());
                };
                bind = v.clone();
                i += 2;
            }
            "--db" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --db".to_string());
                };
                db = v.clone();
                i += 2;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: nexo_relay [--bind 127.0.0.1:9100] [--db /tmp/nexo_relay.db]"
                        .to_string(),
                );
            }
            other => {
                return Err(format!("invalid argument: {other}"));
            }
        }
    }
    Ok(RelayArgs { bind, db })
}

#[cfg(feature = "network")]
fn app(state: RelayState) -> Router {
    Router::new()
        .route("/push", post(push_handler))
        .route("/pull", get(pull_handler))
        .with_state(state)
}

#[cfg(feature = "network")]
async fn push_handler(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Json(req): Json<PushRequest>,
) -> Result<Json<PushResponse>, StatusCode> {
    if !is_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let db_path = state.db_path.as_ref().clone();
    let items = req.items;
    let outcome = tokio::task::spawn_blocking(move || push_items(&db_path, items))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match outcome {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            match &err {
                RelayError::BadRequest(msg) | RelayError::Internal(msg) => {
                    eprintln!("relay push rejected: {msg}");
                }
            }
            Err(err.into_status())
        }
    }
}

#[cfg(feature = "network")]
async fn pull_handler(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Query(query): Query<PullQuery>,
) -> Result<Json<PullResponse>, StatusCode> {
    if !is_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let db_path = state.db_path.as_ref().clone();
    let since_ms = query.since_ms.unwrap_or(0);
    let limit = query.limit.unwrap_or(200).clamp(1, 200);
    let outcome = tokio::task::spawn_blocking(move || pull_items(&db_path, since_ms, limit))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match outcome {
        Ok(items) => Ok(Json(PullResponse { items })),
        Err(err) => {
            match &err {
                RelayError::BadRequest(msg) | RelayError::Internal(msg) => {
                    eprintln!("relay pull rejected: {msg}");
                }
            }
            Err(err.into_status())
        }
    }
}

#[cfg(feature = "network")]
fn push_items(db_path: &str, items: Vec<Value>) -> Result<PushResponse, RelayError> {
    if items.len() > MAX_PUSH_ITEMS {
        return Err(RelayError::BadRequest(format!(
            "too many items: {} > {MAX_PUSH_ITEMS}",
            items.len()
        )));
    }
    let mut conn = Connection::open(db_path)
        .map_err(|e| RelayError::Internal(format!("db open failed: {e}")))?;
    init_relay_schema(&conn)?;
    let tx = conn
        .transaction()
        .map_err(|e| RelayError::Internal(format!("tx begin failed: {e}")))?;

    let mut inserted = 0usize;
    let mut duplicates = 0usize;

    for raw in items {
        let item = signed_event_from_json_value(raw.clone()).map_err(RelayError::BadRequest)?;
        let timestamp_ms = to_persistable_timestamp_i64(item.timestamp_utc_ms, "timestamp_utc_ms")?;
        let event_hash = validate_and_event_hash(&item)?;
        let blob_json = serde_json::to_string(&raw)
            .map_err(|e| RelayError::Internal(format!("json encode failed: {e}")))?;
        let changed = tx
            .execute(
                "INSERT OR IGNORE INTO relay_events(event_hash, timestamp_ms, blob_json)
                 VALUES (?1, ?2, ?3)",
                params![event_hash, timestamp_ms, blob_json],
            )
            .map_err(|e| RelayError::Internal(format!("insert failed: {e}")))?;
        if changed == 0 {
            duplicates += 1;
        } else {
            inserted += 1;
        }
    }

    tx.commit()
        .map_err(|e| RelayError::Internal(format!("tx commit failed: {e}")))?;
    Ok(PushResponse {
        inserted,
        duplicates,
    })
}

#[cfg(feature = "network")]
fn pull_items(db_path: &str, since_ms: u64, limit: usize) -> Result<Vec<Value>, RelayError> {
    let since_ms = to_persistable_timestamp_i64(since_ms, "since_ms")?;
    let conn = Connection::open(db_path)
        .map_err(|e| RelayError::Internal(format!("db open failed: {e}")))?;
    init_relay_schema(&conn)?;
    let mut stmt = conn
        .prepare(
            "SELECT blob_json
             FROM relay_events
             WHERE timestamp_ms >= ?1
             ORDER BY timestamp_ms ASC, rowid ASC
             LIMIT ?2",
        )
        .map_err(|e| RelayError::Internal(format!("prepare failed: {e}")))?;
    let mut rows = stmt
        .query(params![since_ms, limit as i64])
        .map_err(|e| RelayError::Internal(format!("query failed: {e}")))?;

    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| RelayError::Internal(format!("row read failed: {e}")))?
    {
        let blob: String = row
            .get(0)
            .map_err(|e| RelayError::Internal(format!("row decode failed: {e}")))?;
        let item: Value = serde_json::from_str(&blob)
            .map_err(|e| RelayError::Internal(format!("stored json invalid: {e}")))?;
        out.push(item);
    }
    Ok(out)
}

#[cfg(feature = "network")]
fn init_relay_schema(conn: &Connection) -> Result<(), RelayError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS relay_events (
            event_hash TEXT PRIMARY KEY NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            blob_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_relay_events_ts ON relay_events(timestamp_ms);
        "#,
    )
    .map_err(|e| RelayError::Internal(format!("schema init failed: {e}")))?;
    Ok(())
}

#[cfg(feature = "network")]
fn validate_and_event_hash(item: &SignedEvent) -> Result<String, RelayError> {
    if item.sender_id.trim().is_empty() {
        return Err(RelayError::BadRequest("invalid sender_id".to_string()));
    }
    validate_persistable_timestamp_ms(item.timestamp_utc_ms)
        .map_err(|_| RelayError::BadRequest("timestamp_out_of_persistable_range".to_string()))?;
    let signed_hash = signed_envelope_hash_bytes(
        &item.sender_id,
        item.timestamp_utc_ms,
        item.nonce,
        &item.content_hash,
        &item.origin_event_hash,
        item.hops_remaining,
    );
    if !verify_event_hash_signature(&signed_hash, &item.sender_pubkey, &item.signature) {
        return Err(RelayError::BadRequest("invalid_sig".to_string()));
    }
    let event_hash_bytes = event_hash_bytes_from_parts(
        &item.sender_id,
        item.timestamp_utc_ms,
        item.nonce,
        &item.content_hash,
    );
    Ok(blake3::Hash::from(event_hash_bytes).to_hex().to_string())
}

#[cfg(feature = "network")]
fn to_persistable_timestamp_i64(value: u64, field: &str) -> Result<i64, RelayError> {
    validate_persistable_timestamp_ms(value)
        .map_err(|_| RelayError::BadRequest(format!("{field}_out_of_persistable_range")))?;
    Ok(value as i64)
}

#[cfg(feature = "network")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use ed25519_dalek::SigningKey;
    use reqwest::Client;
    use serde_json::json;
    use tokio::net::TcpListener;

    use syntax_engine::message::{
        content_hash_bytes, event_hash_bytes_from_parts, sign_event_hash,
    };

    fn temp_db_path(prefix: &str) -> std::path::PathBuf {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}_{uniq}.db"))
    }

    #[tokio::test]
    async fn relay_push_pull_is_deterministic_and_dedups() {
        let db_path = temp_db_path("nexo_relay");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let app = app(RelayState::new(
            db_path.to_str().expect("db path").to_string(),
        ));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let item_a = make_signed_event("node_a", 1000, 1, b"hello", 4);
        let item_b = make_signed_event("node_b", 2000, 1, b"world", 4);
        let item_a_json = signed_event_to_json_value(&item_a);
        let item_b_json = signed_event_to_json_value(&item_b);

        let client = Client::new();
        let base = format!("http://{}", addr);

        let push_1 = client
            .post(format!("{base}/push"))
            .json(&json!({ "items": [item_a_json.clone(), item_b_json.clone()] }))
            .send()
            .await
            .expect("push");
        assert_eq!(push_1.status(), StatusCode::OK);
        let push_1_json = push_1.json::<PushResponse>().await.expect("push json");
        assert_eq!(push_1_json.inserted, 2);
        assert_eq!(push_1_json.duplicates, 0);

        let pull = client
            .get(format!("{base}/pull?since_ms=0&limit=200"))
            .send()
            .await
            .expect("pull");
        assert_eq!(pull.status(), StatusCode::OK);
        let pull_json = pull.json::<PullResponse>().await.expect("pull json");
        assert_eq!(pull_json.items.len(), 2);
        let got_0 =
            signed_event_from_json_value(pull_json.items[0].clone()).expect("item0 to signed");
        let got_1 =
            signed_event_from_json_value(pull_json.items[1].clone()).expect("item1 to signed");
        assert_eq!(got_0, item_a);
        assert_eq!(got_1, item_b);
        assert_eq!(
            validate_and_event_hash(&got_0).expect("hash 0"),
            validate_and_event_hash(&item_a).expect("orig hash 0")
        );
        assert_eq!(
            validate_and_event_hash(&got_1).expect("hash 1"),
            validate_and_event_hash(&item_b).expect("orig hash 1")
        );

        let push_2 = client
            .post(format!("{base}/push"))
            .json(&json!({ "items": [item_a_json, item_b_json] }))
            .send()
            .await
            .expect("push dup");
        assert_eq!(push_2.status(), StatusCode::OK);
        let push_2_json = push_2.json::<PushResponse>().await.expect("push dup json");
        assert_eq!(push_2_json.inserted, 0);
        assert_eq!(push_2_json.duplicates, 2);

        let pull_after_dup = client
            .get(format!("{base}/pull?since_ms=0&limit=200"))
            .send()
            .await
            .expect("pull after dup");
        assert_eq!(pull_after_dup.status(), StatusCode::OK);
        let pull_after_dup_json = pull_after_dup
            .json::<PullResponse>()
            .await
            .expect("pull after dup json");
        assert_eq!(pull_after_dup_json.items.len(), 2);
        let got_after_dup_0 = signed_event_from_json_value(pull_after_dup_json.items[0].clone())
            .expect("item0 after dup to signed");
        let got_after_dup_1 = signed_event_from_json_value(pull_after_dup_json.items[1].clone())
            .expect("item1 after dup to signed");
        assert_eq!(got_after_dup_0, item_a);
        assert_eq!(got_after_dup_1, item_b);

        server.abort();
        let _ = server.await;
        let _ = fs::remove_file(db_path);
    }

    #[test]
    fn relay_push_rejects_invalid_signature_without_storing_event() {
        let db_path = temp_db_path("nexo_relay_invalid_sig");
        let mut invalid = make_signed_event("node_bad", 3_000, 7, b"bad", 4);
        invalid.signature[0] ^= 0xFF;

        let result = push_items(
            db_path.to_str().expect("db path"),
            vec![signed_event_to_json_value(&invalid)],
        );

        match result {
            Err(RelayError::BadRequest(msg)) => assert_eq!(msg, "invalid_sig"),
            other => panic!("expected invalid_sig rejection, got {other:?}"),
        }

        let pulled = pull_items(db_path.to_str().expect("db path"), 0, 200).expect("pull");
        assert!(pulled.is_empty());
        let _ = fs::remove_file(db_path);
    }

    #[test]
    fn relay_push_accepts_i64_max_timestamp() {
        let db_path = temp_db_path("nexo_relay_ts_max_ok");
        let event = make_signed_event("node_max", i64::MAX as u64, 1, b"ok", 4);

        let result = push_items(
            db_path.to_str().expect("db path"),
            vec![signed_event_to_json_value(&event)],
        )
        .expect("push");
        assert_eq!(result.inserted, 1);
        assert_eq!(result.duplicates, 0);

        let pulled =
            pull_items(db_path.to_str().expect("db path"), i64::MAX as u64, 200).expect("pull");
        assert_eq!(pulled.len(), 1);

        let _ = fs::remove_file(db_path);
    }

    #[test]
    fn relay_push_rejects_timestamp_above_i64_max_without_storing_event() {
        let db_path = temp_db_path("nexo_relay_ts_overflow");
        let invalid = make_signed_event(
            "node_overflow",
            (i64::MAX as u64).saturating_add(1),
            1,
            b"bad-ts",
            4,
        );

        let result = push_items(
            db_path.to_str().expect("db path"),
            vec![signed_event_to_json_value(&invalid)],
        );

        match result {
            Err(RelayError::BadRequest(msg)) => {
                assert_eq!(msg, "timestamp_utc_ms_out_of_persistable_range")
            }
            other => panic!("expected timestamp rejection, got {other:?}"),
        }

        let pulled = pull_items(db_path.to_str().expect("db path"), 0, 200).expect("pull");
        assert!(pulled.is_empty());
        let _ = fs::remove_file(db_path);
    }

    #[test]
    fn relay_pull_rejects_since_above_i64_max() {
        let db_path = temp_db_path("nexo_relay_since_overflow");
        let err = pull_items(
            db_path.to_str().expect("db path"),
            (i64::MAX as u64).saturating_add(1),
            200,
        )
        .expect_err("must fail");
        match err {
            RelayError::BadRequest(msg) => {
                assert_eq!(msg, "since_ms_out_of_persistable_range");
            }
            other => panic!("expected bad request, got {other:?}"),
        }
        let _ = fs::remove_file(db_path);
    }

    #[test]
    fn relay_pull_ordering_is_operational_timestamp_then_rowid() {
        let db_path = temp_db_path("nexo_relay_ordering");
        let late = make_signed_event("node_late", 2_000, 1, b"late", 4);
        let early_b = make_signed_event("node_early_b", 1_000, 2, b"early-b", 4);
        let early_a = make_signed_event("node_early_a", 1_000, 1, b"early-a", 4);

        let pushed = push_items(
            db_path.to_str().expect("db path"),
            vec![
                signed_event_to_json_value(&late),
                signed_event_to_json_value(&early_b),
                signed_event_to_json_value(&early_a),
            ],
        )
        .expect("push");
        assert_eq!(pushed.inserted, 3);
        assert_eq!(pushed.duplicates, 0);

        let pulled = pull_items(db_path.to_str().expect("db path"), 0, 200).expect("pull");
        assert_eq!(pulled.len(), 3);
        let pulled_0 = signed_event_from_json_value(pulled[0].clone()).expect("pulled 0 to signed");
        let pulled_1 = signed_event_from_json_value(pulled[1].clone()).expect("pulled 1 to signed");
        let pulled_2 = signed_event_from_json_value(pulled[2].clone()).expect("pulled 2 to signed");

        assert_eq!(pulled_0, early_b);
        assert_eq!(pulled_1, early_a);
        assert_eq!(pulled_2, late);
        assert_eq!(
            validate_and_event_hash(&pulled_0).expect("hash 0"),
            validate_and_event_hash(&early_b).expect("orig hash 0")
        );
        assert_eq!(
            validate_and_event_hash(&pulled_1).expect("hash 1"),
            validate_and_event_hash(&early_a).expect("orig hash 1")
        );
        assert_eq!(
            validate_and_event_hash(&pulled_2).expect("hash 2"),
            validate_and_event_hash(&late).expect("orig hash 2")
        );

        let _ = fs::remove_file(db_path);
    }

    #[test]
    fn relay_refuses_non_loopback_bind_without_token() {
        assert!(validate_bind_auth("127.0.0.1:9100", None).is_ok());
        assert!(validate_bind_auth("0.0.0.0:9100", None).is_err());
        assert!(validate_bind_auth("0.0.0.0:9100", Some("  ")).is_err());
        assert!(validate_bind_auth("0.0.0.0:9100", Some("segredo")).is_ok());
        assert!(validate_bind_auth("not-an-addr", Some("segredo")).is_err());
    }

    #[test]
    fn relay_push_rejects_more_than_max_items() {
        let db_path = temp_db_path("nexo_relay_too_many");
        let items: Vec<Value> = (0..=MAX_PUSH_ITEMS).map(|_| json!({})).collect();
        match push_items(db_path.to_str().expect("db path"), items) {
            Err(RelayError::BadRequest(msg)) => assert!(msg.starts_with("too many items")),
            other => panic!("expected too-many-items rejection, got {other:?}"),
        }
        let _ = fs::remove_file(db_path);
    }

    #[tokio::test]
    async fn relay_with_token_rejects_unauthenticated_push_and_pull() {
        let db_path = temp_db_path("nexo_relay_auth");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let app = app(RelayState::with_token(
            db_path.to_str().expect("db path").to_string(),
            Some("segredo".to_string()),
        ));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let client = Client::new();
        let base = format!("http://{}", addr);

        let no_auth_pull = client
            .get(format!("{base}/pull"))
            .send()
            .await
            .expect("pull");
        assert_eq!(no_auth_pull.status(), StatusCode::UNAUTHORIZED);

        let no_auth_push = client
            .post(format!("{base}/push"))
            .json(&json!({ "items": [] }))
            .send()
            .await
            .expect("push");
        assert_eq!(no_auth_push.status(), StatusCode::UNAUTHORIZED);

        let wrong = client
            .get(format!("{base}/pull"))
            .bearer_auth("errado")
            .send()
            .await
            .expect("pull wrong token");
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let ok_pull = client
            .get(format!("{base}/pull"))
            .bearer_auth("segredo")
            .send()
            .await
            .expect("pull with token");
        assert_eq!(ok_pull.status(), StatusCode::OK);

        server.abort();
        let _ = server.await;
        let _ = fs::remove_file(db_path);
    }

    fn make_signed_event(
        sender_id: &str,
        timestamp_utc_ms: u64,
        nonce: u64,
        payload: &[u8],
        hops_remaining: u8,
    ) -> SignedEvent {
        let content_hash = content_hash_bytes(payload);
        let origin_event_hash =
            event_hash_bytes_from_parts(sender_id, timestamp_utc_ms, nonce, &content_hash);
        let signing = SigningKey::from_bytes(&[11u8; 32]);
        let sender_pubkey = signing.verifying_key().to_bytes();
        let signing_bytes = signing.to_keypair_bytes();
        let envelope_hash = signed_envelope_hash_bytes(
            sender_id,
            timestamp_utc_ms,
            nonce,
            &content_hash,
            &origin_event_hash,
            hops_remaining,
        );
        let signature = sign_event_hash(&envelope_hash, &signing_bytes).expect("sign");

        SignedEvent {
            sender_id: sender_id.to_string(),
            timestamp_utc_ms,
            nonce,
            content_hash,
            origin_event_hash,
            hops_remaining,
            payload: payload.to_vec(),
            crypto_nonce: None,
            sender_pubkey,
            signature,
            known_peers: Vec::new(),
        }
    }
}
