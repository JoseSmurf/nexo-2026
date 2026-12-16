use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::BufRead;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::ai::maybe_generate_ai_insight_for_global;
use crate::analyzer::analyze_bytes;
use crate::discovery::start_discovery;
use crate::message::{
    content_hash_bytes, event_hash, event_hash_bytes_from_parts, sign_event_hash,
    signed_envelope_hash_bytes, verify_event_hash_signature, CanonicalMessage,
};
use crate::network_udp::{SignedEvent, UdpFrame, UdpNode};
use crate::offline_store::{OfflineStore, StoreInsertStatus};
#[cfg(feature = "crypto")]
use crate::p2p_crypto::{
    decrypt_content, encrypt_content, parse_shared_key_hex, random_aead_nonce,
};
use crate::relay_client::{pull_items as relay_pull_items, push_items as relay_push_items};
use crate::relay_registry::{fetch_relays, merge_relays, normalize_relays};

#[derive(Debug)]
pub struct ListenArgs {
    pub bind: String,
    pub db: String,
    pub seen_ttl_ms: u64,
    pub crypto: bool,
    pub shared_key_hex: Option<String>,
}

#[derive(Debug)]
pub struct SendArgs {
    pub bind: String,
    pub peer: SocketAddr,
    pub sender: String,
    pub msg: String,
    pub retries: u8,
    pub ack_timeout_ms: u64,
    pub db: String,
    pub seen_ttl_ms: u64,
    pub crypto: bool,
    pub shared_key_hex: Option<String>,
}

#[derive(Debug)]
pub struct ChatArgs {
    pub bind: String,
    pub peer: Option<SocketAddr>,
    pub daemon: bool,
    pub discover: bool,
    pub discover_broadcast: SocketAddr,
    pub discover_timeout_ms: u64,
    pub sync_on_start: bool,
    pub since_ms: Option<u64>,
    pub sender: String,
    pub db: String,
    pub retries: u8,
    pub ack_timeout_ms: u64,
    pub seen_ttl_ms: u64,
    pub relay_url: Option<String>,
    pub relay_registry_url: Option<String>,
    pub relay_registry_interval_ms: u64,
    pub relay_push_interval_ms: u64,
    pub relay_pull_interval_ms: u64,
    pub crypto: bool,
    pub shared_key_hex: Option<String>,
}

#[derive(Debug)]
pub struct DiscoverArgs {
    pub bind: String,
    pub broadcast: SocketAddr,
    pub timeout_ms: u64,
}

#[derive(Debug)]
pub struct SyncArgs {
    pub bind: String,
    pub peer: SocketAddr,
    pub db: String,
    pub since_ms: u64,
    pub timeout_ms: u64,
    pub crypto: bool,
    pub shared_key_hex: Option<String>,
}

pub fn usage() -> &'static str {
    "nexo_p2p (network feature)\n\
     usage:\n\
      nexo_p2p listen --bind 127.0.0.1:9001 --db /tmp/nexo_a.db [--seen-ttl-ms 120000] [--crypto --shared-key-hex <64hex>]\n\
      nexo_p2p send --bind 127.0.0.1:9002 --peer 127.0.0.1:9001 --sender node_b --msg \"hello\" --db /tmp/nexo_b.db [--retries 3] [--ack-timeout-ms 200] [--seen-ttl-ms 120000] [--crypto --shared-key-hex <64hex>]\n\
      nexo_p2p chat --bind 127.0.0.1:9001 --peer 127.0.0.1:9002 --sender node_a --db /tmp/nexo_a.db [--daemon] [--relay http://127.0.0.1:9100] [--relay-registry http://127.0.0.1:9200 --relay-registry-interval-ms 5000] [--relay-push-interval-ms 2000 --relay-pull-interval-ms 2000] [--retries 3] [--ack-timeout-ms 200] [--seen-ttl-ms 120000] [--crypto --shared-key-hex <64hex>]\n\
      nexo_p2p chat --bind 0.0.0.0:9001 --discover --broadcast 255.255.255.255:9001 --discover-timeout-ms 800 --sender node_a --db /tmp/nexo_a.db [--sync-on-start --since-ms 0] [--crypto --shared-key-hex <64hex>]\n\
      nexo_p2p ai --db /tmp/nexo_ai.db --sender node_a\n\
      nexo_p2p sync --bind 127.0.0.1:9010 --peer 127.0.0.1:9001 --db /tmp/nexo_b.db --since-ms 0 [--timeout-ms 800] [--crypto --shared-key-hex <64hex>]\n\
      nexo_p2p discover --bind 0.0.0.0:9001 --broadcast 255.255.255.255:9001 [--timeout-ms 800]"
}

fn chat_help() -> &'static str {
    "chat commands: /help /id /last N /ai last N /quit"
}

pub fn parse_listen(args: &[String]) -> Result<ListenArgs, String> {
    let flags = parse_flags(args)?;
    let bind = required(&flags, "bind")?;
    let db = required(&flags, "db")?;
    let seen_ttl_ms = parse_u64(flags.get("seen-ttl-ms"), 120_000, "seen-ttl-ms")?;
    let crypto = parse_bool(flags.get("crypto"), false, "crypto")?;
    let shared_key_hex = flags.get("shared-key-hex").cloned();
    let _ = resolve_shared_key(crypto, shared_key_hex.as_deref())?;
    Ok(ListenArgs {
        bind,
        db,
        seen_ttl_ms,
        crypto,
        shared_key_hex,
    })
}

pub fn parse_send(args: &[String]) -> Result<SendArgs, String> {
    let flags = parse_flags(args)?;
    let bind = required(&flags, "bind")?;
    let peer = required(&flags, "peer")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid --peer socket addr".to_string())?;
    let sender = required(&flags, "sender")?;
    let msg = required(&flags, "msg")?;
    let db = required(&flags, "db")?;
    let retries = parse_u8(flags.get("retries"), 3, "retries")?;
    let ack_timeout_ms = parse_u64(flags.get("ack-timeout-ms"), 200, "ack-timeout-ms")?;
    let seen_ttl_ms = parse_u64(flags.get("seen-ttl-ms"), 120_000, "seen-ttl-ms")?;
    let crypto = parse_bool(flags.get("crypto"), false, "crypto")?;
    let shared_key_hex = flags.get("shared-key-hex").cloned();
    let _ = resolve_shared_key(crypto, shared_key_hex.as_deref())?;
    Ok(SendArgs {
        bind,
        peer,
        sender,
        msg,
        retries,
        ack_timeout_ms,
        db,
        seen_ttl_ms,
        crypto,
        shared_key_hex,
    })
}

pub fn parse_chat(args: &[String]) -> Result<ChatArgs, String> {
    let flags = parse_flags(args)?;
    let bind = required(&flags, "bind")?;
    let daemon = parse_bool(flags.get("daemon"), false, "daemon")?;
    let peer = flags
        .get("peer")
        .map(|v| {
            v.parse::<SocketAddr>()
                .map_err(|_| "invalid --peer socket addr".to_string())
        })
        .transpose()?;
    let discover = parse_bool(flags.get("discover"), false, "discover")?;
    let discover_broadcast = flags
        .get("broadcast")
        .map(|v| {
            v.parse::<SocketAddr>()
                .map_err(|_| "invalid --broadcast socket addr".to_string())
        })
        .transpose()?
        .unwrap_or_else(|| {
            "255.255.255.255:9001"
                .parse()
                .expect("valid default broadcast")
        });
    let discover_timeout_ms =
        parse_u64(flags.get("discover-timeout-ms"), 800, "discover-timeout-ms")?;
    let sync_on_start = parse_bool(flags.get("sync-on-start"), false, "sync-on-start")?;
    let relay_url = flags.get("relay").cloned();
    let relay_registry_url = flags.get("relay-registry").cloned();
    let relay_registry_interval_ms = parse_u64(
        flags.get("relay-registry-interval-ms"),
        5_000,
        "relay-registry-interval-ms",
    )?;
    let relay_push_interval_ms = parse_u64(
        flags.get("relay-push-interval-ms"),
        2_000,
        "relay-push-interval-ms",
    )?;
    let relay_pull_interval_ms = parse_u64(
        flags.get("relay-pull-interval-ms"),
        2_000,
        "relay-pull-interval-ms",
    )?;
    if relay_push_interval_ms == 0 {
        return Err("invalid --relay-push-interval-ms value".to_string());
    }
    if relay_pull_interval_ms == 0 {
        return Err("invalid --relay-pull-interval-ms value".to_string());
    }
    if relay_registry_interval_ms == 0 {
        return Err("invalid --relay-registry-interval-ms value".to_string());
    }
    let since_ms = flags
        .get("since-ms")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "invalid --since-ms value".to_string())
        })
        .transpose()?;
    if peer.is_none() && !discover && relay_url.is_none() && relay_registry_url.is_none() {
        return Err("missing --peer (or set --discover or --relay/--relay-registry)".to_string());
    }
    let sender = required(&flags, "sender")?;
    let db = required(&flags, "db")?;
    let retries = parse_u8(flags.get("retries"), 3, "retries")?;
    let ack_timeout_ms = parse_u64(flags.get("ack-timeout-ms"), 200, "ack-timeout-ms")?;
    let seen_ttl_ms = parse_u64(flags.get("seen-ttl-ms"), 120_000, "seen-ttl-ms")?;
    let crypto = parse_bool(flags.get("crypto"), false, "crypto")?;
    let shared_key_hex = flags.get("shared-key-hex").cloned();
    let _ = resolve_shared_key(crypto, shared_key_hex.as_deref())?;
    Ok(ChatArgs {
        bind,
        peer,
        daemon,
        discover,
        discover_broadcast,
        discover_timeout_ms,
        sync_on_start,
        since_ms,
        sender,
        db,
        retries,
        ack_timeout_ms,
        seen_ttl_ms,
        relay_url,
        relay_registry_url,
        relay_registry_interval_ms,
        relay_push_interval_ms,
        relay_pull_interval_ms,
        crypto,
        shared_key_hex,
    })
}

pub fn parse_discover(args: &[String]) -> Result<DiscoverArgs, String> {
    let flags = parse_flags(args)?;
    let bind = required(&flags, "bind")?;
    let broadcast = required(&flags, "broadcast")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid --broadcast socket addr".to_string())?;
    let timeout_ms = parse_u64(flags.get("timeout-ms"), 800, "timeout-ms")?;
    Ok(DiscoverArgs {
        bind,
        broadcast,
        timeout_ms,
    })
}

pub fn parse_sync(args: &[String]) -> Result<SyncArgs, String> {
    let flags = parse_flags(args)?;
    let bind = required(&flags, "bind")?;
    let peer = required(&flags, "peer")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid --peer socket addr".to_string())?;
    let db = required(&flags, "db")?;
    let since_ms = parse_u64(flags.get("since-ms"), 0, "since-ms")?;
    let timeout_ms = parse_u64(flags.get("timeout-ms"), 800, "timeout-ms")?;
    let crypto = parse_bool(flags.get("crypto"), false, "crypto")?;
    let shared_key_hex = flags.get("shared-key-hex").cloned();
    let _ = resolve_shared_key(crypto, shared_key_hex.as_deref())?;
    Ok(SyncArgs {
        bind,
        peer,
        db,
        since_ms,
        timeout_ms,
        crypto,
        shared_key_hex,
    })
}

pub async fn run_listen(args: ListenArgs) -> Result<(), String> {
    let node = UdpNode::bind(&args.bind)
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let store = OfflineStore::open(&args.db).map_err(|e| format!("db open failed: {e}"))?;
    let shared_key = resolve_shared_key(args.crypto, args.shared_key_hex.as_deref())?;
    let mut known_peers: BTreeSet<SocketAddr> = BTreeSet::new();
    println!("listening on {} db={}", args.bind, args.db);

    loop {
        let (frame, from) = node
            .recv_valid_frame()
            .await
            .map_err(|e| format!("recv failed: {e}"))?;
        let decoded = match frame {
            UdpFrame::Event(ev) => match decode_wire_event(&ev, shared_key) {
                Ok(v) => v,
                Err("invalid_sig") => {
                    println!("invalid_sig");
                    continue;
                }
                Err(_) => {
                    println!("decrypt_failed");
                    continue;
                }
            },
            UdpFrame::Discover => {
                let local = node
                    .local_addr()
                    .map_err(|e| format!("local addr failed: {e}"))?;
                node.send_here(from, local)
                    .await
                    .map_err(|e| format!("here failed: {e}"))?;
                continue;
            }
            UdpFrame::Here(_) => continue,
            UdpFrame::SyncItem(_) => continue,
            UdpFrame::SyncRequest(req) => {
                if !sync_request_allowed(from, shared_key) {
                    println!("sync_request_rejected from={from}");
                    continue;
                }
                let items = store
                    .messages_since(req.since_ts_ms, 200)
                    .map_err(|e| format!("messages_since failed: {e}"))?;
                for item in items {
                    let msg = CanonicalMessage::new_with_nonce(
                        item.sender_id,
                        item.timestamp_utc_ms,
                        item.nonce,
                        item.content,
                    )
                    .map_err(|e| e.to_string())?;
                    let wire = build_signed_event(&store, &msg, shared_key, &[])?;
                    node.send_sync_item(from, &wire)
                        .await
                        .map_err(|e| format!("sync item send failed: {e}"))?;
                }
                continue;
            }
        };
        merge_known_peers(&mut known_peers, &decoded.known_peers);
        insert_known_peer(&mut known_peers, from);
        let msg = decoded.msg;
        let hash_bytes = decoded.ack_hash;
        let origin_hex = hash32_to_hex(&decoded.origin_event_hash);
        let now = now_utc_ms();
        let ehash = event_hash(&msg);
        let expires_at = now.saturating_add(args.seen_ttl_ms);
        let already_seen = store
            .is_seen(&ehash, now)
            .map_err(|e| format!("store seen failed: {e}"))?;
        if already_seen {
            store
                .mark_seen(&ehash, expires_at)
                .map_err(|e| format!("store mark_seen failed: {e}"))?;
            println!("recv duplicate event_hash={}", ehash);
            node.send_ack(from, hash_bytes)
                .await
                .map_err(|e| format!("ack failed: {e}"))?;
            continue;
        }
        if store
            .is_forwarded(&origin_hex)
            .map_err(|e| format!("store forwarded check failed: {e}"))?
        {
            node.send_ack(from, hash_bytes)
                .await
                .map_err(|e| format!("ack failed: {e}"))?;
            continue;
        }
        let inserted = store
            .insert_message(&msg, now, args.seen_ttl_ms)
            .map_err(|e| format!("store insert failed: {e}"))?;
        store
            .mark_seen(&ehash, expires_at)
            .map_err(|e| format!("store mark_seen failed: {e}"))?;
        let should_forward = inserted == StoreInsertStatus::Inserted;
        match inserted {
            StoreInsertStatus::Inserted => {
                println!(
                    "recv inserted sender={} ts={} nonce={} content_bytes={:?} event_hash={}",
                    msg.sender_id(),
                    msg.timestamp_utc_ms(),
                    msg.nonce(),
                    msg.content(),
                    ehash
                );
                if let Some(insight) = maybe_generate_ai_insight_for_global(
                    &store,
                    &msg,
                    inserted,
                    now,
                    args.seen_ttl_ms,
                )? {
                    println!("analysis ai channel=ai summary={}", insight);
                }
            }
            StoreInsertStatus::Duplicate => {
                println!("recv duplicate event_hash={}", ehash);
            }
        }

        node.send_ack(from, hash_bytes)
            .await
            .map_err(|e| format!("ack failed: {e}"))?;

        if should_forward && decoded.hops_remaining > 0 {
            let forward_hops = decoded.hops_remaining.saturating_sub(1);
            let fwd = build_signed_event_with_hops(
                &store,
                &msg,
                shared_key,
                decoded.origin_event_hash,
                forward_hops,
                &shared_peers(&known_peers, Some(from)),
            )?;
            for peer in known_peers.iter().copied().filter(|p| *p != from) {
                node.send_event(peer, &fwd)
                    .await
                    .map_err(|e| format!("forward send failed: {e}"))?;
            }
            store
                .mark_forwarded(&origin_hex, now)
                .map_err(|e| format!("store forward mark failed: {e}"))?;
        }
    }
}

pub async fn run_send(args: SendArgs) -> Result<(), String> {
    let node = UdpNode::bind(&args.bind)
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let store = OfflineStore::open(&args.db).map_err(|e| format!("db open failed: {e}"))?;
    let shared_key = resolve_shared_key(args.crypto, args.shared_key_hex.as_deref())?;

    validate_chat_input_bytes(&args.msg)?;
    let now = now_utc_ms();
    let nonce = store
        .next_nonce(&args.sender)
        .map_err(|e| format!("next_nonce failed: {e}"))?;
    let msg = CanonicalMessage::new_with_nonce(args.sender, now, nonce, args.msg.as_bytes())
        .map_err(|e| e.to_string())?;
    let wire = build_signed_event(&store, &msg, shared_key, &[])?;
    let ehash = event_hash(&msg);
    node.send_with_ack(
        args.peer,
        &wire,
        args.retries,
        Duration::from_millis(args.ack_timeout_ms),
    )
    .await
    .map_err(|e| format!("send_with_ack failed: {e}"))?;
    println!(
        "sent ok peer={} event_hash={} bytes={:?}",
        args.peer,
        ehash,
        msg.content()
    );

    let status = store
        .insert_message(&msg, now_utc_ms(), args.seen_ttl_ms)
        .map_err(|e| format!("store insert failed: {e}"))?;
    println!("stored local {:?} db={}", status, args.db);

    Ok(())
}

pub async fn run_chat(args: ChatArgs) -> Result<(), String> {
    let mut discovery_handle = None;
    let peer = if let Some(peer) = args.peer {
        Some(peer)
    } else if args.discover {
        Some(
            discover_peer(
                &args.bind,
                args.discover_broadcast,
                Duration::from_millis(args.discover_timeout_ms),
            )
            .await?,
        )
    } else {
        discovery_handle = Some(start_discovery(&args.bind).await?);
        None
    };
    if peer.is_none() && args.relay_url.is_none() && args.relay_registry_url.is_none() {
        return Err(
            "missing peer and discovery unavailable (or set --relay/--relay-registry)".to_string(),
        );
    }

    let shared_key = resolve_shared_key(args.crypto, args.shared_key_hex.as_deref())?;
    let relay_candidates = Arc::new(Mutex::new(CandidatePeers::default()));

    if args.sync_on_start {
        if let Some(sync_peer) = peer {
            let synced = run_sync_inner(
                &args.bind,
                sync_peer,
                &args.db,
                args.since_ms.unwrap_or(0),
                800,
                shared_key,
                args.seen_ttl_ms,
            )
            .await?;
            println!("sync_on_start synced={}", synced);
        } else {
            println!("sync_on_start skipped: no UDP peer configured");
        }
    }

    let recv_bind = args.bind.clone();
    let recv_db = args.db.clone();
    let recv_ttl = args.seen_ttl_ms;
    let recv_candidates = Arc::clone(&relay_candidates);
    let recv_task = tokio::spawn(async move {
        let node = UdpNode::bind(&recv_bind)
            .await
            .map_err(|e| format!("bind failed: {e}"))?;
        let store = OfflineStore::open(&recv_db).map_err(|e| format!("db open failed: {e}"))?;
        let mut known_peers: BTreeSet<SocketAddr> = BTreeSet::new();
        loop {
            let (frame, from) = node
                .recv_valid_frame()
                .await
                .map_err(|e| format!("recv failed: {e}"))?;
            let decoded = match frame {
                UdpFrame::Event(ev) => match decode_wire_event(&ev, shared_key) {
                    Ok(v) => v,
                    Err("invalid_sig") => {
                        println!("invalid_sig");
                        continue;
                    }
                    Err(_) => {
                        println!("decrypt_failed");
                        continue;
                    }
                },
                UdpFrame::Discover => {
                    let local = node
                        .local_addr()
                        .map_err(|e| format!("local addr failed: {e}"))?;
                    node.send_here(from, local)
                        .await
                        .map_err(|e| format!("here failed: {e}"))?;
                    continue;
                }
                UdpFrame::Here(_) => continue,
                UdpFrame::SyncItem(_) => continue,
                UdpFrame::SyncRequest(req) => {
                    if !sync_request_allowed(from, shared_key) {
                        println!("sync_request_rejected from={from}");
                        continue;
                    }
                    let items = store
                        .messages_since(req.since_ts_ms, 200)
                        .map_err(|e| format!("messages_since failed: {e}"))?;
                    for item in items {
                        let msg = CanonicalMessage::new_with_nonce(
                            item.sender_id,
                            item.timestamp_utc_ms,
                            item.nonce,
                            item.content,
                        )
                        .map_err(|e| e.to_string())?;
                        let wire = build_signed_event(&store, &msg, shared_key, &[])?;
                        node.send_sync_item(from, &wire)
                            .await
                            .map_err(|e| format!("sync item send failed: {e}"))?;
                    }
                    continue;
                }
            };
            {
                let mut candidates = recv_candidates.lock().await;
                promote_candidate_peer(&mut candidates, &mut known_peers, from);
            }
            merge_known_peers(&mut known_peers, &decoded.known_peers);
            insert_known_peer(&mut known_peers, from);
            let msg = decoded.msg;
            let hash_bytes = decoded.ack_hash;
            let origin_hex = hash32_to_hex(&decoded.origin_event_hash);
            let now = now_utc_ms();
            let ehash = event_hash(&msg);
            let expires_at = now.saturating_add(recv_ttl);
            let already_seen = store
                .is_seen(&ehash, now)
                .map_err(|e| format!("store seen failed: {e}"))?;
            if already_seen {
                store
                    .mark_seen(&ehash, expires_at)
                    .map_err(|e| format!("store mark_seen failed: {e}"))?;
                println!("[dup] {}", ehash);
                node.send_ack(from, hash_bytes)
                    .await
                    .map_err(|e| format!("ack failed: {e}"))?;
                continue;
            }
            if store
                .is_forwarded(&origin_hex)
                .map_err(|e| format!("store forwarded check failed: {e}"))?
            {
                node.send_ack(from, hash_bytes)
                    .await
                    .map_err(|e| format!("ack failed: {e}"))?;
                continue;
            }
            let inserted = store
                .insert_message(&msg, now, recv_ttl)
                .map_err(|e| format!("store insert failed: {e}"))?;
            store
                .mark_seen(&ehash, expires_at)
                .map_err(|e| format!("store mark_seen failed: {e}"))?;
            let should_forward = inserted == StoreInsertStatus::Inserted;
            match inserted {
                StoreInsertStatus::Inserted => {
                    println!("[{}] {}", msg.sender_id(), render_content(msg.content()));
                    let analysis = analyze_bytes(msg.content());
                    println!(
                        "analysis intent={} topics=[{}] summary={}",
                        analysis.intent,
                        analysis.topics.join(","),
                        analysis.summary
                    );
                    if let Some(insight) =
                        maybe_generate_ai_insight_for_global(&store, &msg, inserted, now, recv_ttl)?
                    {
                        println!("analysis ai channel=ai summary={}", insight);
                    }
                }
                StoreInsertStatus::Duplicate => {
                    println!("[dup] {}", ehash);
                }
            }
            node.send_ack(from, hash_bytes)
                .await
                .map_err(|e| format!("ack failed: {e}"))?;

            if should_forward && decoded.hops_remaining > 0 {
                let forward_hops = decoded.hops_remaining.saturating_sub(1);
                let fwd = build_signed_event_with_hops(
                    &store,
                    &msg,
                    shared_key,
                    decoded.origin_event_hash,
                    forward_hops,
                    &shared_peers(&known_peers, Some(from)),
                )?;
                for peer in known_peers.iter().copied().filter(|p| *p != from) {
                    node.send_event(peer, &fwd)
                        .await
                        .map_err(|e| format!("forward send failed: {e}"))?;
                }
                store
                    .mark_forwarded(&origin_hex, now)
                    .map_err(|e| format!("store forward mark failed: {e}"))?;
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), String>(())
    });

    let relay_task = if args.relay_url.is_some() || args.relay_registry_url.is_some() {
        let relay_db = args.db.clone();
        let relay_sender = args.sender.clone();
        let relay_seen_ttl_ms = args.seen_ttl_ms;
        let relay_urls = normalize_relays(args.relay_url.clone().into_iter().collect());
        let relay_registry_url = args.relay_registry_url.clone();
        let relay_registry_interval_ms = args.relay_registry_interval_ms;
        let relay_push_interval_ms = args.relay_push_interval_ms;
        let relay_pull_interval_ms = args.relay_pull_interval_ms;
        let relay_candidates_task = Arc::clone(&relay_candidates);
        Some(tokio::spawn(async move {
            run_relay_bridge_loop(
                relay_urls,
                relay_registry_url,
                relay_registry_interval_ms,
                &relay_db,
                &relay_sender,
                shared_key,
                relay_seen_ttl_ms,
                relay_push_interval_ms,
                relay_pull_interval_ms,
                relay_candidates_task,
            )
            .await
        }))
    } else {
        None
    };

    let peer_display = if let Some(v) = peer {
        v.to_string()
    } else if discovery_handle.is_some() {
        "discovery(auto)".to_string()
    } else {
        "none".to_string()
    };
    let relay_display = args.relay_url.as_deref().unwrap_or("none");
    let relay_registry_display = args.relay_registry_url.as_deref().unwrap_or("none");
    println!(
        "chat ready: bind={} peer={} relay={} relay_registry={} sender={} db={} (/help /id /last N /ai last N /quit)",
        args.bind, peer_display, relay_display, relay_registry_display, args.sender, args.db
    );

    if args.daemon {
        println!("chat daemon mode enabled");
        let result = match recv_task.await {
            Ok(inner) => inner,
            Err(e) => Err(format!("recv task join failed: {e}")),
        };
        if let Some(task) = relay_task {
            task.abort();
            let _ = task.await;
        }
        return result;
    }

    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    let mut line = String::new();

    loop {
        line.clear();
        let n = stdin
            .read_line(&mut line)
            .map_err(|e| format!("stdin read failed: {e}"))?;
        if n == 0 {
            break;
        }
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }

        if line == "/quit" {
            break;
        }
        if line == "/help" {
            println!("{}", chat_help());
            continue;
        }
        if line == "/id" {
            println!(
                "sender={} bind={} peer={} relay={}",
                args.sender, args.bind, peer_display, relay_display
            );
            if args.relay_registry_url.is_some() {
                println!("relay_registry={}", relay_registry_display);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("/last ") {
            let count = rest
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid /last N value".to_string())?;
            let store = OfflineStore::open(&args.db).map_err(|e| format!("db open failed: {e}"))?;
            let items = store
                .last_messages(count)
                .map_err(|e| format!("last_messages failed: {e}"))?;
            for item in items {
                println!(
                    "[{}] {} (ts={} hash={})",
                    item.sender_id,
                    render_content(&item.content),
                    item.timestamp_utc_ms,
                    item.event_hash
                );
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("/ai last ") {
            let count = rest
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid /ai last N value".to_string())?;
            let store = OfflineStore::open(&args.db).map_err(|e| format!("db open failed: {e}"))?;
            let items = store
                .last_messages_by_channel("ai", count)
                .map_err(|e| format!("last_messages_by_channel failed: {e}"))?;
            for item in items {
                println!(
                    "[{}] {} (channel={} ts={} hash={})",
                    item.sender_id,
                    render_content(&item.content),
                    item.channel,
                    item.timestamp_utc_ms,
                    item.event_hash
                );
            }
            continue;
        }

        if let Err(e) = validate_chat_input_bytes(&line) {
            println!("rejected: {e}");
            continue;
        }

        let store = OfflineStore::open(&args.db).map_err(|e| format!("db open failed: {e}"))?;
        let nonce = store
            .next_nonce(&args.sender)
            .map_err(|e| format!("next_nonce failed: {e}"))?;
        let now = now_utc_ms();
        let msg =
            CanonicalMessage::new_with_nonce(args.sender.clone(), now, nonce, line.as_bytes())
                .map_err(|e| e.to_string())?;

        if let Some(peer_addr) = peer {
            let wire = build_signed_event(&store, &msg, shared_key, &[])?;
            let sender_node = UdpNode::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("bind failed: {e}"))?;
            match sender_node
                .send_with_ack(
                    peer_addr,
                    &wire,
                    args.retries,
                    Duration::from_millis(args.ack_timeout_ms),
                )
                .await
            {
                Ok(()) => {
                    let status = store
                        .insert_message(&msg, now_utc_ms(), args.seen_ttl_ms)
                        .map_err(|e| format!("store insert failed: {e}"))?;
                    println!("sent ok {:?} nonce={}", status, msg.nonce());
                    if status == StoreInsertStatus::Inserted {
                        let analysis = analyze_bytes(msg.content());
                        println!(
                            "analysis intent={} topics=[{}] summary={}",
                            analysis.intent,
                            analysis.topics.join(","),
                            analysis.summary
                        );
                        if let Some(insight) = maybe_generate_ai_insight_for_global(
                            &store,
                            &msg,
                            status,
                            now_utc_ms(),
                            args.seen_ttl_ms,
                        )? {
                            println!("analysis ai channel=ai summary={}", insight);
                        }
                    }
                }
                Err(e) => {
                    println!("timeout: {e}");
                }
            }
        } else if let Some(discovery) = &discovery_handle {
            let peers = discovery.get_known_peers();
            if peers.is_empty() {
                println!("no discovered peers yet");
                let status = store
                    .insert_message(&msg, now_utc_ms(), args.seen_ttl_ms)
                    .map_err(|e| format!("store insert failed: {e}"))?;
                println!("queued local {:?} nonce={}", status, msg.nonce());
                continue;
            }

            let wire = build_signed_event(&store, &msg, shared_key, &peers)?;
            let sender_node = UdpNode::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("bind failed: {e}"))?;
            let mut delivered = 0usize;
            for discovered_peer in peers {
                if sender_node
                    .send_with_ack(
                        discovered_peer,
                        &wire,
                        args.retries,
                        Duration::from_millis(args.ack_timeout_ms),
                    )
                    .await
                    .is_ok()
                {
                    delivered += 1;
                }
            }
            if delivered == 0 {
                println!("timeout: no discovered peer acknowledged");
                continue;
            }

            let status = store
                .insert_message(&msg, now_utc_ms(), args.seen_ttl_ms)
                .map_err(|e| format!("store insert failed: {e}"))?;
            println!(
                "sent ok {:?} nonce={} discovered_peers_acked={}",
                status,
                msg.nonce(),
                delivered
            );
            if status == StoreInsertStatus::Inserted {
                let analysis = analyze_bytes(msg.content());
                println!(
                    "analysis intent={} topics=[{}] summary={}",
                    analysis.intent,
                    analysis.topics.join(","),
                    analysis.summary
                );
                if let Some(insight) = maybe_generate_ai_insight_for_global(
                    &store,
                    &msg,
                    status,
                    now_utc_ms(),
                    args.seen_ttl_ms,
                )? {
                    println!("analysis ai channel=ai summary={}", insight);
                }
            }
        } else {
            let status = store
                .insert_message(&msg, now_utc_ms(), args.seen_ttl_ms)
                .map_err(|e| format!("store insert failed: {e}"))?;
            println!("queued local {:?} nonce={}", status, msg.nonce());
            if status == StoreInsertStatus::Inserted {
                let analysis = analyze_bytes(msg.content());
                println!(
                    "analysis intent={} topics=[{}] summary={}",
                    analysis.intent,
                    analysis.topics.join(","),
                    analysis.summary
                );
                if let Some(insight) = maybe_generate_ai_insight_for_global(
                    &store,
                    &msg,
                    status,
                    now_utc_ms(),
                    args.seen_ttl_ms,
                )? {
                    println!("analysis ai channel=ai summary={}", insight);
                }
            }
        }
    }

    recv_task.abort();
    let _ = recv_task.await;
    if let Some(task) = relay_task {
        task.abort();
        let _ = task.await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_relay_bridge_loop(
    initial_relays: Vec<String>,
    registry_url: Option<String>,
    registry_interval_ms: u64,
    db_path: &str,
    local_sender: &str,
    shared_key: Option<[u8; 32]>,
    seen_ttl_ms: u64,
    push_interval_ms: u64,
    pull_interval_ms: u64,
    relay_candidates: Arc<Mutex<CandidatePeers>>,
) -> Result<(), String> {
    let mut relays = BTreeSet::<String>::new();
    let initial = normalize_relays(initial_relays);
    merge_relays(&mut relays, &initial);

    let mut pull_since = match OfflineStore::open(db_path) {
        Ok(store) => store
            .get_relay_state_u64(RELAY_PULL_SINCE_KEY)
            .unwrap_or(None)
            .unwrap_or(0),
        Err(_) => 0,
    };
    let mut push_since = BTreeMap::<String, u64>::new();
    let mut pull_backoff_ms = BTreeMap::<String, u64>::new();
    let mut pull_retry_after_ms = BTreeMap::<String, u64>::new();
    let mut push_backoff_ms = BTreeMap::<String, u64>::new();
    let mut push_retry_after_ms = BTreeMap::<String, u64>::new();

    let mut push_tick = tokio::time::interval(Duration::from_millis(push_interval_ms.max(1)));
    let mut pull_tick = tokio::time::interval(Duration::from_millis(pull_interval_ms.max(1)));
    let mut registry_tick =
        tokio::time::interval(Duration::from_millis(registry_interval_ms.max(1)));

    loop {
        tokio::select! {
            _ = registry_tick.tick(), if registry_url.is_some() => {
                if let Some(url) = registry_url.as_deref() {
                    match fetch_relays(url).await {
                        Ok(found) => {
                            merge_relays(&mut relays, &found);
                            println!("relay_registry relays={}", relays.len());
                        }
                        Err(e) => {
                            println!("relay_registry error={e}");
                        }
                    }
                }
            }
            _ = pull_tick.tick() => {
                if relays.is_empty() {
                    continue;
                }
                let store = match OfflineStore::open(db_path) {
                    Ok(v) => v,
                    Err(e) => {
                        println!("relay_pull db_open_failed={e}");
                        continue;
                    }
                };
                let relays_now: Vec<String> = relays.iter().cloned().collect();
                for relay in relays_now {
                    let now_tick_ms = now_utc_ms();
                    if now_tick_ms < pull_retry_after_ms.get(&relay).copied().unwrap_or(0) {
                        continue;
                    }
                    let since = pull_since;
                    let pulled = match relay_pull_items(&relay, since, 200).await {
                        Ok(v) => {
                            pull_backoff_ms.remove(&relay);
                            pull_retry_after_ms.remove(&relay);
                            v
                        }
                        Err(e) => {
                            let next_backoff =
                                relay_next_backoff_ms(pull_backoff_ms.get(&relay).copied());
                            pull_backoff_ms.insert(relay.clone(), next_backoff);
                            pull_retry_after_ms.insert(
                                relay.clone(),
                                now_utc_ms().saturating_add(next_backoff),
                            );
                            println!(
                                "relay_pull relay={} error={} relay_backoff_ms={}",
                                relay, e, next_backoff
                            );
                            continue;
                        }
                    };
                    if pulled.is_empty() {
                        continue;
                    }

                    let mut decoded_batch = Vec::with_capacity(pulled.len());
                    let mut decode_failed = false;
                    for item in pulled {
                        match decode_wire_event(&item, shared_key) {
                            Ok(decoded) => decoded_batch.push(decoded),
                            Err("invalid_sig") => {
                                println!("relay_pull relay={} invalid_sig", relay);
                                decode_failed = true;
                                break;
                            }
                            Err(_) => {
                                println!("relay_pull relay={} decrypt_failed", relay);
                                decode_failed = true;
                                break;
                            }
                        }
                    }
                    if decode_failed {
                        continue;
                    }

                    let mut inserted_count = 0usize;
                    let mut max_ts = since;
                    let mut applied_any = false;
                    for decoded in decoded_batch {
                        {
                            let mut candidates = relay_candidates.lock().await;
                            queue_relay_candidate_peers(&mut candidates, &decoded.known_peers);
                        }
                        let msg = decoded.msg;

                        let ehash = event_hash(&msg);
                        let now = now_utc_ms();
                        let expires_at = now.saturating_add(seen_ttl_ms);
                        let seen = match store.is_seen(&ehash, now) {
                            Ok(v) => v,
                            Err(e) => {
                                println!("relay_pull relay={} seen_failed={e}", relay);
                                continue;
                            }
                        };
                        if seen {
                            let _ = store.mark_seen(&ehash, expires_at);
                            if msg.timestamp_utc_ms() >= max_ts {
                                max_ts = msg.timestamp_utc_ms().saturating_add(1);
                            }
                            applied_any = true;
                            continue;
                        }

                        let origin_hex = hash32_to_hex(&decoded.origin_event_hash);
                        let forwarded = match store.is_forwarded(&origin_hex) {
                            Ok(v) => v,
                            Err(e) => {
                                println!("relay_pull relay={} forwarded_check_failed={e}", relay);
                                continue;
                            }
                        };
                        if forwarded {
                            continue;
                        }

                        match store.insert_message(&msg, now, seen_ttl_ms) {
                            Ok(StoreInsertStatus::Inserted) => {
                                inserted_count += 1;
                                let _ = store.mark_seen(&ehash, expires_at);
                                let _ = store.mark_forwarded(&origin_hex, now);
                                if msg.timestamp_utc_ms() >= max_ts {
                                    max_ts = msg.timestamp_utc_ms().saturating_add(1);
                                }
                                applied_any = true;
                            }
                            Ok(StoreInsertStatus::Duplicate) => {
                                let _ = store.mark_seen(&ehash, expires_at);
                                if msg.timestamp_utc_ms() >= max_ts {
                                    max_ts = msg.timestamp_utc_ms().saturating_add(1);
                                }
                                applied_any = true;
                            }
                            Err(e) => {
                                println!("relay_pull relay={} insert_failed={e}", relay);
                            }
                        }
                    }
                    if applied_any && max_ts > since {
                        match store.set_relay_state_u64(RELAY_PULL_SINCE_KEY, max_ts) {
                            Ok(()) => {
                                pull_since = max_ts;
                            }
                            Err(e) => {
                                println!("relay_pull relay={} relay_state_write_failed={e}", relay);
                            }
                        }
                    }
                    println!("relay_pull relay={} count={}", relay, inserted_count);
                }
            }
            _ = push_tick.tick() => {
                if relays.is_empty() {
                    continue;
                }
                let store = match OfflineStore::open(db_path) {
                    Ok(v) => v,
                    Err(e) => {
                        println!("relay_push db_open_failed={e}");
                        continue;
                    }
                };
                let relays_now: Vec<String> = relays.iter().cloned().collect();
                for relay in relays_now {
                    let now_tick_ms = now_utc_ms();
                    if now_tick_ms < push_retry_after_ms.get(&relay).copied().unwrap_or(0) {
                        continue;
                    }
                    let since = push_since.get(&relay).copied().unwrap_or(0);
                    let rows = match store.messages_since(since, 200) {
                        Ok(v) => v,
                        Err(e) => {
                            println!("relay_push relay={} read_failed={e}", relay);
                            continue;
                        }
                    };

                    let mut items = Vec::new();
                    let mut max_ts = since;
                    for row in rows {
                        if row.sender_id != local_sender {
                            continue;
                        }
                        let msg = match CanonicalMessage::new_with_nonce(
                            row.sender_id,
                            row.timestamp_utc_ms,
                            row.nonce,
                            row.content,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                println!("relay_push relay={} invalid_message={e}", relay);
                                items.clear();
                                break;
                            }
                        };
                        if msg.timestamp_utc_ms() >= max_ts {
                            max_ts = msg.timestamp_utc_ms().saturating_add(1);
                        }
                        let wire = match build_signed_event(&store, &msg, shared_key, &[]) {
                            Ok(v) => v,
                            Err(e) => {
                                println!("relay_push relay={} sign_failed={e}", relay);
                                items.clear();
                                break;
                            }
                        };
                        items.push(wire);
                    }
                    if items.is_empty() {
                        continue;
                    }

                    match relay_push_items(&relay, &items).await {
                        Ok(resp) => {
                            push_backoff_ms.remove(&relay);
                            push_retry_after_ms.remove(&relay);
                            if max_ts > since {
                                push_since.insert(relay.clone(), max_ts);
                            }
                            println!(
                                "relay_push relay={} inserted={} dup={}",
                                relay, resp.inserted, resp.duplicates
                            );
                        }
                        Err(e) => {
                            let next_backoff =
                                relay_next_backoff_ms(push_backoff_ms.get(&relay).copied());
                            push_backoff_ms.insert(relay.clone(), next_backoff);
                            push_retry_after_ms.insert(
                                relay.clone(),
                                now_utc_ms().saturating_add(next_backoff),
                            );
                            println!(
                                "relay_push relay={} error={} relay_backoff_ms={}",
                                relay, e, next_backoff
                            );
                        }
                    }
                }
            }
        }
    }
}
pub async fn run_discover(args: DiscoverArgs) -> Result<(), String> {
    let peer = discover_peer(
        &args.bind,
        args.broadcast,
        Duration::from_millis(args.timeout_ms),
    )
    .await?;
    println!("{}", peer);
    Ok(())
}

pub async fn run_sync(args: SyncArgs) -> Result<(), String> {
    let shared_key = resolve_shared_key(args.crypto, args.shared_key_hex.as_deref())?;
    let synced = run_sync_inner(
        &args.bind,
        args.peer,
        &args.db,
        args.since_ms,
        args.timeout_ms,
        shared_key,
        120_000,
    )
    .await?;
    println!("synced={}", synced);
    Ok(())
}

async fn discover_peer(
    bind: &str,
    broadcast: SocketAddr,
    timeout_dur: Duration,
) -> Result<SocketAddr, String> {
    let node = UdpNode::bind(bind)
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    node.set_broadcast(true)
        .map_err(|e| format!("set broadcast failed: {e}"))?;
    node.send_discover(broadcast)
        .await
        .map_err(|e| format!("discover send failed: {e}"))?;

    let found = timeout(timeout_dur, async {
        loop {
            let (frame, _from) = node
                .recv_frame()
                .await
                .map_err(|e| format!("recv failed: {e}"))?;
            if let UdpFrame::Here(addr) = frame {
                return Ok(addr);
            }
        }
        #[allow(unreachable_code)]
        Err::<SocketAddr, String>("discover loop aborted".to_string())
    })
    .await;

    match found {
        Ok(result) => result,
        Err(_) => Err("discover timeout".to_string()),
    }
}

async fn run_sync_inner(
    bind: &str,
    peer: SocketAddr,
    db: &str,
    since_ms: u64,
    timeout_ms: u64,
    shared_key: Option<[u8; 32]>,
    seen_ttl_ms: u64,
) -> Result<usize, String> {
    let node = UdpNode::bind(bind)
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let store = OfflineStore::open(db).map_err(|e| format!("db open failed: {e}"))?;
    node.send_sync_request(peer, since_ms)
        .await
        .map_err(|e| format!("sync request failed: {e}"))?;

    let mut synced = 0usize;
    loop {
        let recv = timeout(Duration::from_millis(timeout_ms), node.recv_frame()).await;
        let (frame, _from) = match recv {
            Ok(Ok(v)) => v,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Ok(Err(e)) => return Err(format!("sync recv failed: {e}")),
            Err(_) => break,
        };
        let ev = match frame {
            UdpFrame::SyncItem(ev) => ev,
            _ => continue,
        };
        let decoded = match decode_wire_event(&ev, shared_key) {
            Ok(v) => v,
            Err("invalid_sig") => continue,
            Err(_) => continue,
        };
        let status = store
            .insert_message(&decoded.msg, now_utc_ms(), seen_ttl_ms)
            .map_err(|e| format!("store insert failed: {e}"))?;
        if status == StoreInsertStatus::Inserted {
            synced += 1;
        }
    }
    Ok(synced)
}

/// Who may pull history over UDP sync. The request itself carries no
/// authentication, so fail closed: loopback peers (local sync, tests)
/// always pass; remote peers only when crypto is on, because then the
/// sync items leave encrypted under the shared key instead of leaking
/// plaintext history to anyone who sends 9 bytes.
fn sync_request_allowed(from: SocketAddr, shared_key: Option<[u8; 32]>) -> bool {
    from.ip().is_loopback() || shared_key.is_some()
}

fn resolve_shared_key(
    crypto: bool,
    shared_key_hex: Option<&str>,
) -> Result<Option<[u8; 32]>, String> {
    #[cfg(feature = "crypto")]
    {
        if crypto {
            let raw = shared_key_hex
                .ok_or_else(|| "missing --shared-key-hex when --crypto is enabled".to_string())?;
            let key = parse_shared_key_hex(raw).map_err(|e| e.to_string())?;
            return Ok(Some(key));
        }
        if shared_key_hex.is_some() {
            return Err("--shared-key-hex requires --crypto".to_string());
        }
        Ok(None)
    }
    #[cfg(not(feature = "crypto"))]
    {
        if crypto || shared_key_hex.is_some() {
            return Err("crypto feature not enabled in this build".to_string());
        }
        Ok(None)
    }
}

const MAX_KNOWN_PEERS: usize = 64;
const MAX_SHARED_PEERS: usize = 8;
const MAX_CANDIDATE_PEERS: usize = 32;
const RELAY_PULL_SINCE_KEY: &str = "last_relay_pull_since_ms";
const RELAY_BACKOFF_MIN_MS: u64 = 1_000;
const RELAY_BACKOFF_MAX_MS: u64 = 30_000;

fn relay_next_backoff_ms(current: Option<u64>) -> u64 {
    match current {
        Some(v) if v >= RELAY_BACKOFF_MAX_MS => RELAY_BACKOFF_MAX_MS,
        Some(v) if v < RELAY_BACKOFF_MIN_MS => RELAY_BACKOFF_MIN_MS,
        Some(v) => v.saturating_mul(2).min(RELAY_BACKOFF_MAX_MS),
        None => RELAY_BACKOFF_MIN_MS,
    }
}

fn insert_known_peer(peers: &mut BTreeSet<SocketAddr>, peer: SocketAddr) {
    peers.insert(peer);
    while peers.len() > MAX_KNOWN_PEERS {
        if let Some(last) = peers.iter().next_back().copied() {
            peers.remove(&last);
        } else {
            break;
        }
    }
}

fn merge_known_peers(peers: &mut BTreeSet<SocketAddr>, incoming: &[SocketAddr]) {
    for peer in incoming {
        insert_known_peer(peers, *peer);
    }
}

fn shared_peers(peers: &BTreeSet<SocketAddr>, exclude: Option<SocketAddr>) -> Vec<SocketAddr> {
    peers
        .iter()
        .copied()
        .filter(|p| Some(*p) != exclude)
        .take(MAX_SHARED_PEERS)
        .collect()
}

#[derive(Default)]
struct CandidatePeers {
    queue: VecDeque<SocketAddr>,
    set: BTreeSet<SocketAddr>,
}

fn queue_relay_candidate_peers(candidates: &mut CandidatePeers, incoming: &[SocketAddr]) {
    for peer in incoming {
        if candidates.set.contains(peer) {
            continue;
        }
        candidates.queue.push_back(*peer);
        candidates.set.insert(*peer);
        while candidates.queue.len() > MAX_CANDIDATE_PEERS {
            if let Some(removed) = candidates.queue.pop_front() {
                candidates.set.remove(&removed);
            } else {
                break;
            }
        }
    }
}

fn promote_candidate_peer(
    candidates: &mut CandidatePeers,
    known_peers: &mut BTreeSet<SocketAddr>,
    peer: SocketAddr,
) {
    if candidates.set.remove(&peer) {
        candidates.queue.retain(|p| *p != peer);
        insert_known_peer(known_peers, peer);
    }
}

struct DecodedEvent {
    msg: CanonicalMessage,
    ack_hash: [u8; 32],
    origin_event_hash: [u8; 32],
    hops_remaining: u8,
    known_peers: Vec<SocketAddr>,
}

fn hash32_to_hex(hash: &[u8; 32]) -> String {
    blake3::Hash::from(*hash).to_hex().to_string()
}

fn decode_wire_event(
    ev: &SignedEvent,
    shared_key: Option<[u8; 32]>,
) -> Result<DecodedEvent, &'static str> {
    let signed_hash = signed_envelope_hash_bytes(
        &ev.sender_id,
        ev.timestamp_utc_ms,
        ev.nonce,
        &ev.content_hash,
        &ev.origin_event_hash,
        ev.hops_remaining,
    );
    if !verify_event_hash_signature(&signed_hash, &ev.sender_pubkey, &ev.signature) {
        return Err("invalid_sig");
    }

    let plaintext = match ev.crypto_nonce {
        Some(aead_nonce) => {
            #[cfg(feature = "crypto")]
            {
                let key = shared_key.ok_or("decrypt_failed")?;
                decrypt_content(&ev.payload, &key, &aead_nonce).map_err(|_| "decrypt_failed")?
            }
            #[cfg(not(feature = "crypto"))]
            {
                let _ = shared_key;
                let _ = aead_nonce;
                return Err("decrypt_failed");
            }
        }
        None => ev.payload.clone(),
    };

    if content_hash_bytes(&plaintext) != ev.content_hash {
        return Err("decrypt_failed");
    }

    let msg = CanonicalMessage::new_with_nonce(
        ev.sender_id.clone(),
        ev.timestamp_utc_ms,
        ev.nonce,
        &plaintext,
    )
    .map_err(|_| "decrypt_failed")?;

    let ack_hash = event_hash_bytes_from_parts(
        &ev.sender_id,
        ev.timestamp_utc_ms,
        ev.nonce,
        &ev.content_hash,
    );

    Ok(DecodedEvent {
        msg,
        ack_hash,
        origin_event_hash: ev.origin_event_hash,
        hops_remaining: ev.hops_remaining,
        known_peers: ev.known_peers.clone(),
    })
}

fn build_signed_event(
    store: &OfflineStore,
    msg: &CanonicalMessage,
    shared_key: Option<[u8; 32]>,
    known_peers: &[SocketAddr],
) -> Result<SignedEvent, String> {
    build_signed_event_with_hops(
        store,
        msg,
        shared_key,
        event_hash_bytes_from_parts(
            msg.sender_id(),
            msg.timestamp_utc_ms(),
            msg.nonce(),
            &content_hash_bytes(msg.content()),
        ),
        4,
        known_peers,
    )
}

fn build_signed_event_with_hops(
    store: &OfflineStore,
    msg: &CanonicalMessage,
    shared_key: Option<[u8; 32]>,
    origin_event_hash: [u8; 32],
    hops_remaining: u8,
    known_peers: &[SocketAddr],
) -> Result<SignedEvent, String> {
    let content_hash = content_hash_bytes(msg.content());
    let (payload, crypto_nonce) = match shared_key {
        Some(key) => {
            #[cfg(feature = "crypto")]
            {
                let nonce = random_aead_nonce().map_err(|e| e.to_string())?;
                let ciphertext =
                    encrypt_content(msg.content(), &key, &nonce).map_err(|e| e.to_string())?;
                (ciphertext, Some(nonce))
            }
            #[cfg(not(feature = "crypto"))]
            {
                let _ = key;
                return Err("crypto feature not enabled in this build".to_string());
            }
        }
        None => (msg.content().to_vec(), None),
    };

    let (sender_pubkey, sender_seckey) = store
        .get_or_create_identity()
        .map_err(|e| format!("identity failed: {e}"))?;
    let hash = signed_envelope_hash_bytes(
        msg.sender_id(),
        msg.timestamp_utc_ms(),
        msg.nonce(),
        &content_hash,
        &origin_event_hash,
        hops_remaining,
    );
    let signature = sign_event_hash(&hash, &sender_seckey).map_err(|e| e.to_string())?;

    Ok(SignedEvent {
        sender_id: msg.sender_id().to_string(),
        timestamp_utc_ms: msg.timestamp_utc_ms(),
        nonce: msg.nonce(),
        content_hash,
        origin_event_hash,
        hops_remaining,
        payload,
        crypto_nonce,
        sender_pubkey,
        signature,
        known_peers: known_peers.iter().copied().take(MAX_SHARED_PEERS).collect(),
    })
}

fn parse_flags(args: &[String]) -> Result<HashMap<String, String>, String> {
    let mut flags = HashMap::new();
    let mut i = 0usize;
    while i < args.len() {
        let key = &args[i];
        if !key.starts_with("--") {
            return Err(format!("invalid argument: {key}"));
        }
        let key = key.trim_start_matches("--").to_string();
        let value = match args.get(i + 1) {
            Some(next) if !next.starts_with("--") => {
                i += 2;
                next.clone()
            }
            _ => {
                i += 1;
                "true".to_string()
            }
        };
        flags.insert(key, value);
    }
    Ok(flags)
}

fn required(flags: &HashMap<String, String>, key: &str) -> Result<String, String> {
    flags
        .get(key)
        .cloned()
        .ok_or_else(|| format!("missing --{key}"))
}

fn parse_u64(raw: Option<&String>, default: u64, key: &str) -> Result<u64, String> {
    match raw {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --{key} value")),
        None => Ok(default),
    }
}

fn parse_u8(raw: Option<&String>, default: u8, key: &str) -> Result<u8, String> {
    match raw {
        Some(v) => v
            .parse::<u8>()
            .map_err(|_| format!("invalid --{key} value")),
        None => Ok(default),
    }
}

fn parse_bool(raw: Option<&String>, default: bool, key: &str) -> Result<bool, String> {
    match raw {
        Some(v) => match v.as_str() {
            "1" | "true" | "TRUE" | "yes" | "YES" => Ok(true),
            "0" | "false" | "FALSE" | "no" | "NO" => Ok(false),
            _ => Err(format!("invalid --{key} value")),
        },
        None => Ok(default),
    }
}

fn validate_chat_input_bytes(line: &str) -> Result<(), String> {
    let bytes = line.as_bytes();
    if bytes.len() > CanonicalMessage::MAX_CONTENT_BYTES {
        return Err("content_bytes > 32".to_string());
    }
    Ok(())
}

fn render_content(content: &[u8]) -> String {
    match std::str::from_utf8(content) {
        Ok(v) => v.to_string(),
        Err(_) => format!("{:?}", content),
    }
}

fn now_utc_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before unix epoch")
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::adapters::{project_live_ingress_message, project_stored_message_for_sync};
    use crate::mesh::types::{MeshEventKind, OrderingMode};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::time::{sleep, Duration};

    #[test]
    fn sync_request_gate_fails_closed_for_remote_plaintext() {
        let loopback: SocketAddr = "127.0.0.1:9001".parse().expect("loopback");
        let remote: SocketAddr = "203.0.113.10:9001".parse().expect("remote");
        // Local sync keeps working without crypto.
        assert!(sync_request_allowed(loopback, None));
        // Remote history pull without crypto is refused.
        assert!(!sync_request_allowed(remote, None));
        // With crypto on, items leave encrypted, so remote sync is allowed.
        assert!(sync_request_allowed(remote, Some([7u8; 32])));
    }

    #[test]
    fn chat_input_over_32_bytes_is_rejected() {
        let input = "ááááááááááááááááá";
        assert!(input.len() > 32);
        assert!(validate_chat_input_bytes(input).is_err());
    }

    #[test]
    fn chat_help_includes_all_commands() {
        let help = chat_help();
        assert!(help.contains("/help"));
        assert!(help.contains("/id"));
        assert!(help.contains("/last N"));
        assert!(help.contains("/ai last N"));
        assert!(help.contains("/quit"));
    }

    #[test]
    fn relay_backoff_sequence_is_deterministic() {
        assert_eq!(relay_next_backoff_ms(None), 1_000);
        assert_eq!(relay_next_backoff_ms(Some(1_000)), 2_000);
        assert_eq!(relay_next_backoff_ms(Some(2_000)), 4_000);
        assert_eq!(relay_next_backoff_ms(Some(4_000)), 8_000);
        assert_eq!(relay_next_backoff_ms(Some(16_000)), 30_000);
        assert_eq!(relay_next_backoff_ms(Some(30_000)), 30_000);
    }

    #[test]
    fn relay_pull_does_not_inject_known_peers_immediately() {
        let peer: SocketAddr = "127.0.0.1:9001".parse().expect("peer");
        let mut known = BTreeSet::new();
        let mut candidates = CandidatePeers::default();
        queue_relay_candidate_peers(&mut candidates, &[peer]);
        assert!(!known.contains(&peer));
        promote_candidate_peer(
            &mut candidates,
            &mut known,
            "127.0.0.1:9002".parse().expect("other"),
        );
        assert!(!known.contains(&peer));
        promote_candidate_peer(&mut candidates, &mut known, peer);
        assert!(known.contains(&peer));
    }

    #[test]
    fn mesh_projection_for_local_chat_message_uses_conservative_ordering() {
        let msg = CanonicalMessage::new_with_nonce("node_a", 1_736_986_900_000, 7, b"hello")
            .expect("msg");

        let (ordering, accepted) = project_live_ingress_message(&msg);

        assert_eq!(ordering, OrderingMode::TimestampAscLocalTieBreak);
        assert_eq!(accepted.event_hash, event_hash(&msg));
        assert_eq!(accepted.sender_id, "node_a");
        assert_eq!(accepted.timestamp_utc_ms, 1_736_986_900_000);
        assert_eq!(accepted.nonce, 7);
        assert_eq!(accepted.kind, MeshEventKind::LiveIngress);
    }

    #[test]
    fn mesh_projection_for_stored_chat_sync_item_stays_non_authoritative() {
        let stored = crate::offline_store::StoredMessage {
            event_hash: "sync-hash".to_string(),
            sender_id: "node_b".to_string(),
            channel: "global".to_string(),
            timestamp_utc_ms: 42,
            nonce: 9,
            content: b"payload".to_vec(),
        };

        let projected = project_stored_message_for_sync(&stored, 0).expect("valid projection");

        assert_eq!(projected.0, OrderingMode::TimestampAscRelayRowTieBreak);
        assert_eq!(projected.1.event_hash, "sync-hash");
        assert_eq!(projected.1.sender_id, "node_b");
        assert_eq!(projected.1.timestamp_utc_ms, 42);
        assert_eq!(projected.1.nonce, 9);
        assert_eq!(projected.1.kind, MeshEventKind::SyncItem);
        assert!(project_stored_message_for_sync(&stored, u64::MAX).is_none());
    }

    #[tokio::test]
    async fn sync_replays_without_duplicates() {
        fn free_addr() -> SocketAddr {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind free addr");
            let addr = sock.local_addr().expect("local addr");
            drop(sock);
            addr
        }

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let db_a = std::env::temp_dir().join(format!("nexo_sync_a_{uniq}.db"));
        let db_b = std::env::temp_dir().join(format!("nexo_sync_b_{uniq}.db"));
        let bind_a = free_addr();
        let bind_b = free_addr();

        {
            let store = OfflineStore::open(db_a.to_str().expect("db a")).expect("store a");
            let m1 = CanonicalMessage::new_with_nonce("node_a", 1_000, 1, b"m1").expect("m1");
            let m2 = CanonicalMessage::new_with_nonce("node_a", 2_000, 2, b"m2").expect("m2");
            assert_eq!(
                store
                    .insert_message(&m1, 1_000, 120_000)
                    .expect("insert m1"),
                StoreInsertStatus::Inserted
            );
            assert_eq!(
                store
                    .insert_message(&m2, 2_000, 120_000)
                    .expect("insert m2"),
                StoreInsertStatus::Inserted
            );
        }

        let listen_args = ListenArgs {
            bind: bind_a.to_string(),
            db: db_a.to_str().expect("db a").to_string(),
            seen_ttl_ms: 120_000,
            crypto: false,
            shared_key_hex: None,
        };
        let listener = tokio::spawn(async move { run_listen(listen_args).await });
        sleep(Duration::from_millis(150)).await;

        let first = run_sync_inner(
            &bind_b.to_string(),
            bind_a,
            db_b.to_str().expect("db b"),
            0,
            400,
            None,
            120_000,
        )
        .await
        .expect("first sync");
        assert_eq!(first, 2);

        let second = run_sync_inner(
            &bind_b.to_string(),
            bind_a,
            db_b.to_str().expect("db b"),
            0,
            400,
            None,
            120_000,
        )
        .await
        .expect("second sync");
        assert_eq!(second, 0);

        listener.abort();
        let _ = listener.await;

        let store_b = OfflineStore::open(db_b.to_str().expect("db b")).expect("store b");
        let all = store_b.messages_since(0, 10).expect("messages");
        assert_eq!(all.len(), 2);

        let _ = fs::remove_file(db_a);
        let _ = fs::remove_file(db_b);
    }

    #[tokio::test]
    async fn gossip_forward_a_to_b_to_c_no_loop() {
        fn free_addr() -> SocketAddr {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind free addr");
            let addr = sock.local_addr().expect("local addr");
            drop(sock);
            addr
        }

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let db_a = std::env::temp_dir().join(format!("nexo_gossip_a_{uniq}.db"));
        let db_b = std::env::temp_dir().join(format!("nexo_gossip_b_{uniq}.db"));
        let db_c = std::env::temp_dir().join(format!("nexo_gossip_c_{uniq}.db"));

        let bind_a = free_addr();
        let bind_b = free_addr();
        let bind_c = free_addr();

        let db_b_s = db_b.to_str().expect("db b").to_string();
        let listener_b = tokio::spawn(async move {
            run_listen(ListenArgs {
                bind: bind_b.to_string(),
                db: db_b_s,
                seen_ttl_ms: 120_000,
                crypto: false,
                shared_key_hex: None,
            })
            .await
        });
        sleep(Duration::from_millis(250)).await;

        let node_c = UdpNode::bind(&bind_c.to_string())
            .await
            .expect("bind node c");
        let store_c = OfflineStore::open(db_c.to_str().expect("db c")).expect("store c");
        let seed =
            CanonicalMessage::new_with_nonce("node_c", now_utc_ms(), 1, b"seed").expect("seed msg");
        let seed_wire = build_signed_event(&store_c, &seed, None, &[]).expect("seed wire");
        node_c
            .send_event(bind_b, &seed_wire)
            .await
            .expect("seed send");
        sleep(Duration::from_millis(100)).await;

        run_send(SendArgs {
            bind: bind_a.to_string(),
            peer: bind_b,
            sender: "node_a".to_string(),
            msg: "hello-gossip".to_string(),
            retries: 2,
            ack_timeout_ms: 200,
            db: db_a.to_str().expect("db a").to_string(),
            seen_ttl_ms: 120_000,
            crypto: false,
            shared_key_hex: None,
        })
        .await
        .expect("send A->B");

        let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
        let mut c_msg_count = 0usize;
        while tokio::time::Instant::now() < deadline {
            let recv = tokio::time::timeout(Duration::from_millis(120), node_c.recv_frame()).await;
            let Ok(Ok((frame, _from))) = recv else {
                continue;
            };
            let UdpFrame::Event(ev) = frame else {
                continue;
            };
            if ev.sender_id == "node_a" && ev.payload == b"hello-gossip" {
                c_msg_count += 1;
            }
        }
        assert_eq!(c_msg_count, 1);

        listener_b.abort();
        let _ = listener_b.await;

        let _ = fs::remove_file(db_a);
        let _ = fs::remove_file(db_b);
        let _ = fs::remove_file(db_c);
    }
}
