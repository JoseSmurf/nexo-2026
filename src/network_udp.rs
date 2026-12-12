use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::message::event_hash_bytes_from_parts;

const PACKET_EVENT: u8 = 1;
const PACKET_ACK: u8 = 2;
const PACKET_DISCOVER: u8 = 3;
const PACKET_HERE: u8 = 4;
const PACKET_SYNC_REQUEST: u8 = 5;
const PACKET_SYNC_ITEM: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEvent {
    pub sender_id: String,
    pub timestamp_utc_ms: u64,
    pub nonce: u64,
    pub content_hash: [u8; 32],
    pub origin_event_hash: [u8; 32],
    pub hops_remaining: u8,
    pub payload: Vec<u8>,
    pub crypto_nonce: Option<[u8; 24]>,
    pub sender_pubkey: [u8; 32],
    pub signature: [u8; 64],
    pub known_peers: Vec<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    pub since_ts_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpFrame {
    Event(SignedEvent),
    Discover,
    Here(SocketAddr),
    SyncRequest(SyncRequest),
    SyncItem(SignedEvent),
}

pub struct UdpNode {
    socket: UdpSocket,
}

impl UdpNode {
    pub async fn bind(addr: &str) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(Self { socket })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn set_broadcast(&self, enabled: bool) -> io::Result<()> {
        self.socket.set_broadcast(enabled)
    }

    pub async fn send_with_ack(
        &self,
        target: SocketAddr,
        event: &SignedEvent,
        retries: u8,
        ack_timeout: Duration,
    ) -> io::Result<()> {
        let expected = event_hash_bytes_from_parts(
            &event.sender_id,
            event.timestamp_utc_ms,
            event.nonce,
            &event.content_hash,
        );
        let packet =
            encode_event(event).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut buf = [0u8; 1024];

        for _ in 0..retries {
            self.socket.send_to(&packet, target).await?;
            let recv = timeout(ack_timeout, self.socket.recv_from(&mut buf)).await;
            let Ok(Ok((n, from))) = recv else {
                continue;
            };
            if from != target {
                continue;
            }
            let Ok(hash) = decode_ack(&buf[..n]) else {
                continue;
            };
            if hash == expected {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "REJECTED: ack not received",
        ))
    }

    pub async fn send_event(&self, target: SocketAddr, event: &SignedEvent) -> io::Result<()> {
        let packet =
            encode_event(event).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let _ = self.socket.send_to(&packet, target).await?;
        Ok(())
    }

    pub async fn recv_frame(&self) -> io::Result<(UdpFrame, SocketAddr)> {
        let mut buf = [0u8; 1024];
        let (n, from) = self.socket.recv_from(&mut buf).await?;
        let frame =
            decode_frame(&buf[..n]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok((frame, from))
    }

    /// Like `recv_frame`, but a malformed packet is dropped instead of
    /// returned as an error. Long-lived listeners must use this: one
    /// garbage datagram from anyone must not kill the node. Real I/O
    /// errors still propagate.
    pub async fn recv_valid_frame(&self) -> io::Result<(UdpFrame, SocketAddr)> {
        loop {
            match self.recv_frame().await {
                Ok(frame) => return Ok(frame),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub async fn send_ack(&self, target: SocketAddr, event_hash: [u8; 32]) -> io::Result<()> {
        let packet = encode_ack(event_hash);
        let _ = self.socket.send_to(&packet, target).await?;
        Ok(())
    }

    pub async fn send_discover(&self, target: SocketAddr) -> io::Result<()> {
        let packet = encode_discover();
        let _ = self.socket.send_to(&packet, target).await?;
        Ok(())
    }

    pub async fn send_here(&self, target: SocketAddr, addr: SocketAddr) -> io::Result<()> {
        let packet = encode_here(addr);
        let _ = self.socket.send_to(&packet, target).await?;
        Ok(())
    }

    pub async fn send_sync_request(&self, target: SocketAddr, since_ts_ms: u64) -> io::Result<()> {
        let packet = encode_sync_request(since_ts_ms);
        let _ = self.socket.send_to(&packet, target).await?;
        Ok(())
    }

    pub async fn send_sync_item(&self, target: SocketAddr, event: &SignedEvent) -> io::Result<()> {
        let packet =
            encode_sync_item(event).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let _ = self.socket.send_to(&packet, target).await?;
        Ok(())
    }
}

fn encode_event(event: &SignedEvent) -> Result<Vec<u8>, &'static str> {
    let sender = event.sender_id.as_bytes();
    if sender.is_empty() || sender.len() > 255 {
        return Err("REJECTED: invalid sender length");
    }
    if event.payload.is_empty() || event.payload.len() > 255 {
        return Err("REJECTED: invalid payload length");
    }
    if event.known_peers.len() > 8 {
        return Err("REJECTED: known_peers > 8");
    }

    let mut known_bytes_total = 1usize;
    for peer in &event.known_peers {
        let raw = peer.to_string();
        if raw.is_empty() || raw.len() > 255 {
            return Err("REJECTED: invalid known peer");
        }
        known_bytes_total = known_bytes_total.saturating_add(1 + raw.len());
    }

    let overhead = 1
        + 8
        + 8
        + 1
        + sender.len()
        + 32
        + 1
        + 32
        + 1
        + if event.crypto_nonce.is_some() { 24 } else { 0 }
        + 1
        + event.payload.len()
        + 32
        + 64
        + known_bytes_total;

    let mut out = Vec::with_capacity(overhead);
    out.push(PACKET_EVENT);
    out.extend_from_slice(&event.timestamp_utc_ms.to_le_bytes());
    out.extend_from_slice(&event.nonce.to_le_bytes());
    out.push(sender.len() as u8);
    out.extend_from_slice(sender);
    out.extend_from_slice(&event.content_hash);
    out.push(event.hops_remaining);
    out.extend_from_slice(&event.origin_event_hash);
    out.push(if event.crypto_nonce.is_some() { 1 } else { 0 });
    if let Some(nonce) = event.crypto_nonce {
        out.extend_from_slice(&nonce);
    }
    out.push(event.payload.len() as u8);
    out.extend_from_slice(&event.payload);
    out.extend_from_slice(&event.sender_pubkey);
    out.extend_from_slice(&event.signature);
    out.push(event.known_peers.len() as u8);
    for peer in &event.known_peers {
        let raw = peer.to_string();
        out.push(raw.len() as u8);
        out.extend_from_slice(raw.as_bytes());
    }
    Ok(out)
}

fn encode_sync_item(event: &SignedEvent) -> Result<Vec<u8>, &'static str> {
    let event_packet = encode_event(event)?;
    let mut out = Vec::with_capacity(event_packet.len());
    out.push(PACKET_SYNC_ITEM);
    out.extend_from_slice(&event_packet[1..]);
    Ok(out)
}

fn decode_event(buf: &[u8]) -> Result<SignedEvent, &'static str> {
    if buf.len() < 1 + 8 + 8 + 1 + 32 + 1 + 32 + 1 + 1 + 32 + 64 || buf[0] != PACKET_EVENT {
        return Err("REJECTED: invalid event packet");
    }

    let mut ts = [0u8; 8];
    ts.copy_from_slice(&buf[1..9]);
    let timestamp_utc_ms = u64::from_le_bytes(ts);

    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&buf[9..17]);
    let nonce = u64::from_le_bytes(nonce);

    let sender_len = buf[17] as usize;
    let sender_start = 18;
    let sender_end = sender_start + sender_len;
    if sender_end >= buf.len() {
        return Err("REJECTED: malformed sender");
    }
    let sender_id =
        std::str::from_utf8(&buf[sender_start..sender_end]).map_err(|_| "REJECTED: sender utf8")?;
    if sender_id.trim().is_empty() {
        return Err("REJECTED: empty sender");
    }

    let mut idx = sender_end;

    if idx + 32 + 1 + 32 + 1 > buf.len() {
        return Err("REJECTED: malformed content hash");
    }
    let mut content_hash = [0u8; 32];
    content_hash.copy_from_slice(&buf[idx..idx + 32]);
    idx += 32;

    let hops_remaining = buf[idx];
    idx += 1;

    let mut origin_event_hash = [0u8; 32];
    origin_event_hash.copy_from_slice(&buf[idx..idx + 32]);
    idx += 32;

    let crypto_flag = buf[idx];
    idx += 1;
    let crypto_nonce = match crypto_flag {
        0 => None,
        1 => {
            if idx + 24 > buf.len() {
                return Err("REJECTED: malformed crypto nonce");
            }
            let mut out = [0u8; 24];
            out.copy_from_slice(&buf[idx..idx + 24]);
            idx += 24;
            Some(out)
        }
        _ => return Err("REJECTED: invalid crypto flag"),
    };

    if idx >= buf.len() {
        return Err("REJECTED: malformed payload");
    }
    let payload_len = buf[idx] as usize;
    idx += 1;
    if payload_len == 0 || idx + payload_len > buf.len() {
        return Err("REJECTED: malformed payload");
    }
    let payload = buf[idx..idx + payload_len].to_vec();
    idx += payload_len;

    if idx + 32 + 64 > buf.len() {
        return Err("REJECTED: malformed signature envelope");
    }
    let mut sender_pubkey = [0u8; 32];
    sender_pubkey.copy_from_slice(&buf[idx..idx + 32]);
    idx += 32;

    let mut signature = [0u8; 64];
    signature.copy_from_slice(&buf[idx..idx + 64]);
    idx += 64;

    let mut known_peers = Vec::new();
    if idx < buf.len() {
        let peer_count = buf[idx] as usize;
        idx += 1;
        if peer_count > 8 {
            return Err("REJECTED: known_peers > 8");
        }
        for _ in 0..peer_count {
            if idx >= buf.len() {
                return Err("REJECTED: malformed known peer length");
            }
            let peer_len = buf[idx] as usize;
            idx += 1;
            if peer_len == 0 || idx + peer_len > buf.len() {
                return Err("REJECTED: malformed known peer payload");
            }
            let raw = std::str::from_utf8(&buf[idx..idx + peer_len])
                .map_err(|_| "REJECTED: known peer utf8")?;
            let addr = raw
                .parse::<SocketAddr>()
                .map_err(|_| "REJECTED: known peer socket addr")?;
            known_peers.push(addr);
            idx += peer_len;
        }
    }
    if idx != buf.len() {
        return Err("REJECTED: trailing payload");
    }

    Ok(SignedEvent {
        sender_id: sender_id.to_string(),
        timestamp_utc_ms,
        nonce,
        content_hash,
        origin_event_hash,
        hops_remaining,
        payload,
        crypto_nonce,
        sender_pubkey,
        signature,
        known_peers,
    })
}

fn encode_discover() -> [u8; 1] {
    [PACKET_DISCOVER]
}

fn encode_sync_request(since_ts_ms: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = PACKET_SYNC_REQUEST;
    out[1..].copy_from_slice(&since_ts_ms.to_le_bytes());
    out
}

fn encode_here(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32);
    out.push(PACKET_HERE);
    out.extend_from_slice(addr.to_string().as_bytes());
    out
}

fn decode_here(buf: &[u8]) -> Result<SocketAddr, &'static str> {
    if buf.len() <= 1 || buf[0] != PACKET_HERE {
        return Err("REJECTED: invalid here packet");
    }
    let raw = std::str::from_utf8(&buf[1..]).map_err(|_| "REJECTED: here utf8")?;
    raw.parse::<SocketAddr>()
        .map_err(|_| "REJECTED: here socket addr")
}

fn encode_ack(hash: [u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = PACKET_ACK;
    out[1..].copy_from_slice(&hash);
    out
}

fn decode_ack(buf: &[u8]) -> Result<[u8; 32], &'static str> {
    if buf.len() != 33 || buf[0] != PACKET_ACK {
        return Err("REJECTED: invalid ack packet");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[1..]);
    Ok(out)
}

fn decode_sync_request(buf: &[u8]) -> Result<SyncRequest, &'static str> {
    if buf.len() != 9 || buf[0] != PACKET_SYNC_REQUEST {
        return Err("REJECTED: invalid sync request packet");
    }
    let mut ts = [0u8; 8];
    ts.copy_from_slice(&buf[1..9]);
    Ok(SyncRequest {
        since_ts_ms: u64::from_le_bytes(ts),
    })
}

fn decode_frame(buf: &[u8]) -> Result<UdpFrame, &'static str> {
    if buf.is_empty() {
        return Err("REJECTED: empty packet");
    }
    match buf[0] {
        PACKET_EVENT => Ok(UdpFrame::Event(decode_event(buf)?)),
        PACKET_DISCOVER => {
            if buf.len() != 1 {
                return Err("REJECTED: invalid discover packet");
            }
            Ok(UdpFrame::Discover)
        }
        PACKET_HERE => Ok(UdpFrame::Here(decode_here(buf)?)),
        PACKET_SYNC_REQUEST => Ok(UdpFrame::SyncRequest(decode_sync_request(buf)?)),
        PACKET_SYNC_ITEM => {
            let mut event_packet = Vec::with_capacity(buf.len());
            event_packet.push(PACKET_EVENT);
            event_packet.extend_from_slice(&buf[1..]);
            Ok(UdpFrame::SyncItem(decode_event(&event_packet)?))
        }
        _ => Err("REJECTED: unknown packet type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recv_valid_frame_survives_malformed_packet() {
        let node = UdpNode::bind("127.0.0.1:0").await.expect("bind node");
        let sender = UdpNode::bind("127.0.0.1:0").await.expect("bind sender");
        let target = node.local_addr().expect("local addr");

        // One garbage datagram, then a valid frame: the listener must
        // drop the garbage and still deliver the valid frame.
        // Some sandboxes block UDP sends entirely (EPERM); the decode
        // rejection is covered below, so skip instead of false-failing.
        if sender
            .socket
            .send_to(&[0xFF, 0x00, 0x01], target)
            .await
            .is_err()
        {
            return;
        }
        sender.send_discover(target).await.expect("send discover");

        let (frame, from) = tokio::time::timeout(Duration::from_secs(2), node.recv_valid_frame())
            .await
            .expect("must not hang")
            .expect("must not error on garbage packet");
        assert_eq!(frame, UdpFrame::Discover);
        assert_eq!(from, sender.local_addr().expect("sender addr"));
    }

    #[test]
    fn decode_frame_rejects_garbage() {
        assert!(decode_frame(&[]).is_err());
        assert!(decode_frame(&[0xFF]).is_err());
        assert!(decode_frame(&[PACKET_SYNC_REQUEST, 1, 2]).is_err());
    }
}
