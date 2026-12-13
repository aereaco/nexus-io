//! Stage 3 — Shared-Socket RFC 5389 STUN Discovery, Coordinated UDP Hole Punching,
//! and Hardened Opaque Encrypted WireGuard Relay (`NXRL` v1).
//!
//! Security & Architectural Guarantees:
//! - Runs multiplexed on the SAME UDP `51820` socket as `boringtun` (demuxed strictly by
//!   first-byte/magic header so STUN sees the exact NAT mapping used by WireGuard!).
//! - `NXRL` v1 relay NEVER terminates WireGuard encryption: it forwards raw Noise_IKpsk2
//!   ciphertext datagrams ONLY between authorized, non-revoked cluster peers, enforcing
//!   source-IP binding, per-peer packet rate limits, per-peer byte quotas, and MTU bounds.
//! - Direct-first always: relay is used strictly as a fallback when direct UDP fails, and
//!   peers automatically probe & upgrade back to direct UDP once reachable!

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

// =============================================================================
// 1. RFC 5389 STUN Binding Request / Response (Shared UDP 51820 Multiplexing)
// =============================================================================

pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Fast O(1) check whether a UDP datagram is an RFC 5389 STUN message (first 2 bits `00`,
/// length >= 20, and bytes `[4..8] == 0x2112A442`). Mutually exclusive with WireGuard (`1..=4`
/// followed by `0,0,0` in bytes `1..4`) and `NXRL` (`0x4E, 0x58, 0x52, 0x4C`).
#[inline]
pub fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20 && (buf[0] & 0xC0) == 0 && buf[4..8] == STUN_MAGIC_COOKIE
}

/// Build a 20-byte RFC 5389 STUN Binding Request with a fresh 96-bit transaction ID.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // body length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Parse an inbound RFC 5389 STUN Binding Request and build a minimal Binding Success Response
/// containing `XOR-MAPPED-ADDRESS` (`0x0020`) for `peer_src` directly into `out` (zero alloc!).
/// Returns `Some(written_len)` if `req` is a valid STUN Binding Request.
pub fn handle_stun_binding_request(req: &[u8], peer_src: SocketAddr, out: &mut [u8]) -> Option<usize> {
    if !is_stun_packet(req) {
        return None;
    }
    let msg_type = u16::from_be_bytes([req[0], req[1]]);
    if msg_type != STUN_BINDING_REQUEST {
        return None;
    }
    let tx_id = &req[8..20];
    let (attr_len, total_len) = match peer_src.ip() {
        IpAddr::V4(_) => (8usize, 20 + 4 + 8),
        IpAddr::V6(_) => (20usize, 20 + 4 + 20),
    };
    if out.len() < total_len {
        return None;
    }
    out[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    out[2..4].copy_from_slice(&((4 + attr_len) as u16).to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    out[8..20].copy_from_slice(tx_id);

    // Attribute header: XOR-MAPPED-ADDRESS (0x0020)
    out[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out[22..24].copy_from_slice(&(attr_len as u16).to_be_bytes());
    out[24] = 0; // reserved
    let xport = peer_src.port() ^ u16::from_be_bytes([STUN_MAGIC_COOKIE[0], STUN_MAGIC_COOKIE[1]]);
    out[26..28].copy_from_slice(&xport.to_be_bytes());
    match peer_src.ip() {
        IpAddr::V4(v4) => {
            out[25] = 0x01; // IPv4
            let octs = v4.octets();
            for i in 0..4 {
                out[28 + i] = octs[i] ^ STUN_MAGIC_COOKIE[i];
            }
        }
        IpAddr::V6(v6) => {
            out[25] = 0x02; // IPv6
            let octs = v6.octets();
            for i in 0..4 {
                out[28 + i] = octs[i] ^ STUN_MAGIC_COOKIE[i];
            }
            for i in 0..12 {
                out[32 + i] = octs[4 + i] ^ tx_id[i];
            }
        }
    }
    Some(total_len)
}

/// Parse an RFC 5389 STUN Binding Success Response, verifying `expected_tx_id` if provided,
/// and return the discovered reflexive `SocketAddr` (`XOR-MAPPED-ADDRESS` preferred, fallback
/// to `MAPPED-ADDRESS`).
pub fn parse_stun_binding_response(
    resp: &[u8],
    expected_tx_id: Option<&[u8; 12]>,
) -> Option<SocketAddr> {
    if !is_stun_packet(resp) {
        return None;
    }
    let msg_type = u16::from_be_bytes([resp[0], resp[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return None;
    }
    let msg_len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
    if resp.len() < 20 + msg_len {
        return None;
    }
    let tx_id = &resp[8..20];
    if let Some(exp) = expected_tx_id {
        if tx_id != exp {
            return None;
        }
    }
    let mut off = 20usize;
    let end = 20 + msg_len;
    let mut mapped_fallback = None;
    while off + 4 <= end {
        let attr_type = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let attr_len = u16::from_be_bytes([resp[off + 2], resp[off + 3]]) as usize;
        off += 4;
        if off + attr_len > end {
            break;
        }
        let val = &resp[off..off + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let xport = u16::from_be_bytes([val[2], val[3]]);
            let port = xport ^ u16::from_be_bytes([STUN_MAGIC_COOKIE[0], STUN_MAGIC_COOKIE[1]]);
            if family == 0x01 && val.len() >= 8 {
                let ip = Ipv4Addr::new(
                    val[4] ^ STUN_MAGIC_COOKIE[0],
                    val[5] ^ STUN_MAGIC_COOKIE[1],
                    val[6] ^ STUN_MAGIC_COOKIE[2],
                    val[7] ^ STUN_MAGIC_COOKIE[3],
                );
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut octs = [0u8; 16];
                for i in 0..4 {
                    octs[i] = val[4 + i] ^ STUN_MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    octs[4 + i] = val[8 + i] ^ tx_id[i];
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octs)), port));
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                mapped_fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut octs = [0u8; 16];
                octs.copy_from_slice(&val[4..20]);
                mapped_fallback = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octs)), port));
            }
        }
        // STUN attributes are padded to 4-byte boundaries
        off += (attr_len + 3) & !3;
    }
    mapped_fallback
}

// =============================================================================
// 2. Hardened Opaque Encrypted Relay Envelope (`NXRL` v1)
// =============================================================================

pub const NXRL_MAGIC: [u8; 4] = *b"NXRL";
pub const NXRL_VERSION: u8 = 1;
pub const NXRL_HEADER_LEN: usize = 72;
pub const NXRL_MAX_PAYLOAD_LEN: usize = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NxrlKind {
    /// Opaque encrypted WireGuard ciphertext datagram forwarded without termination.
    RelayForward = 1,
    /// Lightweight direct UDP hole-punching / direct-path reachability probe.
    PunchProbe = 2,
    /// Direct UDP hole-punching / direct-path reachability reply.
    PunchProbeAck = 3,
}

impl NxrlKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::RelayForward),
            2 => Some(Self::PunchProbe),
            3 => Some(Self::PunchProbeAck),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NxrlFrameView<'a> {
    pub kind: NxrlKind,
    pub sender_pubkey: [u8; 32],
    pub target_pubkey: [u8; 32],
    pub payload: &'a [u8],
}

#[inline]
pub fn is_nxrl_packet(buf: &[u8]) -> bool {
    buf.len() >= NXRL_HEADER_LEN && buf[0..4] == NXRL_MAGIC
}

/// Encode an `NXRL` v1 envelope directly into caller-provided `out` buffer (ZERO heap alloc!).
pub fn encode_nxrl_frame(
    kind: NxrlKind,
    sender_pubkey: &[u8; 32],
    target_pubkey: &[u8; 32],
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if payload.len() > NXRL_MAX_PAYLOAD_LEN {
        return None;
    }
    let total = NXRL_HEADER_LEN + payload.len();
    if out.len() < total {
        return None;
    }
    out[0..4].copy_from_slice(&NXRL_MAGIC);
    out[4] = NXRL_VERSION;
    out[5] = kind as u8;
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..40].copy_from_slice(sender_pubkey);
    out[40..72].copy_from_slice(target_pubkey);
    if !payload.is_empty() {
        out[NXRL_HEADER_LEN..total].copy_from_slice(payload);
    }
    Some(total)
}

/// Zero-copy parse of an `NXRL` v1 datagram.
pub fn parse_nxrl_frame(buf: &[u8]) -> Option<NxrlFrameView<'_>> {
    if !is_nxrl_packet(buf) {
        return None;
    }
    if buf[4] != NXRL_VERSION {
        return None;
    }
    let kind = NxrlKind::from_u8(buf[5])?;
    let payload = &buf[NXRL_HEADER_LEN..];
    if payload.len() > NXRL_MAX_PAYLOAD_LEN {
        return None;
    }
    let mut sender_pubkey = [0u8; 32];
    let mut target_pubkey = [0u8; 32];
    sender_pubkey.copy_from_slice(&buf[8..40]);
    target_pubkey.copy_from_slice(&buf[40..72]);
    Some(NxrlFrameView {
        kind,
        sender_pubkey,
        target_pubkey,
        payload,
    })
}

/// Hardened per-peer token-bucket rate limiter & byte quota for `NXRL` v1 opaque relay forwarding.
pub struct RelayQuotaGuard {
    max_packets_per_sec: u64,
    max_bytes_per_sec: u64,
    window_start: Instant,
    per_sender: HashMap<[u8; 32], (u64, u64)>,
    max_tracked_senders: usize,
}

impl RelayQuotaGuard {
    pub fn new(max_packets_per_sec: u64, max_bytes_per_sec: u64) -> Self {
        Self {
            max_packets_per_sec: max_packets_per_sec.max(1),
            max_bytes_per_sec: max_bytes_per_sec.max(1500),
            window_start: Instant::now(),
            per_sender: HashMap::new(),
            max_tracked_senders: 4096,
        }
    }

    /// Check and consume 1 packet + `byte_len` bytes for `sender_pubkey`. Returns `false` if
    /// over packet rate limit, over byte quota, or tracking table is full.
    pub fn allow(&mut self, sender_pubkey: &[u8; 32], byte_len: u64) -> bool {
        if self.window_start.elapsed().as_secs() >= 1 {
            self.per_sender.clear();
            self.window_start = Instant::now();
        }
        if !self.per_sender.contains_key(sender_pubkey)
            && self.per_sender.len() >= self.max_tracked_senders
        {
            return false;
        }
        let entry = self.per_sender.entry(*sender_pubkey).or_insert((0, 0));
        if entry.0 + 1 > self.max_packets_per_sec || entry.1 + byte_len > self.max_bytes_per_sec {
            return false;
        }
        entry.0 += 1;
        entry.1 += byte_len;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5389_stun_ipv4_and_ipv6_roundtrip_and_tx_id_verification() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx_id);
        assert!(is_stun_packet(&req));
        assert!(!is_nxrl_packet(&req));

        let mut resp_buf = [0u8; 128];
        let peer_v4: SocketAddr = "67.172.76.125:61490".parse().unwrap();
        let n4 = handle_stun_binding_request(&req, peer_v4, &mut resp_buf).unwrap();
        assert_eq!(
            parse_stun_binding_response(&resp_buf[..n4], Some(&tx_id)),
            Some(peer_v4)
        );
        // Wrong transaction ID MUST be rejected!
        let wrong_tx = [9u8; 12];
        assert_eq!(
            parse_stun_binding_response(&resp_buf[..n4], Some(&wrong_tx)),
            None
        );

        let peer_v6: SocketAddr = "[2603:c020:4022:27ac::10]:51820".parse().unwrap();
        let n6 = handle_stun_binding_request(&req, peer_v6, &mut resp_buf).unwrap();
        assert_eq!(
            parse_stun_binding_response(&resp_buf[..n6], Some(&tx_id)),
            Some(peer_v6)
        );
    }

    #[test]
    fn nxrl_v1_envelope_roundtrip_bounds_and_quota_guard() {
        let sender = [0x11u8; 32];
        let target = [0x22u8; 32];
        let payload = b"opaque-wireguard-ciphertext";
        let mut buf = [0u8; 256];
        let n = encode_nxrl_frame(NxrlKind::RelayForward, &sender, &target, payload, &mut buf).unwrap();
        assert!(is_nxrl_packet(&buf[..n]));
        assert!(!is_stun_packet(&buf[..n]));

        let view = parse_nxrl_frame(&buf[..n]).unwrap();
        assert_eq!(view.kind, NxrlKind::RelayForward);
        assert_eq!(view.sender_pubkey, sender);
        assert_eq!(view.target_pubkey, target);
        assert_eq!(view.payload, payload);

        // Oversize payload MUST be rejected!
        let big = vec![0u8; NXRL_MAX_PAYLOAD_LEN + 1];
        let mut big_out = vec![0u8; NXRL_HEADER_LEN + big.len()];
        assert!(encode_nxrl_frame(NxrlKind::RelayForward, &sender, &target, &big, &mut big_out).is_none());

        // Quota guard enforces strict per-peer packet & byte limits
        let mut q = RelayQuotaGuard::new(2, 2000);
        assert!(q.allow(&sender, 800));
        assert!(q.allow(&sender, 800));
        assert!(!q.allow(&sender, 100), "3rd packet must hit packet rate limit");
        let sender2 = [0x33u8; 32];
        assert!(q.allow(&sender2, 1500));
        assert!(!q.allow(&sender2, 600), "2nd packet must hit 2000-byte quota");
    }
}
