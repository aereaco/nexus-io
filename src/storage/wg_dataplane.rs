//! Operational WireGuard L3 Data Plane (`boringtun` + OS TUN adapters).
//!
//! Architectural invariants:
//! - Single Rust `boringtun::noise::Tunn` packet engine shared across Linux (`/dev/net/tun`),
//!   Windows (`wintun-bindings`), and (Stage 4) Android (`VpnService` TUN fd).
//! - Explicit O(1) packet demultiplexing:
//!   - Every incoming UDP datagram passes through `RateLimiter::verify_packet()` FIRST (MAC1 check +
//!     MAC2 cookie challenge under load) before any Diffie-Hellman computation to prevent CPU exhaustion.
//!   - `HandshakeInit` (type 1): `parse_handshake_anon()` extracts initiator's 32-byte static pubkey
//!     -> O(1) lookup in `slot_by_pubkey` (unknown/revoked peers dropped immediately).
//!   - `HandshakeResponse` (type 2), `PacketCookieReply` (type 3), `PacketData` (type 4):
//!     O(1) lookup by `receiver_idx >> 8` in `peers_by_slot`.
//! - Strict cryptokey routing: decrypted inner IPv4/IPv6 packets MUST have a source address in the
//!   authenticated peer's `allowed_ips` list (preventing IP spoofing across peers).
//! - Explicit PSK rekey lifecycle: rotating a PQ PSK constructs a fresh `Tunn` with a new 24-bit
//!   slot index, swaps it atomically, initiates a fresh Noise_IKpsk2 handshake, and only promotes
//!   posture from `HybridPqPskPending` to `HybridPqPsk` once a live handshake completes after install.
//! - Per-peer `/128` IPv6 ULA and `/32` IPv4 host routes ONLY (never a blanket `100.64.0.0/10` route).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::security::now_ms;
use crate::storage::wg_nat_relay::{
    build_stun_binding_request, encode_nxrl_frame, handle_stun_binding_request, is_nxrl_packet,
    is_stun_packet, parse_nxrl_frame, parse_stun_binding_response, NxrlKind, RelayQuotaGuard,
};
use crate::storage::wireguard::WireGuardPqPosture;

pub const WG_DEFAULT_UDP_PORT: u16 = 51820;
pub const WG_TUN_MTU: u16 = 1280;
pub const WG_SCRATCH_BUF_LEN: usize = 2048;
/// Per-peer direct-RX hysteresis window: during a relayed->direct transition, in-flight relayed
/// packets arriving within 2s of a confirmed direct RX from THAT peer are still decrypted and
/// delivered (coexistence without packet loss) without flipping that peer back to `relayed`.
pub const RELAY_DOWNGRADE_HYSTERESIS_MS: u64 = 2_000;

/// Observable startup & runtime status of the local WireGuard overlay interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OverlayInterfaceState {
    Disabled,
    Initializing,
    Up {
        interface_name: String,
        overlay_ipv6: String,
        overlay_ipv4: String,
        udp_listen_port: u16,
        backend: String,
    },
    Degraded {
        reason: String,
    },
}

/// Observable per-peer live WireGuard tunnel telemetry (distinct from static OpenRaft metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerRuntimeStatus {
    pub node_id: String,
    pub wg_pubkey: String,
    pub endpoint: Option<String>,
    pub relay_endpoint: Option<String>,
    pub path_mode: String, // "direct" | "relayed" | "disconnected"
    pub allowed_ips: Vec<String>,
    pub state: String, // "disconnected" | "handshaking" | "connected"
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_rx_ms: u64,
    pub last_handshake_ms: Option<u64>,
    pub psk_epoch: u64,
    pub pq_handshake_confirmed: bool,
    pub pq_posture: WireGuardPqPosture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WgDataplaneSnapshot {
    pub interface_state: OverlayInterfaceState,
    pub peers: Vec<WgPeerRuntimeStatus>,
    pub rate_limited_packets: u64,
    pub unknown_peer_drops: u64,
    pub spoofed_src_drops: u64,
    pub relay_enabled: bool,
    pub relay_forwarded_packets: u64,
    pub relay_forwarded_bytes: u64,
    pub relay_auth_drops: u64,
    pub relay_rate_limited_drops: u64,
    pub stun_reflexive_endpoint: Option<String>,
    pub hole_punch_attempts: u64,
    pub direct_upgrades: u64,
}

/// Extract source IP address from a raw IPv4 or IPv6 packet header (zero allocation).
pub fn packet_src_ip(ip_packet: &[u8]) -> Option<IpAddr> {
    if ip_packet.is_empty() {
        return None;
    }
    match ip_packet[0] >> 4 {
        4 if ip_packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            ip_packet[12],
            ip_packet[13],
            ip_packet[14],
            ip_packet[15],
        ))),
        6 if ip_packet.len() >= 40 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&ip_packet[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Extract destination IP address from a raw IPv4 or IPv6 packet header (zero allocation).
pub fn packet_dst_ip(ip_packet: &[u8]) -> Option<IpAddr> {
    if ip_packet.is_empty() {
        return None;
    }
    match ip_packet[0] >> 4 {
        4 if ip_packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            ip_packet[16],
            ip_packet[17],
            ip_packet[18],
            ip_packet[19],
        ))),
        6 if ip_packet.len() >= 40 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&ip_packet[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

// =============================================================================
// 1. Core `boringtun` Multi-Peer Packet Engine (Cross-Platform, Feature `net-vpn`)
// =============================================================================

#[cfg(feature = "net-vpn")]
pub mod engine {
    use super::*;
    use base64::{engine::general_purpose, Engine as _};
    use boringtun::noise::handshake::parse_handshake_anon;
    use boringtun::noise::rate_limiter::RateLimiter;
    use boringtun::noise::{Packet, Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use crate::security::KemAlgorithm;

    /// Desired peer specification synced from OpenRaft `overlay_peers` + PQ PSK state.
    #[derive(Debug, Clone)]
    pub struct WgPeerSpec {
        pub node_id: String,
        pub pubkey: [u8; 32],
        pub allowed_ips: Vec<IpAddr>,
        pub endpoint: Option<SocketAddr>,
        pub preshared_key: Option<[u8; 32]>,
        pub psk_epoch: u64,
        pub kem_alg: Option<KemAlgorithm>,
        pub rotated_at_ms: u64,
    }

    pub enum OutboundAction<'a> {
        SendUdp { dst: SocketAddr, packet: &'a [u8] },
        Drop,
    }

    pub enum InboundAction<'a> {
        WriteToTun { packet: &'a [u8] },
        SendUdp { dst: SocketAddr, packet: &'a [u8] },
        Drop,
    }

    struct WgPeerSlot {
        _slot_id: u32,
        node_id: String,
        pubkey: [u8; 32],
        pubkey_b64: String,
        allowed_ips: Vec<IpAddr>,
        endpoint: Option<SocketAddr>,
        relay_endpoint: Option<SocketAddr>,
        using_relay: bool,
        direct_tx_since_rx: Option<Instant>,
        last_direct_rx_ms: u64,
        last_punch_probe: Instant,
        tunn: Tunn,
        preshared_key: Option<[u8; 32]>,
        psk_epoch: u64,
        kem_alg: Option<KemAlgorithm>,
        psk_installed_at_ms: Option<u64>,
        psk_installed_instant: Option<Instant>,
        handshake_confirmed_at_ms: Option<u64>,
        tx_packets: u64,
        rx_packets: u64,
        tx_bytes: u64,
        rx_bytes: u64,
        last_rx_ms: u64,
        last_handshake_ms: Option<u64>,
    }

    impl WgPeerSlot {
        fn current_posture(&self) -> WireGuardPqPosture {
            match (self.preshared_key, self.kem_alg, self.psk_installed_at_ms) {
                (Some(_), Some(alg), Some(rot_ms)) => {
                    if let Some(conf_ms) = self.handshake_confirmed_at_ms {
                        WireGuardPqPosture::HybridPqPsk {
                            kem_alg: alg,
                            psk_epoch: self.psk_epoch,
                            rotated_at_ms: rot_ms,
                            handshake_confirmed_at_ms: conf_ms,
                        }
                    } else {
                        WireGuardPqPosture::HybridPqPskPending {
                            kem_alg: alg,
                            psk_epoch: self.psk_epoch,
                            rotated_at_ms: rot_ms,
                        }
                    }
                }
                _ => WireGuardPqPosture::ClassicalOnly,
            }
        }

        fn refresh_handshake_confirmation(&mut self) {
            let (since_hs, _, _, _, _) = self.tunn.stats();
            if let Some(age) = since_hs {
                let now = now_ms();
                self.last_handshake_ms = Some(now.saturating_sub(age.as_millis() as u64));
                // Confirm PQ PSK active ONLY if a WireGuard Noise_IKpsk2 handshake completed
                // AFTER this Tunn was instantiated with the PSK!
                if self.preshared_key.is_some() && self.handshake_confirmed_at_ms.is_none() {
                    if let Some(inst) = self.psk_installed_instant {
                        if age <= inst.elapsed().saturating_add(Duration::from_millis(50)) {
                            self.handshake_confirmed_at_ms = Some(now);
                        }
                    }
                }
            }
        }

        fn should_accept_relay_downgrade(&self, now: u64) -> bool {
            self.last_direct_rx_ms == 0
                || now.saturating_sub(self.last_direct_rx_ms) >= RELAY_DOWNGRADE_HYSTERESIS_MS
        }

        fn status(&self) -> WgPeerRuntimeStatus {
            let connected = self
                .tunn
                .stats()
                .0
                .is_some_and(|age| age < Duration::from_secs(180));
            let state = if connected {
                "connected"
            } else if self.endpoint.is_some() {
                "handshaking"
            } else {
                "disconnected"
            };
            let path_mode = if !connected {
                "disconnected"
            } else if self.using_relay {
                "relayed"
            } else {
                "direct"
            };
            WgPeerRuntimeStatus {
                node_id: self.node_id.clone(),
                wg_pubkey: self.pubkey_b64.clone(),
                endpoint: self.endpoint.map(|e| e.to_string()),
                relay_endpoint: self.relay_endpoint.map(|e| e.to_string()),
                path_mode: path_mode.to_string(),
                allowed_ips: self.allowed_ips.iter().map(|ip| ip.to_string()).collect(),
                state: state.to_string(),
                tx_packets: self.tx_packets,
                rx_packets: self.rx_packets,
                tx_bytes: self.tx_bytes,
                rx_bytes: self.rx_bytes,
                last_rx_ms: self.last_rx_ms,
                last_handshake_ms: self.last_handshake_ms,
                psk_epoch: self.psk_epoch,
                pq_handshake_confirmed: self.handshake_confirmed_at_ms.is_some(),
                pq_posture: self.current_posture(),
            }
        }
    }

    pub struct WgPacketEngine {
        static_private: StaticSecret,
        static_public: PublicKey,
        rate_limiter: Arc<RateLimiter>,
        peers_by_slot: BTreeMap<u32, WgPeerSlot>,
        slot_by_pubkey: HashMap<[u8; 32], u32>,
        slot_by_node_id: HashMap<String, u32>,
        slot_by_ip: HashMap<IpAddr, u32>,
        next_slot_id: u32,
        last_rate_reset: Instant,
        pub rate_limited_packets: u64,
        pub unknown_peer_drops: u64,
        pub spoofed_src_drops: u64,
        // Stage 3: Shared-socket STUN, coordinated hole punching & hardened NXRL v1 opaque relay
        pub relay_enabled: bool,
        relay_quota: RelayQuotaGuard,
        default_relay_endpoint: Option<SocketAddr>,
        pub relay_forwarded_packets: u64,
        pub relay_forwarded_bytes: u64,
        pub relay_auth_drops: u64,
        pub relay_rate_limited_drops: u64,
        stun_server: Option<SocketAddr>,
        pending_stun_tx: Option<[u8; 12]>,
        pub stun_reflexive_endpoint: Option<SocketAddr>,
        last_stun_probe: Option<Instant>,
        pub hole_punch_attempts: u64,
        pub direct_upgrades: u64,
    }

    impl WgPacketEngine {
        pub fn new(static_private_bytes: [u8; 32], handshake_rate_limit_per_sec: u64) -> Self {
            let static_private = StaticSecret::from(static_private_bytes);
            let static_public = PublicKey::from(&static_private);
            let rate_limiter = Arc::new(RateLimiter::new(
                &static_public,
                handshake_rate_limit_per_sec.max(10),
            ));
            Self {
                static_private,
                static_public,
                rate_limiter,
                peers_by_slot: BTreeMap::new(),
                slot_by_pubkey: HashMap::new(),
                slot_by_node_id: HashMap::new(),
                slot_by_ip: HashMap::new(),
                next_slot_id: 1,
                last_rate_reset: Instant::now(),
                rate_limited_packets: 0,
                unknown_peer_drops: 0,
                spoofed_src_drops: 0,
                relay_enabled: false,
                relay_quota: RelayQuotaGuard::new(2_000, 4 * 1024 * 1024),
                default_relay_endpoint: None,
                relay_forwarded_packets: 0,
                relay_forwarded_bytes: 0,
                relay_auth_drops: 0,
                relay_rate_limited_drops: 0,
                stun_server: None,
                pending_stun_tx: None,
                stun_reflexive_endpoint: None,
                last_stun_probe: None,
                hole_punch_attempts: 0,
                direct_upgrades: 0,
            }
        }

        pub fn set_relay_enabled(&mut self, enabled: bool) {
            self.relay_enabled = enabled;
        }

        pub fn set_relay_quotas(&mut self, max_packets_per_sec: u64, max_bytes_per_sec: u64) {
            self.relay_quota = RelayQuotaGuard::new(max_packets_per_sec, max_bytes_per_sec);
        }

        pub fn set_default_relay_endpoint(&mut self, ep: Option<SocketAddr>) {
            self.default_relay_endpoint = ep;
            for peer in self.peers_by_slot.values_mut() {
                // Never assign a node's own endpoint as its relay!
                if peer.endpoint == ep {
                    peer.relay_endpoint = None;
                } else {
                    peer.relay_endpoint = ep;
                }
            }
        }

        pub fn set_stun_server(&mut self, ep: Option<SocketAddr>) {
            self.stun_server = ep;
        }

        /// Force a peer into/out of relay fallback immediately (primarily for deterministic testing).
        pub fn set_peer_using_relay(&mut self, node_id: &str, using_relay: bool) -> bool {
            let Some(&sid) = self.slot_by_node_id.get(node_id) else {
                return false;
            };
            if let Some(p) = self.peers_by_slot.get_mut(&sid) {
                p.using_relay = using_relay && p.relay_endpoint.is_some();
                true
            } else {
                false
            }
        }

        pub fn public_key_bytes(&self) -> [u8; 32] {
            *self.static_public.as_bytes()
        }

        fn alloc_slot_id(&mut self) -> u32 {
            // BoringTun encodes peer index into upper 24 bits (`index << 8`)
            let mut id = self.next_slot_id;
            loop {
                id = if id >= 0x00FF_FFFE { 1 } else { id + 1 };
                if !self.peers_by_slot.contains_key(&id) {
                    self.next_slot_id = id;
                    return id;
                }
            }
        }

        /// Add, update, or explicitly rekey a peer. Returns `true` if a new `Tunn` was created
        /// (new peer or rotated PSK/pubkey) and the caller should initiate a fresh handshake.
        pub fn upsert_peer(&mut self, spec: WgPeerSpec) -> Result<bool> {
            // If peer already exists with identical pubkey and identical PSK, update endpoint/routes in-place!
            if let Some(&existing_slot) = self.slot_by_node_id.get(&spec.node_id) {
                let same_crypto = self.peers_by_slot.get(&existing_slot).is_some_and(|p| {
                    p.pubkey == spec.pubkey
                        && p.preshared_key == spec.preshared_key
                        && p.psk_epoch == spec.psk_epoch
                });
                if same_crypto {
                    let old_ips = self
                        .peers_by_slot
                        .get(&existing_slot)
                        .map(|p| p.allowed_ips.clone())
                        .unwrap_or_default();
                    for ip in old_ips {
                        if self.slot_by_ip.get(&ip) == Some(&existing_slot) {
                            self.slot_by_ip.remove(&ip);
                        }
                    }
                    if let Some(p) = self.peers_by_slot.get_mut(&existing_slot) {
                        // Standard WireGuard roaming rule: NEVER clobber a live, cryptographically
                        // authenticated NAT/roaming endpoint (fresh RX within 180s) with a stale
                        // directory or private-LAN metadata endpoint during periodic reconciliation!
                        let has_fresh_auth_ep = p.endpoint.is_some()
                            && p.last_rx_ms > 0
                            && now_ms().saturating_sub(p.last_rx_ms) < 180_000;
                        if spec.endpoint.is_some() && !has_fresh_auth_ep {
                            p.endpoint = spec.endpoint;
                        }
                        p.allowed_ips = spec.allowed_ips.clone();
                    }
                    for ip in &spec.allowed_ips {
                        self.slot_by_ip.insert(*ip, existing_slot);
                    }
                    return Ok(false);
                }
                // Pubkey or PSK changed -> explicitly tear down old slot & construct fresh Tunn with new index!
                // Preserve a fresh authenticated NAT/roaming endpoint across PQ PSK rekey!
                let (preserved_ep, preserved_fresh) = self
                    .peers_by_slot
                    .get(&existing_slot)
                    .map(|p| {
                        let fresh = p.endpoint.is_some()
                            && p.last_rx_ms > 0
                            && now_ms().saturating_sub(p.last_rx_ms) < 180_000;
                        (p.endpoint, fresh)
                    })
                    .unwrap_or((None, false));
                let _ = self.remove_peer(&spec.node_id);
                let mut updated = spec;
                if preserved_fresh || updated.endpoint.is_none() {
                    updated.endpoint = preserved_ep;
                }
                return self.insert_fresh_peer(updated).map(|_| true);
            }
            self.insert_fresh_peer(spec).map(|_| true)
        }

        fn insert_fresh_peer(&mut self, spec: WgPeerSpec) -> Result<u32> {
            let slot_id = self.alloc_slot_id();
            let peer_pub = PublicKey::from(spec.pubkey);
            let tunn = Tunn::new(
                self.static_private.clone(),
                peer_pub,
                spec.preshared_key,
                Some(25),
                slot_id,
                Some(self.rate_limiter.clone()),
            );
            let psk_installed_at_ms = spec.preshared_key.map(|_| {
                if spec.rotated_at_ms > 0 {
                    spec.rotated_at_ms
                } else {
                    now_ms()
                }
            });
            let psk_installed_instant = spec.preshared_key.map(|_| Instant::now());
            let relay_ep = if spec.endpoint == self.default_relay_endpoint {
                None
            } else {
                self.default_relay_endpoint
            };
            let slot = WgPeerSlot {
                _slot_id: slot_id,
                node_id: spec.node_id.clone(),
                pubkey: spec.pubkey,
                pubkey_b64: general_purpose::STANDARD.encode(spec.pubkey),
                allowed_ips: spec.allowed_ips.clone(),
                endpoint: spec.endpoint,
                relay_endpoint: relay_ep,
                using_relay: false,
                direct_tx_since_rx: None,
                last_direct_rx_ms: 0,
                last_punch_probe: Instant::now() - Duration::from_secs(10),
                tunn,
                preshared_key: spec.preshared_key,
                psk_epoch: spec.psk_epoch,
                kem_alg: spec.kem_alg,
                psk_installed_at_ms,
                psk_installed_instant,
                handshake_confirmed_at_ms: None,
                tx_packets: 0,
                rx_packets: 0,
                tx_bytes: 0,
                rx_bytes: 0,
                last_rx_ms: 0,
                last_handshake_ms: None,
            };
            self.slot_by_node_id.insert(spec.node_id, slot_id);
            self.slot_by_pubkey.insert(spec.pubkey, slot_id);
            for ip in &spec.allowed_ips {
                self.slot_by_ip.insert(*ip, slot_id);
            }
            self.peers_by_slot.insert(slot_id, slot);
            Ok(slot_id)
        }

        /// Immediately evict a peer (e.g. on OpenRaft key revocation).
        pub fn remove_peer(&mut self, node_id: &str) -> bool {
            let Some(slot_id) = self.slot_by_node_id.remove(node_id) else {
                return false;
            };
            if let Some(peer) = self.peers_by_slot.remove(&slot_id) {
                self.slot_by_pubkey.remove(&peer.pubkey);
                for ip in &peer.allowed_ips {
                    if self.slot_by_ip.get(ip) == Some(&slot_id) {
                        self.slot_by_ip.remove(ip);
                    }
                }
                true
            } else {
                false
            }
        }

        /// Format an explicit Noise_IKpsk2 Handshake Initiation for `node_id`.
        pub fn format_handshake_for_peer<'a>(
            &mut self,
            node_id: &str,
            scratch: &'a mut [u8],
        ) -> Option<(SocketAddr, &'a [u8])> {
            let local_pub = self.public_key_bytes();
            let &slot_id = self.slot_by_node_id.get(node_id)?;
            let peer = self.peers_by_slot.get_mut(&slot_id)?;
            if peer.using_relay {
                let relay_ep = peer.relay_endpoint?;
                let mut inner = [0u8; 256];
                if let TunnResult::WriteToNetwork(pkt) = peer.tunn.format_handshake_initiation(&mut inner, true) {
                    let n = encode_nxrl_frame(NxrlKind::RelayForward, &local_pub, &peer.pubkey, pkt, scratch)?;
                    return Some((relay_ep, &scratch[..n]));
                }
                return None;
            }
            let dst = peer.endpoint?;
            match peer.tunn.format_handshake_initiation(scratch, true) {
                TunnResult::WriteToNetwork(pkt) => Some((dst, pkt)),
                _ => None,
            }
        }

        /// Encapsulate an outbound IPv4/IPv6 packet from the OS TUN into an encrypted WireGuard UDP packet.
        /// Direct-first always (`0` heap allocations); only wraps in `NXRL` v1 opaque relay when
        /// `peer.using_relay` is active after direct UDP failure!
        pub fn encapsulate_outbound<'a>(
            &mut self,
            ip_packet: &[u8],
            scratch: &'a mut [u8],
        ) -> OutboundAction<'a> {
            let local_pub = self.public_key_bytes();
            let Some(dst_ip) = packet_dst_ip(ip_packet) else {
                return OutboundAction::Drop;
            };
            let Some(&slot_id) = self.slot_by_ip.get(&dst_ip) else {
                return OutboundAction::Drop;
            };
            let Some(peer) = self.peers_by_slot.get_mut(&slot_id) else {
                return OutboundAction::Drop;
            };
            if peer.using_relay {
                let Some(relay_ep) = peer.relay_endpoint else {
                    return OutboundAction::Drop;
                };
                let mut inner = [0u8; WG_SCRATCH_BUF_LEN];
                match peer.tunn.encapsulate(ip_packet, &mut inner) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let Some(n) = encode_nxrl_frame(
                            NxrlKind::RelayForward,
                            &local_pub,
                            &peer.pubkey,
                            pkt,
                            scratch,
                        ) else {
                            return OutboundAction::Drop;
                        };
                        peer.tx_packets = peer.tx_packets.saturating_add(1);
                        peer.tx_bytes = peer.tx_bytes.saturating_add(ip_packet.len() as u64);
                        return OutboundAction::SendUdp {
                            dst: relay_ep,
                            packet: &scratch[..n],
                        };
                    }
                    _ => return OutboundAction::Drop,
                }
            }
            let Some(dst_addr) = peer.endpoint else {
                return OutboundAction::Drop;
            };
            match peer.tunn.encapsulate(ip_packet, scratch) {
                TunnResult::WriteToNetwork(pkt) => {
                    peer.tx_packets = peer.tx_packets.saturating_add(1);
                    peer.tx_bytes = peer.tx_bytes.saturating_add(ip_packet.len() as u64);
                    peer.direct_tx_since_rx.get_or_insert_with(Instant::now);
                    OutboundAction::SendUdp {
                        dst: dst_addr,
                        packet: pkt,
                    }
                }
                _ => OutboundAction::Drop,
            }
        }

        /// Process an incoming UDP datagram on the shared WireGuard port (`51820`), cleanly demuxing:
        /// 1. RFC 5389 STUN Binding Request / Response
        /// 2. `NXRL` v1 Opaque Encrypted Relay / Direct Hole-Punch Probes
        /// 3. Direct WireGuard Noise_IKpsk2 packets (RateLimiter -> O(1) demux -> cryptokey routing)
        pub fn decapsulate_inbound<'a>(
            &mut self,
            src: SocketAddr,
            datagram: &[u8],
            scratch: &'a mut [u8],
        ) -> InboundAction<'a> {
            // 0A. RFC 5389 STUN shared-socket multiplexing
            if is_stun_packet(datagram) {
                if let Some(n) = handle_stun_binding_request(datagram, src, scratch) {
                    return InboundAction::SendUdp {
                        dst: src,
                        packet: &scratch[..n],
                    };
                }
                if let Some(mapped) =
                    parse_stun_binding_response(datagram, self.pending_stun_tx.as_ref())
                {
                    self.stun_reflexive_endpoint = Some(mapped);
                    self.pending_stun_tx = None;
                }
                return InboundAction::Drop;
            }

            // 0B. Hardened `NXRL` v1 Opaque Relay & Direct Hole-Punch Probe multiplexing
            let mut relay_return_ctx: Option<(SocketAddr, [u8; 32])> = None;
            let wg_datagram: &[u8] = if is_nxrl_packet(datagram) {
                let local_pub = self.public_key_bytes();
                let Some(frame) = parse_nxrl_frame(datagram) else {
                    self.relay_auth_drops = self.relay_auth_drops.saturating_add(1);
                    return InboundAction::Drop;
                };
                match frame.kind {
                    NxrlKind::PunchProbe => {
                        if frame.target_pubkey == local_pub
                            && self.slot_by_pubkey.contains_key(&frame.sender_pubkey)
                        {
                            if let Some(n) = encode_nxrl_frame(
                                NxrlKind::PunchProbeAck,
                                &local_pub,
                                &frame.sender_pubkey,
                                &[],
                                scratch,
                            ) {
                                return InboundAction::SendUdp {
                                    dst: src,
                                    packet: &scratch[..n],
                                };
                            }
                        }
                        return InboundAction::Drop;
                    }
                    NxrlKind::PunchProbeAck => {
                        if frame.target_pubkey == local_pub {
                            if let Some(&sid) = self.slot_by_pubkey.get(&frame.sender_pubkey) {
                                if let Some(peer) = self.peers_by_slot.get_mut(&sid) {
                                    peer.endpoint = Some(src);
                                    peer.last_direct_rx_ms = now_ms();
                                    peer.direct_tx_since_rx = None;
                                    if peer.using_relay {
                                        peer.using_relay = false;
                                        self.direct_upgrades =
                                            self.direct_upgrades.saturating_add(1);
                                        // Trigger an immediate direct WireGuard handshake/keepalive
                                        if let TunnResult::WriteToNetwork(pkt) =
                                            peer.tunn.format_handshake_initiation(scratch, false)
                                        {
                                            return InboundAction::SendUdp {
                                                dst: src,
                                                packet: pkt,
                                            };
                                        }
                                    }
                                }
                            }
                        }
                        return InboundAction::Drop;
                    }
                    NxrlKind::RelayForward => {
                        if frame.target_pubkey == local_pub {
                            // Destined for THIS node via opaque relay! Verify sender is authorized.
                            if !self.slot_by_pubkey.contains_key(&frame.sender_pubkey) {
                                self.relay_auth_drops = self.relay_auth_drops.saturating_add(1);
                                return InboundAction::Drop;
                            }
                            relay_return_ctx = Some((src, frame.sender_pubkey));
                            frame.payload
                        } else {
                            // WE are acting as an opaque encrypted relay anchor (NEVER decrypts WG!)
                            if !self.relay_enabled {
                                self.relay_auth_drops = self.relay_auth_drops.saturating_add(1);
                                return InboundAction::Drop;
                            }
                            let Some(&sender_sid) = self.slot_by_pubkey.get(&frame.sender_pubkey)
                            else {
                                self.relay_auth_drops = self.relay_auth_drops.saturating_add(1);
                                return InboundAction::Drop;
                            };
                            let Some(&target_sid) = self.slot_by_pubkey.get(&frame.target_pubkey)
                            else {
                                self.relay_auth_drops = self.relay_auth_drops.saturating_add(1);
                                return InboundAction::Drop;
                            };
                            // Strict source-IP binding: sender must match its authenticated peer IP!
                            let sender_ip_ok = self
                                .peers_by_slot
                                .get(&sender_sid)
                                .and_then(|p| p.endpoint)
                                .is_some_and(|ep| ep.ip() == src.ip());
                            if !sender_ip_ok {
                                self.relay_auth_drops = self.relay_auth_drops.saturating_add(1);
                                return InboundAction::Drop;
                            }
                            // Strict per-peer packet rate limit + byte quota!
                            if !self
                                .relay_quota
                                .allow(&frame.sender_pubkey, datagram.len() as u64)
                            {
                                self.relay_rate_limited_drops =
                                    self.relay_rate_limited_drops.saturating_add(1);
                                return InboundAction::Drop;
                            }
                            let Some(target_ep) =
                                self.peers_by_slot.get(&target_sid).and_then(|p| p.endpoint)
                            else {
                                return InboundAction::Drop;
                            };
                            if datagram.len() > scratch.len() {
                                return InboundAction::Drop;
                            }
                            scratch[..datagram.len()].copy_from_slice(datagram);
                            self.relay_forwarded_packets =
                                self.relay_forwarded_packets.saturating_add(1);
                            self.relay_forwarded_bytes = self
                                .relay_forwarded_bytes
                                .saturating_add(datagram.len() as u64);
                            return InboundAction::SendUdp {
                                dst: target_ep,
                                packet: &scratch[..datagram.len()],
                            };
                        }
                    }
                }
            } else {
                datagram
            };

            // 1. Verify MAC1 & enforce MAC2 cookie rate limiting BEFORE any DH computation!
            let mut rl_buf = [0u8; 256];
            let parsed = match self
                .rate_limiter
                .verify_packet(Some(src.ip()), wg_datagram, &mut rl_buf)
            {
                Ok(p) => p,
                Err(TunnResult::WriteToNetwork(cookie_reply)) => {
                    self.rate_limited_packets = self.rate_limited_packets.saturating_add(1);
                    let len = cookie_reply.len();
                    if len > scratch.len() {
                        return InboundAction::Drop;
                    }
                    scratch[..len].copy_from_slice(cookie_reply);
                    return InboundAction::SendUdp {
                        dst: src,
                        packet: &scratch[..len],
                    };
                }
                Err(_) => {
                    self.unknown_peer_drops = self.unknown_peer_drops.saturating_add(1);
                    return InboundAction::Drop;
                }
            };

            // 2. O(1) Peer selection across all 4 WireGuard packet types:
            let slot_id = match parsed {
                Packet::HandshakeInit(init) => {
                    match parse_handshake_anon(&self.static_private, &self.static_public, &init) {
                        Ok(half) => match self.slot_by_pubkey.get(&half.peer_static_public) {
                            Some(&sid) => sid,
                            None => {
                                self.unknown_peer_drops = self.unknown_peer_drops.saturating_add(1);
                                return InboundAction::Drop;
                            }
                        },
                        Err(_) => {
                            self.unknown_peer_drops = self.unknown_peer_drops.saturating_add(1);
                            return InboundAction::Drop;
                        }
                    }
                }
                Packet::HandshakeResponse(resp) => {
                    let sid = resp.receiver_idx >> 8;
                    if !self.peers_by_slot.contains_key(&sid) {
                        self.unknown_peer_drops = self.unknown_peer_drops.saturating_add(1);
                        return InboundAction::Drop;
                    }
                    sid
                }
                Packet::PacketCookieReply(cookie) => {
                    let sid = cookie.receiver_idx >> 8;
                    if !self.peers_by_slot.contains_key(&sid) {
                        self.unknown_peer_drops = self.unknown_peer_drops.saturating_add(1);
                        return InboundAction::Drop;
                    }
                    sid
                }
                Packet::PacketData(data) => {
                    let sid = data.receiver_idx >> 8;
                    if !self.peers_by_slot.contains_key(&sid) {
                        self.unknown_peer_drops = self.unknown_peer_drops.saturating_add(1);
                        return InboundAction::Drop;
                    }
                    sid
                }
            };

            let local_pub = self.public_key_bytes();
            let Some(peer) = self.peers_by_slot.get_mut(&slot_id) else {
                return InboundAction::Drop;
            };

            // 3. Hand packet to the matched peer's `Tunn::decapsulate`:
            let mut inner_reply = [0u8; WG_SCRATCH_BUF_LEN];
            let res = if relay_return_ctx.is_some() {
                // Use separate stack buffer for relayed replies so we can wrap in `NXRL` into `scratch`
                match peer.tunn.decapsulate(Some(src.ip()), wg_datagram, &mut inner_reply) {
                    TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
                        let Some(inner_src) = packet_src_ip(pkt) else {
                            self.spoofed_src_drops = self.spoofed_src_drops.saturating_add(1);
                            return InboundAction::Drop;
                        };
                        if !peer.allowed_ips.contains(&inner_src) {
                            self.spoofed_src_drops = self.spoofed_src_drops.saturating_add(1);
                            return InboundAction::Drop;
                        }
                        let len = pkt.len();
                        if len > scratch.len() {
                            return InboundAction::Drop;
                        }
                        scratch[..len].copy_from_slice(pkt);
                        let now = now_ms();
                        peer.rx_packets = peer.rx_packets.saturating_add(1);
                        peer.rx_bytes = peer.rx_bytes.saturating_add(len as u64);
                        peer.last_rx_ms = now;
                        if peer.should_accept_relay_downgrade(now) {
                            peer.using_relay = true;
                        }
                        peer.refresh_handshake_confirmation();
                        return InboundAction::WriteToTun {
                            packet: &scratch[..len],
                        };
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        let now = now_ms();
                        peer.last_rx_ms = now;
                        if peer.should_accept_relay_downgrade(now) {
                            peer.using_relay = true;
                        }
                        peer.refresh_handshake_confirmation();
                        let (relay_ep, sender_pk) = relay_return_ctx.unwrap();
                        if let Some(n) = encode_nxrl_frame(
                            NxrlKind::RelayForward,
                            &local_pub,
                            &sender_pk,
                            pkt,
                            scratch,
                        ) {
                            return InboundAction::SendUdp {
                                dst: relay_ep,
                                packet: &scratch[..n],
                            };
                        }
                        return InboundAction::Drop;
                    }
                    TunnResult::Done => {
                        let now = now_ms();
                        peer.last_rx_ms = now;
                        if peer.should_accept_relay_downgrade(now) {
                            peer.using_relay = true;
                        }
                        peer.refresh_handshake_confirmation();
                        return InboundAction::Drop;
                    }
                    TunnResult::Err(_) => return InboundAction::Drop,
                }
            } else {
                peer.tunn.decapsulate(Some(src.ip()), wg_datagram, scratch)
            };

            match res {
                TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
                    // Cryptokey routing enforcement: verify inner source IP belongs to this peer!
                    let Some(inner_src) = packet_src_ip(pkt) else {
                        self.spoofed_src_drops = self.spoofed_src_drops.saturating_add(1);
                        return InboundAction::Drop;
                    };
                    if !peer.allowed_ips.contains(&inner_src) {
                        self.spoofed_src_drops = self.spoofed_src_drops.saturating_add(1);
                        return InboundAction::Drop;
                    }
                    let now = now_ms();
                    peer.endpoint = Some(src);
                    peer.rx_packets = peer.rx_packets.saturating_add(1);
                    peer.rx_bytes = peer.rx_bytes.saturating_add(pkt.len() as u64);
                    peer.last_rx_ms = now;
                    peer.last_direct_rx_ms = now;
                    peer.direct_tx_since_rx = None;
                    if peer.using_relay {
                        peer.using_relay = false;
                        self.direct_upgrades = self.direct_upgrades.saturating_add(1);
                    }
                    peer.refresh_handshake_confirmation();
                    InboundAction::WriteToTun { packet: pkt }
                }
                TunnResult::WriteToNetwork(pkt) => {
                    let now = now_ms();
                    peer.endpoint = Some(src);
                    peer.last_rx_ms = now;
                    peer.last_direct_rx_ms = now;
                    peer.direct_tx_since_rx = None;
                    if peer.using_relay {
                        peer.using_relay = false;
                        self.direct_upgrades = self.direct_upgrades.saturating_add(1);
                    }
                    peer.refresh_handshake_confirmation();
                    InboundAction::SendUdp {
                        dst: src,
                        packet: pkt,
                    }
                }
                TunnResult::Done => {
                    let now = now_ms();
                    peer.endpoint = Some(src);
                    peer.last_rx_ms = now;
                    peer.last_direct_rx_ms = now;
                    peer.direct_tx_since_rx = None;
                    if peer.using_relay {
                        peer.using_relay = false;
                        self.direct_upgrades = self.direct_upgrades.saturating_add(1);
                    }
                    peer.refresh_handshake_confirmation();
                    InboundAction::Drop
                }
                TunnResult::Err(_) => InboundAction::Drop,
            }
        }

        /// Drain any queued outbound packets generated after handshake completion on `src`.
        pub fn drain_queued_after_handshake<'a>(
            &mut self,
            src: SocketAddr,
            scratch: &'a mut [u8],
        ) -> Option<(SocketAddr, &'a [u8])> {
            let local_pub = self.public_key_bytes();
            let slot_id = self.peers_by_slot.iter().find_map(|(&sid, p)| {
                (p.endpoint == Some(src) || (p.using_relay && p.relay_endpoint == Some(src)))
                    .then_some(sid)
            })?;
            let peer = self.peers_by_slot.get_mut(&slot_id)?;
            if peer.using_relay {
                let relay_ep = peer.relay_endpoint?;
                let mut inner = [0u8; WG_SCRATCH_BUF_LEN];
                if let TunnResult::WriteToNetwork(pkt) = peer.tunn.decapsulate(None, &[], &mut inner)
                {
                    let n = encode_nxrl_frame(
                        NxrlKind::RelayForward,
                        &local_pub,
                        &peer.pubkey,
                        pkt,
                        scratch,
                    )?;
                    return Some((relay_ep, &scratch[..n]));
                }
                return None;
            }
            if let TunnResult::WriteToNetwork(pkt) = peer.tunn.decapsulate(None, &[], scratch) {
                return Some((src, pkt));
            }
            None
        }

        /// Periodic timer tick (call every ~250ms):
        /// - Resets rate limiter every 1s
        /// - Drives RFC 5389 STUN Binding probe every 30s on the shared UDP 51820 socket
        /// - Detects direct-UDP failure (>4s with no direct RX) and falls back to `NXRL` relay
        /// - Drives coordinated UDP hole punching & automatic direct-path upgrade probes every 2s
        pub fn tick_timers(&mut self, out: &mut Vec<(SocketAddr, Vec<u8>)>) {
            if self.last_rate_reset.elapsed() >= Duration::from_secs(1) {
                self.rate_limiter.reset_count();
                self.last_rate_reset = Instant::now();
            }

            // 1. Periodic RFC 5389 STUN probe on shared UDP 51820 socket
            if let Some(stun_ep) = self.stun_server {
                let should_probe = self
                    .last_stun_probe
                    .map(|t| t.elapsed() >= Duration::from_secs(30))
                    .unwrap_or(true);
                if should_probe {
                    let tx_id: [u8; 12] = rand::random();
                    self.pending_stun_tx = Some(tx_id);
                    self.last_stun_probe = Some(Instant::now());
                    let pkt = build_stun_binding_request(tx_id);
                    out.push((stun_ep, pkt.to_vec()));
                }
            }

            let local_pub = self.public_key_bytes();
            let now = now_ms();
            let mut scratch = [0u8; WG_SCRATCH_BUF_LEN];
            let mut nxrl_buf = [0u8; WG_SCRATCH_BUF_LEN];

            for peer in self.peers_by_slot.values_mut() {
                peer.refresh_handshake_confirmation();

                // 2. Direct-path failure detection -> automatic opaque `NXRL` relay fallback
                if !peer.using_relay {
                    if let Some(relay_ep) = peer.relay_endpoint {
                        let direct_stalled = peer
                            .direct_tx_since_rx
                            .is_some_and(|t| t.elapsed() >= Duration::from_secs(4))
                            && now.saturating_sub(peer.last_direct_rx_ms) >= 4_000;
                        if direct_stalled {
                            peer.using_relay = true;
                            if let TunnResult::WriteToNetwork(pkt) =
                                peer.tunn.format_handshake_initiation(&mut scratch, true)
                            {
                                if let Some(n) = encode_nxrl_frame(
                                    NxrlKind::RelayForward,
                                    &local_pub,
                                    &peer.pubkey,
                                    pkt,
                                    &mut nxrl_buf,
                                ) {
                                    out.push((relay_ep, nxrl_buf[..n].to_vec()));
                                }
                            }
                        }
                    }
                }

                // 3. Coordinated UDP hole punching & automatic direct-path recovery probe (every 2s)
                let connected = peer
                    .tunn
                    .stats()
                    .0
                    .is_some_and(|age| age < Duration::from_secs(180));
                if (peer.using_relay || !connected) && peer.last_punch_probe.elapsed() >= Duration::from_secs(2) {
                    if let Some(direct_ep) = peer.endpoint {
                        peer.last_punch_probe = Instant::now();
                        if let Some(n) = encode_nxrl_frame(
                            NxrlKind::PunchProbe,
                            &local_pub,
                            &peer.pubkey,
                            &[],
                            &mut nxrl_buf,
                        ) {
                            self.hole_punch_attempts = self.hole_punch_attempts.saturating_add(1);
                            out.push((direct_ep, nxrl_buf[..n].to_vec()));
                        }
                    }
                }

                // 4. Standard WireGuard keepalives & handshake retransmissions
                if let TunnResult::WriteToNetwork(pkt) = peer.tunn.update_timers(&mut scratch) {
                    if peer.using_relay {
                        if let Some(relay_ep) = peer.relay_endpoint {
                            if let Some(n) = encode_nxrl_frame(
                                NxrlKind::RelayForward,
                                &local_pub,
                                &peer.pubkey,
                                pkt,
                                &mut nxrl_buf,
                            ) {
                                out.push((relay_ep, nxrl_buf[..n].to_vec()));
                            }
                        }
                    } else if let Some(dst) = peer.endpoint {
                        out.push((dst, pkt.to_vec()));
                    }
                }
            }
        }

        pub fn peer_statuses(&self) -> Vec<WgPeerRuntimeStatus> {
            self.peers_by_slot.values().map(|p| p.status()).collect()
        }

        pub fn peer_posture(&self, node_id: &str) -> Option<WireGuardPqPosture> {
            let sid = self.slot_by_node_id.get(node_id)?;
            self.peers_by_slot.get(sid).map(|p| p.current_posture())
        }

        /// Return the deduplicated sorted set of ALL active peers' allowed IPs (used for dynamic
        /// Android `VpnService` per-peer `/32` & `/128` route synchronization).
        pub fn all_active_peer_ips(&self) -> Vec<IpAddr> {
            let mut ips: Vec<IpAddr> = self
                .peers_by_slot
                .values()
                .flat_map(|p| p.allowed_ips.iter().copied())
                .collect();
            ips.sort();
            ips.dedup();
            ips
        }

        /// Trigger immediate mobile/roaming recovery after a network change (e.g. Wi-Fi <-> 5G):
        /// refreshes RFC 5389 STUN reflexive discovery and sends coordinated `PunchProbe` packets
        /// (plus initiates handshakes if needed) on the newly protected UDP socket.
        pub fn trigger_network_roam(&mut self, out: &mut Vec<(SocketAddr, Vec<u8>)>) {
            self.last_stun_probe = None;
            self.stun_reflexive_endpoint = None;
            let mut probe_buf = [0u8; 128];
            if let Some(stun_ep) = self.stun_server {
                let mut tx_id = [0u8; 12];
                let _ = crate::security::crypto::fill_random_bytes(&mut tx_id);
                self.pending_stun_tx = Some(tx_id);
                self.last_stun_probe = Some(Instant::now());
                let req = build_stun_binding_request(tx_id);
                out.push((stun_ep, req.to_vec()));
            }
            let local_pub = self.public_key_bytes();
            let now = now_ms();
            let mut scratch = [0u8; WG_SCRATCH_BUF_LEN];
            for peer in self.peers_by_slot.values_mut() {
                peer.last_punch_probe = Instant::now();
                peer.direct_tx_since_rx = Some(Instant::now());
                if let Some(ep) = peer.endpoint {
                    if let Some(n) = encode_nxrl_frame(
                        NxrlKind::PunchProbe,
                        &local_pub,
                        &peer.pubkey,
                        &[],
                        &mut probe_buf,
                    ) {
                        self.hole_punch_attempts = self.hole_punch_attempts.saturating_add(1);
                        out.push((ep, probe_buf[..n].to_vec()));
                    }
                }
                if let TunnResult::WriteToNetwork(pkt) =
                    peer.tunn.format_handshake_initiation(&mut scratch, false)
                {
                    if peer.using_relay {
                        if let Some(relay_ep) = peer.relay_endpoint {
                            let mut nxrl_buf = [0u8; WG_SCRATCH_BUF_LEN];
                            if let Some(n) = encode_nxrl_frame(
                                NxrlKind::RelayForward,
                                &local_pub,
                                &peer.pubkey,
                                pkt,
                                &mut nxrl_buf,
                            ) {
                                out.push((relay_ep, nxrl_buf[..n].to_vec()));
                            }
                        }
                    } else if let Some(ep) = peer.endpoint {
                        out.push((ep, pkt.to_vec()));
                    } else if let Some(relay_ep) = peer.relay_endpoint {
                        if peer.should_accept_relay_downgrade(now) {
                            peer.using_relay = true;
                        }
                        let mut nxrl_buf = [0u8; WG_SCRATCH_BUF_LEN];
                        if let Some(n) = encode_nxrl_frame(
                            NxrlKind::RelayForward,
                            &local_pub,
                            &peer.pubkey,
                            pkt,
                            &mut nxrl_buf,
                        ) {
                            out.push((relay_ep, nxrl_buf[..n].to_vec()));
                        }
                    }
                }
            }
        }

        #[cfg(test)]
        pub fn backdate_peer_direct_rx_ms(&mut self, node_id: &str, age_ms: u64) -> bool {
            let Some(&sid) = self.slot_by_node_id.get(node_id) else {
                return false;
            };
            if let Some(peer) = self.peers_by_slot.get_mut(&sid) {
                peer.last_direct_rx_ms = now_ms().saturating_sub(age_ms);
                return true;
            }
            false
        }
    }
}

// =============================================================================
// 2. Live OS TUN + UDP Socket Pump (Linux `/dev/net/tun`, Windows `wintun`, Android `VpnService`)
// =============================================================================

#[cfg(feature = "net-vpn")]
pub type SocketProtectFn = Arc<dyn Fn(i32) -> Result<()> + Send + Sync>;

#[cfg(feature = "net-vpn")]
pub type RoutesChangedFn = Arc<dyn Fn(&[IpAddr]) -> Result<i32> + Send + Sync>;

/// OS-provided TUN file descriptor & socket-protection hooks (used by Android `VpnService`).
#[cfg(feature = "net-vpn")]
#[derive(Clone)]
pub struct ExternalTunConfig {
    /// Detached POSIX TUN file descriptor owned by `LiveWgTunnel` until replaced or shutdown.
    pub tun_fd: i32,
    /// Mandatory socket protection hook (`VpnService.protect(udpFd)`). MUST succeed before any
    /// UDP packet is sent or the tunnel fails closed!
    pub protect_socket: SocketProtectFn,
    /// Optional dynamic per-peer route hook: invoked whenever the active peer IP set changes
    /// (join, leave, address update, or revocation) and returns a newly established `tun_fd`.
    pub on_routes_changed: Option<RoutesChangedFn>,
}

#[cfg(feature = "net-vpn")]
impl std::fmt::Debug for ExternalTunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalTunConfig")
            .field("tun_fd", &self.tun_fd)
            .field("has_routes_cb", &self.on_routes_changed.is_some())
            .finish()
    }
}

#[cfg(feature = "net-vpn")]
pub struct LiveWgTunnel {
    interface_name: String,
    overlay_ipv6: Ipv6Addr,
    overlay_ipv4: Ipv4Addr,
    udp_port: u16,
    backend_name: &'static str,
    engine: Arc<Mutex<engine::WgPacketEngine>>,
    udp: Arc<RwLock<Arc<std::net::UdpSocket>>>,
    shutdown: Arc<AtomicBool>,
    installed_routes: Mutex<Vec<IpAddr>>,
    external_tun_fd: Arc<AtomicI32>,
    protect_socket: Option<SocketProtectFn>,
    on_routes_changed: Option<RoutesChangedFn>,
    #[cfg(target_os = "windows")]
    wintun_session: Option<Arc<wintun_bindings::Session>>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

#[cfg(feature = "net-vpn")]
impl std::fmt::Debug for LiveWgTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveWgTunnel")
            .field("interface_name", &self.interface_name)
            .field("backend_name", &self.backend_name)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "net-vpn")]
impl LiveWgTunnel {
    fn current_udp(&self) -> Arc<std::net::UdpSocket> {
        self.udp
            .read()
            .expect("LiveWgTunnel udp RwLock poisoned")
            .clone()
    }

    /// Start a real OS WireGuard L3 tunnel (`nexus0`) backed by `boringtun::noise::Tunn`.
    /// Fails explicitly with a clear diagnostic error if OS TUN privileges/drivers are absent
    /// (never fakes an active interface!).
    pub fn start(
        interface_name: &str,
        static_private_bytes: [u8; 32],
        overlay_ipv6: Ipv6Addr,
        overlay_ipv4: Ipv4Addr,
        udp_port: u16,
    ) -> Result<Arc<Self>> {
        let udp = Arc::new(
            std::net::UdpSocket::bind(("0.0.0.0", udp_port)).map_err(|e| {
                anyhow!(
                    "Failed binding WireGuard UDP socket on 0.0.0.0:{}: {}",
                    udp_port,
                    e
                )
            })?,
        );
        udp.set_read_timeout(Some(Duration::from_millis(200)))?;
        let actual_port = udp.local_addr()?.port();
        let udp_cell = Arc::new(RwLock::new(udp));
        let engine = Arc::new(Mutex::new(engine::WgPacketEngine::new(
            static_private_bytes,
            100,
        )));
        let shutdown = Arc::new(AtomicBool::new(false));
        let external_tun_fd = Arc::new(AtomicI32::new(-1));

        #[cfg(target_os = "linux")]
        {
            let tun_fd = open_linux_tun(interface_name)?;
            configure_linux_tun_addrs(interface_name, overlay_ipv6, overlay_ipv4)?;
            external_tun_fd.store(tun_fd, Ordering::SeqCst);
            let tunnel = Arc::new(Self {
                interface_name: interface_name.to_string(),
                overlay_ipv6,
                overlay_ipv4,
                udp_port: actual_port,
                backend_name: "boringtun+linux-tun",
                engine: engine.clone(),
                udp: udp_cell.clone(),
                shutdown: shutdown.clone(),
                installed_routes: Mutex::new(Vec::new()),
                external_tun_fd: external_tun_fd.clone(),
                protect_socket: None,
                on_routes_changed: None,
                threads: Mutex::new(Vec::new()),
            });
            spawn_posix_tun_pump_threads(&tunnel);
            return Ok(tunnel);
        }

        #[cfg(target_os = "windows")]
        {
            let (session, adapter_name) = open_and_configure_windows_wintun(
                interface_name,
                overlay_ipv6,
                overlay_ipv4,
            )?;
            let tunnel = Arc::new(Self {
                interface_name: adapter_name,
                overlay_ipv6,
                overlay_ipv4,
                udp_port: actual_port,
                backend_name: "boringtun+wintun",
                engine: engine.clone(),
                udp: udp_cell.clone(),
                shutdown: shutdown.clone(),
                installed_routes: Mutex::new(Vec::new()),
                external_tun_fd,
                protect_socket: None,
                on_routes_changed: None,
                wintun_session: Some(session.clone()),
                threads: Mutex::new(Vec::new()),
            });
            spawn_windows_pump_threads(&tunnel, session);
            return Ok(tunnel);
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (
                interface_name,
                overlay_ipv6,
                overlay_ipv4,
                actual_port,
                engine,
                shutdown,
                udp_cell,
                external_tun_fd,
            );
            anyhow::bail!(
                "Live OS TUN adapter requires start_with_external_tun on target OS '{}'",
                std::env::consts::OS
            );
        }
    }

    /// Start a real OS WireGuard L3 tunnel using an externally provisioned TUN fd (Android
    /// `VpnService.Builder.establish().detachFd()`) and mandatory socket protection
    /// (`VpnService.protect(udpFd)`).
    #[cfg(unix)]
    pub fn start_with_external_tun(
        interface_name: &str,
        static_private_bytes: [u8; 32],
        overlay_ipv6: Ipv6Addr,
        overlay_ipv4: Ipv4Addr,
        udp_port: u16,
        ext: ExternalTunConfig,
    ) -> Result<Arc<Self>> {
        use std::os::fd::AsRawFd;
        if ext.tun_fd < 0 {
            anyhow::bail!(
                "Invalid external TUN file descriptor ({}): failing closed",
                ext.tun_fd
            );
        }
        let udp = match std::net::UdpSocket::bind(("0.0.0.0", udp_port)) {
            Ok(s) => s,
            Err(_) if udp_port != 0 => std::net::UdpSocket::bind(("0.0.0.0", 0))
                .map_err(|e| anyhow!("Failed binding Android WireGuard UDP socket: {}", e))?,
            Err(e) => {
                return Err(anyhow!(
                    "Failed binding WireGuard UDP socket on 0.0.0.0:{}: {}",
                    udp_port,
                    e
                ))
            }
        };
        udp.set_read_timeout(Some(Duration::from_millis(200)))?;
        // CRITICAL: Protect outer WireGuard UDP socket BEFORE transmitting a single packet!
        (ext.protect_socket)(udp.as_raw_fd()).map_err(|e| {
            anyhow!(
                "VpnService.protect(udp_fd={}) failed — refusing to start unprotected tunnel: {}",
                udp.as_raw_fd(),
                e
            )
        })?;
        let actual_port = udp.local_addr()?.port();
        let udp_cell = Arc::new(RwLock::new(Arc::new(udp)));
        let engine = Arc::new(Mutex::new(engine::WgPacketEngine::new(
            static_private_bytes,
            100,
        )));
        let shutdown = Arc::new(AtomicBool::new(false));
        let external_tun_fd = Arc::new(AtomicI32::new(ext.tun_fd));
        let backend_name = if cfg!(target_os = "android") {
            "boringtun+android-vpnservice"
        } else {
            "boringtun+external-tun"
        };
        let tunnel = Arc::new(Self {
            interface_name: interface_name.to_string(),
            overlay_ipv6,
            overlay_ipv4,
            udp_port: actual_port,
            backend_name,
            engine,
            udp: udp_cell,
            shutdown,
            installed_routes: Mutex::new(Vec::new()),
            external_tun_fd,
            protect_socket: Some(ext.protect_socket),
            on_routes_changed: ext.on_routes_changed,
            #[cfg(target_os = "windows")]
            wintun_session: None,
            threads: Mutex::new(Vec::new()),
        });
        spawn_posix_tun_pump_threads(&tunnel);
        Ok(tunnel)
    }

    /// Atomically replace the external Android TUN fd (e.g., after dynamic per-peer route rebuild).
    #[cfg(unix)]
    pub fn replace_external_tun(&self, new_tun_fd: i32) -> Result<()> {
        if new_tun_fd < 0 {
            anyhow::bail!(
                "Refusing to install invalid replacement TUN fd ({})",
                new_tun_fd
            );
        }
        let prev = self.external_tun_fd.swap(new_tun_fd, Ordering::SeqCst);
        if prev >= 0 && prev != new_tun_fd {
            unsafe {
                extern "C" {
                    fn close(fd: std::os::raw::c_int) -> std::os::raw::c_int;
                }
                close(prev);
            }
        }
        Ok(())
    }

    /// Handle OS network transitions (e.g. Android Wi-Fi <-> 5G cellular):
    /// recreates and re-protects the WireGuard UDP socket BEFORE swapping it live, then immediately
    /// triggers STUN reflexive re-discovery and coordinated hole punching / relay continuity.
    pub fn on_network_changed(&self) -> Result<()> {
        #[cfg(unix)]
        if let Some(ref protect) = self.protect_socket {
            use std::os::fd::AsRawFd;
            let new_udp = match std::net::UdpSocket::bind(("0.0.0.0", self.udp_port)) {
                Ok(s) => s,
                Err(_) => std::net::UdpSocket::bind(("0.0.0.0", 0))
                    .map_err(|e| anyhow!("Failed rebinding UDP socket on network change: {}", e))?,
            };
            new_udp.set_read_timeout(Some(Duration::from_millis(200)))?;
            protect(new_udp.as_raw_fd()).map_err(|e| {
                anyhow!(
                    "VpnService.protect(new_udp_fd={}) failed on network change: {}",
                    new_udp.as_raw_fd(),
                    e
                )
            })?;
            if let Ok(mut guard) = self.udp.write() {
                *guard = Arc::new(new_udp);
            }
        }

        let mut pending = Vec::new();
        if let Ok(mut eng) = self.engine.lock() {
            eng.trigger_network_roam(&mut pending);
        }
        let udp = self.current_udp();
        for (dst, pkt) in pending {
            let _ = udp.send_to(&pkt, dst);
        }
        Ok(())
    }

    pub fn sync_peer(&self, spec: engine::WgPeerSpec) -> Result<bool> {
        let allowed_ips = spec.allowed_ips.clone();
        let node_id = spec.node_id.clone();
        let (rekeyed, active_ips) = {
            let mut eng = self
                .engine
                .lock()
                .map_err(|_| anyhow!("WgPacketEngine lock poisoned"))?;
            let r = eng.upsert_peer(spec)?;
            (r, eng.all_active_peer_ips())
        };
        self.reconcile_peer_host_routes(&allowed_ips, &active_ips);
        if rekeyed {
            self.initiate_handshake(&node_id);
        }
        Ok(rekeyed)
    }

    /// Atomically upsert a batch of peers (e.g. initial cluster bootstrap) and reconcile OS/VPN
    /// host routes ONCE with the complete peer set so external TUN hosts (Android `VpnService`)
    /// never churn `tun0 -> tun1 -> tun2` one peer at a time during startup!
    pub fn sync_peers_batch(&self, specs: Vec<engine::WgPeerSpec>) -> Result<()> {
        let mut all_added = Vec::new();
        let mut to_handshake = Vec::new();
        let active_ips = {
            let mut eng = self
                .engine
                .lock()
                .map_err(|_| anyhow!("WgPacketEngine lock poisoned"))?;
            for spec in specs {
                let node_id = spec.node_id.clone();
                all_added.extend_from_slice(&spec.allowed_ips);
                if eng.upsert_peer(spec)? {
                    to_handshake.push(node_id);
                }
            }
            eng.all_active_peer_ips()
        };
        if !all_added.is_empty() || !active_ips.is_empty() {
            self.reconcile_peer_host_routes(&all_added, &active_ips);
        }
        for node_id in to_handshake {
            self.initiate_handshake(&node_id);
        }
        Ok(())
    }

    pub fn remove_peer(&self, node_id: &str) -> bool {
        let (removed, active_ips) = self
            .engine
            .lock()
            .map(|mut e| {
                let r = e.remove_peer(node_id);
                (r, e.all_active_peer_ips())
            })
            .unwrap_or((false, Vec::new()));
        if removed {
            self.reconcile_peer_host_routes(&[], &active_ips);
        }
        removed
    }

    pub fn initiate_handshake(&self, node_id: &str) {
        let mut scratch = [0u8; WG_SCRATCH_BUF_LEN];
        if let Ok(mut eng) = self.engine.lock() {
            if let Some((dst, pkt)) = eng.format_handshake_for_peer(node_id, &mut scratch) {
                let _ = self.current_udp().send_to(pkt, dst);
            }
        }
    }

    pub fn peer_posture(&self, node_id: &str) -> Option<WireGuardPqPosture> {
        self.engine
            .lock()
            .ok()
            .and_then(|e| e.peer_posture(node_id))
    }

    pub fn set_relay_enabled(&self, enabled: bool) {
        if let Ok(mut e) = self.engine.lock() {
            e.set_relay_enabled(enabled);
        }
    }

    pub fn set_default_relay_endpoint(&self, ep: Option<SocketAddr>) {
        if let Ok(mut e) = self.engine.lock() {
            e.set_default_relay_endpoint(ep);
        }
    }

    pub fn set_stun_server(&self, ep: Option<SocketAddr>) {
        if let Ok(mut e) = self.engine.lock() {
            e.set_stun_server(ep);
        }
    }

    pub fn stun_reflexive_endpoint(&self) -> Option<SocketAddr> {
        self.engine
            .lock()
            .ok()
            .and_then(|e| e.stun_reflexive_endpoint)
    }

    pub fn snapshot(&self) -> WgDataplaneSnapshot {
        let (
            peers,
            rl,
            unk,
            spoof,
            relay_enabled,
            rf_pkts,
            rf_bytes,
            ra_drops,
            rr_drops,
            stun_ep,
            punch_attempts,
            direct_upgrades,
        ) = self
            .engine
            .lock()
            .map(|e| {
                (
                    e.peer_statuses(),
                    e.rate_limited_packets,
                    e.unknown_peer_drops,
                    e.spoofed_src_drops,
                    e.relay_enabled,
                    e.relay_forwarded_packets,
                    e.relay_forwarded_bytes,
                    e.relay_auth_drops,
                    e.relay_rate_limited_drops,
                    e.stun_reflexive_endpoint.map(|s| s.to_string()),
                    e.hole_punch_attempts,
                    e.direct_upgrades,
                )
            })
            .unwrap_or_default();
        WgDataplaneSnapshot {
            interface_state: OverlayInterfaceState::Up {
                interface_name: self.interface_name.clone(),
                overlay_ipv6: self.overlay_ipv6.to_string(),
                overlay_ipv4: self.overlay_ipv4.to_string(),
                udp_listen_port: self.udp_port,
                backend: self.backend_name.to_string(),
            },
            peers,
            rate_limited_packets: rl,
            unknown_peer_drops: unk,
            spoofed_src_drops: spoof,
            relay_enabled,
            relay_forwarded_packets: rf_pkts,
            relay_forwarded_bytes: rf_bytes,
            relay_auth_drops: ra_drops,
            relay_rate_limited_drops: rr_drops,
            stun_reflexive_endpoint: stun_ep,
            hole_punch_attempts: punch_attempts,
            direct_upgrades,
        }
    }

    fn reconcile_peer_host_routes(&self, added_ips: &[IpAddr], all_active_ips: &[IpAddr]) {
        let mut installed = match self.installed_routes.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if let Some(ref on_routes) = self.on_routes_changed {
            let mut desired = all_active_ips.to_vec();
            desired.sort();
            desired.dedup();
            if *installed != desired {
                #[cfg(unix)]
                if let Ok(new_fd) = on_routes(&desired) {
                    // `-2` is the host sentinel meaning "active TUN already has this exact route set;
                    // keep the existing tun_fd open without bouncing the VPN interface".
                    if new_fd == -2 || self.replace_external_tun(new_fd).is_ok() {
                        *installed = desired;
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = on_routes(&desired);
                    *installed = desired;
                }
            }
            return;
        }
        for &ip in added_ips {
            if installed.contains(&ip) {
                continue;
            }
            if install_os_peer_host_route(&self.interface_name, ip).is_ok() {
                installed.push(ip);
            }
        }
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        #[cfg(target_os = "windows")]
        if let Some(ref s) = self.wintun_session {
            let _ = s.shutdown();
        }
        if let Ok(mut threads) = self.threads.lock() {
            for h in threads.drain(..) {
                let _ = h.join();
            }
        }
        #[cfg(unix)]
        {
            let fd = self.external_tun_fd.swap(-1, Ordering::SeqCst);
            if fd >= 0 {
                unsafe {
                    extern "C" {
                        fn close(fd: std::os::raw::c_int) -> std::os::raw::c_int;
                    }
                    close(fd);
                }
            }
        }
    }
}

#[cfg(feature = "net-vpn")]
impl Drop for LiveWgTunnel {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(all(feature = "net-vpn", target_os = "linux"))]
fn open_linux_tun(name: &str) -> Result<std::os::fd::RawFd> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_short, c_ulong};
    const O_RDWR: c_int = 2;
    const IFF_TUN: c_short = 0x0001;
    const IFF_NO_PI: c_short = 0x1000;
    const TUNSETIFF: c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; 16],
        ifr_flags: c_short,
        _pad: [u8; 22],
    }

    extern "C" {
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    let cpath = CString::new("/dev/net/tun")?;
    let fd = unsafe { open(cpath.as_ptr(), O_RDWR) };
    if fd < 0 {
        return Err(anyhow!(
            "Failed opening /dev/net/tun (requires CAP_NET_ADMIN): {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut ifr = IfReq {
        ifr_name: [0u8; 16],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(15);
    ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    let rc = unsafe { ioctl(fd, TUNSETIFF, &mut ifr) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { close(fd) };
        return Err(anyhow!("TUNSETIFF '{}' failed: {}", name, err));
    }
    Ok(fd)
}

#[cfg(all(feature = "net-vpn", target_os = "linux"))]
fn configure_linux_tun_addrs(name: &str, ipv6: Ipv6Addr, ipv4: Ipv4Addr) -> Result<()> {
    let run = |args: &[&str]| -> Result<()> {
        let status = std::process::Command::new("ip").args(args).status()?;
        if !status.success() {
            anyhow::bail!("ip {:?} exited with {}", args, status);
        }
        Ok(())
    };
    run(&["link", "set", "dev", name, "mtu", &WG_TUN_MTU.to_string(), "up"])?;
    let _ = run(&[
        "-6",
        "addr",
        "replace",
        &format!("{}/128", ipv6),
        "dev",
        name,
        "nodad",
    ]);
    let _ = run(&["addr", "replace", &format!("{}/32", ipv4), "dev", name]);
    Ok(())
}

#[cfg(all(feature = "net-vpn", unix))]
fn spawn_posix_tun_pump_threads(tunnel: &Arc<LiveWgTunnel>) {
    use std::os::raw::{c_int, c_short, c_ulong, c_void};
    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }
    const POLLIN: c_short = 0x0001;
    extern "C" {
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    }

    // Thread 1: TUN -> boringtun encapsulate -> UDP (polls 100ms so fd swap & shutdown are immediate)
    let t1_eng = tunnel.engine.clone();
    let t1_udp = tunnel.udp.clone();
    let t1_fd = tunnel.external_tun_fd.clone();
    let t1_stop = tunnel.shutdown.clone();
    let h1 = std::thread::Builder::new()
        .name("nexus-wg-tun-tx".into())
        .spawn(move || {
            let mut tun_buf = [0u8; WG_SCRATCH_BUF_LEN];
            let mut out_buf = [0u8; WG_SCRATCH_BUF_LEN];
            while !t1_stop.load(Ordering::Relaxed) {
                let fd = t1_fd.load(Ordering::Acquire);
                if fd < 0 {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                let mut pfd = PollFd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                };
                let prc = unsafe { poll(&mut pfd, 1, 100) };
                if prc <= 0 {
                    continue;
                }
                if (pfd.revents & POLLIN) == 0 {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                let n = unsafe { read(fd, tun_buf.as_mut_ptr() as *mut c_void, tun_buf.len()) };
                if n <= 0 {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let udp_sock = t1_udp.read().ok().map(|g| g.clone());
                if let (Ok(mut eng), Some(udp)) = (t1_eng.lock(), udp_sock) {
                    if let engine::OutboundAction::SendUdp { dst, packet } =
                        eng.encapsulate_outbound(&tun_buf[..n as usize], &mut out_buf)
                    {
                        let _ = udp.send_to(packet, dst);
                    }
                }
            }
        })
        .ok();

    // Thread 2: UDP -> boringtun decapsulate -> TUN
    let t2_eng = tunnel.engine.clone();
    let t2_udp = tunnel.udp.clone();
    let t2_fd = tunnel.external_tun_fd.clone();
    let t2_stop = tunnel.shutdown.clone();
    let h2 = std::thread::Builder::new()
        .name("nexus-wg-udp-rx".into())
        .spawn(move || {
            let mut udp_buf = [0u8; WG_SCRATCH_BUF_LEN];
            let mut out_buf = [0u8; WG_SCRATCH_BUF_LEN];
            while !t2_stop.load(Ordering::Relaxed) {
                let Some(udp) = t2_udp.read().ok().map(|g| g.clone()) else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                let Ok((n, src)) = udp.recv_from(&mut udp_buf) else {
                    continue;
                };
                if let Ok(mut eng) = t2_eng.lock() {
                    match eng.decapsulate_inbound(src, &udp_buf[..n], &mut out_buf) {
                        engine::InboundAction::WriteToTun { packet } => {
                            let fd = t2_fd.load(Ordering::Acquire);
                            if fd >= 0 {
                                let _ = unsafe {
                                    write(fd, packet.as_ptr() as *const c_void, packet.len())
                                };
                            }
                        }
                        engine::InboundAction::SendUdp { dst, packet } => {
                            let _ = udp.send_to(packet, dst);
                        }
                        engine::InboundAction::Drop => {}
                    }
                    while let Some((dst, pkt)) = eng.drain_queued_after_handshake(src, &mut out_buf) {
                        let _ = udp.send_to(pkt, dst);
                    }
                }
            }
        })
        .ok();

    // Thread 3: Timer ticker (250ms keepalives, STUN, hole punching & rate-limiter reset)
    let t3_eng = tunnel.engine.clone();
    let t3_udp = tunnel.udp.clone();
    let t3_stop = tunnel.shutdown.clone();
    let h3 = std::thread::Builder::new()
        .name("nexus-wg-timers".into())
        .spawn(move || {
            let mut pending = Vec::new();
            while !t3_stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                pending.clear();
                if let Ok(mut eng) = t3_eng.lock() {
                    eng.tick_timers(&mut pending);
                }
                if let Some(udp) = t3_udp.read().ok().map(|g| g.clone()) {
                    for (dst, pkt) in pending.drain(..) {
                        let _ = udp.send_to(&pkt, dst);
                    }
                }
            }
        })
        .ok();

    if let Ok(mut list) = tunnel.threads.lock() {
        if let Some(h) = h1 { list.push(h); }
        if let Some(h) = h2 { list.push(h); }
        if let Some(h) = h3 { list.push(h); }
    }
}

#[cfg(all(feature = "net-vpn", target_os = "windows"))]
fn locate_wintun_dll() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("NEXUS_WINTUN_DLL") {
        let pb = std::path::PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join("wintun.dll");
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    for cand in [
        std::path::PathBuf::from("wintun.dll"),
        std::path::PathBuf::from(r"C:\Program Files\WireGuard\wintun.dll"),
        std::path::PathBuf::from(r"C:\Windows\System32\wintun.dll"),
    ] {
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

#[cfg(all(feature = "net-vpn", target_os = "windows"))]
fn open_and_configure_windows_wintun(
    name: &str,
    ipv6: Ipv6Addr,
    ipv4: Ipv4Addr,
) -> Result<(Arc<wintun_bindings::Session>, String)> {
    let wintun = if let Some(dll_path) = locate_wintun_dll() {
        unsafe { wintun_bindings::load_from_path(&dll_path) }.map_err(|e| {
            anyhow!(
                "Failed loading wintun.dll from '{}': {}",
                dll_path.display(),
                e
            )
        })?
    } else {
        unsafe { wintun_bindings::load() }.map_err(|e| {
            anyhow!(
                "wintun.dll not found (place signed wintun.dll next to nexus.exe or set NEXUS_WINTUN_DLL): {}",
                e
            )
        })?
    };

    // Deterministic GUID derived from adapter name so restarts reuse the same Windows NDIS adapter
    let h = blake3::hash(format!("NEXUS-WINTUN-GUID-v1|{}", name).as_bytes());
    let guid = u128::from_le_bytes(h.as_bytes()[..16].try_into().unwrap());
    let adapter = match wintun_bindings::Adapter::open(&wintun, name) {
        Ok(a) => a,
        Err(_) => wintun_bindings::Adapter::create(&wintun, name, "Nexus-IO WireGuard", Some(guid))
            .map_err(|e| {
                anyhow!(
                    "Failed creating Windows Wintun adapter '{}' (requires Administrator privileges): {}",
                    name,
                    e
                )
            })?,
    };
    let actual_name = adapter.get_name().unwrap_or_else(|_| name.to_string());

    // Start the Wintun session FIRST so the Windows NDIS interface transitions to MediaConnected
    // before we configure IPv4 /32, IPv6 ULA /128, MTU 1280, and per-peer host routes!
    let session = adapter
        .start_session(4 * 1024 * 1024)
        .map_err(|e| anyhow!("Wintun start_session failed: {}", e))?;

    // Disable IPv6 DAD & router discovery on the point-to-point TUN so the ULA /128 becomes
    // Preferred & immediately bindable without a 1-second Tentative delay.
    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv6",
            "set",
            "interface",
            &actual_name,
            "dadtransmits=0",
            "routerdiscovery=disabled",
            "store=active",
        ])
        .status();

    // Configure IPv4 /32, IPv6 ULA /128, and MTU 1280 cleanly via netsh (active store)
    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={}", actual_name),
            "source=static",
            &format!("address={}", ipv4),
            "mask=255.255.255.255",
            "store=active",
        ])
        .status();
    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv6",
            "add",
            "address",
            &format!("interface={}", actual_name),
            &format!("address={}/128", ipv6),
            "store=active",
        ])
        .status();
    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &actual_name,
            &format!("mtu={}", WG_TUN_MTU),
            "store=active",
        ])
        .status();
    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv6",
            "set",
            "subinterface",
            &actual_name,
            &format!("mtu={}", WG_TUN_MTU),
            "store=active",
        ])
        .status();

    // Wait briefly until Windows TCP/IP stack finishes binding the new interface IPv4/IPv6 addresses
    // so OpenRaft / Mesh / API listeners targeting the overlay IP succeed on the first bind!
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let v4_ok = std::net::TcpListener::bind((ipv4, 0)).is_ok();
        let v6_ok = std::net::TcpListener::bind((ipv6, 0)).is_ok();
        if v4_ok && v6_ok {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    Ok((session, actual_name))
}

#[cfg(all(feature = "net-vpn", target_os = "windows"))]
fn spawn_windows_pump_threads(
    tunnel: &Arc<LiveWgTunnel>,
    session: Arc<wintun_bindings::Session>,
) {
    // Thread 1: Wintun RX -> boringtun encapsulate -> UDP TX
    let t1_eng = tunnel.engine.clone();
    let t1_udp = tunnel.udp.clone();
    let t1_stop = tunnel.shutdown.clone();
    let t1_sess = session.clone();
    let h1 = std::thread::Builder::new()
        .name("nexus-wg-wintun-tx".into())
        .spawn(move || {
            let mut out_buf = [0u8; WG_SCRATCH_BUF_LEN];
            while !t1_stop.load(Ordering::Relaxed) {
                match t1_sess.receive_blocking() {
                    Ok(pkt) => {
                        let raw = pkt.bytes();
                        if let Ok(mut eng) = t1_eng.lock() {
                            if let engine::OutboundAction::SendUdp { dst, packet } =
                                eng.encapsulate_outbound(raw, &mut out_buf)
                            {
                                if let Some(udp) = t1_udp.read().ok().map(|g| g.clone()) {
                                    let _ = udp.send_to(packet, dst);
                                }
                            }
                        }
                    }
                    Err(_) => {
                        if t1_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        })
        .ok();

    // Thread 2: UDP RX -> boringtun decapsulate -> Wintun TX
    let t2_eng = tunnel.engine.clone();
    let t2_udp = tunnel.udp.clone();
    let t2_stop = tunnel.shutdown.clone();
    let t2_sess = session;
    let h2 = std::thread::Builder::new()
        .name("nexus-wg-udp-rx".into())
        .spawn(move || {
            let mut udp_buf = [0u8; WG_SCRATCH_BUF_LEN];
            let mut out_buf = [0u8; WG_SCRATCH_BUF_LEN];
            while !t2_stop.load(Ordering::Relaxed) {
                let Some(udp) = t2_udp.read().ok().map(|g| g.clone()) else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                let Ok((n, src)) = udp.recv_from(&mut udp_buf) else {
                    continue;
                };
                if let Ok(mut eng) = t2_eng.lock() {
                    match eng.decapsulate_inbound(src, &udp_buf[..n], &mut out_buf) {
                        engine::InboundAction::WriteToTun { packet } => {
                            if let Ok(mut w_pkt) = t2_sess.allocate_send_packet(packet.len() as u16) {
                                w_pkt.bytes_mut().copy_from_slice(packet);
                                t2_sess.send_packet(w_pkt);
                            }
                        }
                        engine::InboundAction::SendUdp { dst, packet } => {
                            let _ = udp.send_to(packet, dst);
                        }
                        engine::InboundAction::Drop => {}
                    }
                    while let Some((dst, pkt)) = eng.drain_queued_after_handshake(src, &mut out_buf) {
                        let _ = udp.send_to(pkt, dst);
                    }
                }
            }
        })
        .ok();

    // Thread 3: Timer ticker
    let t3_eng = tunnel.engine.clone();
    let t3_udp = tunnel.udp.clone();
    let t3_stop = tunnel.shutdown.clone();
    let h3 = std::thread::Builder::new()
        .name("nexus-wg-timers".into())
        .spawn(move || {
            let mut pending = Vec::new();
            while !t3_stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                pending.clear();
                if let Ok(mut eng) = t3_eng.lock() {
                    eng.tick_timers(&mut pending);
                }
                if let Some(udp) = t3_udp.read().ok().map(|g| g.clone()) {
                    for (dst, pkt) in pending.drain(..) {
                        let _ = udp.send_to(&pkt, dst);
                    }
                }
            }
        })
        .ok();

    if let Ok(mut list) = tunnel.threads.lock() {
        if let Some(h) = h1 { list.push(h); }
        if let Some(h) = h2 { list.push(h); }
        if let Some(h) = h3 { list.push(h); }
    }
}

#[cfg(feature = "net-vpn")]
fn install_os_peer_host_route(interface_name: &str, peer_ip: IpAddr) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (family, cidr) = match peer_ip {
            IpAddr::V4(v4) => ("-4", format!("{}/32", v4)),
            IpAddr::V6(v6) => ("-6", format!("{}/128", v6)),
        };
        let status = std::process::Command::new("ip")
            .args([family, "route", "replace", &cidr, "dev", interface_name])
            .status()?;
        if !status.success() {
            anyhow::bail!("ip route replace {} failed", cidr);
        }
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        let (family, cidr, nexthop) = match peer_ip {
            IpAddr::V4(v4) => ("ipv4", format!("{}/32", v4), "0.0.0.0"),
            IpAddr::V6(v6) => ("ipv6", format!("{}/128", v6), "::"),
        };
        let status = std::process::Command::new("netsh")
            .args([
                "interface",
                family,
                "add",
                "route",
                &format!("prefix={}", cidr),
                &format!("interface={}", interface_name),
                &format!("nexthop={}", nexthop),
                "store=active",
            ])
            .status()?;
        if !status.success() {
            let _ = std::process::Command::new("netsh")
                .args([
                    "interface",
                    family,
                    "set",
                    "route",
                    &format!("prefix={}", cidr),
                    &format!("interface={}", interface_name),
                    &format!("nexthop={}", nexthop),
                    "store=active",
                ])
                .status();
        }
        return Ok(());
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (interface_name, peer_ip);
        Ok(())
    }
}

#[cfg(all(test, feature = "net-vpn"))]
mod tests {
    use super::engine::*;
    use super::*;
    use crate::security::KemAlgorithm;
    use crate::storage::wireguard::{
        derive_org_mesh_ipv6, generate_rfc4193_org_ula_prefix, x25519_basepoint,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    fn make_ipv4_udp_test_pkt(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    fn make_ipv6_udp_test_pkt(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let plen = payload.len() as u16;
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x60; // IPv6
        pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        pkt[6] = 17; // Next Header = UDP
        pkt[7] = 64; // Hop Limit
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn run_handshake(
        init: &mut WgPacketEngine,
        init_node: &str,
        init_addr: SocketAddr,
        resp: &mut WgPacketEngine,
        resp_node: &str,
        resp_addr: SocketAddr,
    ) {
        let mut s1 = [0u8; WG_SCRATCH_BUF_LEN];
        let mut s2 = [0u8; WG_SCRATCH_BUF_LEN];
        let (_, hs_init) = init
            .format_handshake_for_peer(resp_node, &mut s1)
            .expect("format handshake init");
        let hs_init_copy = hs_init.to_vec();

        let hs_resp_copy = match resp.decapsulate_inbound(init_addr, &hs_init_copy, &mut s2) {
            InboundAction::SendUdp { packet, .. } => packet.to_vec(),
            _ => panic!("Responder must emit HandshakeResponse"),
        };

        // Initiator processes HandshakeResponse -> emits keepalive/data confirming session!
        match init.decapsulate_inbound(resp_addr, &hs_resp_copy, &mut s1) {
            InboundAction::SendUdp { packet, .. } => {
                let ka = packet.to_vec();
                let _ = resp.decapsulate_inbound(init_addr, &ka, &mut s2);
            }
            InboundAction::Drop => {}
            _ => panic!("Unexpected initiator action on HandshakeResponse"),
        }
        let _ = init_node;
    }

    #[test]
    fn boringtun_two_peer_ipv4_ipv6_encrypted_transfer_pq_rekey_spoof_and_revocation() {
        let mut sk_a = [0u8; 32];
        let mut sk_b = [0u8; 32];
        sk_a[0] = 0x10;
        sk_a[31] = 0x41;
        sk_b[0] = 0x20;
        sk_b[31] = 0x42;
        let pk_a = x25519_basepoint(sk_a);
        let pk_b = x25519_basepoint(sk_b);

        let org_ula = generate_rfc4193_org_ula_prefix();
        let ip6_a = derive_org_mesh_ipv6(&org_ula, "pool:test", "a");
        let ip6_b = derive_org_mesh_ipv6(&org_ula, "pool:test", "b");
        let ip4_a = Ipv4Addr::new(100, 64, 1, 10);
        let ip4_b = Ipv4Addr::new(100, 64, 1, 20);
        let addr_a: SocketAddr = "10.10.10.173:51820".parse().unwrap();
        let addr_b: SocketAddr = "10.10.10.190:51820".parse().unwrap();

        let mut eng_a = WgPacketEngine::new(sk_a, 100);
        let mut eng_b = WgPacketEngine::new(sk_b, 100);

        eng_a
            .upsert_peer(WgPeerSpec {
                node_id: "node-b".into(),
                pubkey: pk_b,
                allowed_ips: vec![IpAddr::V6(ip6_b), IpAddr::V4(ip4_b)],
                endpoint: Some(addr_b),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();
        eng_b
            .upsert_peer(WgPeerSpec {
                node_id: "node-a".into(),
                pubkey: pk_a,
                allowed_ips: vec![IpAddr::V6(ip6_a), IpAddr::V4(ip4_a)],
                endpoint: Some(addr_a),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();

        // 1. Classical Noise_IK handshake + encrypted IPv4 & IPv6 packet exchange
        run_handshake(&mut eng_a, "node-a", addr_a, &mut eng_b, "node-b", addr_b);
        assert_eq!(eng_a.peer_posture("node-b"), Some(WireGuardPqPosture::ClassicalOnly));

        let mut s_tx = [0u8; WG_SCRATCH_BUF_LEN];
        let mut s_rx = [0u8; WG_SCRATCH_BUF_LEN];

        let pkt_v4 = make_ipv4_udp_test_pkt(ip4_a, ip4_b, b"NEXUS-IPV4-ENCRYPTED-OK");
        let wire_v4 = match eng_a.encapsulate_outbound(&pkt_v4, &mut s_tx) {
            OutboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, addr_b);
                assert_ne!(packet, pkt_v4.as_slice(), "Wire packet MUST be encrypted");
                packet.to_vec()
            }
            OutboundAction::Drop => panic!("IPv4 encapsulate dropped"),
        };
        match eng_b.decapsulate_inbound(addr_a, &wire_v4, &mut s_rx) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet, pkt_v4.as_slice()),
            _ => panic!("IPv4 decapsulate failed"),
        }

        let pkt_v6 = make_ipv6_udp_test_pkt(ip6_a, ip6_b, b"NEXUS-IPV6-ULA-ENCRYPTED-OK");
        let wire_v6 = match eng_a.encapsulate_outbound(&pkt_v6, &mut s_tx) {
            OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
            OutboundAction::Drop => panic!("IPv6 encapsulate dropped"),
        };
        match eng_b.decapsulate_inbound(addr_a, &wire_v6, &mut s_rx) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet, pkt_v6.as_slice()),
            _ => panic!("IPv6 decapsulate failed"),
        }

        // 2. Cryptokey routing anti-spoofing: spoofed inner source IP MUST be dropped!
        let spoof_v4 = make_ipv4_udp_test_pkt(Ipv4Addr::new(100, 64, 9, 99), ip4_b, b"SPOOF");
        let wire_spoof = match eng_a.encapsulate_outbound(&spoof_v4, &mut s_tx) {
            OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
            OutboundAction::Drop => panic!("encapsulate spoof"),
        };
        assert!(matches!(
            eng_b.decapsulate_inbound(addr_a, &wire_spoof, &mut s_rx),
            InboundAction::Drop
        ));
        assert_eq!(eng_b.spoofed_src_drops, 1);

        // 3. Explicit PQ PSK rekey: posture MUST stay HybridPqPskPending BEFORE handshake,
        //    and transition to HybridPqPsk ONLY AFTER live Noise_IKpsk2 handshake completes!
        let psk = [0xABu8; 32];
        assert!(eng_a
            .upsert_peer(WgPeerSpec {
                node_id: "node-b".into(),
                pubkey: pk_b,
                allowed_ips: vec![IpAddr::V6(ip6_b), IpAddr::V4(ip4_b)],
                endpoint: Some(addr_b),
                preshared_key: Some(psk),
                psk_epoch: 1,
                kem_alg: Some(KemAlgorithm::XWing768),
                rotated_at_ms: 1000,
            })
            .unwrap());
        assert!(matches!(
            eng_a.peer_posture("node-b"),
            Some(WireGuardPqPosture::HybridPqPskPending { psk_epoch: 1, .. })
        ));
        assert!(eng_b
            .upsert_peer(WgPeerSpec {
                node_id: "node-a".into(),
                pubkey: pk_a,
                allowed_ips: vec![IpAddr::V6(ip6_a), IpAddr::V4(ip4_a)],
                endpoint: Some(addr_a),
                preshared_key: Some(psk),
                psk_epoch: 1,
                kem_alg: Some(KemAlgorithm::XWing768),
                rotated_at_ms: 1000,
            })
            .unwrap());
        run_handshake(&mut eng_a, "node-a", addr_a, &mut eng_b, "node-b", addr_b);
        assert!(matches!(
            eng_a.peer_posture("node-b"),
            Some(WireGuardPqPosture::HybridPqPsk { psk_epoch: 1, handshake_confirmed_at_ms, .. }) if handshake_confirmed_at_ms > 0
        ));
        assert!(matches!(
            eng_b.peer_posture("node-a"),
            Some(WireGuardPqPosture::HybridPqPsk { psk_epoch: 1, handshake_confirmed_at_ms, .. }) if handshake_confirmed_at_ms > 0
        ));

        // 4. Peer revocation immediately evicts slot & drops packets!
        assert!(eng_b.remove_peer("node-a"));
        let wire_after_rev = match eng_a.encapsulate_outbound(&pkt_v4, &mut s_tx) {
            OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
            OutboundAction::Drop => panic!("encapsulate post-rev"),
        };
        assert!(matches!(
            eng_b.decapsulate_inbound(addr_a, &wire_after_rev, &mut s_rx),
            InboundAction::Drop
        ));
        assert!(eng_b.unknown_peer_drops >= 1);
    }

    #[test]
    fn stage3_stun_opaque_relay_fallback_abuse_rejection_and_direct_upgrade() {
        let mut sk_a = [0u8; 32];
        let mut sk_b = [0u8; 32];
        let mut sk_r = [0u8; 32];
        sk_a[0] = 0x11;
        sk_a[31] = 0x41;
        sk_b[0] = 0x22;
        sk_b[31] = 0x42;
        sk_r[0] = 0x33;
        sk_r[31] = 0x43;
        let pk_a = x25519_basepoint(sk_a);
        let pk_b = x25519_basepoint(sk_b);

        let ip4_a = Ipv4Addr::new(100, 64, 10, 1);
        let ip4_b = Ipv4Addr::new(100, 64, 10, 2);
        let ep_a: SocketAddr = "10.10.10.173:51820".parse().unwrap();
        let ep_b: SocketAddr = "10.10.10.190:51820".parse().unwrap();
        let ep_a_nat: SocketAddr = "67.172.76.125:51820".parse().unwrap();
        let ep_b_nat: SocketAddr = "67.172.76.125:61490".parse().unwrap();
        let ep_relay: SocketAddr = "132.145.209.50:51820".parse().unwrap();

        let mut eng_a = WgPacketEngine::new(sk_a, 100);
        let mut eng_b = WgPacketEngine::new(sk_b, 100);
        let mut eng_r = WgPacketEngine::new(sk_r, 100);
        eng_r.set_relay_enabled(true);
        eng_r.set_relay_quotas(5, 16_384);

        // Register A and B on Relay (with their NAT endpoints as seen by OCI)
        eng_r
            .upsert_peer(WgPeerSpec {
                node_id: "node-a".into(),
                pubkey: pk_a,
                allowed_ips: vec![IpAddr::V4(ip4_a)],
                endpoint: Some(ep_a_nat),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();
        eng_r
            .upsert_peer(WgPeerSpec {
                node_id: "node-b".into(),
                pubkey: pk_b,
                allowed_ips: vec![IpAddr::V4(ip4_b)],
                endpoint: Some(ep_b_nat),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();

        // Register A <-> B with fallback relay = OCI and STUN server = OCI
        eng_a.set_default_relay_endpoint(Some(ep_relay));
        eng_a.set_stun_server(Some(ep_relay));
        eng_b.set_default_relay_endpoint(Some(ep_relay));
        eng_a
            .upsert_peer(WgPeerSpec {
                node_id: "node-b".into(),
                pubkey: pk_b,
                allowed_ips: vec![IpAddr::V4(ip4_b)],
                endpoint: Some(ep_b),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();
        eng_b
            .upsert_peer(WgPeerSpec {
                node_id: "node-a".into(),
                pubkey: pk_a,
                allowed_ips: vec![IpAddr::V4(ip4_a)],
                endpoint: Some(ep_a),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();

        // 1. Shared-socket RFC 5389 STUN discovery: A queries Relay on UDP 51820 -> learns NAT IP:port!
        let mut timers_out = Vec::new();
        eng_a.tick_timers(&mut timers_out);
        let stun_req = timers_out
            .iter()
            .find(|(dst, pkt)| *dst == ep_relay && is_stun_packet(pkt))
            .map(|(_, p)| p.clone())
            .expect("STUN request must be emitted on shared socket");
        let mut scratch = [0u8; WG_SCRATCH_BUF_LEN];
        let stun_resp = match eng_r.decapsulate_inbound(ep_a_nat, &stun_req, &mut scratch) {
            InboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, ep_a_nat);
                packet.to_vec()
            }
            _ => panic!("Relay must answer RFC 5389 STUN Binding Request"),
        };
        assert!(matches!(
            eng_a.decapsulate_inbound(ep_relay, &stun_resp, &mut scratch),
            InboundAction::Drop
        ));
        assert_eq!(eng_a.stun_reflexive_endpoint, Some(ep_a_nat));

        // 2. Direct path handshake & transfer -> 0 packets forwarded through OCI relay!
        run_handshake(&mut eng_a, "node-a", ep_a, &mut eng_b, "node-b", ep_b);
        let pkt_v4 = make_ipv4_udp_test_pkt(ip4_a, ip4_b, b"direct-lan-payload");
        let direct_wire = match eng_a.encapsulate_outbound(&pkt_v4, &mut scratch) {
            OutboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, ep_b, "Direct path must go directly to peer, not relay");
                assert!(!is_nxrl_packet(packet));
                packet.to_vec()
            }
            OutboundAction::Drop => panic!("direct encapsulate failed"),
        };
        match eng_b.decapsulate_inbound(ep_a, &direct_wire, &mut scratch) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet, pkt_v4.as_slice()),
            _ => panic!("direct decapsulate failed"),
        }
        assert_eq!(eng_r.relay_forwarded_packets, 0);
        assert_eq!(eng_a.peer_statuses()[0].path_mode, "direct");

        // 3. Direct UDP blocked -> fallback to opaque `NXRL` v1 relay through OCI!
        assert!(eng_a.set_peer_using_relay("node-b", true));
        let pkt_relayed = make_ipv4_udp_test_pkt(ip4_a, ip4_b, b"secret-relayed-payload");
        let relayed_wire = match eng_a.encapsulate_outbound(&pkt_relayed, &mut scratch) {
            OutboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, ep_relay);
                assert!(is_nxrl_packet(packet));
                // Verify relay CANNOT see plaintext inside opaque WireGuard ciphertext!
                assert!(!packet.windows(6).any(|w| w == b"secret"));
                packet.to_vec()
            }
            OutboundAction::Drop => panic!("relay encapsulate failed"),
        };

        // Spoofed source IP MUST be rejected by hardened relay!
        let spoof_src: SocketAddr = "198.51.100.99:12345".parse().unwrap();
        assert!(matches!(
            eng_r.decapsulate_inbound(spoof_src, &relayed_wire, &mut scratch),
            InboundAction::Drop
        ));
        assert_eq!(eng_r.relay_auth_drops, 1);
        assert_eq!(eng_r.relay_forwarded_packets, 0);

        // Legitimate authenticated sender IP -> Relay forwards raw ciphertext to B without decrypting!
        let forwarded = match eng_r.decapsulate_inbound(ep_a_nat, &relayed_wire, &mut scratch) {
            InboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, ep_b_nat);
                packet.to_vec()
            }
            _ => panic!("Relay must forward authorized NXRL packet to target"),
        };
        assert_eq!(eng_r.relay_forwarded_packets, 1);

        // Simulate >2s direct silence on B so per-peer hysteresis permits B -> relayed transition
        assert!(eng_b.backdate_peer_direct_rx_ms("node-a", RELAY_DOWNGRADE_HYSTERESIS_MS + 500));

        // B unwraps NXRL and decrypts exact IPv4 payload!
        match eng_b.decapsulate_inbound(ep_relay, &forwarded, &mut scratch) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet, pkt_relayed.as_slice()),
            _ => panic!("B must decrypt relayed WireGuard packet"),
        }
        assert_eq!(eng_a.peer_statuses()[0].path_mode, "relayed");
        assert_eq!(eng_b.peer_statuses()[0].path_mode, "relayed");

        // Quota enforcement: flooding > 5 packets/sec triggers `relay_rate_limited_drops`!
        for _ in 0..8 {
            let _ = eng_r.decapsulate_inbound(ep_a_nat, &relayed_wire, &mut scratch);
        }
        assert!(eng_r.relay_rate_limited_drops >= 3);

        // 4. Direct UDP unblocked -> PunchProbe -> PunchProbeAck automatically upgrades back to direct!
        let mut probe_buf = [0u8; 128];
        let probe_len = encode_nxrl_frame(
            NxrlKind::PunchProbe,
            &pk_a,
            &pk_b,
            &[],
            &mut probe_buf,
        )
        .unwrap();
        let ack = match eng_b.decapsulate_inbound(ep_a, &probe_buf[..probe_len], &mut scratch) {
            InboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, ep_a);
                packet.to_vec()
            }
            _ => panic!("B must reply PunchProbeAck directly to A"),
        };
        let _ = eng_a.decapsulate_inbound(ep_b, &ack, &mut scratch);
        assert_eq!(eng_a.direct_upgrades, 1);
        assert_eq!(eng_a.peer_statuses()[0].path_mode, "direct");

        // Next outbound packet from A goes DIRECTLY to B (NOT relay!), automatically upgrading B too!
        let relay_count_before = eng_r.relay_forwarded_packets;
        let back_to_direct = match eng_a.encapsulate_outbound(&pkt_v4, &mut scratch) {
            OutboundAction::SendUdp { dst, packet } => {
                assert_eq!(dst, ep_b);
                assert!(!is_nxrl_packet(packet));
                packet.to_vec()
            }
            OutboundAction::Drop => panic!("post-upgrade direct encapsulate failed"),
        };
        match eng_b.decapsulate_inbound(ep_a, &back_to_direct, &mut scratch) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet, pkt_v4.as_slice()),
            _ => panic!("B must accept upgraded direct packet"),
        }
        assert_eq!(eng_b.peer_statuses()[0].path_mode, "direct");
        assert_eq!(eng_r.relay_forwarded_packets, relay_count_before);
    }

    #[test]
    fn stage4_per_peer_relay_hysteresis_coexists_without_flapping() {
        let sk_a = [0x11u8; 32];
        let sk_b = [0x22u8; 32];
        let sk_c = [0x33u8; 32];
        let sk_r = [0x44u8; 32];
        let pk_a = crate::storage::wireguard::x25519_basepoint(sk_a);
        let pk_b = crate::storage::wireguard::x25519_basepoint(sk_b);
        let pk_c = crate::storage::wireguard::x25519_basepoint(sk_c);

        let ip4_a = Ipv4Addr::new(100, 64, 1, 1);
        let ip4_b = Ipv4Addr::new(100, 64, 1, 2);
        let ip4_c = Ipv4Addr::new(100, 64, 1, 3);
        let ep_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
        let ep_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
        let ep_c: SocketAddr = "10.0.0.3:51820".parse().unwrap();
        let ep_r: SocketAddr = "198.51.100.10:51820".parse().unwrap();

        let mut eng_a = WgPacketEngine::new(sk_a, 100);
        let mut eng_b = WgPacketEngine::new(sk_b, 100);
        let mut eng_c = WgPacketEngine::new(sk_c, 100);
        let mut eng_r = WgPacketEngine::new(sk_r, 100);
        eng_r.set_relay_enabled(true);

        eng_a.set_default_relay_endpoint(Some(ep_r));
        eng_b.set_default_relay_endpoint(Some(ep_r));
        eng_c.set_default_relay_endpoint(Some(ep_r));

        eng_a.upsert_peer(WgPeerSpec {
            node_id: "b".into(),
            pubkey: pk_b,
            allowed_ips: vec![IpAddr::V4(ip4_b)],
            endpoint: Some(ep_b),
            preshared_key: None,
            psk_epoch: 0,
            kem_alg: None,
            rotated_at_ms: 0,
        }).unwrap();
        eng_b.upsert_peer(WgPeerSpec {
            node_id: "a".into(),
            pubkey: pk_a,
            allowed_ips: vec![IpAddr::V4(ip4_a)],
            endpoint: Some(ep_a),
            preshared_key: None,
            psk_epoch: 0,
            kem_alg: None,
            rotated_at_ms: 0,
        }).unwrap();
        eng_b.upsert_peer(WgPeerSpec {
            node_id: "c".into(),
            pubkey: pk_c,
            allowed_ips: vec![IpAddr::V4(ip4_c)],
            endpoint: Some(ep_c),
            preshared_key: None,
            psk_epoch: 0,
            kem_alg: None,
            rotated_at_ms: 0,
        }).unwrap();
        eng_c.upsert_peer(WgPeerSpec {
            node_id: "b".into(),
            pubkey: pk_b,
            allowed_ips: vec![IpAddr::V4(ip4_b)],
            endpoint: Some(ep_b),
            preshared_key: None,
            psk_epoch: 0,
            kem_alg: None,
            rotated_at_ms: 0,
        }).unwrap();
        for (nid, pk, ep) in [("a", pk_a, ep_a), ("b", pk_b, ep_b), ("c", pk_c, ep_c)] {
            eng_r.upsert_peer(WgPeerSpec {
                node_id: nid.into(),
                pubkey: pk,
                allowed_ips: vec![],
                endpoint: Some(ep),
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            }).unwrap();
        }

        run_handshake(&mut eng_a, "a", ep_a, &mut eng_b, "b", ep_b);
        run_handshake(&mut eng_c, "c", ep_c, &mut eng_b, "b", ep_b);

        let mut scratch = [0u8; WG_SCRATCH_BUF_LEN];
        let p_a_dir = make_ipv4_udp_test_pkt(ip4_a, ip4_b, b"a-direct");
        let w_a_dir = match eng_a.encapsulate_outbound(&p_a_dir, &mut scratch) {
            OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
            _ => panic!("expected direct wire"),
        };
        assert!(matches!(
            eng_b.decapsulate_inbound(ep_a, &w_a_dir, &mut scratch),
            InboundAction::WriteToTun { .. }
        ));

        // In-flight relayed packet from A arrives within <2s: B decrypts & delivers WITHOUT flipping A!
        assert!(eng_a.set_peer_using_relay("b", true));
        let p_a_rel = make_ipv4_udp_test_pkt(ip4_a, ip4_b, b"a-inflight-relay");
        let w_a_rel = match eng_a.encapsulate_outbound(&p_a_rel, &mut scratch) {
            OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
            _ => panic!("expected relay wire"),
        };
        let fwd_a = match eng_r.decapsulate_inbound(ep_a, &w_a_rel, &mut scratch) {
            InboundAction::SendUdp { packet, .. } => packet.to_vec(),
            _ => panic!("expected relay forward for A"),
        };
        match eng_b.decapsulate_inbound(ep_r, &fwd_a, &mut scratch) {
            InboundAction::WriteToTun { packet } => assert_eq!(packet, p_a_rel.as_slice()),
            _ => panic!("B must coexist and deliver in-flight relayed packet from A"),
        }

        // Simultaneously, peer C has >2s direct silence -> C independently transitions to `relayed`!
        assert!(eng_b.backdate_peer_direct_rx_ms("c", RELAY_DOWNGRADE_HYSTERESIS_MS + 250));
        assert!(eng_c.set_peer_using_relay("b", true));
        let p_c_rel = make_ipv4_udp_test_pkt(ip4_c, ip4_b, b"c-relayed");
        let w_c_rel = match eng_c.encapsulate_outbound(&p_c_rel, &mut scratch) {
            OutboundAction::SendUdp { packet, .. } => packet.to_vec(),
            _ => panic!("expected relay wire for C"),
        };
        let fwd_c = match eng_r.decapsulate_inbound(ep_c, &w_c_rel, &mut scratch) {
            InboundAction::SendUdp { packet, .. } => packet.to_vec(),
            _ => panic!("expected relay forward for C"),
        };
        assert!(matches!(
            eng_b.decapsulate_inbound(ep_r, &fwd_c, &mut scratch),
            InboundAction::WriteToTun { .. }
        ));

        let statuses = eng_b.peer_statuses();
        let st_a = statuses.iter().find(|s| s.node_id == "a").unwrap();
        let st_c = statuses.iter().find(|s| s.node_id == "c").unwrap();
        assert_eq!(st_a.path_mode, "direct", "Per-peer hysteresis must keep A direct without flapping");
        assert_eq!(st_c.path_mode, "relayed", "Per-peer state must independently switch C to relayed");
    }

    #[cfg(unix)]
    #[test]
    fn stage4_external_tun_protect_fail_closed_and_lifecycle() {
        use std::sync::atomic::AtomicUsize;

        let sk = [0x55u8; 32];
        let v6: Ipv6Addr = "fdab:1d8c:348b:1::4".parse().unwrap();
        let v4: Ipv4Addr = "100.64.10.4".parse().unwrap();

        let err = LiveWgTunnel::start_with_external_tun(
            "tun0",
            sk,
            v6,
            v4,
            0,
            ExternalTunConfig {
                tun_fd: -1,
                protect_socket: Arc::new(|_| Ok(())),
                on_routes_changed: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("Invalid external TUN"));

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc_pipe(fds.as_mut_ptr()) }, 0);
        let err = LiveWgTunnel::start_with_external_tun(
            "tun0",
            sk,
            v6,
            v4,
            0,
            ExternalTunConfig {
                tun_fd: fds[0],
                protect_socket: Arc::new(|fd| anyhow::bail!("protect denied for fd {}", fd)),
                on_routes_changed: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("VpnService.protect"));
        unsafe {
            libc_close(fds[0]);
            libc_close(fds[1]);
        }

        let mut p1 = [0i32; 2];
        let mut p2 = [0i32; 2];
        assert_eq!(unsafe { libc_pipe(p1.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc_pipe(p2.as_mut_ptr()) }, 0);
        let protect_calls = Arc::new(AtomicUsize::new(0));
        let protect_calls_cb = protect_calls.clone();
        let route_calls = Arc::new(AtomicUsize::new(0));
        let route_calls_cb = route_calls.clone();
        let p2_read_fd = p2[0];

        let tunnel = LiveWgTunnel::start_with_external_tun(
            "tun0",
            sk,
            v6,
            v4,
            0,
            ExternalTunConfig {
                tun_fd: p1[0],
                protect_socket: Arc::new(move |udp_fd| {
                    assert!(udp_fd >= 0);
                    protect_calls_cb.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
                on_routes_changed: Some(Arc::new(move |ips| {
                    assert!(!ips.is_empty());
                    route_calls_cb.fetch_add(1, Ordering::SeqCst);
                    Ok(p2_read_fd)
                })),
            },
        )
        .expect("start_with_external_tun must succeed with valid fd + protect");

        assert_eq!(protect_calls.load(Ordering::SeqCst), 1);

        let pk_peer = crate::storage::wireguard::x25519_basepoint([0x66u8; 32]);
        tunnel
            .sync_peer(WgPeerSpec {
                node_id: "peer-1".into(),
                pubkey: pk_peer,
                allowed_ips: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 57, 4))],
                endpoint: None,
                preshared_key: None,
                psk_epoch: 0,
                kem_alg: None,
                rotated_at_ms: 0,
            })
            .unwrap();
        assert_eq!(route_calls.load(Ordering::SeqCst), 1);

        tunnel.on_network_changed().unwrap();
        assert_eq!(protect_calls.load(Ordering::SeqCst), 2);

        tunnel.shutdown();
        unsafe {
            libc_close(p1[1]);
            libc_close(p2[1]);
        }

        extern "C" {
            #[link_name = "pipe"]
            fn libc_pipe(fds: *mut std::os::raw::c_int) -> std::os::raw::c_int;
            #[link_name = "close"]
            fn libc_close(fd: std::os::raw::c_int) -> std::os::raw::c_int;
        }
    }
}
