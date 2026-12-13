//! Nexus-IO Workstream 4 — Mesh Networking, Post-Quantum WireGuard Overlay, STUN/NAT Peer
//! Metadata, and Internal Mesh DNS / Service Discovery (`<deployment>.<org>.nexus.internal`).
//!
//! Security & Honesty Principles:
//! - WireGuard's base Noise_IKpsk2 handshake uses classical X25519. Until a 256-bit `preshared_key`
//!   is negotiated via authenticated `X-Wing` or `ML-KEM-1024` exchange and installed into the
//!   peer's UAPI config, this node reports `WireGuardPqPosture::ClassicalOnly` honestly.
//! - Once authenticated PQ PSK rotation completes and both peers verify the non-secret BLAKE3
//!   confirmation digest, the 256-bit `preshared_key` is injected into WireGuard UAPI (`set=1`)
//!   and posture transitions to `WireGuardPqPosture::HybridPqPsk { kem_alg, psk_epoch, rotated_at_ms }`.
//! - Internal DNS (`GET /api/v1/mesh/dns` and `/mesh/v1/dns/proxy/{fqdn}[/{**rest}]`) resolves
//!   `<cell_id>.<org_id>.nexus.internal`, `<cell_id>.<replica_id>.<org_id>.nexus.internal`, and
//!   `<node_id>.nodes.<org_id>.nexus.internal` straight from OpenRaft's committed state.

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::daemon::fabric::serve_or_proxy_app_request;
use crate::daemon::idp_plane::resolve_daemon_db_principal;
use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, maybe_forward_mutation_to_leader,
    render_auth_error, DaemonState,
};
use crate::mesh::openraft_proto::{NexusRaftCommand, NexusRaftResponse, OverlayPeerMetadata};
use crate::security::crypto::{
    fill_random_bytes, kem_generate_keypair, KemAlgorithm, SignatureAlgorithm,
};
use crate::security::{now_ms, OperatorRole};
use crate::storage::wireguard::{
    accept_authenticated_wg_psk_rotation_v2, allocate_collision_free_mesh_ipv4, derive_mesh_ipv4,
    derive_mesh_ipv6, derive_org_mesh_ipv6, format_ula_prefix_48,
    initiate_authenticated_wg_psk_rotation_v2, rotate_overlay_identity_atomic,
    save_overlay_psks_atomic, wg_psk_confirmation_digest, x25519_basepoint, PeerConfig,
    PersistedOverlayIdentity, PersistedOverlayPskStore, PersistedPeerPsk, PqPskOffer,
    WireGuardInterface, WireGuardPqPosture,
};

// =============================================================================
// 1. Node-Local WireGuard PQ Overlay State
// =============================================================================

pub struct LocalOverlayState {
    pub node_id: String,
    pub org_id: String,
    pub group_id: String,
    pub org_ula_prefix: [u8; 6],
    pub overlay_enabled: bool,
    pub wg_pubkey: String,
    pub wg_privkey: String,
    pub mesh_ipv4: String,
    pub mesh_ipv6: String,
    pub pq_kem_alg: KemAlgorithm,
    pub pq_kem_pubkey_b64: String,
    pub pq_kem_sk: Vec<u8>,
    pub pq_kem_pk: Vec<u8>,
    pub public_endpoint: Option<String>,
    pub local_endpoint: Option<String>,
    pub nat_type: String,
    pub static_peer_endpoints: BTreeMap<String, String>,
    pub peers: BTreeMap<String, PeerConfig>,
    pub psk_epochs: BTreeMap<String, u64>,
    pub psk_raw: BTreeMap<String, [u8; 32]>,
    pub psk_kem_algs: BTreeMap<String, KemAlgorithm>,
    pub psk_rotated_at_ms: BTreeMap<String, u64>,
    pub psk_confirmations: BTreeMap<String, String>,
    /// Deferred in-band rekey activation deadline per peer so an HTTP 200 `/mesh/v1/overlay/psk-offer`
    /// response always flushes cleanly over the existing WireGuard session before `boringtun::Tunn`
    /// switches to the new 256-bit PQ PSK!
    pub psk_activate_after: BTreeMap<String, std::time::Instant>,
    pub last_uapi_sync: Option<String>,
    pub rotation_generation: u64,
}

impl LocalOverlayState {
    pub fn from_persisted(
        id: PersistedOverlayIdentity,
        group_id: impl Into<String>,
        org_ula_prefix: [u8; 6],
        occupied_v4: &std::collections::BTreeSet<std::net::Ipv4Addr>,
        overlay_enabled: bool,
        local_endpoint: Option<String>,
        stun_endpoint: Option<String>,
        static_peer_endpoints: BTreeMap<String, String>,
    ) -> Result<Self> {
        let group_id = group_id.into();
        let mesh_ipv4 = allocate_collision_free_mesh_ipv4(&id.wg_pubkey_b64, occupied_v4)?.to_string();
        let mesh_ipv6 = derive_org_mesh_ipv6(&org_ula_prefix, &group_id, &id.wg_pubkey_b64).to_string();
        let pq_kem_sk = id.pq_kem_sk_bytes()?;
        let pq_kem_pk = id.pq_kem_pk_bytes()?;
        let nat_type = if stun_endpoint.is_some() {
            "cone".to_string()
        } else {
            "direct".to_string()
        };
        Ok(Self {
            node_id: id.node_id,
            org_id: id.org_id,
            group_id,
            org_ula_prefix,
            overlay_enabled,
            wg_pubkey: id.wg_pubkey_b64,
            wg_privkey: id.wg_privkey_b64,
            mesh_ipv4,
            mesh_ipv6,
            pq_kem_alg: id.pq_kem_alg,
            pq_kem_pubkey_b64: id.pq_kem_pk_b64,
            pq_kem_sk,
            pq_kem_pk,
            public_endpoint: stun_endpoint,
            local_endpoint,
            nat_type,
            static_peer_endpoints,
            peers: BTreeMap::new(),
            psk_epochs: BTreeMap::new(),
            psk_raw: BTreeMap::new(),
            psk_kem_algs: BTreeMap::new(),
            psk_rotated_at_ms: BTreeMap::new(),
            psk_confirmations: BTreeMap::new(),
            psk_activate_after: BTreeMap::new(),
            last_uapi_sync: None,
            rotation_generation: id.rotation_generation,
        })
    }

    pub fn generate(
        node_id: impl Into<String>,
        overlay_enabled: bool,
        local_endpoint: Option<String>,
        stun_endpoint: Option<String>,
        pq_kem_alg: KemAlgorithm,
    ) -> Result<Self> {
        let node_id = node_id.into();
        let mut wg_sk = [0u8; 32];
        fill_random_bytes(&mut wg_sk)?;
        wg_sk[0] &= 248;
        wg_sk[31] &= 127;
        wg_sk[31] |= 64;
        let wg_pk = x25519_basepoint(wg_sk);
        let wg_pubkey = B64.encode(wg_pk);
        let wg_privkey = B64.encode(wg_sk);
        let mesh_ipv4 = derive_mesh_ipv4(&wg_pubkey);
        let mesh_ipv6 = derive_mesh_ipv6(&wg_pubkey);

        let (pq_kem_sk, pq_kem_pk) = kem_generate_keypair(pq_kem_alg)?;
        let pq_kem_pubkey_b64 = B64.encode(&pq_kem_pk);

        let nat_type = if stun_endpoint.is_some() {
            "cone".to_string()
        } else {
            "loopback".to_string()
        };

        Ok(Self {
            node_id,
            org_id: "local".to_string(),
            group_id: String::new(),
            org_ula_prefix: [0xfd, 0x00, 0x6e, 0x78, 0x00, 0x00],
            overlay_enabled,
            wg_pubkey,
            wg_privkey,
            mesh_ipv4,
            mesh_ipv6,
            pq_kem_alg,
            pq_kem_pubkey_b64,
            pq_kem_sk,
            pq_kem_pk,
            public_endpoint: stun_endpoint,
            local_endpoint,
            nat_type,
            static_peer_endpoints: BTreeMap::new(),
            peers: BTreeMap::new(),
            psk_epochs: BTreeMap::new(),
            psk_raw: BTreeMap::new(),
            psk_kem_algs: BTreeMap::new(),
            psk_rotated_at_ms: BTreeMap::new(),
            psk_confirmations: BTreeMap::new(),
            psk_activate_after: BTreeMap::new(),
            last_uapi_sync: None,
            rotation_generation: 1,
        })
    }

    /// Honest aggregate PQ posture for this node's WireGuard overlay links.
    /// Returns `HybridPqPsk` ONLY when at least one peer has an actively installed 256-bit PQ PSK
    /// (and when a live `LiveWgTunnel` is active, confirmed by a live Noise_IKpsk2 handshake!).
    pub fn effective_node_pq_posture(&self) -> WireGuardPqPosture {
        let mut best: Option<WireGuardPqPosture> = None;
        for peer in self.peers.values() {
            match peer.effective_pq_posture() {
                WireGuardPqPosture::HybridPqPsk {
                    kem_alg,
                    psk_epoch,
                    rotated_at_ms,
                    handshake_confirmed_at_ms,
                } => {
                    let replace = match &best {
                        None => true,
                        Some(WireGuardPqPosture::HybridPqPsk {
                            psk_epoch: prev_ep, ..
                        }) => psk_epoch >= *prev_ep,
                        _ => true,
                    };
                    if replace {
                        best = Some(WireGuardPqPosture::HybridPqPsk {
                            kem_alg,
                            psk_epoch,
                            rotated_at_ms,
                            handshake_confirmed_at_ms,
                        });
                    }
                }
                WireGuardPqPosture::HybridPqPskPending {
                    kem_alg,
                    psk_epoch,
                    rotated_at_ms,
                } => {
                    if best.is_none() || matches!(best, Some(WireGuardPqPosture::ClassicalOnly)) {
                        best = Some(WireGuardPqPosture::HybridPqPskPending {
                            kem_alg,
                            psk_epoch,
                            rotated_at_ms,
                        });
                    }
                }
                WireGuardPqPosture::ClassicalOnly => {}
            }
        }
        best.unwrap_or(WireGuardPqPosture::ClassicalOnly)
    }

    pub fn to_metadata(&self) -> OverlayPeerMetadata {
        OverlayPeerMetadata {
            node_id: self.node_id.clone(),
            wg_pubkey: self.wg_pubkey.clone(),
            mesh_ipv4: self.mesh_ipv4.clone(),
            mesh_ipv6: self.mesh_ipv6.clone(),
            pq_kem_alg: self.pq_kem_alg,
            pq_kem_pubkey_b64: self.pq_kem_pubkey_b64.clone(),
            public_endpoint: self.public_endpoint.clone(),
            local_endpoint: self.local_endpoint.clone(),
            nat_type: self.nat_type.clone(),
            pq_posture: self.effective_node_pq_posture(),
            overlay_enabled: self.overlay_enabled,
            updated_at_ms: now_ms(),
        }
    }

    /// Install a verified 256-bit PQ `preshared_key` for `peer_node_id` and regenerate UAPI config.
    /// When `require_live_handshake_confirm` is true (active WireGuard dataplane), posture begins
    /// honestly as `HybridPqPskPending` until `boringtun::Tunn` confirms a post-rekey handshake!
    pub fn install_peer_psk_with_mode(
        &mut self,
        peer_node_id: &str,
        peer_wg_pubkey: &str,
        peer_endpoint: Option<String>,
        kem_alg: KemAlgorithm,
        psk_epoch: u64,
        psk: &[u8; 32],
        require_live_handshake_confirm: bool,
    ) -> String {
        let psk_hex = hex::encode(psk);
        let confirm = wg_psk_confirmation_digest(psk, psk_epoch);
        let now = now_ms();
        let posture = if require_live_handshake_confirm {
            WireGuardPqPosture::HybridPqPskPending {
                kem_alg,
                psk_epoch,
                rotated_at_ms: now,
            }
        } else {
            WireGuardPqPosture::HybridPqPsk {
                kem_alg,
                psk_epoch,
                rotated_at_ms: now,
                handshake_confirmed_at_ms: 0,
            }
        };
        self.peers.insert(
            peer_node_id.to_string(),
            PeerConfig {
                public_key: peer_wg_pubkey.to_string(),
                endpoint: peer_endpoint,
                _allowed_ips: vec![],
                preshared_key_hex: Some(psk_hex),
                pq_posture: posture,
            },
        );
        self.psk_epochs.insert(peer_node_id.to_string(), psk_epoch);
        self.psk_raw.insert(peer_node_id.to_string(), *psk);
        self.psk_kem_algs.insert(peer_node_id.to_string(), kem_alg);
        self.psk_rotated_at_ms.insert(peer_node_id.to_string(), now);
        self.psk_confirmations
            .insert(peer_node_id.to_string(), confirm.clone());
        let all_peers: Vec<PeerConfig> = self.peers.values().cloned().collect();
        self.last_uapi_sync = Some(WireGuardInterface::format_uapi_set_peers(&all_peers));
        confirm
    }

    /// Strict fail-closed restoration of persisted per-peer PQ PSKs: validates version, node/org
    /// identity, peer WG pubkey, non-zero PSK, epoch >= 1, and confirmation digest. NEVER silently
    /// skips invalid records!
    pub fn restore_persisted_psks(
        &mut self,
        store: &PersistedOverlayPskStore,
        require_live_handshake_confirm: bool,
    ) -> Result<()> {
        store.validate_for_node(&self.node_id, &self.org_id)?;
        for (nid, rec) in &store.peers {
            let psk = rec.validate(nid)?;
            let posture = if require_live_handshake_confirm {
                WireGuardPqPosture::HybridPqPskPending {
                    kem_alg: rec.kem_alg,
                    psk_epoch: rec.psk_epoch,
                    rotated_at_ms: rec.rotated_at_ms,
                }
            } else {
                WireGuardPqPosture::HybridPqPsk {
                    kem_alg: rec.kem_alg,
                    psk_epoch: rec.psk_epoch,
                    rotated_at_ms: rec.rotated_at_ms,
                    handshake_confirmed_at_ms: 0,
                }
            };
            self.peers.insert(
                nid.clone(),
                PeerConfig {
                    public_key: rec.wg_pubkey.clone(),
                    endpoint: self.static_peer_endpoints.get(nid).cloned(),
                    _allowed_ips: vec![],
                    preshared_key_hex: Some(rec.psk_hex.clone()),
                    pq_posture: posture,
                },
            );
            self.psk_epochs.insert(nid.clone(), rec.psk_epoch);
            self.psk_raw.insert(nid.clone(), psk);
            self.psk_kem_algs.insert(nid.clone(), rec.kem_alg);
            self.psk_rotated_at_ms.insert(nid.clone(), rec.rotated_at_ms);
            self.psk_confirmations
                .insert(nid.clone(), rec.confirmation_digest.clone());
        }
        if !self.peers.is_empty() {
            let all_peers: Vec<PeerConfig> = self.peers.values().cloned().collect();
            self.last_uapi_sync = Some(WireGuardInterface::format_uapi_set_peers(&all_peers));
        }
        Ok(())
    }

    pub fn export_persisted_psks(&self) -> PersistedOverlayPskStore {
        let mut peers = BTreeMap::new();
        for (nid, psk) in &self.psk_raw {
            let Some(cfg) = self.peers.get(nid) else {
                continue;
            };
            let psk_epoch = self.psk_epochs.get(nid).copied().unwrap_or(0);
            if psk_epoch == 0 {
                continue;
            }
            let kem_alg = self
                .psk_kem_algs
                .get(nid)
                .copied()
                .unwrap_or(self.pq_kem_alg);
            let rotated_at_ms = self.psk_rotated_at_ms.get(nid).copied().unwrap_or(0);
            let confirmation_digest = self
                .psk_confirmations
                .get(nid)
                .cloned()
                .unwrap_or_else(|| wg_psk_confirmation_digest(psk, psk_epoch));
            peers.insert(
                nid.clone(),
                PersistedPeerPsk {
                    node_id: nid.clone(),
                    wg_pubkey: cfg.public_key.clone(),
                    psk_hex: hex::encode(psk),
                    psk_epoch,
                    kem_alg,
                    rotated_at_ms,
                    confirmation_digest,
                },
            );
        }
        PersistedOverlayPskStore {
            version: crate::storage::wireguard::OVERLAY_PSKS_STORE_VERSION,
            node_id: self.node_id.clone(),
            org_id: self.org_id.clone(),
            peers,
        }
    }

    /// Build a candidate `PersistedOverlayPskStore` incorporating a prospective peer PSK update
    /// WITHOUT mutating live in-memory state yet (persist-before-publish!).
    pub fn build_candidate_psk_store(
        &self,
        peer_node_id: &str,
        peer_wg_pubkey: &str,
        kem_alg: KemAlgorithm,
        psk_epoch: u64,
        psk: &[u8; 32],
        rotated_at_ms: u64,
    ) -> PersistedOverlayPskStore {
        let mut store = self.export_persisted_psks();
        let confirmation_digest = wg_psk_confirmation_digest(psk, psk_epoch);
        store.peers.insert(
            peer_node_id.to_string(),
            PersistedPeerPsk {
                node_id: peer_node_id.to_string(),
                wg_pubkey: peer_wg_pubkey.to_string(),
                psk_hex: hex::encode(psk),
                psk_epoch,
                kem_alg,
                rotated_at_ms,
                confirmation_digest,
            },
        );
        store
    }

    pub fn install_peer_psk(
        &mut self,
        peer_node_id: &str,
        peer_wg_pubkey: &str,
        peer_endpoint: Option<String>,
        kem_alg: KemAlgorithm,
        psk_epoch: u64,
        psk: &[u8; 32],
    ) -> String {
        self.install_peer_psk_with_mode(
            peer_node_id,
            peer_wg_pubkey,
            peer_endpoint,
            kem_alg,
            psk_epoch,
            psk,
            false,
        )
    }

    /// Redacted view of the last generated WireGuard UAPI `set=1` block (proves `preshared_key`
    /// is populated without ever exposing secret PSK bytes over HTTP!).
    pub fn uapi_redacted_summary(&self) -> (bool, Vec<String>) {
        let Some(ref raw) = self.last_uapi_sync else {
            return (false, Vec::new());
        };
        let mut has_psk = false;
        let mut lines = Vec::new();
        for line in raw.lines() {
            if let Some(hex_val) = line.strip_prefix("preshared_key=") {
                if hex_val.len() == 64 {
                    has_psk = true;
                }
                lines.push(format!("preshared_key=<redacted-{}hex>", hex_val.len()));
            } else if !line.is_empty() {
                lines.push(line.to_string());
            }
        }
        (has_psk, lines)
    }
}

/// Publish this node's `OverlayPeerMetadata` into OpenRaft (forwarding to leader if follower).
pub async fn publish_local_overlay_metadata(st: &Arc<DaemonState>) -> Result<()> {
    let meta = st
        .overlay
        .read()
        .map_err(|_| anyhow!("Overlay lock poisoned"))?
        .to_metadata();

    let metrics = st.openraft.raft.metrics().borrow().clone();
    if metrics.state == openraft::ServerState::Leader {
        st.openraft
            .raft
            .client_write(NexusRaftCommand::UpdateOverlayPeer { peer: meta })
            .await
            .map_err(|e| anyhow!("OpenRaft UpdateOverlayPeer failed: {}", e))?;
        return Ok(());
    }
    if let Some(leader_id) = metrics.current_leader {
        if let Some(leader_entry) = st.find_node_by_raft_id(leader_id) {
            let url = st.peer_api_url(&leader_entry.api_addr);
            let body = serde_json::to_vec(&meta)?;
            let (code, _, _) = client::daemon_api_bytes_signed_tls(
                "POST",
                &url,
                "/mesh/v1/overlay/register",
                Some("application/json"),
                &body,
                &[],
                &st.current_node_key_id(),
                &st.current_privkey(),
                st.tls_client.as_ref(),
            )
            .await?;
            if code != 200 {
                anyhow::bail!("Leader rejected overlay registration with HTTP {}", code);
            }
        }
    }
    Ok(())
}

// =============================================================================
// 2. WireGuard PQ Overlay & STUN/NAT Endpoint APIs
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateOverlayEndpointRequest {
    #[serde(default)]
    pub public_endpoint: Option<String>,
    #[serde(default)]
    pub local_endpoint: Option<String>,
    #[serde(default)]
    pub nat_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RotatePskRequest {
    #[serde(default)]
    pub target_node_id: Option<String>,
}

/// `GET /api/v1/mesh/overlay` — Honest overlay posture, PQ PSK status, redacted UAPI view, and
/// replicated `overlay_peers` directory from OpenRaft.
#[handler]
pub async fn api_mesh_overlay_status(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }

    let (local_meta, uapi_has_psk, uapi_lines, peer_links) = {
        let ov = st.overlay.read().unwrap();
        let (has_psk, lines) = ov.uapi_redacted_summary();
        let links: Vec<serde_json::Value> = ov
            .peers
            .iter()
            .map(|(nid, cfg)| {
                serde_json::json!({
                    "node_id": nid,
                    "wg_pubkey": cfg.public_key,
                    "mesh_ipv4": cfg.mesh_ipv4(),
                    "mesh_ipv6": cfg.mesh_ipv6(),
                    "endpoint": cfg.endpoint,
                    "pq_posture": cfg.effective_pq_posture(),
                    "psk_epoch": ov.psk_epochs.get(nid).copied().unwrap_or(0),
                    "psk_confirmation_digest": ov.psk_confirmations.get(nid).cloned(),
                })
            })
            .collect();
        (ov.to_metadata(), has_psk, lines, links)
    };

    let replicated_peers: Vec<OverlayPeerMetadata> = st
        .openraft
        .state_machine
        .read_applied_state()
        .map(|(_, s)| s.overlay_peers.into_values().collect())
        .unwrap_or_default();

    let org_ula_prefix = {
        let ov = st.overlay.read().unwrap();
        format_ula_prefix_48(&ov.org_ula_prefix)
    };
    let identity_state = st.overlay_identity_state.read().unwrap().clone();
    let interface_state = st.overlay_interface_state.read().unwrap().clone();
    #[cfg(feature = "net-vpn")]
    let dataplane_snapshot = st
        .wg_tunnel
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|t| t.snapshot()));
    #[cfg(not(feature = "net-vpn"))]
    let dataplane_snapshot: Option<crate::storage::wg_dataplane::WgDataplaneSnapshot> = None;

    let raft_metrics = st.openraft.raft.metrics().borrow().clone();
    let consensus_transport_ready = raft_metrics.current_leader.is_some();
    let cluster_operational = consensus_transport_ready && raft_metrics.last_applied.is_some();

    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "org_ula_prefix": org_ula_prefix,
        "identity_state": identity_state,
        "interface_state": interface_state,
        "dataplane_active": dataplane_snapshot.is_some(),
        "live_dataplane": dataplane_snapshot,
        "consensus_transport_ready": consensus_transport_ready,
        "cluster_operational": cluster_operational,
        "local": local_meta,
        "uapi_has_preshared_key": uapi_has_psk,
        "uapi_redacted_lines": uapi_lines,
        "peer_links": peer_links,
        "replicated_overlay_peers": replicated_peers,
    })));
}

/// `POST /api/v1/mesh/overlay/rotate-identity` — Explicit ClusterAdmin-authenticated overlay
/// key rotation / recovery procedure (rotates `<data_dir>/overlay_identity.json` atomically and
/// publishes the new WireGuard/PQ KEM public keys into OpenRaft).
#[handler]
pub async fn api_mesh_overlay_rotate_identity(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res)
        .await
        .is_none()
    {
        return;
    }
    let kem_alg = st.overlay.read().unwrap().pq_kem_alg;
    let rotated = match rotate_overlay_identity_atomic(
        &st.data_dir,
        &st.node_id,
        &st.org_id,
        &st.current_pubkey(),
        kem_alg,
    ) {
        Ok(r) => r,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "ok": false, "error": e.to_string() })));
            return;
        }
    };
    let occupied: std::collections::BTreeSet<std::net::Ipv4Addr> = st
        .openraft
        .state_machine
        .read_applied_state()
        .map(|(_, s)| {
            s.overlay_peers
                .values()
                .filter(|p| p.node_id != st.node_id)
                .filter_map(|p| p.mesh_ipv4.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let new_meta = {
        let mut ov = st.overlay.write().unwrap();
        let new_v4 = allocate_collision_free_mesh_ipv4(&rotated.wg_pubkey_b64, &occupied)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| derive_mesh_ipv4(&rotated.wg_pubkey_b64));
        let new_v6 = derive_org_mesh_ipv6(&ov.org_ula_prefix, &ov.group_id, &rotated.wg_pubkey_b64)
            .to_string();
        ov.wg_pubkey = rotated.wg_pubkey_b64.clone();
        ov.wg_privkey = rotated.wg_privkey_b64.clone();
        ov.mesh_ipv4 = new_v4;
        ov.mesh_ipv6 = new_v6;
        ov.pq_kem_pubkey_b64 = rotated.pq_kem_pk_b64.clone();
        ov.pq_kem_sk = rotated.pq_kem_sk_bytes().unwrap_or_default();
        ov.pq_kem_pk = rotated.pq_kem_pk_bytes().unwrap_or_default();
        ov.rotation_generation = rotated.rotation_generation;
        ov.to_metadata()
    };
    let published = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        publish_local_overlay_metadata(&st),
    )
    .await
    .is_ok_and(|r| r.is_ok());
    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "rotation_generation": rotated.rotation_generation,
        "published_to_cluster": published,
        "local": new_meta,
    })));
}

/// `POST /api/v1/mesh/overlay/endpoint` — Update this node's STUN/NAT endpoint metadata & commit
/// to OpenRaft so peers can establish direct overlay tunnels.
#[handler]
pub async fn api_mesh_overlay_update_endpoint(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: UpdateOverlayEndpointRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    {
        let mut ov = st.overlay.write().unwrap();
        if payload.public_endpoint.is_some() {
            ov.public_endpoint = payload.public_endpoint;
        }
        if payload.local_endpoint.is_some() {
            ov.local_endpoint = payload.local_endpoint;
        }
        if let Some(nt) = payload.nat_type {
            ov.nat_type = nt;
        }
    }

    match publish_local_overlay_metadata(&st).await {
        Ok(()) => {
            let meta = st.overlay.read().unwrap().to_metadata();
            res.render(Json(serde_json::json!({
                "ok": true,
                "local": meta
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `POST /api/v1/mesh/overlay/rotate-psk` — Negotiate & install fresh 256-bit WireGuard PQ PSKs
/// (`X-Wing` or `ML-KEM-1024`) with one target peer or all known cluster peers!
#[handler]
pub async fn api_mesh_overlay_rotate_psk(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: RotatePskRequest = if raw_body.is_empty() {
        RotatePskRequest {
            target_node_id: None,
        }
    } else {
        match serde_json::from_slice(&raw_body) {
            Ok(p) => p,
            Err(e) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        }
    };

    // Ensure local overlay metadata is published in OpenRaft first.
    let _ = publish_local_overlay_metadata(&st).await;

    let targets: Vec<_> = st
        .all_known_nodes()
        .into_iter()
        .filter(|n| {
            n.node_id != st.node_id
                && payload
                    .target_node_id
                    .as_deref()
                    .map(|t| t == n.node_id)
                    .unwrap_or(true)
        })
        .collect();

    if targets.is_empty() {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": "No matching remote cluster peers found for PQ PSK rotation"
        })));
        return;
    }

    let node_kid = st.current_node_key_id();
    let node_sk = st.current_privkey();
    let replicated_map = st
        .openraft
        .state_machine
        .read_applied_state()
        .map(|(_, s)| s.overlay_peers)
        .unwrap_or_default();

    let mut rotated = Vec::new();
    let mut errors = Vec::new();

    for target in targets {
        let peer_url = st.peer_api_url(&target.api_addr);
        // Resolve peer overlay metadata from OpenRaft, or fetch live from peer if not published yet.
        let peer_meta = match replicated_map.get(&target.node_id).cloned() {
            Some(m) => m,
            None => match client::daemon_api_bytes_signed_tls(
                "GET",
                &peer_url,
                "/mesh/v1/overlay/metadata",
                None,
                &[],
                &[],
                &node_kid,
                &node_sk,
                st.tls_client.as_ref(),
            )
            .await
            {
                Ok((200, _, raw)) => match serde_json::from_slice::<OverlayPeerMetadata>(&raw) {
                    Ok(m) => m,
                    Err(e) => {
                        errors.push(format!("{}: invalid metadata JSON: {}", target.node_id, e));
                        continue;
                    }
                },
                Ok((code, _, _)) => {
                    errors.push(format!("{}: metadata HTTP {}", target.node_id, code));
                    continue;
                }
                Err(e) => {
                    errors.push(format!("{}: metadata fetch failed: {}", target.node_id, e));
                    continue;
                }
            },
        };

        let peer_kem_pk = match B64.decode(&peer_meta.pq_kem_pubkey_b64) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!("{}: invalid pq_kem_pubkey_b64: {}", target.node_id, e));
                continue;
            }
        };

        let next_epoch = st
            .overlay
            .read()
            .unwrap()
            .psk_epochs
            .get(&target.node_id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);

        let local_wg_pub = st.overlay.read().unwrap().wg_pubkey.clone();
        let (offer, psk) = match initiate_authenticated_wg_psk_rotation_v2(
            &st.group_id,
            &st.node_id,
            &local_wg_pub,
            SignatureAlgorithm::Ed25519,
            &node_sk,
            &target.node_id,
            &peer_meta.wg_pubkey,
            peer_meta.pq_kem_alg,
            &peer_kem_pk,
            next_epoch,
            now_ms(),
        ) {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("{}: KEM encapsulate failed: {}", target.node_id, e));
                continue;
            }
        };

        let local_meta = st.overlay.read().unwrap().to_metadata();
        let wire_payload = serde_json::json!({
            "offer": offer,
            "initiator_wg_pubkey": local_meta.wg_pubkey,
            "initiator_endpoint": local_meta.public_endpoint.or(local_meta.local_endpoint),
        });
        let wire_bytes = serde_json::to_vec(&wire_payload).unwrap_or_default();

        match client::daemon_api_bytes_signed_tls(
            "POST",
            &peer_url,
            "/mesh/v1/overlay/psk-offer",
            Some("application/json"),
            &wire_bytes,
            &[],
            &node_kid,
            &node_sk,
            st.tls_client.as_ref(),
        )
        .await
        {
            Ok((200, _, resp_raw)) => {
                let resp_json: serde_json::Value =
                    serde_json::from_slice(&resp_raw).unwrap_or_default();
                let expected_ack = wg_psk_confirmation_digest(&psk, next_epoch);
                let remote_ack = resp_json["psk_confirmation_digest"]
                    .as_str()
                    .unwrap_or("");
                if remote_ack != expected_ack {
                    errors.push(format!(
                        "{}: PSK confirmation digest mismatch (expected {}, got {})",
                        target.node_id, expected_ack, remote_ack
                    ));
                    continue;
                }
                let ep = peer_meta
                    .public_endpoint
                    .clone()
                    .or_else(|| peer_meta.local_endpoint.clone());
                #[cfg(feature = "net-vpn")]
                let has_live_tun = st.wg_tunnel.read().ok().is_some_and(|g| g.is_some());
                #[cfg(not(feature = "net-vpn"))]
                let has_live_tun = false;
                // Persist-before-publish: NEVER mutate live peer PSK state or claim durable
                // rotation unless `overlay_psks.json` is durably flushed & atomically renamed!
                let candidate_store = st.overlay.read().unwrap().build_candidate_psk_store(
                    &target.node_id,
                    &peer_meta.wg_pubkey,
                    peer_meta.pq_kem_alg,
                    next_epoch,
                    &psk,
                    now_ms(),
                );
                if let Err(e) = save_overlay_psks_atomic(&st.data_dir, &candidate_store) {
                    errors.push(format!(
                        "{}: failed persisting overlay_psks.json (live peer preserved): {}",
                        target.node_id, e
                    ));
                    continue;
                }
                let confirm = {
                    let mut ov = st.overlay.write().unwrap();
                    let c = ov.install_peer_psk_with_mode(
                        &target.node_id,
                        &peer_meta.wg_pubkey,
                        ep,
                        peer_meta.pq_kem_alg,
                        next_epoch,
                        &psk,
                        has_live_tun,
                    );
                    if has_live_tun {
                        // Stage initiator activation slightly after responder (250ms -> 300ms)
                        // so both the peer HTTP 200 ACK and operator HTTP 200 response flush
                        // cleanly over the active tunnel before switching to the new PQ PSK!
                        ov.psk_activate_after.insert(
                            target.node_id.clone(),
                            std::time::Instant::now() + std::time::Duration::from_millis(300),
                        );
                    }
                    c
                };
                #[cfg(feature = "net-vpn")]
                if has_live_tun {
                    let st_bg = st.clone();
                    let peer_id_bg = target.node_id.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(320)).await;
                        reconcile_live_wg_peers(&st_bg);
                        if let Ok(g) = st_bg.wg_tunnel.read() {
                            if let Some(ref tun) = *g {
                                tun.initiate_handshake(&peer_id_bg);
                            }
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        reconcile_live_wg_peers(&st_bg);
                        let _ = publish_local_overlay_metadata(&st_bg).await;
                    });
                }
                rotated.push(serde_json::json!({
                    "peer_node_id": target.node_id,
                    "kem_alg": peer_meta.pq_kem_alg,
                    "psk_epoch": next_epoch,
                    "psk_confirmation_digest": confirm,
                }));
            }
            Ok((code, _, resp_raw)) => {
                errors.push(format!(
                    "{}: psk-offer HTTP {}: {}",
                    target.node_id,
                    code,
                    String::from_utf8_lossy(&resp_raw)
                ));
            }
            Err(e) => {
                errors.push(format!("{}: psk-offer transport error: {}", target.node_id, e));
            }
        }
    }

    let _ = publish_local_overlay_metadata(&st).await;

    let posture = st.overlay.read().unwrap().effective_node_pq_posture();
    let (uapi_has_psk, _) = st.overlay.read().unwrap().uapi_redacted_summary();
    res.render(Json(serde_json::json!({
        "ok": errors.is_empty(),
        "node_id": st.node_id,
        "pq_posture": posture,
        "uapi_has_preshared_key": uapi_has_psk,
        "rotated": rotated,
        "errors": errors,
    })));
}

#[derive(Debug, Clone, Deserialize)]
struct MeshPskOfferWire {
    offer: PqPskOffer,
    initiator_wg_pubkey: String,
    #[serde(default)]
    initiator_endpoint: Option<String>,
}

/// `POST /mesh/v1/overlay/psk-offer` — Node-authenticated internal mesh RPC receiving a signed
/// PQ KEM PSK offer, verifying initiator identity against OpenRaft `SYS_KEY_REGISTRY`,
/// decapsulating, installing the 256-bit WireGuard PSK, and returning the confirmation digest!
#[handler]
pub async fn mesh_overlay_psk_offer(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let wire: MeshPskOfferWire = match serde_json::from_slice(&raw_body) {
        Ok(w) => w,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if wire.offer.initiator_node_id != caller_kid {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!(
                "PQ PSK offer initiator '{}' does not match authenticated peer '{}'",
                wire.offer.initiator_node_id, caller_kid
            )
        })));
        return;
    }

    let initiator_key = match st.security.get_key(&caller_kid).await {
        Ok(Some(k)) => k,
        Ok(None) => {
            res.status_code(StatusCode::UNAUTHORIZED);
            res.render(Json(serde_json::json!({ "error": "Unknown peer key" })));
            return;
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let (kem_alg, kem_sk, kem_pk, local_wg_pub, last_epoch) = {
        let ov = st.overlay.read().unwrap();
        (
            ov.pq_kem_alg,
            ov.pq_kem_sk.clone(),
            ov.pq_kem_pk.clone(),
            ov.wg_pubkey.clone(),
            ov.psk_epochs
                .get(&wire.offer.initiator_node_id)
                .copied()
                .unwrap_or(0),
        )
    };
    let psk = match accept_authenticated_wg_psk_rotation_v2(
        &wire.offer,
        &st.group_id,
        &st.node_id,
        &local_wg_pub,
        &kem_pk,
        Some(&wire.initiator_wg_pubkey),
        &initiator_key.pubkey_b64,
        kem_alg,
        &kem_sk,
        last_epoch,
        now_ms(),
    ) {
        Ok(k) => k,
        Err(e) => {
            res.status_code(StatusCode::FORBIDDEN);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    #[cfg(feature = "net-vpn")]
    let has_live_tun = st.wg_tunnel.read().ok().is_some_and(|g| g.is_some());
    #[cfg(not(feature = "net-vpn"))]
    let has_live_tun = false;
    // Persist-before-publish on responder: if durable write fails, fail closed with HTTP 500
    // WITHOUT switching live `boringtun::Tunn` so existing peer connectivity stays intact!
    let candidate_store = st.overlay.read().unwrap().build_candidate_psk_store(
        &wire.offer.initiator_node_id,
        &wire.initiator_wg_pubkey,
        kem_alg,
        wire.offer.psk_epoch,
        &psk,
        now_ms(),
    );
    if let Err(e) = save_overlay_psks_atomic(&st.data_dir, &candidate_store) {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(Json(serde_json::json!({
            "ok": false,
            "error": format!("Failed persisting overlay_psks.json (existing tunnel preserved): {}", e)
        })));
        return;
    }
    let confirm = {
        let mut ov = st.overlay.write().unwrap();
        let c = ov.install_peer_psk_with_mode(
            &wire.offer.initiator_node_id,
            &wire.initiator_wg_pubkey,
            wire.initiator_endpoint,
            kem_alg,
            wire.offer.psk_epoch,
            &psk,
            has_live_tun,
        );
        if has_live_tun {
            // Defer live `boringtun::Tunn` PSK cutover by 250ms so THIS HTTP 200 response
            // finishes transmitting over the existing live WireGuard session first!
            ov.psk_activate_after.insert(
                wire.offer.initiator_node_id.clone(),
                std::time::Instant::now() + std::time::Duration::from_millis(250),
            );
        }
        c
    };
    #[cfg(feature = "net-vpn")]
    if has_live_tun {
        let st_bg = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(260)).await;
            reconcile_live_wg_peers(&st_bg);
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            reconcile_live_wg_peers(&st_bg);
            let _ = publish_local_overlay_metadata(&st_bg).await;
        });
    } else {
        let _ = publish_local_overlay_metadata(&st).await;
    }
    #[cfg(not(feature = "net-vpn"))]
    let _ = publish_local_overlay_metadata(&st).await;

    let posture = st.overlay.read().unwrap().effective_node_pq_posture();
    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "kem_alg": kem_alg,
        "psk_epoch": wire.offer.psk_epoch,
        "psk_confirmation_digest": confirm,
        "pq_posture": posture,
    })));
}

/// `GET /mesh/v1/overlay/metadata` — Node-authenticated helper returning local `OverlayPeerMetadata`.
#[handler]
pub async fn mesh_overlay_metadata(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let meta = st.overlay.read().unwrap().to_metadata();
    res.render(Json(meta));
}

/// `POST /mesh/v1/overlay/register` — Leader endpoint allowing follower peers to commit their
/// `OverlayPeerMetadata` into OpenRaft.
#[handler]
pub async fn mesh_overlay_register(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let meta: OverlayPeerMetadata = match serde_json::from_slice(&raw_body) {
        Ok(m) => m,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if meta.node_id != caller_kid {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": "Overlay metadata node_id must match authenticated peer"
        })));
        return;
    }
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::UpdateOverlayPeer { peer: meta })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::OverlayPeerUpdated {
                node_id,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": node_id,
                "committed_index": committed_index
            }))),
            other => {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({ "error": format!("{:?}", other) })));
            }
        },
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 3. Internal Mesh DNS & Service Discovery (`<deployment>.<org>.nexus.internal`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshDnsRecord {
    pub fqdn: String,
    pub record_kind: String, // "deployment" | "replica" | "node"
    pub org_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replica_id: Option<String>,
    pub target_node_id: String,
    pub ipv4_a: String,
    pub ipv6_aaaa: String,
    pub srv_api_addr: String,
    pub srv_mesh_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fencing_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub pq_posture: WireGuardPqPosture,
    pub ttl_secs: u32,
}

fn node_overlay_addrs(
    st: &Arc<DaemonState>,
    overlay_peers: &BTreeMap<String, OverlayPeerMetadata>,
    node_id: &str,
) -> (String, String, WireGuardPqPosture) {
    if let Some(m) = overlay_peers.get(node_id) {
        return (m.mesh_ipv4.clone(), m.mesh_ipv6.clone(), m.pq_posture.clone());
    }
    if node_id == st.node_id {
        let ov = st.overlay.read().unwrap();
        return (
            ov.mesh_ipv4.clone(),
            ov.mesh_ipv6.clone(),
            ov.effective_node_pq_posture(),
        );
    }
    if let Some(entry) = st.find_node_by_id(node_id) {
        return (
            derive_mesh_ipv4(&entry.ed25519_pubkey),
            derive_mesh_ipv6(&entry.ed25519_pubkey),
            WireGuardPqPosture::ClassicalOnly,
        );
    }
    (
        "127.0.0.1".to_string(),
        "::1".to_string(),
        WireGuardPqPosture::ClassicalOnly,
    )
}

pub fn resolve_internal_dns_records(
    st: &Arc<DaemonState>,
    query_name: Option<&str>,
) -> Result<Vec<MeshDnsRecord>> {
    let (_, applied) = st.openraft.state_machine.read_applied_state()?;
    let org = st.org_id.to_ascii_lowercase();
    let mut records = Vec::new();

    // 1. Deployment & replica records:
    //    - `<cell_id>.<org_id>.nexus.internal`
    //    - `<cell_id>.<replica_id>.<org_id>.nexus.internal`
    for dep in applied.deployments.values() {
        if !dep.desired_running {
            continue;
        }
        let (ipv4, ipv6, pq) = node_overlay_addrs(st, &applied.overlay_peers, &dep.target_node_id);
        let (api_addr, mesh_addr) = st
            .find_node_by_id(&dep.target_node_id)
            .map(|e| (e.api_addr, e.mesh_addr))
            .unwrap_or_else(|| (st.api_addr.clone(), st.mesh_addr.clone()));

        let svc_fqdn = format!("{}.{}.nexus.internal", dep.cell_id.to_ascii_lowercase(), org);
        let rep_fqdn = format!(
            "{}.{}.{}.nexus.internal",
            dep.cell_id.to_ascii_lowercase(),
            dep.replica_id.to_ascii_lowercase(),
            org
        );
        records.push(MeshDnsRecord {
            fqdn: svc_fqdn,
            record_kind: "deployment".to_string(),
            org_id: st.org_id.clone(),
            cell_id: Some(dep.cell_id.clone()),
            replica_id: Some(dep.replica_id.clone()),
            target_node_id: dep.target_node_id.clone(),
            ipv4_a: ipv4.clone(),
            ipv6_aaaa: ipv6.clone(),
            srv_api_addr: api_addr.clone(),
            srv_mesh_addr: mesh_addr.clone(),
            service_port: dep.service_port,
            fencing_epoch: Some(dep.fencing_epoch),
            backend: Some(dep.backend_tag.clone()),
            pq_posture: pq.clone(),
            ttl_secs: 5,
        });
        records.push(MeshDnsRecord {
            fqdn: rep_fqdn,
            record_kind: "replica".to_string(),
            org_id: st.org_id.clone(),
            cell_id: Some(dep.cell_id.clone()),
            replica_id: Some(dep.replica_id.clone()),
            target_node_id: dep.target_node_id.clone(),
            ipv4_a: ipv4,
            ipv6_aaaa: ipv6,
            srv_api_addr: api_addr,
            srv_mesh_addr: mesh_addr,
            service_port: dep.service_port,
            fencing_epoch: Some(dep.fencing_epoch),
            backend: Some(dep.backend_tag.clone()),
            pq_posture: pq,
            ttl_secs: 5,
        });
    }

    // 2. Node records: `<node_id>.nodes.<org_id>.nexus.internal`
    for entry in st.all_known_nodes() {
        let (ipv4, ipv6, pq) = node_overlay_addrs(st, &applied.overlay_peers, &entry.node_id);
        records.push(MeshDnsRecord {
            fqdn: format!(
                "{}.nodes.{}.nexus.internal",
                entry.node_id.to_ascii_lowercase(),
                org
            ),
            record_kind: "node".to_string(),
            org_id: st.org_id.clone(),
            cell_id: None,
            replica_id: None,
            target_node_id: entry.node_id,
            ipv4_a: ipv4,
            ipv6_aaaa: ipv6,
            srv_api_addr: entry.api_addr,
            srv_mesh_addr: entry.mesh_addr,
            service_port: None,
            fencing_epoch: None,
            backend: None,
            pq_posture: pq,
            ttl_secs: 15,
        });
    }

    if let Some(q) = query_name {
        let q_norm = q.trim().trim_end_matches('.').to_ascii_lowercase();
        records.retain(|r| r.fqdn == q_norm);
    }

    Ok(records)
}

/// Parse `<cell_id>[.<replica_id>].<org_id>.nexus.internal` into `cell_id` (verifying org suffix).
pub fn parse_internal_service_fqdn(fqdn: &str, expected_org: &str) -> Result<String> {
    let clean = fqdn
        .split(':')
        .next()
        .unwrap_or(fqdn)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let suffix = format!(".{}.nexus.internal", expected_org.to_ascii_lowercase());
    let prefix = clean
        .strip_suffix(&suffix)
        .ok_or_else(|| anyhow!("FQDN '{}' does not belong to zone '*{}'", fqdn, suffix))?;
    let parts: Vec<&str> = prefix.split('.').collect();
    if parts.is_empty() || parts[0].is_empty() || parts[0] == "nodes" {
        anyhow::bail!("Invalid deployment FQDN '{}'", fqdn);
    }
    Ok(parts[0].to_string())
}

/// `GET /api/v1/mesh/dns[?name=<fqdn>]` — Internal mesh DNS & service discovery API!
#[handler]
pub async fn api_mesh_dns_query(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let name = req.query::<String>("name");
    match resolve_internal_dns_records(&st, name.as_deref()) {
        Ok(records) => {
            res.render(Json(serde_json::json!({
                "ok": true,
                "zone": format!("{}.nexus.internal", st.org_id.to_ascii_lowercase()),
                "query": name,
                "count": records.len(),
                "records": records,
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `ALL /api/v1/mesh/service/{fqdn}[/{**rest}]` — Route an L7 HTTP request directly to
/// `<deployment>.<org>.nexus.internal` across the cluster, automatically following migrations!
#[handler]
pub async fn api_mesh_dns_service_proxy(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let method = req.method().as_str().to_string();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let query = req.uri().query().unwrap_or("").to_string();
    let fqdn = req.param::<String>("fqdn").unwrap_or_default();
    let rest = req.param::<String>("rest").unwrap_or_default();

    let Some((_, raw_body)) =
        resolve_daemon_db_principal(req, &st, OperatorRole::ReadOnly, false, res).await
    else {
        return;
    };

    let cell_id = match parse_internal_service_fqdn(&fqdn, &st.org_id) {
        Ok(c) => c,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    if let Ok(hv) = HeaderValue::from_str(&fqdn) {
        res.headers_mut()
            .insert(HeaderName::from_static("x-nexus-dns-fqdn"), hv);
    }
    serve_or_proxy_app_request(
        &st,
        &method,
        &cell_id,
        &rest,
        &query,
        content_type.as_deref(),
        &raw_body,
        0,
        res,
    )
    .await;
}

/// Reconcile OpenRaft `overlay_peers` (plus Stage 1 explicit static peer endpoints & PQ PSKs)
/// into the live `boringtun` `LiveWgTunnel`, evicting any revoked peer immediately and promoting
/// peer PQ posture from `HybridPqPskPending` -> `HybridPqPsk` ONLY after a live handshake completes!
#[cfg(feature = "net-vpn")]
pub fn reconcile_live_wg_peers(st: &Arc<DaemonState>) {
    let tunnel = match st.wg_tunnel.read() {
        Ok(g) => g.clone(),
        Err(_) => return,
    };
    let Some(tunnel) = tunnel else {
        return;
    };

    let (replicated_peers, revoked_keys) = st
        .openraft
        .state_machine
        .read_applied_state()
        .map(|(_, s)| (s.overlay_peers, s.revoked_keys))
        .unwrap_or_default();

    let (static_eps, psk_raw_map, psk_epochs_map, psk_kem_map, psk_rot_map, psk_activate_map) = {
        let ov = st.overlay.read().unwrap();
        (
            ov.static_peer_endpoints.clone(),
            ov.psk_raw.clone(),
            ov.psk_epochs.clone(),
            ov.psk_kem_algs.clone(),
            ov.psk_rotated_at_ms.clone(),
            ov.psk_activate_after.clone(),
        )
    };
    let now_inst = std::time::Instant::now();

    // 1. Immediately evict any revoked peer from the live WireGuard packet engine & persisted PSKs!
    for revoked_id in revoked_keys.keys() {
        if tunnel.remove_peer(revoked_id) {
            if let Ok(mut ov) = st.overlay.write() {
                ov.peers.remove(revoked_id);
                ov.psk_raw.remove(revoked_id);
                ov.psk_kem_algs.remove(revoked_id);
                ov.psk_rotated_at_ms.remove(revoked_id);
                if let Err(e) = save_overlay_psks_atomic(&st.data_dir, &ov.export_persisted_psks()) {
                    eprintln!(
                        "[nexus-daemon:{}] ERROR persisting overlay_psks.json after revoking '{}': {}",
                        st.node_id, revoked_id, e
                    );
                }
            }
        }
    }

    // 2. Sync every authorized remote peer into `LiveWgTunnel` with per-peer /128 & /32 routes only!
    //    Includes both OpenRaft-replicated `overlay_peers` and pre-election public bootstrap peers
    //    (from `cluster.json`), while strictly excluding revoked keys.
    let mut synced_ids = std::collections::BTreeSet::new();
    for (nid, meta) in &replicated_peers {
        if nid == &st.node_id || revoked_keys.contains_key(nid) {
            continue;
        }
        synced_ids.insert(nid.clone());
        let Ok(pk_vec) = B64.decode(&meta.wg_pubkey) else {
            continue;
        };
        let Ok(pubkey): Result<[u8; 32], _> = pk_vec.try_into() else {
            continue;
        };

        let mut allowed_ips = Vec::new();
        if let Ok(v6) = meta.mesh_ipv6.parse::<std::net::Ipv6Addr>() {
            allowed_ips.push(std::net::IpAddr::V6(v6));
        }
        if let Ok(v4) = meta.mesh_ipv4.parse::<std::net::Ipv4Addr>() {
            allowed_ips.push(std::net::IpAddr::V4(v4));
        }
        if allowed_ips.is_empty() {
            continue;
        }

        // Endpoint resolution (Stage 1: explicit static peer endpoint > public_endpoint > local_endpoint)
        let ep_str = static_eps
            .get(nid)
            .cloned()
            .or_else(|| meta.public_endpoint.clone())
            .or_else(|| meta.local_endpoint.clone());
        let endpoint = ep_str.and_then(|s| s.parse::<std::net::SocketAddr>().ok());

        // Respect deferred in-band rekey activation deadline so we never tear down an active
        // session while the HTTP 200 `/mesh/v1/overlay/psk-offer` ACK is still in flight!
        if psk_activate_map
            .get(nid)
            .is_some_and(|deadline| now_inst < *deadline)
        {
            continue;
        }
        let preshared_key = psk_raw_map.get(nid).copied();
        let psk_epoch = psk_epochs_map.get(nid).copied().unwrap_or(0);
        let kem_alg = psk_kem_map.get(nid).copied();
        let rotated_at_ms = psk_rot_map.get(nid).copied().unwrap_or(0);

        let _ = tunnel.sync_peer(crate::storage::wg_dataplane::engine::WgPeerSpec {
            node_id: nid.clone(),
            pubkey,
            allowed_ips,
            endpoint,
            preshared_key,
            psk_epoch,
            kem_alg,
            rotated_at_ms,
        });
    }

    // Also reconcile any static bootstrap peers from `cluster.json` not yet committed to OpenRaft
    // (critical when OpenRaft itself communicates across the encrypted WireGuard overlay!).
    for (nid, bnode) in &st.cluster.nodes {
        if nid == &st.node_id || revoked_keys.contains_key(nid) || synced_ids.contains(nid) {
            continue;
        }
        let Some(ref wg_pk_b64) = bnode.overlay_wg_pubkey else {
            continue;
        };
        let Ok(pk_vec) = B64.decode(wg_pk_b64) else {
            continue;
        };
        let Ok(pubkey): Result<[u8; 32], _> = pk_vec.try_into() else {
            continue;
        };
        let mut allowed_ips = Vec::new();
        if let Some(ref v6s) = bnode.overlay_ipv6 {
            if let Ok(v6) = v6s.parse::<std::net::Ipv6Addr>() {
                allowed_ips.push(std::net::IpAddr::V6(v6));
            }
        }
        if let Some(ref v4s) = bnode.overlay_ipv4 {
            if let Ok(v4) = v4s.parse::<std::net::Ipv4Addr>() {
                allowed_ips.push(std::net::IpAddr::V4(v4));
            }
        }
        if allowed_ips.is_empty() {
            continue;
        }
        let ep_str = static_eps
            .get(nid)
            .cloned()
            .or_else(|| bnode.overlay_wg_endpoint.clone());
        let endpoint = ep_str.and_then(|s| s.parse::<std::net::SocketAddr>().ok());
        // Respect deferred in-band rekey activation deadline so we never tear down an active
        // session while the HTTP 200 `/mesh/v1/overlay/psk-offer` ACK is still in flight!
        if psk_activate_map
            .get(nid)
            .is_some_and(|deadline| now_inst < *deadline)
        {
            continue;
        }
        let preshared_key = psk_raw_map.get(nid).copied();
        let psk_epoch = psk_epochs_map.get(nid).copied().unwrap_or(0);
        let kem_alg = psk_kem_map.get(nid).copied();
        let rotated_at_ms = psk_rot_map.get(nid).copied().unwrap_or(0);
        let _ = tunnel.sync_peer(crate::storage::wg_dataplane::engine::WgPeerSpec {
            node_id: nid.clone(),
            pubkey,
            allowed_ips,
            endpoint,
            preshared_key,
            psk_epoch,
            kem_alg,
            rotated_at_ms,
        });
    }

    // 3. Reflect confirmed live WireGuard Noise_IKpsk2 handshakes back into `LocalOverlayState`!
    if let Ok(mut ov) = st.overlay.write() {
        for (nid, peer_cfg) in ov.peers.iter_mut() {
            if let Some(live_posture) = tunnel.peer_posture(nid) {
                peer_cfg.pq_posture = live_posture;
            }
        }
    }
}

/// Keep compiler warning clean if unused in non-leader forward helpers.
#[allow(dead_code)]
pub(crate) async fn _forward_overlay_mutation_guard(
    req: &mut Request,
    st: &Arc<DaemonState>,
    res: &mut Response,
) -> bool {
    match maybe_forward_mutation_to_leader(req, st, res).await {
        Ok(Some(())) => true,
        Ok(None) => false,
        Err(err) => {
            render_auth_error(res, err);
            true
        }
    }
}
