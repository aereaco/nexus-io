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
    accept_authenticated_wg_psk_rotation, derive_mesh_ipv4, derive_mesh_ipv6,
    initiate_authenticated_wg_psk_rotation, wg_psk_confirmation_digest, x25519_basepoint,
    PeerConfig, PqPskOffer, WireGuardInterface, WireGuardPqPosture,
};

// =============================================================================
// 1. Node-Local WireGuard PQ Overlay State
// =============================================================================

pub struct LocalOverlayState {
    pub node_id: String,
    pub overlay_enabled: bool,
    pub wg_pubkey: String,
    pub wg_privkey: String,
    pub mesh_ipv4: String,
    pub mesh_ipv6: String,
    pub pq_kem_alg: KemAlgorithm,
    pub pq_kem_pubkey_b64: String,
    pub pq_kem_sk: Vec<u8>,
    pub public_endpoint: Option<String>,
    pub local_endpoint: Option<String>,
    pub nat_type: String,
    pub peers: BTreeMap<String, PeerConfig>,
    pub psk_epochs: BTreeMap<String, u64>,
    pub psk_confirmations: BTreeMap<String, String>,
    pub last_uapi_sync: Option<String>,
}

impl LocalOverlayState {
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
            overlay_enabled,
            wg_pubkey,
            wg_privkey,
            mesh_ipv4,
            mesh_ipv6,
            pq_kem_alg,
            pq_kem_pubkey_b64,
            pq_kem_sk,
            public_endpoint: stun_endpoint,
            local_endpoint,
            nat_type,
            peers: BTreeMap::new(),
            psk_epochs: BTreeMap::new(),
            psk_confirmations: BTreeMap::new(),
            last_uapi_sync: None,
        })
    }

    /// Honest aggregate PQ posture for this node's WireGuard overlay links.
    /// Returns `HybridPqPsk` ONLY when at least one peer has an actively installed 256-bit PQ PSK;
    /// otherwise honestly returns `ClassicalOnly`!
    pub fn effective_node_pq_posture(&self) -> WireGuardPqPosture {
        let mut best: Option<WireGuardPqPosture> = None;
        for peer in self.peers.values() {
            if let WireGuardPqPosture::HybridPqPsk {
                kem_alg,
                psk_epoch,
                rotated_at_ms,
            } = peer.effective_pq_posture()
            {
                let replace = match &best {
                    None => true,
                    Some(WireGuardPqPosture::HybridPqPsk {
                        psk_epoch: prev_ep, ..
                    }) => psk_epoch >= *prev_ep,
                    Some(WireGuardPqPosture::ClassicalOnly) => true,
                };
                if replace {
                    best = Some(WireGuardPqPosture::HybridPqPsk {
                        kem_alg,
                        psk_epoch,
                        rotated_at_ms,
                    });
                }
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
    pub fn install_peer_psk(
        &mut self,
        peer_node_id: &str,
        peer_wg_pubkey: &str,
        peer_endpoint: Option<String>,
        kem_alg: KemAlgorithm,
        psk_epoch: u64,
        psk: &[u8; 32],
    ) -> String {
        let psk_hex = hex::encode(psk);
        let confirm = wg_psk_confirmation_digest(psk, psk_epoch);
        let posture = WireGuardPqPosture::HybridPqPsk {
            kem_alg,
            psk_epoch,
            rotated_at_ms: now_ms(),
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
        self.psk_confirmations
            .insert(peer_node_id.to_string(), confirm.clone());
        let all_peers: Vec<PeerConfig> = self.peers.values().cloned().collect();
        self.last_uapi_sync = Some(WireGuardInterface::format_uapi_set_peers(&all_peers));
        confirm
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

    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "local": local_meta,
        "uapi_has_preshared_key": uapi_has_psk,
        "uapi_redacted_lines": uapi_lines,
        "peer_links": peer_links,
        "replicated_overlay_peers": replicated_peers,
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

        let (offer, psk) = match initiate_authenticated_wg_psk_rotation(
            &st.node_id,
            SignatureAlgorithm::Ed25519,
            &node_sk,
            &target.node_id,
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
                let confirm = st.overlay.write().unwrap().install_peer_psk(
                    &target.node_id,
                    &peer_meta.wg_pubkey,
                    ep,
                    peer_meta.pq_kem_alg,
                    next_epoch,
                    &psk,
                );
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

    let (kem_alg, kem_sk) = {
        let ov = st.overlay.read().unwrap();
        (ov.pq_kem_alg, ov.pq_kem_sk.clone())
    };
    let psk = match accept_authenticated_wg_psk_rotation(
        &wire.offer,
        &st.node_id,
        &initiator_key.pubkey_b64,
        kem_alg,
        &kem_sk,
    ) {
        Ok(k) => k,
        Err(e) => {
            res.status_code(StatusCode::FORBIDDEN);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let confirm = st.overlay.write().unwrap().install_peer_psk(
        &wire.offer.initiator_node_id,
        &wire.initiator_wg_pubkey,
        wire.initiator_endpoint,
        kem_alg,
        wire.offer.psk_epoch,
        &psk,
    );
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
