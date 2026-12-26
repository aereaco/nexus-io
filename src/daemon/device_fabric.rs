//! Nexus-IO Universal Distributed Hardware Capability Fabric Daemon Plane
//!
//! Exposes physical peripherals across the mesh with strict host & OS supremacy:
//! - `POST /api/v1/devices/advertise`           — Publish a node's discovered/local peripherals into OpenRaft.
//! - `GET  /api/v1/devices`                     — Query mesh-wide peripheral catalog (`?class=...&node_id=...`).
//! - `POST /api/v1/devices/leases`              — Acquire consent-gated `Exclusive`/`Shared`/`ExclusiveRadio` lease
//!                                                (live host preflight check BEFORE OpenRaft commit!).
//! - `DELETE /api/v1/devices/leases/{lease_id}` — Release or host-revoke lease + tear down local arena ring.
//! - `GET  /api/v1/devices/leases`              — Inspect active and historical peripheral leases.
//! - `POST /api/v1/devices/sessions/{lease_id}/frames` — Push raw binary `NXDF` v1 frame (zero JSON/base64).
//! - `GET  /api/v1/devices/sessions/{lease_id}/frames` — Pull next raw binary `NXDF` v1 frame from hosting node.
//! - `GET  /api/v1/devices/clock-sync`          — Optional 4-timestamp mesh clock offset endpoint (opt-in only).
//! - Internal peer routes:
//!   - `GET  /mesh/v1/devices/{device_id}/preflight`
//!   - `POST /mesh/v1/devices/sessions/{lease_id}/frames`
//!   - `GET  /mesh/v1/devices/sessions/{lease_id}/frames`
//!   - `POST /mesh/v1/devices/sessions/{lease_id}/close`

use bytes::Bytes;
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::Deserialize;
use std::sync::Arc;

use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, maybe_forward_mutation_to_leader,
    render_auth_error, DaemonState, MAX_API_BODY_BYTES,
};
use crate::hardware::fabric::{
    decode_device_frame_borrowed, now_unix_ns, probe_local_os_peripherals,
    required_capability_for_hardware_class, MeshPeripheralDescriptor, PeripheralAccessMode,
    PeripheralLeaseState,
};
use crate::hardware::{requires_os_consent, ConsentState, HardwareClass};
use crate::mesh::openraft_proto::{NexusRaftCommand, NexusRaftResponse};
use crate::security::{now_ms, OperatorRole};

/// Collect local node peripherals from BOTH `st.hardware` (registered providers + platform adapter)
/// AND feature-gated OS probes (`hw-audio`, `hw-embedded`, `hw-bluetooth`), excluding `OsUi`.
pub fn collect_local_mesh_peripherals(st: &DaemonState) -> Vec<MeshPeripheralDescriptor> {
    let now = now_ms();
    let mut devices = st.hardware.list_devices(None);
    for probed in probe_local_os_peripherals() {
        if !devices.iter().any(|d| d.id == probed.id) {
            devices.push(probed);
        }
    }
    devices
        .into_iter()
        .filter(|d| d.class != HardwareClass::OsUi)
        .map(|d| MeshPeripheralDescriptor::from_hardware_device(&st.node_id, &d, now))
        .collect()
}

/// Live local host authority check: verifies physical device presence AND live OS consent.
/// A mesh lease can NEVER override local host presence or OS consent!
fn check_local_host_authority(
    st: &DaemonState,
    device_id: &str,
) -> Result<(bool, ConsentState), (StatusCode, String)> {
    let local = collect_local_mesh_peripherals(st);
    let Some(dev) = local.into_iter().find(|d| d.device_id == device_id) else {
        return Err((
            StatusCode::GONE,
            format!(
                "Peripheral '{}' is no longer present on host '{}'",
                device_id, st.node_id
            ),
        ));
    };
    if !dev.available {
        return Err((
            StatusCode::GONE,
            format!(
                "Peripheral '{}' is marked unavailable on host '{}'",
                device_id, st.node_id
            ),
        ));
    }
    let cap = required_capability_for_hardware_class(dev.class);
    let consent = if requires_os_consent(cap) {
        st.hardware.check_os_consent(cap)
    } else {
        ConsentState::Granted
    };
    if consent != ConsentState::Granted {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Host '{}' live OS consent for {:?} on '{}' is {:?} (must be Granted)",
                st.node_id, cap, device_id, consent
            ),
        ));
    }
    Ok((true, consent))
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AdvertisePeripheralsRequest {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub peripherals: Option<Vec<MeshPeripheralDescriptor>>,
}

/// `POST /api/v1/devices/advertise` — Probe THIS node's local physical peripherals FIRST, then
/// commit them to OpenRaft (forwarding the populated payload via `/mesh/v1/devices/publish` if
/// this node is a follower so follower hardware is never overwritten by the leader's hardware!).
#[handler]
pub async fn api_devices_advertise(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: AdvertisePeripheralsRequest = if raw_body.is_empty() {
        AdvertisePeripheralsRequest::default()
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
    let node_id = payload.node_id.unwrap_or_else(|| st.node_id.clone());
    let peripherals = payload
        .peripherals
        .unwrap_or_else(|| collect_local_mesh_peripherals(&st));

    let metrics = st.openraft.raft.metrics().borrow().clone();
    if metrics.state != openraft::ServerState::Leader {
        let Some(leader_id) = metrics.current_leader else {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": "No active OpenRaft leader" })));
            return;
        };
        let Some(leader_entry) = st.find_node_by_raft_id(leader_id) else {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": "Leader peer metadata unavailable" })));
            return;
        };
        let leader_url = st.peer_api_url(&leader_entry.api_addr);
        let body = serde_json::json!({
            "node_id": node_id,
            "peripherals": peripherals,
        });
        match client::daemon_api_json_signed_tls(
            "POST",
            &leader_url,
            "/mesh/v1/devices/publish",
            Some(&body),
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await
        {
            Ok((code, json)) => {
                res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
                res.render(Json(json));
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Failed forwarding device advertisement to leader: {}", e)
                })));
            }
        }
        return;
    }

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::PublishNodePeripherals {
            node_id: node_id.clone(),
            peripherals: peripherals.clone(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::PeripheralsPublished {
                node_id,
                count,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": node_id,
                "count": count,
                "committed_index": committed_index,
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

/// `POST /mesh/v1/devices/publish` — Node-authenticated leader RPC committing a peer node's
/// locally probed physical peripherals into OpenRaft!
#[handler]
pub async fn mesh_devices_publish(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((caller_kid, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let payload: AdvertisePeripheralsRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let node_id = payload.node_id.unwrap_or_else(|| caller_kid.clone());
    if node_id != caller_kid {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("Peer '{}' cannot publish peripherals for '{}'", caller_kid, node_id)
        })));
        return;
    }
    let peripherals = payload.peripherals.unwrap_or_default();
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::PublishNodePeripherals {
            node_id,
            peripherals,
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::PeripheralsPublished {
                node_id,
                count,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": node_id,
                "count": count,
                "committed_index": committed_index,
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

/// `GET /api/v1/devices` — List mesh-advertised physical peripherals across all nodes.
#[handler]
pub async fn api_devices_list(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let class_filter = req
        .query::<String>("class")
        .and_then(|c| HardwareClass::from_str_filter(&c));
    let node_filter = req.query::<String>("node_id");
    match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => {
            let devices: Vec<_> = applied
                .mesh_peripherals
                .values()
                .filter(|d| class_filter.map_or(true, |c| d.class == c))
                .filter(|d| node_filter.as_deref().map_or(true, |n| d.node_id == n))
                .cloned()
                .collect();
            res.render(Json(serde_json::json!({
                "ok": true,
                "count": devices.len(),
                "devices": devices,
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /mesh/v1/devices/{device_id}/preflight` — Node-authenticated live host authority & OS consent check.
#[handler]
pub async fn mesh_device_preflight(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let device_id = req.param::<String>("device_id").unwrap_or_default();
    match check_local_host_authority(&st, &device_id) {
        Ok((avail, consent)) => res.render(Json(serde_json::json!({
            "ok": true,
            "node_id": st.node_id,
            "device_id": device_id,
            "available": avail,
            "os_consent": consent,
        }))),
        Err((code, msg)) => {
            res.status_code(code);
            res.render(Json(serde_json::json!({
                "ok": false,
                "node_id": st.node_id,
                "device_id": device_id,
                "error": msg,
            })));
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcquirePeripheralLeaseRequest {
    #[serde(default)]
    pub lease_id: Option<String>,
    pub node_id: String,
    pub device_id: String,
    pub lessee_id: String,
    pub access_mode: PeripheralAccessMode,
    #[serde(default = "default_lease_ttl_ms")]
    pub ttl_ms: u64,
    #[serde(default)]
    pub clock_sync_enabled: bool,
}

fn default_lease_ttl_ms() -> u64 {
    60_000
}

/// `POST /api/v1/devices/leases` — Live host authority preflight + OpenRaft consent-gated lease commit!
#[handler]
pub async fn api_devices_acquire_lease(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    let Some((_, raw_body)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, true, res).await
    else {
        return;
    };
    let payload: AcquirePeripheralLeaseRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    // Host & OS supremacy: verify physical presence & live OS consent on the hosting node BEFORE committing a lease!
    if payload.node_id == st.node_id {
        if let Err((code, msg)) = check_local_host_authority(&st, &payload.device_id) {
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
            return;
        }
    } else {
        let Some(host_entry) = st.find_node_by_id(&payload.node_id) else {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "error": format!("Target host '{}' not found", payload.node_id)
            })));
            return;
        };
        let host_url = st.peer_api_url(&host_entry.api_addr);
        let preflight_path = format!("/mesh/v1/devices/{}/preflight", payload.device_id);
        match client::daemon_api_json_signed_tls(
            "GET",
            &host_url,
            &preflight_path,
            None,
            &st.current_node_key_id(),
            &st.current_privkey(),
            st.tls_client.as_ref(),
        )
        .await
        {
            Ok((200, _)) => {}
            Ok((code, body)) => {
                res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::FORBIDDEN));
                res.render(Json(body));
                return;
            }
            Err(e) => {
                res.status_code(StatusCode::BAD_GATEWAY);
                res.render(Json(serde_json::json!({
                    "error": format!("Host '{}' preflight unreachable: {}", payload.node_id, e)
                })));
                return;
            }
        }
    }

    let lease_id = payload
        .lease_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("plea-{}", uuid::Uuid::new_v4().simple()));

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::AcquirePeripheralLease {
            lease_id: lease_id.clone(),
            node_id: payload.node_id,
            device_id: payload.device_id,
            lessee_id: payload.lessee_id,
            requested_mode: payload.access_mode,
            ttl_ms: payload.ttl_ms,
            clock_sync_enabled: payload.clock_sync_enabled,
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::PeripheralLeaseAcquired {
                lease_id,
                node_id,
                device_id,
                fencing_epoch,
                committed_index,
            } => {
                // IO-D3: Provision lease-scoped session & attempt real physical driver attachment
                // on the hosting node, reporting honest `driver_attached` + `driver_outcome`!
                let driver_outcome = if node_id == st.node_id {
                    st.device_sessions
                        .open_session_with_physical_driver(&lease_id, &device_id, fencing_epoch)
                        .unwrap_or_else(|e| {
                            crate::hardware::drivers::PhysicalDriverAttachOutcome::InitError {
                                reason: e,
                            }
                        })
                } else if let Some(entry) = st.find_node_by_id(&node_id) {
                    let url = st.peer_api_url(&entry.api_addr);
                    let path = format!("/mesh/v1/devices/sessions/{}/open", lease_id);
                    let body = serde_json::json!({
                        "device_id": device_id,
                        "fencing_epoch": fencing_epoch,
                    });
                    match client::daemon_api_json_signed_tls(
                        "POST",
                        &url,
                        &path,
                        Some(&body),
                        &st.current_node_key_id(),
                        &st.current_privkey(),
                        st.tls_client.as_ref(),
                    )
                    .await
                    {
                        Ok((200, val)) => serde_json::from_value(val["driver_outcome"].clone())
                            .unwrap_or_else(|_| {
                                crate::hardware::drivers::PhysicalDriverAttachOutcome::InitError {
                                    reason: "Invalid driver_outcome from host".to_string(),
                                }
                            }),
                        Ok((code, val)) => {
                            crate::hardware::drivers::PhysicalDriverAttachOutcome::InitError {
                                reason: format!("Host session open HTTP {}: {}", code, val),
                            }
                        }
                        Err(e) => {
                            crate::hardware::drivers::PhysicalDriverAttachOutcome::InitError {
                                reason: format!("Host session open unreachable: {}", e),
                            }
                        }
                    }
                } else {
                    crate::hardware::drivers::PhysicalDriverAttachOutcome::DeviceUnavailable {
                        reason: format!("Hosting node '{}' not found", node_id),
                    }
                };
                let (driver_attached, driver_name) = match &driver_outcome {
                    crate::hardware::drivers::PhysicalDriverAttachOutcome::Attached {
                        driver_name,
                    } => (true, Some(driver_name.clone())),
                    _ => (false, None),
                };
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "lease_id": lease_id,
                    "node_id": node_id,
                    "device_id": device_id,
                    "access_mode": payload.access_mode,
                    "fencing_epoch": fencing_epoch,
                    "clock_sync_enabled": payload.clock_sync_enabled,
                    "committed_index": committed_index,
                    "driver_attached": driver_attached,
                    "driver_name": driver_name,
                    "driver_outcome": driver_outcome,
                })))
            }
            NexusRaftResponse::Rejected { reason } => {
                res.status_code(StatusCode::CONFLICT);
                res.render(Json(serde_json::json!({ "error": reason })));
            }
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

/// `DELETE /api/v1/devices/leases/{lease_id}` — Release or host-revoke a peripheral lease and clean up its local arena session.
#[handler]
pub async fn api_devices_release_lease(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    match maybe_forward_mutation_to_leader(req, &st, res).await {
        Ok(Some(())) => return,
        Ok(None) => {}
        Err(err) => {
            render_auth_error(res, err);
            return;
        }
    }
    if authenticate_operator(req, &st, OperatorRole::Deployer, true, res)
        .await
        .is_none()
    {
        return;
    }
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    let host_revoked = req.query::<bool>("host_revoked").unwrap_or(false);
    let reason = req
        .query::<String>("reason")
        .unwrap_or_else(|| if host_revoked { "host_revoked" } else { "released" }.to_string());

    let host_node_id = st
        .openraft
        .state_machine
        .read_applied_state()
        .ok()
        .and_then(|(_, a)| a.peripheral_leases.get(&lease_id).map(|l| l.node_id.clone()));

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::ReleasePeripheralLease {
            lease_id: lease_id.clone(),
            reason,
            host_revoked,
            disconnected: false,
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::PeripheralLeaseReleased {
                lease_id,
                state,
                committed_index,
            } => {
                // Best-effort deterministic teardown of local session + arena ring on the hosting node!
                if let Some(nid) = host_node_id {
                    if nid == st.node_id {
                        st.device_sessions.close_session(&lease_id);
                    } else if let Some(entry) = st.find_node_by_id(&nid) {
                        let url = st.peer_api_url(&entry.api_addr);
                        let path = format!("/mesh/v1/devices/sessions/{}/close", lease_id);
                        let _ = client::daemon_api_json_signed_tls(
                            "POST",
                            &url,
                            &path,
                            Some(&serde_json::json!({})),
                            &st.current_node_key_id(),
                            &st.current_privkey(),
                            st.tls_client.as_ref(),
                        )
                        .await;
                    }
                }
                res.render(Json(serde_json::json!({
                    "ok": true,
                    "lease_id": lease_id,
                    "state": state,
                    "committed_index": committed_index,
                })));
            }
            NexusRaftResponse::Rejected { reason } => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({ "error": reason })));
            }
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

/// `GET /api/v1/devices/leases` — List peripheral leases.
#[handler]
pub async fn api_devices_list_leases(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => res.render(Json(serde_json::json!({
            "ok": true,
            "leases": applied.peripheral_leases.values().collect::<Vec<_>>(),
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// ZCZS Raw Binary Device Session Frame Plane (`NXDF` v1, zero JSON/base64!)
// =============================================================================

fn push_frame_local(
    st: &DaemonState,
    lease_id: &str,
    raw_frame: Bytes,
) -> Result<(u64, u64, bool, u64), (StatusCode, String)> {
    let (_, applied) = st
        .openraft
        .state_machine
        .read_applied_state()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(lease) = applied.peripheral_leases.get(lease_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("Peripheral lease '{}' not found", lease_id),
        ));
    };
    if lease.state != PeripheralLeaseState::Active || lease.expires_at_ms <= now_ms() {
        st.device_sessions.close_session(lease_id);
        return Err((
            StatusCode::GONE,
            format!(
                "Peripheral lease '{}' is not active (state={:?})",
                lease_id, lease.state
            ),
        ));
    }
    // Live host supremacy check on EVERY frame: if OS consent was revoked or hardware unplugged,
    // close the session + arena ring deterministically and fail closed!
    if let Err((code, msg)) = check_local_host_authority(st, &lease.device_id) {
        st.device_sessions.close_session(lease_id);
        return Err((code, msg));
    }
    let (frames_in, bytes_in, wrote_arena) = st
        .device_sessions
        .push_frame(lease_id, &lease.device_id, lease.fencing_epoch, raw_frame)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok((frames_in, bytes_in, wrote_arena, lease.fencing_epoch))
}

/// `POST /api/v1/devices/sessions/{lease_id}/frames` — Operator/App ingress for raw binary `NXDF` frames.
/// Routes zero-copy raw bytes directly to the hosting node when called on any other peer!
#[handler]
pub async fn api_device_session_push_frame(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, body_bytes)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, false, res).await
    else {
        return;
    };
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    if let Err(e) = decode_device_frame_borrowed(&body_bytes) {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({ "error": e })));
        return;
    }
    let target_node_id = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => match applied.peripheral_leases.get(&lease_id) {
            Some(l) => l.node_id.clone(),
            None => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({
                    "error": format!("Peripheral lease '{}' not found", lease_id)
                })));
                return;
            }
        },
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    if target_node_id == st.node_id {
        match push_frame_local(&st, &lease_id, Bytes::from(body_bytes)) {
            Ok((frames_in, bytes_in, wrote_arena, epoch)) => res.render(Json(serde_json::json!({
                "ok": true,
                "host_node_id": st.node_id,
                "lease_id": lease_id,
                "fencing_epoch": epoch,
                "frames_in": frames_in,
                "bytes_in": bytes_in,
                "wrote_arena_ring": wrote_arena,
            }))),
            Err((code, msg)) => {
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }

    let Some(host_entry) = st.find_node_by_id(&target_node_id) else {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!("Host '{}' not found", target_node_id)
        })));
        return;
    };
    let host_url = st.peer_api_url(&host_entry.api_addr);
    let path = format!("/mesh/v1/devices/sessions/{}/frames", lease_id);
    match client::daemon_api_bytes_signed_tls(
        "POST",
        &host_url,
        &path,
        Some("application/octet-stream"),
        &body_bytes,
        &[],
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok((code, _, resp_bytes)) => {
            res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/json"),
            );
            res.write_body(resp_bytes).ok();
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/devices/sessions/{lease_id}/frames` — Pull next raw binary `NXDF` v1 frame from hosting node.
#[handler]
pub async fn api_device_session_pop_frame(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    let target_node_id = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => match applied.peripheral_leases.get(&lease_id) {
            Some(l) => l.node_id.clone(),
            None => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({ "error": "Lease not found" })));
                return;
            }
        },
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    if target_node_id == st.node_id {
        if let Some(frame) = st.device_sessions.pop_frame(&lease_id) {
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            res.write_body(frame).ok();
        } else {
            res.status_code(StatusCode::NO_CONTENT);
        }
        return;
    }

    let Some(host_entry) = st.find_node_by_id(&target_node_id) else {
        res.status_code(StatusCode::BAD_GATEWAY);
        return;
    };
    let host_url = st.peer_api_url(&host_entry.api_addr);
    let path = format!("/mesh/v1/devices/sessions/{}/frames", lease_id);
    if let Ok((code, _, resp_bytes)) = client::daemon_api_bytes_signed_tls(
        "GET",
        &host_url,
        &path,
        None,
        &[],
        &[],
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
        if code == 200 {
            res.headers_mut().insert(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/octet-stream"),
            );
            res.write_body(resp_bytes).ok();
        }
    } else {
        res.status_code(StatusCode::BAD_GATEWAY);
    }
}

#[handler]
pub async fn mesh_device_session_push_frame(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, body_bytes)) = authenticate_node_peer(req, &st, false, res).await else {
        return;
    };
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    match push_frame_local(&st, &lease_id, Bytes::from(body_bytes)) {
        Ok((frames_in, bytes_in, wrote_arena, epoch)) => res.render(Json(serde_json::json!({
            "ok": true,
            "host_node_id": st.node_id,
            "lease_id": lease_id,
            "fencing_epoch": epoch,
            "frames_in": frames_in,
            "bytes_in": bytes_in,
            "wrote_arena_ring": wrote_arena,
        }))),
        Err((code, msg)) => {
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
        }
    }
}

#[handler]
pub async fn mesh_device_session_pop_frame(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    if let Some(frame) = st.device_sessions.pop_frame(&lease_id) {
        res.headers_mut().insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/octet-stream"),
        );
        res.write_body(frame).ok();
    } else {
        res.status_code(StatusCode::NO_CONTENT);
    }
}

#[derive(Debug, Clone, Deserialize)]
struct MeshOpenSessionRequest {
    pub device_id: String,
    pub fencing_epoch: u64,
}

/// IO-D3: `POST /mesh/v1/devices/sessions/{lease_id}/open` — Node-authenticated lease session
/// initialization attempting real OS physical driver attachment on the hosting node.
#[handler]
pub async fn mesh_device_session_open(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((_, raw_body)) = authenticate_node_peer(req, &st, true, res).await else {
        return;
    };
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    let payload: MeshOpenSessionRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if let Err((code, msg)) = check_local_host_authority(&st, &payload.device_id) {
        res.status_code(code);
        res.render(Json(serde_json::json!({ "error": msg })));
        return;
    }
    match st.device_sessions.open_session_with_physical_driver(
        &lease_id,
        &payload.device_id,
        payload.fencing_epoch,
    ) {
        Ok(outcome) => {
            let attached = matches!(
                outcome,
                crate::hardware::drivers::PhysicalDriverAttachOutcome::Attached { .. }
            );
            res.render(Json(serde_json::json!({
                "ok": true,
                "lease_id": lease_id,
                "host_node_id": st.node_id,
                "driver_attached": attached,
                "driver_outcome": outcome,
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e })));
        }
    }
}

fn discard_tx_fault_local(
    st: &DaemonState,
    lease_id: &str,
) -> Result<(usize, Option<crate::hardware::fabric::TxFailureRecord>), (StatusCode, String)> {
    let Some((tx_fenced, prev_fault)) = st.device_sessions.session_tx_fault_status(lease_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("No active local device session for lease '{}'", lease_id),
        ));
    };
    if !tx_fenced {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "Refusing to discard TX frame for lease '{}': TX path is active and NOT fenced",
                lease_id
            ),
        ));
    }
    let discarded = st
        .device_sessions
        .discard_faulted_tx_frame(lease_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((discarded.map(|b| b.len()).unwrap_or(0), prev_fault))
}

/// IO-D3: `POST /api/v1/devices/sessions/{lease_id}/discard-tx-fault` — Explicitly discard a
/// retained partial/ambiguous faulted TX frame and clear the TX fence.
/// Authorization: restricted strictly to the lease owner (`lease.lessee_id == principal.key_id`)
/// or a `ClusterAdmin`. Rejects (`409 Conflict`) when TX is NOT fenced!
#[handler]
pub async fn api_device_session_discard_tx_fault(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    let Some((principal, _)) =
        authenticate_operator(req, &st, OperatorRole::Deployer, false, res).await
    else {
        return;
    };
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    let lease = match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => match applied.peripheral_leases.get(&lease_id) {
            Some(l) => l.clone(),
            None => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({
                    "error": format!("Peripheral lease '{}' not found", lease_id)
                })));
                return;
            }
        },
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    if lease.state != PeripheralLeaseState::Active || lease.expires_at_ms <= now_ms() {
        res.status_code(StatusCode::GONE);
        res.render(Json(serde_json::json!({
            "error": format!("Peripheral lease '{}' is not active", lease_id)
        })));
        return;
    }
    let is_owner = lease.lessee_id == principal.key_id;
    let is_admin = principal.role == OperatorRole::ClusterAdmin;
    if !is_owner && !is_admin {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!(
                "Principal '{}' is not the lessee ('{}') or ClusterAdmin for lease '{}'",
                principal.key_id, lease.lessee_id, lease_id
            )
        })));
        return;
    }

    if lease.node_id == st.node_id {
        match discard_tx_fault_local(&st, &lease_id) {
            Ok((discarded_bytes, cleared_fault)) => res.render(Json(serde_json::json!({
                "ok": true,
                "lease_id": lease_id,
                "host_node_id": st.node_id,
                "discarded_bytes": discarded_bytes,
                "tx_fenced": false,
                "cleared_fault": cleared_fault,
            }))),
            Err((code, msg)) => {
                res.status_code(code);
                res.render(Json(serde_json::json!({ "error": msg })));
            }
        }
        return;
    }

    let Some(host_entry) = st.find_node_by_id(&lease.node_id) else {
        res.status_code(StatusCode::BAD_GATEWAY);
        res.render(Json(serde_json::json!({
            "error": format!("Host '{}' not found", lease.node_id)
        })));
        return;
    };
    let host_url = st.peer_api_url(&host_entry.api_addr);
    let path = format!("/mesh/v1/devices/sessions/{}/discard-tx-fault", lease_id);
    match client::daemon_api_json_signed_tls(
        "POST",
        &host_url,
        &path,
        Some(&serde_json::json!({})),
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        Ok((code, val)) => {
            res.status_code(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
            res.render(Json(val));
        }
        Err(e) => {
            res.status_code(StatusCode::BAD_GATEWAY);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// IO-D3: `POST /mesh/v1/devices/sessions/{lease_id}/discard-tx-fault` — Internal peer endpoint
/// clearing a fenced TX fault on the hosting node.
#[handler]
pub async fn mesh_device_session_discard_tx_fault(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, true, res).await.is_none() {
        return;
    }
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    match discard_tx_fault_local(&st, &lease_id) {
        Ok((discarded_bytes, cleared_fault)) => res.render(Json(serde_json::json!({
            "ok": true,
            "lease_id": lease_id,
            "host_node_id": st.node_id,
            "discarded_bytes": discarded_bytes,
            "tx_fenced": false,
            "cleared_fault": cleared_fault,
        }))),
        Err((code, msg)) => {
            res.status_code(code);
            res.render(Json(serde_json::json!({ "error": msg })));
        }
    }
}

#[handler]
pub async fn mesh_device_session_close(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let lease_id = req.param::<String>("lease_id").unwrap_or_default();
    let closed = st.device_sessions.close_session(&lease_id);
    res.render(Json(serde_json::json!({
        "ok": true,
        "lease_id": lease_id,
        "closed": closed,
    })));
}

/// `GET /api/v1/devices/clock-sync` — Optional opt-in 4-timestamp clock offset probe for
/// timing-sensitive applications (e.g. synchronized multi-node audio or sensor fusion).
#[handler]
pub async fn api_devices_clock_sync(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let t2_ns = now_unix_ns();
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_operator(req, &st, OperatorRole::ReadOnly, false, res)
        .await
        .is_none()
    {
        return;
    }
    let client_t1_ns = req.query::<u64>("t1_ns").unwrap_or(0);
    let _ = MAX_API_BODY_BYTES;
    let t3_ns = now_unix_ns();
    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": st.node_id,
        "t1_ns": client_t1_ns,
        "t2_ns": t2_ns,
        "t3_ns": t3_ns,
    })));
}
