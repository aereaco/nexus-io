//! Nexus-IO Workstream 7 — Economic Kernel Evidence, Randomized Storage Proof-of-Possession,
//! Reversible Escrow Disputes & Appeals, Signed Epoch Settlements, and Cluster Drain.
//!
//! Epistemic & Economic Guarantees:
//! - Node attestations are explicitly classified as `EvidenceClassification::SignedNodeClaim`
//!   (cryptographically proving node key authorship, NEVER overstated as physical hardware truth!).
//! - Storage proof-of-possession (`/mesh/v1/blobs/{bucket}/{cid}/prove?nonce=...`) issues fresh
//!   CSPRNG nonces and verifies `BLAKE3("NEXUS-POS-v1|" || nonce || "|" || raw_blob_bytes)` +
//!   node signature against an authoritative copy in the cluster.
//! - Disputes hold `escrow_micro_za` reversibly in `escrow:dispute:{id}` during an appeal window;
//!   dismissal refunds the node cleanly, while confirmed slashing records an immutable slash entry.
//! - `POST /api/v1/economy/settle` produces a PQ-agile signed `EpochSettlementReceipt` committed
//!   durably in OpenRaft and projected into `nexus::system`.
//! - `POST /api/v1/cluster/drain` marks a node draining in OpenRaft (excluding it from new
//!   placements) and migrates active deployments onto surviving healthy nodes.

use salvo::prelude::*;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::daemon::compute_econ::{select_best_node_4d, PlacementQuery};
use crate::daemon::fabric::{fetch_verified_blob_cluster, replicate_artifact_for_reschedule};
use crate::daemon::{
    authenticate_node_peer, authenticate_operator, client, maybe_forward_mutation_to_leader,
    parse_backend_kind, render_auth_error, DaemonState,
};
use crate::mesh::openraft_proto::{
    DispatchIntentState, DisputeState, DurableIntentSpec, EpochSettlementReceipt,
    EvidenceClassification, NexusRaftCommand, NexusRaftResponse, NodeAttestationEvidence,
    RecoveryMode, StorageChallengeWindowRecord,
};
use crate::security::crypto::{
    fill_random_bytes, sign_message, verify_message, SignatureAlgorithm,
};
use crate::security::{now_ms, OperatorRole};

// =============================================================================
// 1. Randomized Storage Proof-of-Possession (`/mesh/v1/blobs/{bucket}/{cid}/prove`)
// =============================================================================

pub fn compute_storage_pos_proof(nonce: &str, blob_bytes: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"NEXUS-POS-v1|");
    h.update(nonce.as_bytes());
    h.update(b"|");
    h.update(blob_bytes);
    h.finalize().to_hex().to_string()
}

fn canonical_pos_sig_bytes(
    node_id: &str,
    bucket: &str,
    cid: &str,
    nonce: &str,
    proof_hex: &str,
) -> Vec<u8> {
    format!(
        "NEXUS-POS-PROOF-v1|{}|{}|{}|{}|{}",
        node_id, bucket, cid, nonce, proof_hex
    )
    .into_bytes()
}

/// `GET /mesh/v1/blobs/{bucket}/{cid}/prove?nonce=<hex>` — Node-authenticated randomized storage
/// proof-of-possession endpoint. Reads the actual raw blob from local `CasStore`, computes the
/// nonce-salted BLAKE3 proof, signs it with this node's key, and returns it!
#[handler]
pub async fn mesh_blob_prove(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let st = depot.get_typed::<Arc<DaemonState>>().unwrap().clone();
    if authenticate_node_peer(req, &st, false, res).await.is_none() {
        return;
    }
    let bucket = req.param::<String>("bucket").unwrap_or_default();
    let cid = req.param::<String>("cid").unwrap_or_default();
    let nonce = req.query::<String>("nonce").unwrap_or_default();
    if bucket.is_empty() || cid.is_empty() || nonce.len() < 8 {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(serde_json::json!({
            "error": "bucket, cid, and nonce (>= 8 chars) are required"
        })));
        return;
    }
    match st.cas.get_verified_blob(&bucket, "blobs/", &cid).await {
        Ok(bytes) => {
            let proof_hex = compute_storage_pos_proof(&nonce, &bytes);
            let canonical = canonical_pos_sig_bytes(&st.node_id, &bucket, &cid, &nonce, &proof_hex);
            let node_sk = st.current_privkey();
            let sig_b64 = match sign_message(SignatureAlgorithm::Ed25519, &node_sk, &canonical) {
                Ok(s) => s,
                Err(e) => {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    res.render(Json(serde_json::json!({ "error": e.to_string() })));
                    return;
                }
            };
            res.render(Json(serde_json::json!({
                "ok": true,
                "node_id": st.node_id,
                "bucket": bucket,
                "cid": cid,
                "nonce": nonce,
                "size_bytes": bytes.len(),
                "proof_hex": proof_hex,
                "sig_alg": SignatureAlgorithm::Ed25519,
                "signature_b64": sig_b64,
            })));
        }
        Err(_) => {
            res.status_code(StatusCode::NOT_FOUND);
            res.render(Json(serde_json::json!({
                "ok": false,
                "error": format!("Blob '{}/{}' missing from local CAS on '{}'", bucket, cid, st.node_id)
            })));
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RunStorageChallengeRequest {
    pub target_node_id: String,
    pub bucket: String,
    pub cid: String,
    #[serde(default)]
    pub challenge_window_index: u64,
}

/// `POST /api/v1/economy/challenges/run` — Issues a fresh CSPRNG-nonce storage proof-of-possession
/// challenge to `target_node_id`, verifies BOTH the randomized BLAKE3 proof and node signature,
/// and commits the `StorageChallengeWindowRecord` durably in OpenRaft!
#[handler]
pub async fn api_economy_run_challenge(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    let payload: RunStorageChallengeRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let Some(target_entry) = st.find_node_by_id(&payload.target_node_id) else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Target node '{}' not found", payload.target_node_id)
        })));
        return;
    };

    // Fetch authoritative copy of the blob in the cluster to compute the expected proof!
    let (auth_bytes, _) =
        match fetch_verified_blob_cluster(&st, &payload.bucket, &payload.cid, &[]).await {
            Ok(v) => v,
            Err(e) => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({ "error": e.to_string() })));
                return;
            }
        };

    let mut nonce_raw = [0u8; 16];
    let _ = fill_random_bytes(&mut nonce_raw);
    let nonce = hex::encode(nonce_raw);
    let expected_proof = compute_storage_pos_proof(&nonce, &auth_bytes);

    let url = st.peer_api_url(&target_entry.api_addr);
    let prove_path = format!(
        "/mesh/v1/blobs/{}/{}/prove?nonce={}",
        payload.bucket, payload.cid, nonce
    );
    let mut passed = false;
    let mut observed_proof: Option<String> = None;

    if let Ok((200, json)) = client::daemon_api_json_signed_tls(
        "GET",
        &url,
        &prove_path,
        None,
        &st.current_node_key_id(),
        &st.current_privkey(),
        st.tls_client.as_ref(),
    )
    .await
    {
        if let (Some(obs), Some(sig_b64)) = (
            json["proof_hex"].as_str(),
            json["signature_b64"].as_str(),
        ) {
            observed_proof = Some(obs.to_string());
            let canonical = canonical_pos_sig_bytes(
                &payload.target_node_id,
                &payload.bucket,
                &payload.cid,
                &nonce,
                obs,
            );
            let sig_ok = st
                .security
                .get_key(&payload.target_node_id)
                .await
                .ok()
                .flatten()
                .is_some_and(|k| {
                    verify_message(SignatureAlgorithm::Ed25519, &k.pubkey_b64, &canonical, sig_b64)
                        .is_ok()
                });
            passed = sig_ok && obs == expected_proof;
        }
    }

    let challenge_id = format!("chal-{}", uuid::Uuid::new_v4().simple());
    let record = StorageChallengeWindowRecord {
        challenge_id: challenge_id.clone(),
        node_id: payload.target_node_id,
        bucket: payload.bucket,
        cid: payload.cid,
        nonce,
        passed,
        expected_proof_hex: expected_proof,
        observed_proof_hex: observed_proof,
        challenge_window_index: payload.challenge_window_index,
        timestamp_ms: now_ms(),
        committed_index: 0,
    };

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RecordStorageChallenge {
            record: record.clone(),
        })
        .await
    {
        Ok(wr) => {
            let committed_index = match wr.data {
                NexusRaftResponse::StorageChallengeRecorded {
                    committed_index, ..
                } => committed_index,
                _ => 0,
            };
            res.render(Json(serde_json::json!({
                "ok": true,
                "passed": passed,
                "committed_index": committed_index,
                "challenge": record,
                "classification": EvidenceClassification::VerifiedStorageChallengeProof,
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 2. Signed Node Evidence Claims (Strictly Distinguished from Physical Truth!)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct SubmitNodeAttestationRequest {
    pub node_id: String,
    pub claim_kind: String,
    pub claim_payload_json: String,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub signature_b64: String,
    pub timestamp_ms: u64,
}

pub fn canonical_node_attestation_bytes(
    node_id: &str,
    claim_kind: &str,
    claim_payload_json: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    format!(
        "NEXUS-NODE-CLAIM-v1|{}|{}|{}|{}",
        node_id, claim_kind, claim_payload_json, timestamp_ms
    )
    .into_bytes()
}

/// `POST /api/v1/economy/attestations` — Verify a node's cryptographic signature over a self-claimed
/// hardware/energy attestation and record it explicitly as `EvidenceClassification::SignedNodeClaim`.
#[handler]
pub async fn api_economy_submit_attestation(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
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
    let payload: SubmitNodeAttestationRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let Some(node_key) = st.security.get_key(&payload.node_id).await.ok().flatten() else {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Json(serde_json::json!({
            "error": format!("Node key '{}' not found in committed key registry", payload.node_id)
        })));
        return;
    };
    let canonical = canonical_node_attestation_bytes(
        &payload.node_id,
        &payload.claim_kind,
        &payload.claim_payload_json,
        payload.timestamp_ms,
    );
    if let Err(e) = verify_message(
        payload.sig_alg,
        &node_key.pubkey_b64,
        &canonical,
        &payload.signature_b64,
    ) {
        res.status_code(StatusCode::FORBIDDEN);
        res.render(Json(serde_json::json!({
            "error": format!("Node attestation signature verification failed: {}", e)
        })));
        return;
    }

    let att_id = format!("att-{}", uuid::Uuid::new_v4().simple());
    let evidence = NodeAttestationEvidence {
        attestation_id: att_id.clone(),
        node_id: payload.node_id,
        classification: EvidenceClassification::SignedNodeClaim,
        claim_kind: payload.claim_kind,
        claim_payload_json: payload.claim_payload_json,
        sig_alg: payload.sig_alg,
        signature_b64: payload.signature_b64,
        verified_signature: true,
        epistemology_note: "Signed cryptographic evidence of node claim; does not independently verify physical hardware or energy provenance.".to_string(),
        timestamp_ms: payload.timestamp_ms,
        committed_index: 0,
    };

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::RecordNodeAttestation {
            evidence: evidence.clone(),
        })
        .await
    {
        Ok(wr) => {
            let committed_index = match wr.data {
                NexusRaftResponse::NodeAttestationRecorded {
                    committed_index, ..
                } => committed_index,
                _ => 0,
            };
            res.render(Json(serde_json::json!({
                "ok": true,
                "committed_index": committed_index,
                "evidence": evidence
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

/// `GET /api/v1/economy/attestations` — List signed node claims and storage PoS challenge history.
#[handler]
pub async fn api_economy_list_attestations(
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
    match st.openraft.state_machine.read_applied_state() {
        Ok((_, applied)) => res.render(Json(serde_json::json!({
            "ok": true,
            "attestations": applied.node_attestations,
            "storage_challenges": applied.storage_challenges,
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 3. Reversible Escrow Disputes, Appeals, Slashes & Signed Epoch Settlements
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct OpenDisputeRequest {
    #[serde(default)]
    pub dispute_id: Option<String>,
    pub node_id: String,
    pub reason: String,
    pub escrow_micro_za: u64,
    #[serde(default)]
    pub failed_challenge_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppealDisputeRequest {
    pub appeal_evidence: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveDisputeRequest {
    pub slash: bool,
    pub resolution_note: String,
}

#[handler]
pub async fn api_economy_open_dispute(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: OpenDisputeRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let dispute_id = payload
        .dispute_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("disp-{}", uuid::Uuid::new_v4().simple()));

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::OpenEconomicDispute {
            dispute_id: dispute_id.clone(),
            node_id: payload.node_id,
            reason: payload.reason,
            escrow_micro_za: payload.escrow_micro_za,
            failed_challenge_ids: payload.failed_challenge_ids,
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::DisputeOpened {
                dispute_id,
                escrow_micro_za,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "dispute_id": dispute_id,
                "state": DisputeState::Escrowed,
                "escrow_micro_za": escrow_micro_za,
                "committed_index": committed_index
            }))),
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

#[handler]
pub async fn api_economy_appeal_dispute(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
    let dispute_id = req.param::<String>("dispute_id").unwrap_or_default();
    let payload: AppealDisputeRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::SubmitDisputeAppeal {
            dispute_id,
            appeal_evidence: payload.appeal_evidence,
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::DisputeAppealed {
                dispute_id,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "dispute_id": dispute_id,
                "state": DisputeState::Appealed,
                "committed_index": committed_index
            }))),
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

#[handler]
pub async fn api_economy_resolve_dispute(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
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
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let dispute_id = req.param::<String>("dispute_id").unwrap_or_default();
    let payload: ResolveDisputeRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::ResolveEconomicDispute {
            dispute_id,
            slash: payload.slash,
            resolution_note: payload.resolution_note,
            timestamp_ms: now_ms(),
        })
        .await
    {
        Ok(wr) => match wr.data {
            NexusRaftResponse::DisputeResolved {
                dispute_id,
                state,
                slash_id,
                committed_index,
            } => res.render(Json(serde_json::json!({
                "ok": true,
                "dispute_id": dispute_id,
                "state": state,
                "slash_id": slash_id,
                "committed_index": committed_index
            }))),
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

#[handler]
pub async fn api_economy_list_disputes(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
            "disputes": applied.disputes.values().collect::<Vec<_>>(),
            "slashes": applied.slashes,
            "settlements": applied.settlements,
        }))),
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SettleEpochRequest {
    #[serde(default)]
    pub epoch_id: Option<String>,
}

/// `POST /api/v1/economy/settle` — Commit a cryptographically signed epoch settlement receipt!
#[handler]
pub async fn api_economy_settle(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: SettleEpochRequest = if raw_body.is_empty() {
        SettleEpochRequest::default()
    } else {
        serde_json::from_slice(&raw_body).unwrap_or_default()
    };

    let (_, applied) = match st.openraft.state_machine.read_applied_state() {
        Ok(v) => v,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };
    let epoch_id = payload
        .epoch_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("epoch-{}", applied.settlements.len() + 1));
    let settled_at_ms = now_ms();
    let total_settled_micro_za: u64 = applied
        .za_balances_micro
        .values()
        .filter(|&&v| v > 0)
        .map(|&v| v as u64)
        .sum();
    let disputes_open = applied
        .disputes
        .values()
        .filter(|d| matches!(d.state, DisputeState::Escrowed | DisputeState::Appealed))
        .count() as u64;
    let slashes_finalized = applied.slashes.len() as u64;

    let payouts_json = serde_json::to_string(&applied.za_balances_micro).unwrap_or_default();
    let canonical = format!(
        "NEXUS-EPOCH-SETTLE-v1|{}|{}|{}|{}|{}|{}",
        epoch_id,
        settled_at_ms,
        total_settled_micro_za,
        applied.economic_ledger.len(),
        slashes_finalized,
        payouts_json
    );
    let receipt_digest = format!("blake3:{}", blake3::hash(canonical.as_bytes()).to_hex());
    let signer_key_id = st.current_node_key_id();
    let signer_sk = st.current_privkey();
    let signature_b64 = match sign_message(
        SignatureAlgorithm::Ed25519,
        &signer_sk,
        receipt_digest.as_bytes(),
    ) {
        Ok(s) => s,
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    let receipt = EpochSettlementReceipt {
        epoch_id,
        settled_at_ms,
        total_settled_micro_za,
        account_payouts_micro_za: applied.za_balances_micro,
        ledger_tx_count: applied.economic_ledger.len() as u64,
        disputes_open,
        slashes_finalized,
        receipt_digest,
        signer_key_id,
        sig_alg: SignatureAlgorithm::Ed25519,
        signature_b64,
        committed_index: 0,
    };

    match st
        .openraft
        .raft
        .client_write(NexusRaftCommand::CommitEpochSettlement {
            receipt: receipt.clone(),
        })
        .await
    {
        Ok(wr) => {
            let committed_index = match wr.data {
                NexusRaftResponse::EpochSettlementCommitted {
                    committed_index, ..
                } => committed_index,
                _ => 0,
            };
            res.render(Json(serde_json::json!({
                "ok": true,
                "committed_index": committed_index,
                "receipt": receipt
            })));
        }
        Err(e) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
        }
    }
}

// =============================================================================
// 4. Cluster Node Drain (`POST /api/v1/cluster/drain`)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct DrainNodeRequest {
    pub node_id: String,
    #[serde(default = "default_true")]
    pub draining: bool,
}

fn default_true() -> bool {
    true
}

/// `POST /api/v1/cluster/drain` — Marks `node_id` draining in OpenRaft (excluding it from new
/// placements) and reschedules active deployments off the draining node onto healthy peers!
#[handler]
pub async fn api_cluster_drain(req: &mut Request, depot: &mut Depot, res: &mut Response) {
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
        authenticate_operator(req, &st, OperatorRole::ClusterAdmin, true, res).await
    else {
        return;
    };
    let payload: DrainNodeRequest = match serde_json::from_slice(&raw_body) {
        Ok(p) => p,
        Err(e) => {
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(serde_json::json!({ "error": e.to_string() })));
            return;
        }
    };

    if let Err(e) = st
        .openraft
        .raft
        .client_write(NexusRaftCommand::SetNodeDraining {
            node_id: payload.node_id.clone(),
            draining: payload.draining,
        })
        .await
    {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        res.render(Json(serde_json::json!({ "error": e.to_string() })));
        return;
    }

    let mut evacuated = Vec::new();
    let mut skipped = Vec::new();

    if payload.draining {
        if let Ok((_, applied)) = st.openraft.state_machine.read_applied_state() {
            let deps_on_node: Vec<_> = applied
                .deployments
                .values()
                .filter(|d| d.desired_running && d.target_node_id == payload.node_id)
                .cloned()
                .collect();

            for dep in deps_on_node {
                let Ok(backend) = parse_backend_kind(&dep.backend_tag) else {
                    skipped.push(dep.workload_id);
                    continue;
                };
                let mut exclude = BTreeSet::new();
                exclude.insert(payload.node_id.clone());
                let query = PlacementQuery {
                    backend: Some(backend),
                    require_hard_isolated: false,
                    min_cpu: dep.cpu_cores.max(1),
                    min_ram_mb: dep.ram_mb,
                    min_vram_mb: dep.gpu_vram_mb,
                    requires: vec![],
                    labels: vec![],
                    affinity_key: None,
                    require_inference_endpoint: false,
                    exclude_nodes: exclude,
                };
                let Ok(Some((target, _))) = select_best_node_4d(&st, &query).await else {
                    skipped.push(dep.workload_id);
                    continue;
                };
                if replicate_artifact_for_reschedule(
                    &st,
                    &dep.workload_id,
                    &dep.artifact_cid,
                    backend,
                    &target.api_addr,
                )
                .await
                .is_err()
                {
                    skipped.push(dep.workload_id);
                    continue;
                }
                let prev_intent_id = format!("intent-{}-e{}", dep.workload_id, dep.fencing_epoch);
                let prev_spec = applied.intent_specs.get(&prev_intent_id);
                let new_spec = DurableIntentSpec {
                    cell_id: dep.cell_id.clone(),
                    replica_id: dep.replica_id.clone(),
                    workload_id: dep.workload_id.clone(),
                    target_node_id: target.node_id.clone(),
                    resource_key: dep.resource_key.clone(),
                    backend_tag: dep.backend_tag.clone(),
                    artifact_cid: dep.artifact_cid.clone(),
                    artifact_media_type: prev_spec
                        .map(|s| s.artifact_media_type.clone())
                        .unwrap_or_else(|| "application/wasm".to_string()),
                    cpu_cores: dep.cpu_cores,
                    ram_mb: dep.ram_mb,
                    gpu_vram_mb: dep.gpu_vram_mb,
                    entrypoint: prev_spec.and_then(|s| s.entrypoint.clone()),
                    args: prev_spec.map(|s| s.args.clone()).unwrap_or_default(),
                    env: prev_spec.map(|s| s.env.clone()).unwrap_or_default(),
                    lease_ttl_ms: prev_spec.map(|s| s.lease_ttl_ms).unwrap_or(120_000),
                    created_at_ms: now_ms(),
                    service_port: dep.service_port,
                    developer_id: dep.developer_id.clone(),
                    requires: prev_spec.map(|s| s.requires.clone()).unwrap_or_default(),
                    labels: prev_spec.map(|s| s.labels.clone()).unwrap_or_default(),
                    affinity_key: prev_spec.and_then(|s| s.affinity_key.clone()),
                };
                let req_id = format!("drain-{}-{}", dep.workload_id, uuid::Uuid::new_v4().simple());
                if let Ok(wr) = st
                    .openraft
                    .raft
                    .client_write(NexusRaftCommand::RescheduleWorkload {
                        request_id: req_id,
                        spec: new_spec,
                        previous_node_id: payload.node_id.clone(),
                        reason: format!("cluster_drain:{}", payload.node_id),
                        recovery_mode: RecoveryMode::ColdRedeployedFromArtifact,
                        checkpoint_cid: None,
                    })
                    .await
                {
                    let (new_intent_id, new_epoch) = match wr.data {
                        NexusRaftResponse::WorkloadRescheduled {
                            intent_id,
                            fencing_epoch,
                            ..
                        } => (intent_id, fencing_epoch),
                        _ => {
                            skipped.push(dep.workload_id);
                            continue;
                        }
                    };
                    st.dispatch_notify.notify_one();
                    let wait_start = tokio::time::Instant::now();
                    let mut committed = false;
                    while wait_start.elapsed() < std::time::Duration::from_secs(10) {
                        if let Ok((_, cur)) = st.openraft.state_machine.read_applied_state() {
                            if cur
                                .dispatch_intents
                                .get(&new_intent_id)
                                .is_some_and(|i| i.state == DispatchIntentState::Committed)
                            {
                                committed = true;
                                break;
                            }
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    }
                    if committed {
                        // Best-effort cleanup of old instance on draining host
                        if let Some(old_entry) = st.find_node_by_id(&payload.node_id) {
                            let old_url = st.peer_api_url(&old_entry.api_addr);
                            let term_body = serde_json::json!({
                                "intent_id": prev_intent_id,
                                "expected_fencing_epoch": dep.fencing_epoch
                            });
                            let _ = client::daemon_api_json_signed_tls(
                                "POST",
                                &old_url,
                                "/mesh/v1/workloads/terminate",
                                Some(&term_body),
                                &st.current_node_key_id(),
                                &st.current_privkey(),
                                st.tls_client.as_ref(),
                            )
                            .await;
                        }
                        evacuated.push(serde_json::json!({
                            "cell_id": dep.cell_id,
                            "replica_id": dep.replica_id,
                            "to_node_id": target.node_id,
                            "fencing_epoch": new_epoch,
                            "recovery_mode": RecoveryMode::ColdRedeployedFromArtifact,
                        }));
                    } else {
                        skipped.push(dep.workload_id);
                    }
                }
            }
        }
    }

    res.render(Json(serde_json::json!({
        "ok": true,
        "node_id": payload.node_id,
        "draining": payload.draining,
        "evacuated": evacuated,
        "skipped": skipped,
    })));
}
