//! Production Quorum-Eager WAN Consensus Transport (`MeshConsensusClient` + Iroh/QUIC & Framed Backends)
//!
//! Architecture & Safety Boundaries:
//! - **Single unified client (`MeshConsensusClient`):** One quorum-eager fan-out, timeout, jittered
//!   exponential backoff, recovery-probing, cancellation/drain, and request-correlation engine used
//!   identically across production and WAN fault-injection tests.
//! - **Three explicit authorization boundaries on the wire:**
//!   1. `WireRequest::Bootstrap` — operator-signed genesis provisioning & signed agreement receipts.
//!   2. `WireRequest::Consensus` — Phase-1 `PrepareTerm`, Phase-2 `Vote`, `QueryLock`, and
//!      `InstallMembershipEpoch`.
//!   3. `WireRequest::Execution` — resource-host `InstallLeaseNow` and `ExecLocalNow`.
//! - **Bounded, versioned framing:** `WIRE_PROTOCOL_VERSION = 1` and `MAX_RPC_FRAME_BYTES` enforced
//!   *before* allocating or deserializing any payload.
//! - **No parallel networking stack:** Under `#[cfg(feature = "storage-p2p")]`, mounts directly onto
//!   the existing `iroh::Endpoint` / `iroh::protocol::Router` via `CONSENSUS_ALPN` while keeping
//!   `core` completely free of `iroh` dependencies.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::execution::{
    BackendKind, CellExecutionSpec, ExecutionInstanceReport, ExecutionManager,
};
use crate::mesh::consensus::{
    verify_signed_vote_signature, verify_term_promise_signature, CoordinationGroup,
    EpochInstallReceipt, FencedLease, FencedResourceGuard, GenesisAgreementReceipt,
    GenesisProvisioningOrder, GroupMember, HostExecutionStopAttestation, LeaseProposal,
    LocalFenceInstallReceipt, MembershipEpochConfig, MembershipTransitionDecision,
    PrepareTermRequest, SignedVote, SlotProposal, TermCertificate, TermPromise, VoteRequest,
    VoterNode, VoterRejectReason,
};
use crate::mesh::resources::{
    CapacityOpContext, DurableReservationRecord, NodeAdvertisement, NodeCapacityAuthority,
    NodeReservation, VerifiedReleaseProof,
};
use crate::storage::cas_store::CasStore;

/// Explicit wire protocol version verified on every incoming and outgoing RPC envelope.
pub const WIRE_PROTOCOL_VERSION: u16 = 1;

/// Hard maximum RPC frame size (512 KiB) enforced BEFORE allocating or deserializing any payload.
pub const MAX_RPC_FRAME_BYTES: usize = 512 * 1024;

/// Dedicated Iroh/QUIC ALPN for Nexus consensus RPCs mounted on the shared `iroh::protocol::Router`.
#[cfg(feature = "storage-p2p")]
pub const CONSENSUS_ALPN: &[u8] = b"nexus/consensus/1";

/// Versioned, session-correlated wire envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireEnvelope<T> {
    pub version: u16,
    pub request_id: u64,
    pub body: T,
}

/// Boundary 1: Operator-authorized bootstrap & genesis agreement RPCs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BootstrapRpc {
    ProvisionGenesis {
        order: GenesisProvisioningOrder,
    },
    GenesisAgreementReceipt {
        group_id: String,
    },
}

/// Boundary 2: Peer consensus protocol RPCs (quorum & membership safety).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ConsensusRpc {
    PrepareTerm(PrepareTermRequest),
    Vote(VoteRequest),
    QueryLock {
        group_id: String,
        epoch: u64,
        slot: u64,
    },
    InstallMembershipEpoch {
        decision: MembershipTransitionDecision,
        prev_members: Vec<GroupMember>,
    },
}

/// Boundary 3: Resource-host execution & fencing RPCs.
///
/// Security invariant (P0): `InstallLeaseNow` NEVER carries or trusts a caller-supplied membership
/// list; the resource host resolves the authoritative `MembershipEpochConfig` for
/// `(lease.group_id, lease.qc.epoch)` exclusively from its own locally verified durable chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ExecutionRpc {
    InstallLeaseNow {
        lease: FencedLease,
    },
    ExecLocalNow {
        resource_key: String,
        holder_node_id: String,
        fencing_epoch: u64,
    },
}

/// Boundary 4: Node-owned durable capacity authority RPCs (Milestone 4.1 P0.1).
///
/// Every capacity mutation is wrapped in `SignedCapacityRequest`, signed by an authorized
/// coordinator member of the locally trusted active `MembershipEpochConfig`, and executed
/// atomically against the physical node's single durable `NodeCapacityAuthority`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "proof_kind", rename_all = "snake_case")]
pub enum WireReleaseProof {
    FencingSuperseded {
        superseding_lease: FencedLease,
        local_fence_receipt: LocalFenceInstallReceipt,
    },
    HostExecutionStopped {
        attestation: HostExecutionStopAttestation,
    },
    PreCommitRejected {
        rejected_term: u64,
        slot: u64,
        higher_term_cert: TermCertificate,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CapacityRpc {
    TryHold {
        workload_id: String,
        resource_key: String,
        advertisement: NodeAdvertisement,
        requested: NodeReservation,
        hold_ttl_ms: u64,
    },
    BindLease {
        lease: FencedLease,
    },
    Release {
        workload_id: String,
        proof: WireReleaseProof,
    },
    ReservedCapacity,
}

/// Coordinator-signed request targeting a physical node's `NodeCapacityAuthority` with a signed,
/// durably deduplicated `operation_id` (Milestone 4.1.1 P1.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCapacityRequest {
    pub group_id: String,
    pub membership_epoch: u64,
    pub coordinator_node_id: String,
    pub operation_id: String,
    pub rpc: CapacityRpc,
    pub signature_b64: String,
}

impl SignedCapacityRequest {
    pub fn canonical_payload(
        group_id: &str,
        membership_epoch: u64,
        coordinator_node_id: &str,
        operation_id: &str,
        rpc: &CapacityRpc,
    ) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"NEXUS-CAPACITY-RPC-v1");
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, group_id);
        buf.extend_from_slice(&membership_epoch.to_be_bytes());
        push_str(&mut buf, coordinator_node_id);
        push_str(&mut buf, operation_id);
        let rpc_bytes = serde_json::to_vec(rpc)?;
        buf.extend_from_slice(&(rpc_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(&rpc_bytes);
        Ok(buf)
    }

    pub fn payload_digest(&self) -> Result<String> {
        let payload = Self::canonical_payload(
            &self.group_id,
            self.membership_epoch,
            &self.coordinator_node_id,
            &self.operation_id,
            &self.rpc,
        )?;
        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn sign(
        group_id: impl Into<String>,
        membership_epoch: u64,
        coordinator_node_id: impl Into<String>,
        operation_id: impl Into<String>,
        rpc: CapacityRpc,
        coordinator_ed25519_sk_b64: &str,
    ) -> Result<Self> {
        let group_id = group_id.into();
        let coordinator_node_id = coordinator_node_id.into();
        let operation_id = operation_id.into();
        if operation_id.trim().is_empty() {
            anyhow::bail!("SignedCapacityRequest requires a non-empty operation_id");
        }
        let payload = Self::canonical_payload(
            &group_id,
            membership_epoch,
            &coordinator_node_id,
            &operation_id,
            &rpc,
        )?;
        let signature_b64 = nexus_db::auth::ed25519_sign(coordinator_ed25519_sk_b64, &payload)?;
        Ok(Self {
            group_id,
            membership_epoch,
            coordinator_node_id,
            operation_id,
            rpc,
            signature_b64,
        })
    }

    pub fn verify(&self, coordinator_ed25519_pk_b64: &str) -> Result<()> {
        if self.operation_id.trim().is_empty() {
            anyhow::bail!("SignedCapacityRequest requires a non-empty operation_id");
        }
        let payload = Self::canonical_payload(
            &self.group_id,
            self.membership_epoch,
            &self.coordinator_node_id,
            &self.operation_id,
            &self.rpc,
        )?;
        let ok = nexus_db::auth::ed25519_verify(
            coordinator_ed25519_pk_b64,
            &payload,
            &self.signature_b64,
        );
        if !ok {
            anyhow::bail!(
                "Invalid Ed25519 signature from coordinator '{}' on SignedCapacityRequest",
                self.coordinator_node_id
            );
        }
        Ok(())
    }
}

/// Boundary 5: Backend-neutral authenticated remote workload dispatch RPCs (Prototype Step 1).
///
/// Separate from `ExecutionBackend` (which is strictly host-local): this boundary authenticates
/// the coordinator against locally trusted active membership, installs & verifies the quorum
/// `FencedLease` on `FencedResourceGuard`, retrieves & verifies the immutable artifact from
/// `CasStore`, and invokes `ExecutionManager` idempotently across WASM, Containers, and VMs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkloadRpc {
    Launch {
        spec: CellExecutionSpec,
        lease: FencedLease,
    },
    Inspect {
        backend: BackendKind,
        cell_id: String,
        replica_id: String,
    },
    Terminate {
        backend: BackendKind,
        cell_id: String,
        replica_id: String,
        lease: FencedLease,
    },
}

/// Coordinator-signed request targeting a host's `ExecutionManager` over the shared bounded transport.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedWorkloadRequest {
    pub group_id: String,
    pub membership_epoch: u64,
    pub coordinator_node_id: String,
    pub operation_id: String,
    pub rpc: WorkloadRpc,
    pub signature_b64: String,
}

impl SignedWorkloadRequest {
    pub fn canonical_payload(
        group_id: &str,
        membership_epoch: u64,
        coordinator_node_id: &str,
        operation_id: &str,
        rpc: &WorkloadRpc,
    ) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"NEXUS-WORKLOAD-RPC-v1");
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, group_id);
        buf.extend_from_slice(&membership_epoch.to_be_bytes());
        push_str(&mut buf, coordinator_node_id);
        push_str(&mut buf, operation_id);
        let rpc_bytes = serde_json::to_vec(rpc)?;
        buf.extend_from_slice(&(rpc_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(&rpc_bytes);
        Ok(buf)
    }

    pub fn sign(
        group_id: impl Into<String>,
        membership_epoch: u64,
        coordinator_node_id: impl Into<String>,
        operation_id: impl Into<String>,
        rpc: WorkloadRpc,
        coordinator_ed25519_sk_b64: &str,
    ) -> Result<Self> {
        let group_id = group_id.into();
        let coordinator_node_id = coordinator_node_id.into();
        let operation_id = operation_id.into();
        if operation_id.trim().is_empty() {
            anyhow::bail!("SignedWorkloadRequest requires a non-empty operation_id");
        }
        let payload = Self::canonical_payload(
            &group_id,
            membership_epoch,
            &coordinator_node_id,
            &operation_id,
            &rpc,
        )?;
        let signature_b64 = nexus_db::auth::ed25519_sign(coordinator_ed25519_sk_b64, &payload)?;
        Ok(Self {
            group_id,
            membership_epoch,
            coordinator_node_id,
            operation_id,
            rpc,
            signature_b64,
        })
    }

    pub fn verify(&self, coordinator_ed25519_pk_b64: &str) -> Result<()> {
        if self.operation_id.trim().is_empty() {
            anyhow::bail!("SignedWorkloadRequest requires a non-empty operation_id");
        }
        let payload = Self::canonical_payload(
            &self.group_id,
            self.membership_epoch,
            &self.coordinator_node_id,
            &self.operation_id,
            &self.rpc,
        )?;
        if !nexus_db::auth::ed25519_verify(coordinator_ed25519_pk_b64, &payload, &self.signature_b64) {
            anyhow::bail!(
                "Invalid Ed25519 signature from coordinator '{}' on SignedWorkloadRequest",
                self.coordinator_node_id
            );
        }
        Ok(())
    }
}

/// Top-level wire request with explicit separation of bootstrap, consensus, execution, capacity,
/// and backend-neutral workload dispatch boundaries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "boundary", content = "payload", rename_all = "snake_case")]
pub enum WireRequest {
    Bootstrap(BootstrapRpc),
    Consensus(ConsensusRpc),
    Execution(ExecutionRpc),
    Capacity(SignedCapacityRequest),
    Workload(SignedWorkloadRequest),
}

/// Top-level wire response preserving typed `VoterRejectReason` across the network boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WireResponse {
    GenesisProvisioned {
        genesis_digest: String,
        receipt: GenesisAgreementReceipt,
    },
    GenesisReceipt {
        receipt: GenesisAgreementReceipt,
    },
    PromiseOk {
        promise: TermPromise,
    },
    VoteOk {
        vote: SignedVote,
    },
    LockFound {
        entry: Option<(SignedVote, Option<SlotProposal>)>,
    },
    EpochInstalled {
        receipt: EpochInstallReceipt,
    },
    ExecOk {
        accepted_epoch: u64,
    },
    ReservationOk {
        record: DurableReservationRecord,
    },
    CapacityOk {
        reserved: NodeReservation,
    },
    ReleasedOk {
        released: bool,
    },
    WorkloadOk {
        report: ExecutionInstanceReport,
    },
    WorkloadInspectOk {
        report: Option<ExecutionInstanceReport>,
    },
    WorkloadTerminatedOk {
        report: ExecutionInstanceReport,
        stop_attestation: HostExecutionStopAttestation,
    },
    Rejected {
        reason: VoterRejectReason,
    },
    Err {
        message: String,
    },
}

/// Write a length-prefixed bounded JSON frame (`u32 BE length` + payload), rejecting oversized
/// payloads before writing.
pub async fn write_bounded_frame<W, T>(
    writer: &mut W,
    envelope: &WireEnvelope<T>,
    max_frame_bytes: usize,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    if envelope.version != WIRE_PROTOCOL_VERSION {
        anyhow::bail!(
            "Refusing to send unsupported wire protocol version {}",
            envelope.version
        );
    }
    let bytes = serde_json::to_vec(envelope)?;
    if bytes.is_empty() || bytes.len() > max_frame_bytes {
        anyhow::bail!(
            "Outgoing RPC frame size {} exceeds limit {}",
            bytes.len(),
            max_frame_bytes
        );
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a length-prefixed bounded JSON frame, enforcing `max_frame_bytes` BEFORE allocating the
/// buffer and validating `WIRE_PROTOCOL_VERSION` strictly.
pub async fn read_bounded_frame<R, T>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<WireEnvelope<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > max_frame_bytes {
        anyhow::bail!(
            "Rejected RPC frame with invalid length {} (max allowed: {})",
            frame_len,
            max_frame_bytes
        );
    }
    let mut payload = vec![0u8; frame_len];
    reader.read_exact(&mut payload).await?;
    let env: WireEnvelope<T> = serde_json::from_slice(&payload)
        .map_err(|e| anyhow!("Malformed RPC frame payload: {}", e))?;
    if env.version != WIRE_PROTOCOL_VERSION {
        anyhow::bail!(
            "Unsupported wire protocol version {} (expected {})",
            env.version,
            WIRE_PROTOCOL_VERSION
        );
    }
    Ok(env)
}

/// Server-side resource bounds enforced on incoming consensus connections.
#[derive(Debug, Clone)]
pub struct ServerTransportLimits {
    pub max_concurrent_connections: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub max_frame_bytes: usize,
}

impl Default for ServerTransportLimits {
    fn default() -> Self {
        Self {
            max_concurrent_connections: 128,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            max_frame_bytes: MAX_RPC_FRAME_BYTES,
        }
    }
}

/// Server-side dispatcher enforcing explicit authorization boundaries, locally trusted membership
/// resolution for resource execution, optional authenticated transport-peer membership binding,
/// and typed `VoterRejectReason` propagation across the wire.
pub async fn dispatch_wire_request_with_authority(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    authority: Option<&NodeCapacityAuthority>,
    req: WireRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    dispatch_wire_request_full(
        voter,
        guard,
        authority,
        None,
        None,
        req,
        authenticated_peer_node_id,
    )
    .await
}

pub async fn dispatch_wire_request_full(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    authority: Option<&NodeCapacityAuthority>,
    execution: Option<&ExecutionManager>,
    cas: Option<&CasStore>,
    req: WireRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    dispatch_wire_request_with_security(
        voter,
        guard,
        authority,
        execution,
        cas,
        None,
        req,
        authenticated_peer_node_id,
    )
    .await
}

/// Asynchronous authorization-freshness gate invoked before evaluating framed `CapacityRpc` or
/// `WorkloadRpc` authorization against replicated security state. Returning `Err(reason)` fails
/// closed so partitioned/stale hosts reject privileged RPCs instead of trusting stale keys.
pub type FreshnessCheckFn = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = std::result::Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// Full fabric wire dispatcher enforcing the committed replicated `DurableSecurityStore` on
/// `CapacityRpc` and `WorkloadRpc` (rejecting revoked nodes immediately and supporting rotated
/// node identities!).
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_wire_request_with_security(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    authority: Option<&NodeCapacityAuthority>,
    execution: Option<&ExecutionManager>,
    cas: Option<&CasStore>,
    security: Option<&crate::security::DurableSecurityStore>,
    req: WireRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    dispatch_wire_request_with_security_and_freshness(
        voter,
        guard,
        authority,
        execution,
        cas,
        security,
        None,
        req,
        authenticated_peer_node_id,
    )
    .await
}

/// Full fabric wire dispatcher enforcing BOTH authorization freshness (fail-closed on
/// partitioned/stale hosts) AND committed replicated `DurableSecurityStore` verification on
/// `CapacityRpc` and `WorkloadRpc`.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_wire_request_with_security_and_freshness(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    authority: Option<&NodeCapacityAuthority>,
    execution: Option<&ExecutionManager>,
    cas: Option<&CasStore>,
    security: Option<&crate::security::DurableSecurityStore>,
    freshness: Option<&FreshnessCheckFn>,
    req: WireRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    // When the transport authenticated a remote peer identity (e.g., Iroh QUIC EndpointId -> node_id),
    // verify that peer is an authorized member of the target group/epoch before dispatching Consensus RPCs!
    if let (Some(peer_nid), WireRequest::Consensus(ref crec)) = (authenticated_peer_node_id, &req) {
        let auth_check: Result<()> = match crec {
            ConsensusRpc::PrepareTerm(preq) => {
                voter
                    .installed_epoch_config(&preq.group_id, preq.epoch)
                    .await
                    .and_then(|cfg| {
                        if cfg.members.contains_key(peer_nid) {
                            Ok(())
                        } else {
                            Err(anyhow!(
                                "Authenticated peer '{}' is not a member of ('{}', epoch={})",
                                peer_nid,
                                preq.group_id,
                                preq.epoch
                            ))
                        }
                    })
            }
            ConsensusRpc::Vote(vreq) => {
                voter
                    .installed_epoch_config(&vreq.group_id, vreq.epoch)
                    .await
                    .and_then(|cfg| {
                        if cfg.members.contains_key(peer_nid) {
                            Ok(())
                        } else {
                            Err(anyhow!(
                                "Authenticated peer '{}' is not a member of ('{}', epoch={})",
                                peer_nid,
                                vreq.group_id,
                                vreq.epoch
                            ))
                        }
                    })
            }
            ConsensusRpc::QueryLock {
                group_id, epoch, ..
            } => voter
                .installed_epoch_config(group_id, *epoch)
                .await
                .and_then(|cfg| {
                    if cfg.members.contains_key(peer_nid) {
                        Ok(())
                    } else {
                        Err(anyhow!(
                            "Authenticated peer '{}' is not a member of ('{}', epoch={})",
                            peer_nid,
                            group_id,
                            epoch
                        ))
                    }
                }),
            ConsensusRpc::InstallMembershipEpoch { decision, .. } => {
                let in_new = decision
                    .proposal
                    .new_members
                    .iter()
                    .any(|m| m.node_id == peer_nid);
                let in_prev = voter
                    .installed_epoch_config(&decision.proposal.group_id, decision.proposal.prev_epoch)
                    .await
                    .map(|cfg| cfg.members.contains_key(peer_nid))
                    .unwrap_or(false);
                if in_prev || in_new {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "Authenticated peer '{}' is not authorized for membership transition on '{}'",
                        peer_nid,
                        decision.proposal.group_id
                    ))
                }
            }
        };
        if let Err(e) = auth_check {
            return WireResponse::Err {
                message: e.to_string(),
            };
        }
    }

    match req {
        WireRequest::Bootstrap(BootstrapRpc::ProvisionGenesis { order }) => {
            match voter.provision_genesis_signed(&order).await {
                Ok(genesis_digest) => match voter.genesis_agreement_receipt(&order.group_id).await {
                    Ok(receipt) => WireResponse::GenesisProvisioned {
                        genesis_digest,
                        receipt,
                    },
                    Err(e) => WireResponse::Err {
                        message: e.to_string(),
                    },
                },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        WireRequest::Bootstrap(BootstrapRpc::GenesisAgreementReceipt { group_id }) => {
            match voter.genesis_agreement_receipt(&group_id).await {
                Ok(receipt) => WireResponse::GenesisReceipt { receipt },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        WireRequest::Consensus(ConsensusRpc::PrepareTerm(preq)) => {
            match voter.prepare_term(&preq).await {
                Ok(promise) => WireResponse::PromiseOk { promise },
                Err(e) => {
                    if let Some(reason) = e.downcast_ref::<VoterRejectReason>() {
                        WireResponse::Rejected {
                            reason: reason.clone(),
                        }
                    } else {
                        WireResponse::Err {
                            message: e.to_string(),
                        }
                    }
                }
            }
        }
        WireRequest::Consensus(ConsensusRpc::Vote(vreq)) => match voter.cast_vote(&vreq).await {
            Ok(vote) => WireResponse::VoteOk { vote },
            Err(e) => {
                if let Some(reason) = e.downcast_ref::<VoterRejectReason>() {
                    WireResponse::Rejected {
                        reason: reason.clone(),
                    }
                } else {
                    WireResponse::Err {
                        message: e.to_string(),
                    }
                }
            }
        },
        WireRequest::Consensus(ConsensusRpc::QueryLock {
            group_id,
            epoch,
            slot,
        }) => match voter.query_slot_lock(&group_id, epoch, slot).await {
            Ok(entry) => WireResponse::LockFound { entry },
            Err(e) => WireResponse::Err {
                message: e.to_string(),
            },
        },
        WireRequest::Consensus(ConsensusRpc::InstallMembershipEpoch {
            decision,
            prev_members,
        }) => {
            let prev_cfg = MembershipEpochConfig {
                mode: decision.proposal.mode,
                members: prev_members
                    .into_iter()
                    .map(|m| (m.node_id.clone(), m))
                    .collect(),
            };
            match voter.install_membership_epoch(&decision, &prev_cfg).await {
                Ok(receipt) => WireResponse::EpochInstalled { receipt },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        WireRequest::Execution(ExecutionRpc::InstallLeaseNow { lease }) => {
            // P0 trust boundary: atomically linearize active-epoch/barrier membership resolution,
            // authenticated relay peer authorization, QC verification, durable resource-fence write,
            // and local deadline publication under the shared `db.lock_tx()`.
            //
            // Explicit relay policy:
            // - Over authenticated transports (`Some(peer_nid)`): caller must be the lease holder
            //   or an active member of the lease's locally verified epoch.
            // - Over unauthenticated framed TCP (`None`): permitted strictly as a quorum-certificate
            //   relay because the host independently verifies the Ed25519 QC, canonical lease digest,
            //   local active-epoch/barrier eligibility, fencing epoch, and `ClockSkewPolicy`.
            //   This is NOT authenticated execution authorization (see `ExecLocalNow` below).
            match guard
                .install_lease_authorized_by_voter(voter, &lease, authenticated_peer_node_id)
                .await
            {
                Ok(accepted_epoch) => WireResponse::ExecOk { accepted_epoch },
                Err(e) => {
                    if let Some(reason) = e.downcast_ref::<VoterRejectReason>() {
                        WireResponse::Rejected {
                            reason: reason.clone(),
                        }
                    } else {
                        WireResponse::Err {
                            message: e.to_string(),
                        }
                    }
                }
            }
        }
        WireRequest::Execution(ExecutionRpc::ExecLocalNow {
            resource_key,
            holder_node_id,
            fencing_epoch,
        }) => {
            // Fail closed BEFORE any execution authorization if the transport did not authenticate
            // a peer identity (unauthenticated framed TCP cannot invoke `ExecLocalNow`, even when
            // the caller-supplied `holder_node_id` matches the installed lease holder).
            let Some(peer_nid) = authenticated_peer_node_id else {
                return WireResponse::Err {
                    message: "ExecLocalNow requires an authenticated transport peer identity; unauthenticated requests are rejected".into(),
                };
            };
            // Bind authenticated transport peer directly to `holder_node_id`.
            if peer_nid != holder_node_id {
                return WireResponse::Err {
                    message: format!(
                        "Execution caller identity mismatch: authenticated peer '{}' cannot execute as holder '{}'",
                        peer_nid, holder_node_id
                    ),
                };
            }
            match guard
                .authorize_local_exec_now(&resource_key, &holder_node_id, fencing_epoch)
                .await
            {
                Ok(accepted_epoch) => WireResponse::ExecOk { accepted_epoch },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        WireRequest::Capacity(signed_req) => {
            dispatch_capacity_request_authenticated(
                voter,
                authority,
                security,
                freshness,
                signed_req,
                authenticated_peer_node_id,
            )
            .await
        }
        WireRequest::Workload(signed_req) => {
            dispatch_workload_request_authenticated(
                voter,
                guard,
                execution,
                cas,
                security,
                freshness,
                signed_req,
                authenticated_peer_node_id,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_workload_request_authenticated(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    execution: Option<&ExecutionManager>,
    cas: Option<&CasStore>,
    security: Option<&crate::security::DurableSecurityStore>,
    freshness: Option<&FreshnessCheckFn>,
    signed_req: SignedWorkloadRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    if let Some(check) = freshness {
        if let Err(reason) = (check)().await {
            return WireResponse::Err {
                message: format!(
                    "Host authorization state stale (partitioned) — rejecting framed WorkloadRpc fail-closed: {}",
                    reason
                ),
            };
        }
    }
    let Some(exec_mgr) = execution else {
        return WireResponse::Err {
            message: "ExecutionManager is not mounted on this fabric node".into(),
        };
    };
    if let Some(peer_nid) = authenticated_peer_node_id {
        if peer_nid != signed_req.coordinator_node_id {
            return WireResponse::Err {
                message: format!(
                    "Workload RPC peer mismatch: authenticated peer '{}' cannot act as coordinator '{}'",
                    peer_nid, signed_req.coordinator_node_id
                ),
            };
        }
    }
    if let Some(sec) = security {
        let payload = match SignedWorkloadRequest::canonical_payload(
            &signed_req.group_id,
            signed_req.membership_epoch,
            &signed_req.coordinator_node_id,
            &signed_req.operation_id,
            &signed_req.rpc,
        ) {
            Ok(p) => p,
            Err(e) => {
                return WireResponse::Err {
                    message: e.to_string(),
                };
            }
        };
        if let Err(err) = sec
            .verify_committed_node_rpc_signer(
                &signed_req.coordinator_node_id,
                &payload,
                &signed_req.signature_b64,
            )
            .await
        {
            return WireResponse::Err {
                message: format!("Workload RPC rejected by committed security registry: {}", err),
            };
        }
    } else {
        let epoch_cfg = match voter
            .active_epoch_config(&signed_req.group_id, signed_req.membership_epoch)
            .await
        {
            Ok(cfg) => cfg,
            Err(e) => {
                if let Some(reason) = e.downcast_ref::<VoterRejectReason>() {
                    return WireResponse::Rejected {
                        reason: reason.clone(),
                    };
                }
                return WireResponse::Err {
                    message: e.to_string(),
                };
            }
        };
        let Some(member) = epoch_cfg.members.get(&signed_req.coordinator_node_id) else {
            return WireResponse::Err {
                message: format!(
                    "Coordinator '{}' is not an authorized member of group '{}' at active epoch {}",
                    signed_req.coordinator_node_id, signed_req.group_id, signed_req.membership_epoch
                ),
            };
        };
        if let Err(e) = signed_req.verify(&member.ed25519_pubkey) {
            return WireResponse::Err {
                message: e.to_string(),
            };
        }
    }

    match signed_req.rpc {
        WorkloadRpc::Launch { spec, lease } => {
            if lease.group_id != signed_req.group_id
                || lease.holder_node_id != voter.node_id
                || lease.resource_key != spec.resource_key
                || lease.workload_id != spec.workload_id
            {
                return WireResponse::Err {
                    message: format!(
                        "WorkloadRpc::Launch lease ('{}', holder='{}', res='{}', wl='{}') does not match target node '{}' / spec",
                        lease.group_id,
                        lease.holder_node_id,
                        lease.resource_key,
                        lease.workload_id,
                        voter.node_id
                    ),
                };
            }
            // 1. Install & authorize the quorum FencedLease on this host's FencedResourceGuard.
            if let Err(e) = guard
                .install_lease_authorized_by_voter(
                    voter,
                    &lease,
                    Some(&signed_req.coordinator_node_id),
                )
                .await
            {
                return WireResponse::Err {
                    message: e.to_string(),
                };
            }
            // 2. Retrieve & verify immutable artifact bytes from CasStore by BLAKE3 CID.
            let Some(cas_store) = cas else {
                return WireResponse::Err {
                    message: "CasStore is not mounted on this execution node".into(),
                };
            };
            let artifact_bytes = match cas_store
                .get_verified_blob(
                    crate::artifact::ARTIFACTS_BUCKET,
                    crate::artifact::ARTIFACT_BLOBS_PREFIX,
                    &spec.artifact_cid,
                )
                .await
            {
                Ok(b) => b,
                Err(_) => match cas_store
                    .get_verified_blob(crate::registry::REGISTRY_BUCKET, "blobs/", &spec.artifact_cid)
                    .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        return WireResponse::Err {
                            message: e.to_string(),
                        };
                    }
                },
            };
            // 3. Launch via backend-neutral ExecutionManager using legacy-isolated FencedLease adapter.
            let legacy_auth = crate::execution::ExecutionAuthorization::from_legacy_fenced_lease(&lease);
            match exec_mgr.launch(&spec, &legacy_auth, &artifact_bytes).await {
                Ok(report) => WireResponse::WorkloadOk { report },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        WorkloadRpc::Inspect {
            backend,
            cell_id,
            replica_id,
        } => match exec_mgr.inspect(backend, &cell_id, &replica_id).await {
            Ok(report) => WireResponse::WorkloadInspectOk { report },
            Err(e) => WireResponse::Err {
                message: e.to_string(),
            },
        },
        WorkloadRpc::Terminate {
            backend,
            cell_id,
            replica_id,
            lease,
        } => {
            if lease.group_id != signed_req.group_id || lease.holder_node_id != voter.node_id {
                return WireResponse::Err {
                    message: format!(
                        "WorkloadRpc::Terminate lease ('{}', holder='{}') does not match node '{}'",
                        lease.group_id, lease.holder_node_id, voter.node_id
                    ),
                };
            }
            let digest = lease.canonical_digest();
            let report = match exec_mgr
                .terminate(
                    backend,
                    &cell_id,
                    &replica_id,
                    &lease.lease_id,
                    &digest,
                    lease.fencing_epoch,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    return WireResponse::Err {
                        message: e.to_string(),
                    };
                }
            };
            // Supervisor-confirmed stop -> revoke local authorization -> sign HostExecutionStopAttestation!
            match guard.attest_execution_stopped(exec_mgr, voter, &lease).await {
                Ok(stop_attestation) => WireResponse::WorkloadTerminatedOk {
                    report,
                    stop_attestation,
                },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
    }
}

async fn dispatch_capacity_request_authenticated(
    voter: &VoterNode,
    authority: Option<&NodeCapacityAuthority>,
    security: Option<&crate::security::DurableSecurityStore>,
    freshness: Option<&FreshnessCheckFn>,
    signed_req: SignedCapacityRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    if let Some(check) = freshness {
        if let Err(reason) = (check)().await {
            return WireResponse::Err {
                message: format!(
                    "Host authorization state stale (partitioned) — rejecting framed CapacityRpc fail-closed: {}",
                    reason
                ),
            };
        }
    }
    let Some(auth) = authority else {
        return WireResponse::Err {
            message: "NodeCapacityAuthority is not mounted on this endpoint".into(),
        };
    };
    // If the transport authenticated a peer identity (e.g. Iroh/QUIC mTLS), bind it strictly to
    // the claimed coordinator_node_id.
    if let Some(peer_nid) = authenticated_peer_node_id {
        if peer_nid != signed_req.coordinator_node_id {
            return WireResponse::Err {
                message: format!(
                    "Capacity RPC peer mismatch: authenticated transport peer '{}' cannot act as coordinator '{}'",
                    peer_nid, signed_req.coordinator_node_id
                ),
            };
        }
    }
    // Resolve the locally trusted, currently active MembershipEpochConfig from this host's own
    // durable VoterNode (validating pinned genesis anchor, contiguous 1..=epoch, and active epoch).
    let epoch_cfg = match voter
        .active_epoch_config(&signed_req.group_id, signed_req.membership_epoch)
        .await
    {
        Ok(cfg) => cfg,
        Err(e) => {
            if let Some(reason) = e.downcast_ref::<VoterRejectReason>() {
                return WireResponse::Rejected {
                    reason: reason.clone(),
                };
            }
            return WireResponse::Err {
                message: e.to_string(),
            };
        }
    };
    if let Some(sec) = security {
        let payload = match SignedCapacityRequest::canonical_payload(
            &signed_req.group_id,
            signed_req.membership_epoch,
            &signed_req.coordinator_node_id,
            &signed_req.operation_id,
            &signed_req.rpc,
        ) {
            Ok(p) => p,
            Err(e) => {
                return WireResponse::Err {
                    message: e.to_string(),
                };
            }
        };
        if let Err(err) = sec
            .verify_committed_node_rpc_signer(
                &signed_req.coordinator_node_id,
                &payload,
                &signed_req.signature_b64,
            )
            .await
        {
            return WireResponse::Err {
                message: format!("Capacity RPC rejected by committed security registry: {}", err),
            };
        }
    } else {
        let Some(member) = epoch_cfg.members.get(&signed_req.coordinator_node_id) else {
            return WireResponse::Err {
                message: format!(
                    "Coordinator '{}' is not an authorized member of group '{}' at active epoch {}",
                    signed_req.coordinator_node_id, signed_req.group_id, signed_req.membership_epoch
                ),
            };
        };
        if let Err(e) = signed_req.verify(&member.ed25519_pubkey) {
            return WireResponse::Err {
                message: e.to_string(),
            };
        }
    }

    let payload_digest = match signed_req.payload_digest() {
        Ok(d) => d,
        Err(e) => {
            return WireResponse::Err {
                message: e.to_string(),
            };
        }
    };
    let op_ctx = CapacityOpContext {
        coordinator_node_id: &signed_req.coordinator_node_id,
        operation_id: &signed_req.operation_id,
        payload_digest: &payload_digest,
    };

    // Build an ephemeral locally-trusted CoordinationGroup strictly from the host's verified
    // durable epoch config (never trusting caller-supplied membership lists).
    let trusted_group = CoordinationGroup::from_verified_epoch_config(
        &signed_req.group_id,
        signed_req.membership_epoch,
        epoch_cfg.clone(),
    );

    match signed_req.rpc {
        CapacityRpc::TryHold {
            workload_id,
            resource_key,
            advertisement,
            requested,
            hold_ttl_ms,
        } => match auth
            .try_hold_capacity_with_op_now(
                &trusted_group,
                &workload_id,
                &resource_key,
                &advertisement,
                requested,
                hold_ttl_ms,
                op_ctx,
            )
            .await
        {
            Ok(record) => WireResponse::ReservationOk { record },
            Err(e) => WireResponse::Err {
                message: e.to_string(),
            },
        },
        CapacityRpc::BindLease { lease } => match auth
            .bind_committed_lease_with_op_now(&trusted_group, &lease, op_ctx)
            .await
        {
            Ok(record) => WireResponse::ReservationOk { record },
            Err(e) => WireResponse::Err {
                message: e.to_string(),
            },
        },
        CapacityRpc::Release { workload_id, proof } => {
            let res = match proof {
                WireReleaseProof::FencingSuperseded {
                    superseding_lease,
                    local_fence_receipt,
                } => {
                    auth.release_reservation_with_op_now(
                        &signed_req.group_id,
                        &workload_id,
                        VerifiedReleaseProof::FencingSuperseded {
                            group: &trusted_group,
                            superseding_lease: &superseding_lease,
                            local_fence_receipt: &local_fence_receipt,
                        },
                        op_ctx,
                    )
                    .await
                }
                WireReleaseProof::HostExecutionStopped { attestation } => {
                    auth.release_reservation_with_op_now(
                        &signed_req.group_id,
                        &workload_id,
                        VerifiedReleaseProof::HostExecutionStopped(&attestation),
                        op_ctx,
                    )
                    .await
                }
                WireReleaseProof::PreCommitRejected {
                    rejected_term,
                    slot,
                    higher_term_cert,
                } => {
                    auth.release_reservation_with_op_now(
                        &signed_req.group_id,
                        &workload_id,
                        VerifiedReleaseProof::PreCommitRejected {
                            rejected_term,
                            slot,
                            higher_term_cert: &higher_term_cert,
                            epoch_cfg: &epoch_cfg,
                        },
                        op_ctx,
                    )
                    .await
                }
            };
            match res {
                Ok(released) => WireResponse::ReleasedOk { released },
                Err(e) => WireResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        CapacityRpc::ReservedCapacity => match auth.reserved_capacity_now().await {
            Ok(reserved) => WireResponse::CapacityOk { reserved },
            Err(e) => WireResponse::Err {
                message: e.to_string(),
            },
        },
    }
}

/// Convenience wrapper for servers without a mounted `NodeCapacityAuthority`.
pub async fn dispatch_wire_request_authenticated(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    req: WireRequest,
    authenticated_peer_node_id: Option<&str>,
) -> WireResponse {
    dispatch_wire_request_with_authority(voter, guard, None, req, authenticated_peer_node_id).await
}

/// Convenience wrapper for framed/local servers without a transport-layer peer certificate.
pub async fn dispatch_wire_request(
    voter: &VoterNode,
    guard: &FencedResourceGuard,
    req: WireRequest,
) -> WireResponse {
    dispatch_wire_request_with_authority(voter, guard, None, req, None).await
}

/// Serve bounded, versioned consensus RPCs on a `TcpListener` with global connection admission
/// limits and explicit server-side read/write deadlines.
pub async fn serve_framed_consensus_listener(
    listener: TcpListener,
    voter: Arc<VoterNode>,
    guard: Arc<FencedResourceGuard>,
    limits: ServerTransportLimits,
) {
    serve_framed_consensus_and_capacity_listener(listener, voter, guard, None, limits).await;
}

/// Serve bounded, versioned consensus + node-owned `NodeCapacityAuthority` RPCs on a `TcpListener`
/// with global connection admission limits and explicit server-side read/write deadlines.
pub async fn serve_framed_consensus_and_capacity_listener(
    listener: TcpListener,
    voter: Arc<VoterNode>,
    guard: Arc<FencedResourceGuard>,
    authority: Option<Arc<NodeCapacityAuthority>>,
    limits: ServerTransportLimits,
) {
    serve_framed_fabric_node_listener(listener, voter, guard, authority, None, None, limits).await;
}

/// Serve all 5 bounded, versioned fabric RPC boundaries (`Bootstrap`, `Consensus`, `Execution`,
/// `Capacity`, and backend-neutral `Workload`) on a `TcpListener`.
///
/// Pure non-executing fabric nodes pass `execution = None` (or an empty `ExecutionManager`),
/// remaining full participants in consensus, capacity, and storage!
#[allow(clippy::too_many_arguments)]
pub async fn serve_framed_fabric_node_listener(
    listener: TcpListener,
    voter: Arc<VoterNode>,
    guard: Arc<FencedResourceGuard>,
    authority: Option<Arc<NodeCapacityAuthority>>,
    execution: Option<Arc<ExecutionManager>>,
    cas: Option<Arc<CasStore>>,
    limits: ServerTransportLimits,
) {
    serve_framed_fabric_node_listener_with_security(
        listener, voter, guard, authority, execution, cas, None, limits,
    )
    .await;
}

/// Serve all 5 bounded fabric RPC boundaries with committed `DurableSecurityStore` enforcement
/// (rejecting revoked nodes on `TryHold`, `BindLease`, `Launch`, etc.).
#[allow(clippy::too_many_arguments)]
pub async fn serve_framed_fabric_node_listener_with_security(
    listener: TcpListener,
    voter: Arc<VoterNode>,
    guard: Arc<FencedResourceGuard>,
    authority: Option<Arc<NodeCapacityAuthority>>,
    execution: Option<Arc<ExecutionManager>>,
    cas: Option<Arc<CasStore>>,
    security: Option<Arc<crate::security::DurableSecurityStore>>,
    limits: ServerTransportLimits,
) {
    serve_framed_fabric_node_listener_with_security_and_freshness(
        listener, voter, guard, authority, execution, cas, security, None, limits,
    )
    .await;
}

/// Serve all 5 bounded fabric RPC boundaries enforcing BOTH authorization freshness (fail-closed
/// on partitioned/stale hosts) AND committed `DurableSecurityStore` enforcement.
#[allow(clippy::too_many_arguments)]
pub async fn serve_framed_fabric_node_listener_with_security_and_freshness(
    listener: TcpListener,
    voter: Arc<VoterNode>,
    guard: Arc<FencedResourceGuard>,
    authority: Option<Arc<NodeCapacityAuthority>>,
    execution: Option<Arc<ExecutionManager>>,
    cas: Option<Arc<CasStore>>,
    security: Option<Arc<crate::security::DurableSecurityStore>>,
    freshness: Option<FreshnessCheckFn>,
    limits: ServerTransportLimits,
) {
    let conn_sem = Arc::new(Semaphore::new(limits.max_concurrent_connections.max(1)));
    let max_frame_bytes = limits.max_frame_bytes.min(MAX_RPC_FRAME_BYTES);
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            // Admission limit reached: drop excess connection immediately rather than spawning unbounded tasks.
            drop(stream);
            continue;
        };
        let v = voter.clone();
        let g = guard.clone();
        let a = authority.clone();
        let e_mgr = execution.clone();
        let c_store = cas.clone();
        let sec_store = security.clone();
        let fresh_fn = freshness.clone();
        let read_timeout = limits.read_timeout;
        let write_timeout = limits.write_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let read_res = tokio::time::timeout(
                read_timeout,
                read_bounded_frame::<_, WireRequest>(&mut stream, max_frame_bytes),
            )
            .await;
            match read_res {
                Ok(Ok(env)) => {
                    let body = dispatch_wire_request_with_security_and_freshness(
                        &v,
                        &g,
                        a.as_deref(),
                        e_mgr.as_deref(),
                        c_store.as_deref(),
                        sec_store.as_deref(),
                        fresh_fn.as_ref(),
                        env.body,
                        None,
                    )
                    .await;
                    let reply = WireEnvelope {
                        version: WIRE_PROTOCOL_VERSION,
                        request_id: env.request_id,
                        body,
                    };
                    let _ = tokio::time::timeout(
                        write_timeout,
                        write_bounded_frame(&mut stream, &reply, max_frame_bytes),
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    let reply = WireEnvelope {
                        version: WIRE_PROTOCOL_VERSION,
                        request_id: 0,
                        body: WireResponse::Err {
                            message: e.to_string(),
                        },
                    };
                    let _ = tokio::time::timeout(
                        write_timeout,
                        write_bounded_frame(&mut stream, &reply, max_frame_bytes),
                    )
                    .await;
                }
                Err(_) => {
                    // Server-side read deadline exceeded (slowloris/stalled peer): close cleanly.
                }
            }
        });
    }
}

/// Thin async peer-channel abstraction implemented by both the production Iroh/QUIC backend
/// (`#[cfg(feature = "storage-p2p")]`) and the `core`-compatible `FramedPeerTransport`.
pub trait ConsensusPeerChannel: Send + Sync + 'static {
    fn send_rpc<'a>(
        &'a self,
        peer_id: &'a str,
        envelope: WireEnvelope<WireRequest>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<WireEnvelope<WireResponse>>> + Send + 'a>>;

    fn reset_peer(&self, _peer_id: &str) {}
}

/// Core-compatible framed stream peer channel with bounded concurrency, bounded frame sizes,
/// connect/request timeouts, and strict correlation-ID verification.
pub struct FramedPeerTransport {
    peer_addrs: RwLock<HashMap<String, String>>,
    peer_semaphores: RwLock<HashMap<String, Arc<Semaphore>>>,
    connect_timeout: Duration,
    max_frame_bytes: usize,
    max_in_flight_per_peer: usize,
}

impl FramedPeerTransport {
    pub fn new(
        peer_addrs: HashMap<String, String>,
        connect_timeout: Duration,
        max_frame_bytes: usize,
        max_in_flight_per_peer: usize,
    ) -> Self {
        let max_in_flight = max_in_flight_per_peer.max(1);
        let sems = peer_addrs
            .keys()
            .map(|k| (k.clone(), Arc::new(Semaphore::new(max_in_flight))))
            .collect();
        Self {
            peer_addrs: RwLock::new(peer_addrs),
            peer_semaphores: RwLock::new(sems),
            connect_timeout,
            max_frame_bytes: max_frame_bytes.min(MAX_RPC_FRAME_BYTES),
            max_in_flight_per_peer: max_in_flight,
        }
    }

    pub fn upsert_peer(&self, peer_id: impl Into<String>, addr: impl Into<String>) {
        let pid = peer_id.into();
        if let Ok(mut map) = self.peer_addrs.write() {
            map.insert(pid.clone(), addr.into());
        }
        if let Ok(mut sems) = self.peer_semaphores.write() {
            sems.entry(pid)
                .or_insert_with(|| Arc::new(Semaphore::new(self.max_in_flight_per_peer)));
        }
    }

    fn peer_addr(&self, peer_id: &str) -> Result<String> {
        self.peer_addrs
            .read()
            .ok()
            .and_then(|m| m.get(peer_id).cloned())
            .ok_or_else(|| anyhow!("Unknown peer '{}'", peer_id))
    }

    fn peer_semaphore(&self, peer_id: &str) -> Arc<Semaphore> {
        if let Ok(sems) = self.peer_semaphores.read() {
            if let Some(s) = sems.get(peer_id) {
                return s.clone();
            }
        }
        let sem = Arc::new(Semaphore::new(self.max_in_flight_per_peer));
        if let Ok(mut sems) = self.peer_semaphores.write() {
            sems.insert(peer_id.to_string(), sem.clone());
        }
        sem
    }
}

impl ConsensusPeerChannel for FramedPeerTransport {
    fn send_rpc<'a>(
        &'a self,
        peer_id: &'a str,
        envelope: WireEnvelope<WireRequest>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<WireEnvelope<WireResponse>>> + Send + 'a>> {
        Box::pin(async move {
            let addr = self.peer_addr(peer_id)?;
            let sem = self.peer_semaphore(peer_id);
            let _permit = tokio::time::timeout(timeout, sem.acquire_owned())
                .await
                .map_err(|_| anyhow!("Timed out waiting for peer '{}' concurrency slot", peer_id))?
                .map_err(|_| anyhow!("Peer '{}' semaphore closed", peer_id))?;

            let req_id = envelope.request_id;
            let connect_to = self.connect_timeout.min(timeout);
            let max_bytes = self.max_frame_bytes;

            tokio::time::timeout(timeout, async move {
                let mut stream = tokio::time::timeout(connect_to, TcpStream::connect(&addr))
                    .await
                    .map_err(|_| anyhow!("Connect timeout to peer '{}' ({})", peer_id, addr))??;
                write_bounded_frame(&mut stream, &envelope, max_bytes).await?;
                let reply: WireEnvelope<WireResponse> =
                    read_bounded_frame(&mut stream, max_bytes).await?;
                if reply.request_id != req_id {
                    anyhow::bail!(
                        "Correlation ID mismatch from peer '{}': expected {}, got {}",
                        peer_id,
                        req_id,
                        reply.request_id
                    );
                }
                Ok(reply)
            })
            .await
            .map_err(|_| anyhow!("RPC timeout to peer '{}' ({:?})", peer_id, timeout))?
        })
    }
}

/// Production Iroh/QUIC consensus protocol handler mounted directly onto the existing
/// `iroh::protocol::Router` under `CONSENSUS_ALPN` (`b"nexus/consensus/1"`).
///
/// Authenticates every incoming QUIC connection's `EndpointId` against the locally configured
/// `peer_identities` map (binding authenticated Iroh peer identity -> `GroupMember.node_id`).
#[cfg(feature = "storage-p2p")]
#[derive(Clone)]
pub struct IrohConsensusProtocol {
    voter: Arc<VoterNode>,
    guard: Arc<FencedResourceGuard>,
    peer_identities: Arc<RwLock<HashMap<iroh::EndpointId, String>>>,
    limits: ServerTransportLimits,
    conn_sem: Arc<Semaphore>,
}

#[cfg(feature = "storage-p2p")]
impl std::fmt::Debug for IrohConsensusProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohConsensusProtocol")
            .field("voter_node_id", &self.voter.node_id)
            .field("limits", &self.limits)
            .finish()
    }
}

#[cfg(feature = "storage-p2p")]
impl IrohConsensusProtocol {
    pub fn new(
        voter: Arc<VoterNode>,
        guard: Arc<FencedResourceGuard>,
        peer_identities: HashMap<iroh::EndpointId, String>,
        max_frame_bytes: usize,
    ) -> Self {
        let limits = ServerTransportLimits {
            max_frame_bytes: max_frame_bytes.min(MAX_RPC_FRAME_BYTES),
            ..ServerTransportLimits::default()
        };
        Self::with_limits(voter, guard, peer_identities, limits)
    }

    pub fn with_limits(
        voter: Arc<VoterNode>,
        guard: Arc<FencedResourceGuard>,
        peer_identities: HashMap<iroh::EndpointId, String>,
        mut limits: ServerTransportLimits,
    ) -> Self {
        limits.max_frame_bytes = limits.max_frame_bytes.min(MAX_RPC_FRAME_BYTES);
        let max_conns = limits.max_concurrent_connections.max(1);
        Self {
            voter,
            guard,
            peer_identities: Arc::new(RwLock::new(peer_identities)),
            limits,
            conn_sem: Arc::new(Semaphore::new(max_conns)),
        }
    }

    pub fn register_peer(&self, endpoint_id: iroh::EndpointId, node_id: impl Into<String>) {
        if let Ok(mut map) = self.peer_identities.write() {
            map.insert(endpoint_id, node_id.into());
        }
    }

    fn authenticated_node_id(&self, remote_id: &iroh::EndpointId) -> Option<String> {
        self.peer_identities
            .read()
            .ok()
            .and_then(|m| m.get(remote_id).cloned())
    }
}

/// Mount `IrohConsensusProtocol` onto an existing `iroh::Endpoint` via `iroh::protocol::Router`.
#[cfg(feature = "storage-p2p")]
pub fn mount_iroh_consensus_router(
    endpoint: iroh::Endpoint,
    proto: IrohConsensusProtocol,
) -> iroh::protocol::Router {
    iroh::protocol::Router::builder(endpoint)
        .accept(CONSENSUS_ALPN, proto)
        .spawn()
}

#[cfg(feature = "storage-p2p")]
impl iroh::protocol::ProtocolHandler for IrohConsensusProtocol {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let _permit = self.conn_sem.clone().try_acquire_owned().map_err(|_| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "Iroh consensus server concurrent connection limit reached",
            ))
        })?;
        let remote_id = connection.remote_id();
        let Some(peer_node_id) = self.authenticated_node_id(&remote_id) else {
            return Err(iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Unauthorized Iroh peer '{}' rejected by consensus protocol", remote_id),
            )));
        };
        let (mut send, mut recv) =
            tokio::time::timeout(self.limits.read_timeout, connection.accept_bi())
                .await
                .map_err(|_| {
                    iroh::protocol::AcceptError::from_err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Iroh consensus stream accept deadline exceeded",
                    ))
                })??;
        let env = tokio::time::timeout(
            self.limits.read_timeout,
            read_bounded_frame::<_, WireRequest>(&mut recv, self.limits.max_frame_bytes),
        )
        .await
        .map_err(|_| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Iroh consensus frame read deadline exceeded",
            ))
        })?
        .map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ))
        })?;
        let body = dispatch_wire_request_authenticated(
            &self.voter,
            &self.guard,
            env.body,
            Some(&peer_node_id),
        )
        .await;
        let reply = WireEnvelope {
            version: WIRE_PROTOCOL_VERSION,
            request_id: env.request_id,
            body,
        };
        tokio::time::timeout(
            self.limits.write_timeout,
            write_bounded_frame(&mut send, &reply, self.limits.max_frame_bytes),
        )
        .await
        .map_err(|_| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Iroh consensus frame write deadline exceeded",
            ))
        })?
        .map_err(|e| {
            iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))
        })?;
        let _ = send.finish();
        // Wait until the peer has acknowledged/consumed the reply stream (or closed the connection)
        // before returning from `ProtocolHandler::accept()`, which closes the QUIC connection.
        let _ = tokio::time::timeout(self.limits.write_timeout, send.stopped()).await;
        Ok(())
    }
}

/// Production Iroh/QUIC client transport reusing the shared `iroh::Endpoint` (no parallel
/// networking stack!).
#[cfg(feature = "storage-p2p")]
pub struct IrohConsensusTransport {
    endpoint: iroh::Endpoint,
    peer_endpoints: RwLock<HashMap<String, iroh::EndpointAddr>>,
    peer_semaphores: RwLock<HashMap<String, Arc<Semaphore>>>,
    connect_timeout: Duration,
    max_frame_bytes: usize,
    max_in_flight_per_peer: usize,
}

#[cfg(feature = "storage-p2p")]
impl IrohConsensusTransport {
    pub fn new(
        endpoint: iroh::Endpoint,
        peer_endpoints: HashMap<String, iroh::EndpointAddr>,
        connect_timeout: Duration,
        max_frame_bytes: usize,
        max_in_flight_per_peer: usize,
    ) -> Self {
        let max_in_flight = max_in_flight_per_peer.max(1);
        let sems = peer_endpoints
            .keys()
            .map(|k| (k.clone(), Arc::new(Semaphore::new(max_in_flight))))
            .collect();
        Self {
            endpoint,
            peer_endpoints: RwLock::new(peer_endpoints),
            peer_semaphores: RwLock::new(sems),
            connect_timeout,
            max_frame_bytes: max_frame_bytes.min(MAX_RPC_FRAME_BYTES),
            max_in_flight_per_peer: max_in_flight,
        }
    }
}

#[cfg(feature = "storage-p2p")]
impl ConsensusPeerChannel for IrohConsensusTransport {
    fn send_rpc<'a>(
        &'a self,
        peer_id: &'a str,
        envelope: WireEnvelope<WireRequest>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<WireEnvelope<WireResponse>>> + Send + 'a>> {
        Box::pin(async move {
            let target_addr = self
                .peer_endpoints
                .read()
                .ok()
                .and_then(|m| m.get(peer_id).cloned())
                .ok_or_else(|| anyhow!("Unknown Iroh peer '{}'", peer_id))?;
            let sem = self
                .peer_semaphores
                .read()
                .ok()
                .and_then(|m| m.get(peer_id).cloned())
                .unwrap_or_else(|| Arc::new(Semaphore::new(self.max_in_flight_per_peer)));
            let _permit = tokio::time::timeout(timeout, sem.acquire_owned())
                .await
                .map_err(|_| anyhow!("Timed out waiting for Iroh peer '{}' concurrency slot", peer_id))?
                .map_err(|_| anyhow!("Iroh peer '{}' semaphore closed", peer_id))?;

            let req_id = envelope.request_id;
            let connect_to = self.connect_timeout.min(timeout);
            let max_bytes = self.max_frame_bytes;
            let endpoint = self.endpoint.clone();

            tokio::time::timeout(timeout, async move {
                let conn = tokio::time::timeout(connect_to, endpoint.connect(target_addr, CONSENSUS_ALPN))
                    .await
                    .map_err(|_| anyhow!("Iroh connect timeout to peer '{}'", peer_id))?
                    .map_err(|e| anyhow!("Iroh connect failed to peer '{}': {}", peer_id, e))?;
                let (mut send, mut recv) = conn.open_bi().await?;
                write_bounded_frame(&mut send, &envelope, max_bytes).await?;
                let _ = send.finish();
                let reply: WireEnvelope<WireResponse> =
                    read_bounded_frame(&mut recv, max_bytes).await?;
                if reply.request_id != req_id {
                    anyhow::bail!(
                        "Iroh correlation ID mismatch from peer '{}': expected {}, got {}",
                        peer_id,
                        req_id,
                        reply.request_id
                    );
                }
                Ok(reply)
            })
            .await
            .map_err(|_| anyhow!("Iroh RPC timeout to peer '{}'", peer_id))?
        })
    }
}

/// Configuration for `MeshConsensusClient` timeouts, retries, jittered backoff, and draining.
#[derive(Debug, Clone)]
pub struct ConsensusTransportConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub round_timeout: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub max_retries: u32,
    pub drain_timeout_after_quorum: Duration,
    pub peer_probe_interval: Duration,
    pub max_frame_bytes: usize,
    pub max_in_flight_per_peer: usize,
}

impl Default for ConsensusTransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(1_000),
            round_timeout: Duration::from_millis(2_500),
            backoff_base: Duration::from_millis(25),
            backoff_max: Duration::from_millis(400),
            max_retries: 2,
            drain_timeout_after_quorum: Duration::from_millis(50),
            peer_probe_interval: Duration::from_millis(500),
            max_frame_bytes: MAX_RPC_FRAME_BYTES,
            max_in_flight_per_peer: 16,
        }
    }
}

/// Typed transport-level failure distinguishing stale-authority observation from quorum unavailability.
#[derive(Debug, Clone)]
pub enum ConsensusTransportError {
    /// At least one authenticated voter rejected the request with a higher term, higher epoch, or
    /// epoch barrier. This is an individual observation — **not** proof of a quorum-certified term —
    /// and must trigger conservative coordinator step-down before acquiring a fresh term via Phase 1.
    StaleAuthority {
        highest_observed_term: Option<u64>,
        highest_observed_epoch: Option<u64>,
        barrier_slot: Option<u64>,
        reasons: Vec<(String, VoterRejectReason)>,
    },
    /// Required quorum could not be achieved within `round_timeout` (or became mathematically
    /// unreachable). Individual reachable voters may retain durable promises/locks for Phase-1 recovery.
    QuorumUnavailable {
        received: usize,
        required: usize,
        timed_out: usize,
        failed: usize,
        errors: Vec<(String, String)>,
    },
}

impl std::fmt::Display for ConsensusTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleAuthority {
                highest_observed_term,
                highest_observed_epoch,
                barrier_slot,
                ..
            } => write!(
                f,
                "Stale authority observed (term={:?}, epoch={:?}, barrier_slot={:?}); coordinator must step down",
                highest_observed_term, highest_observed_epoch, barrier_slot
            ),
            Self::QuorumUnavailable {
                received,
                required,
                timed_out,
                failed,
                ..
            } => write!(
                f,
                "Quorum unavailable: received {}/{} (timed_out={}, failed={})",
                received, required, timed_out, failed
            ),
        }
    }
}

impl std::error::Error for ConsensusTransportError {}

/// Result of `query_slot_locks_for_recovery()`, separating collected lock evidence from unreachable peers.
#[derive(Debug, Clone)]
pub struct RecoveryLockCollection {
    pub locks: Vec<(SignedVote, Option<SlotProposal>)>,
    pub responded_peers: Vec<String>,
    pub unreachable_peers: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct PeerHealth {
    consecutive_failures: u32,
    next_probe_at: Option<Instant>,
}

/// Unified production quorum-eager consensus RPC client.
pub struct MeshConsensusClient<C: ConsensusPeerChannel> {
    channel: Arc<C>,
    config: ConsensusTransportConfig,
    next_req_id: AtomicU64,
    peer_health: Arc<RwLock<HashMap<String, PeerHealth>>>,
}

impl<C: ConsensusPeerChannel> Clone for MeshConsensusClient<C> {
    fn clone(&self) -> Self {
        Self {
            channel: self.channel.clone(),
            config: self.config.clone(),
            next_req_id: AtomicU64::new(self.next_req_id.load(Ordering::Relaxed) + 1_000_000),
            peer_health: self.peer_health.clone(),
        }
    }
}

impl<C: ConsensusPeerChannel> MeshConsensusClient<C> {
    pub fn new(channel: Arc<C>, config: ConsensusTransportConfig) -> Self {
        Self {
            channel,
            config,
            next_req_id: AtomicU64::new(1),
            peer_health: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn config(&self) -> &ConsensusTransportConfig {
        &self.config
    }

    fn alloc_req_id(&self) -> u64 {
        self.next_req_id.fetch_add(1, Ordering::SeqCst)
    }

    fn jittered_backoff(&self, attempt: u32, salt: u64) -> Duration {
        let base_ms = self.config.backoff_base.as_millis().max(1) as u64;
        let max_ms = self.config.backoff_max.as_millis().max(base_ms as u128) as u64;
        let exp = base_ms.saturating_mul(1u64 << attempt.min(10)).min(max_ms);
        // Deterministic-free fast full jitter using BLAKE3 over (salt, attempt, timestamp)
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut h = blake3::Hasher::new();
        h.update(&salt.to_be_bytes());
        h.update(&attempt.to_be_bytes());
        h.update(&now_ns.to_be_bytes());
        let b = h.finalize();
        let r = u64::from_be_bytes(b.as_bytes()[0..8].try_into().unwrap());
        Duration::from_millis(if exp == 0 { 0 } else { r % (exp + 1) })
    }

    fn record_peer_success(&self, peer_id: &str) {
        if let Ok(mut map) = self.peer_health.write() {
            map.insert(
                peer_id.to_string(),
                PeerHealth {
                    consecutive_failures: 0,
                    next_probe_at: None,
                },
            );
        }
    }

    fn record_peer_failure(&self, peer_id: &str) {
        self.channel.reset_peer(peer_id);
        if let Ok(mut map) = self.peer_health.write() {
            let entry = map.entry(peer_id.to_string()).or_default();
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            let wait = self
                .jittered_backoff(entry.consecutive_failures, entry.consecutive_failures as u64)
                .min(self.config.peer_probe_interval);
            entry.next_probe_at = Some(Instant::now() + wait);
        }
    }

    /// Send a single correlated RPC with bounded retries and jittered backoff on transport failures.
    /// Protocol-level rejections (`WireResponse::Rejected` / `WireResponse::Err`) are NOT retried.
    pub async fn send_single_with_retry(
        &self,
        peer_id: &str,
        req: WireRequest,
        deadline: Instant,
    ) -> Result<WireResponse> {
        let mut last_err = anyhow!("RPC failed to peer '{}'", peer_id);
        for attempt in 0..=self.config.max_retries {
            let now = Instant::now();
            if now >= deadline {
                return Err(anyhow!("Round deadline exceeded before calling '{}'", peer_id));
            }
            let remaining = deadline.saturating_duration_since(now);
            let rpc_timeout = self.config.request_timeout.min(remaining);
            let req_id = self.alloc_req_id();
            let env = WireEnvelope {
                version: WIRE_PROTOCOL_VERSION,
                request_id: req_id,
                body: req.clone(),
            };
            match self.channel.send_rpc(peer_id, env, rpc_timeout).await {
                Ok(reply) => {
                    if reply.request_id != req_id {
                        last_err = anyhow!(
                            "Stale/mismatched correlation ID from '{}': expected {}, got {}",
                            peer_id,
                            req_id,
                            reply.request_id
                        );
                        self.record_peer_failure(peer_id);
                        continue;
                    }
                    self.record_peer_success(peer_id);
                    return Ok(reply.body);
                }
                Err(e) => {
                    self.record_peer_failure(peer_id);
                    last_err = e;
                    if attempt < self.config.max_retries {
                        let backoff = self.jittered_backoff(attempt, req_id);
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        tokio::time::sleep(backoff.min(rem)).await;
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn abort_and_drain<T: 'static>(&self, set: &mut JoinSet<T>) {
        set.abort_all();
        let _ = tokio::time::timeout(self.config.drain_timeout_after_quorum, async {
            while set.join_next().await.is_some() {}
        })
        .await;
    }

    /// Quorum-eager Phase-1 `PrepareTerm` fan-out.
    ///
    /// Before counting any `TermPromise` toward quorum, independently verifies:
    /// 1. `promise.voter_node_id == contacted_peer_id` (authenticated peer-to-voter binding).
    /// 2. `voter_node_id` is an authorized member of `epoch_cfg`.
    /// 3. The Ed25519 signature over `canonical_term_promise_payload` matches `member.ed25519_pubkey`.
    pub async fn prepare_term_quorum(
        &self,
        peers: &[String],
        req: PrepareTermRequest,
        epoch_cfg: &MembershipEpochConfig,
        quorum_size: usize,
    ) -> std::result::Result<TermCertificate, ConsensusTransportError> {
        let deadline = Instant::now() + self.config.round_timeout;
        let mut set: JoinSet<(String, Result<WireResponse>)> = JoinSet::new();
        for peer in peers {
            let client = self.clone();
            let pid = peer.clone();
            let r = WireRequest::Consensus(ConsensusRpc::PrepareTerm(req.clone()));
            set.spawn(async move {
                let res = client.send_single_with_retry(&pid, r, deadline).await;
                (pid, res)
            });
        }

        let mut promises = Vec::new();
        let mut seen_voters = HashSet::new();
        let mut rejections: Vec<(String, VoterRejectReason)> = Vec::new();
        let mut errors: Vec<(String, String)> = Vec::new();
        let mut remaining = peers.len();
        let mut timed_out = 0usize;

        while remaining > 0 {
            let rem_dur = deadline.saturating_duration_since(Instant::now());
            if rem_dur.is_zero() {
                timed_out += remaining;
                break;
            }
            match tokio::time::timeout(rem_dur, set.join_next()).await {
                Ok(Some(Ok((pid, res)))) => {
                    remaining -= 1;
                    match res {
                        Ok(WireResponse::PromiseOk { promise }) => {
                            if promise.voter_node_id != pid {
                                errors.push((
                                    pid.clone(),
                                    format!(
                                        "Peer identity mismatch: contacted '{}' but promise claimed '{}'",
                                        pid, promise.voter_node_id
                                    ),
                                ));
                            } else if promise.group_id != req.group_id
                                || promise.epoch != req.epoch
                                || promise.term != req.term
                                || promise.leader_id != req.leader_id
                            {
                                errors.push((pid, "TermPromise metadata mismatch".into()));
                            } else if let Err(e) = verify_term_promise_signature(&promise, epoch_cfg)
                            {
                                errors.push((pid, e.to_string()));
                            } else if seen_voters.insert(promise.voter_node_id.clone()) {
                                promises.push(promise);
                            }
                        }
                        Ok(WireResponse::Rejected { reason }) => {
                            rejections.push((pid, reason));
                        }
                        Ok(WireResponse::Err { message }) => {
                            errors.push((pid, message));
                        }
                        Ok(other) => {
                            errors.push((pid, format!("Unexpected response: {:?}", other)));
                        }
                        Err(e) => {
                            errors.push((pid, e.to_string()));
                        }
                    }
                    if promises.len() >= quorum_size {
                        self.abort_and_drain(&mut set).await;
                        if !rejections.is_empty() {
                            return Err(build_stale_authority_err(rejections));
                        }
                        return Ok(TermCertificate {
                            group_id: req.group_id,
                            epoch: req.epoch,
                            term: req.term,
                            leader_id: req.leader_id,
                            from_slot: req.from_slot,
                            mode: epoch_cfg.mode,
                            promises,
                        });
                    }
                    if promises.len() + remaining < quorum_size {
                        break;
                    }
                }
                Ok(Some(Err(join_err))) => {
                    remaining -= 1;
                    errors.push(("join".into(), join_err.to_string()));
                    if promises.len() + remaining < quorum_size {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    timed_out += remaining;
                    break;
                }
            }
        }

        self.abort_and_drain(&mut set).await;
        if !rejections.is_empty() {
            return Err(build_stale_authority_err(rejections));
        }
        Err(ConsensusTransportError::QuorumUnavailable {
            received: promises.len(),
            required: quorum_size,
            timed_out,
            failed: errors.len(),
            errors,
        })
    }

    /// Quorum-eager Phase-2 `Vote` fan-out.
    ///
    /// Before counting any `SignedVote` toward quorum, independently verifies:
    /// 1. `vote.voter_node_id == contacted_peer_id` (authenticated peer-to-voter binding).
    /// 2. `voter_node_id` is an authorized member of `epoch_cfg`.
    /// 3. The Ed25519 signature over `canonical_vote_payload` matches `member.ed25519_pubkey`.
    pub async fn collect_votes_quorum(
        &self,
        peers: &[String],
        req: VoteRequest,
        epoch_cfg: &MembershipEpochConfig,
        quorum_size: usize,
    ) -> std::result::Result<Vec<SignedVote>, ConsensusTransportError> {
        let deadline = Instant::now() + self.config.round_timeout;
        let mut set: JoinSet<(String, Result<WireResponse>)> = JoinSet::new();
        for peer in peers {
            let client = self.clone();
            let pid = peer.clone();
            let r = WireRequest::Consensus(ConsensusRpc::Vote(req.clone()));
            set.spawn(async move {
                let res = client.send_single_with_retry(&pid, r, deadline).await;
                (pid, res)
            });
        }

        let mut votes = Vec::new();
        let mut seen_voters = HashSet::new();
        let mut rejections: Vec<(String, VoterRejectReason)> = Vec::new();
        let mut errors: Vec<(String, String)> = Vec::new();
        let mut remaining = peers.len();
        let mut timed_out = 0usize;

        while remaining > 0 {
            let rem_dur = deadline.saturating_duration_since(Instant::now());
            if rem_dur.is_zero() {
                timed_out += remaining;
                break;
            }
            match tokio::time::timeout(rem_dur, set.join_next()).await {
                Ok(Some(Ok((pid, res)))) => {
                    remaining -= 1;
                    match res {
                        Ok(WireResponse::VoteOk { vote }) => {
                            if vote.voter_node_id != pid {
                                errors.push((
                                    pid.clone(),
                                    format!(
                                        "Peer identity mismatch: contacted '{}' but vote claimed '{}'",
                                        pid, vote.voter_node_id
                                    ),
                                ));
                            } else if vote.group_id != req.group_id
                                || vote.epoch != req.epoch
                                || vote.term != req.term
                                || vote.slot != req.slot
                                || vote.proposal_hash != req.proposal_hash
                            {
                                errors.push((pid, "SignedVote metadata mismatch".into()));
                            } else if let Err(e) = verify_signed_vote_signature(&vote, epoch_cfg) {
                                errors.push((pid, e.to_string()));
                            } else if seen_voters.insert(vote.voter_node_id.clone()) {
                                votes.push(vote);
                            }
                        }
                        Ok(WireResponse::Rejected { reason }) => {
                            rejections.push((pid, reason));
                        }
                        Ok(WireResponse::Err { message }) => {
                            errors.push((pid, message));
                        }
                        Ok(other) => {
                            errors.push((pid, format!("Unexpected response: {:?}", other)));
                        }
                        Err(e) => {
                            errors.push((pid, e.to_string()));
                        }
                    }
                    if votes.len() >= quorum_size {
                        self.abort_and_drain(&mut set).await;
                        if !rejections.is_empty() {
                            return Err(build_stale_authority_err(rejections));
                        }
                        return Ok(votes);
                    }
                    if votes.len() + remaining < quorum_size {
                        break;
                    }
                }
                Ok(Some(Err(join_err))) => {
                    remaining -= 1;
                    errors.push(("join".into(), join_err.to_string()));
                    if votes.len() + remaining < quorum_size {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    timed_out += remaining;
                    break;
                }
            }
        }

        self.abort_and_drain(&mut set).await;
        if !rejections.is_empty() {
            return Err(build_stale_authority_err(rejections));
        }
        Err(ConsensusTransportError::QuorumUnavailable {
            received: votes.len(),
            required: quorum_size,
            timed_out,
            failed: errors.len(),
            errors,
        })
    }

    /// Production coordinator Phase-1 entrypoint: acquires a quorum-backed `TermCertificate` at
    /// `coord.next_candidate_term()`, installing `current_term` and `active_term_cert` ONLY on
    /// quorum success and automatically invoking `step_down_on_observed_higher_term()` on
    /// `StaleAuthority` (never treating one voter's observation as a quorum-certified term).
    pub async fn prepare_term_for_coordinator(
        &self,
        coord: &mut CoordinationGroup,
        peers: &[String],
        leader_id: &str,
    ) -> std::result::Result<TermCertificate, ConsensusTransportError> {
        let candidate_term = coord.next_candidate_term();
        let epoch_cfg = MembershipEpochConfig {
            mode: coord.mode,
            members: coord.members.clone(),
        };
        let req = PrepareTermRequest {
            group_id: coord.group_id.clone(),
            epoch: coord.membership_epoch,
            term: candidate_term,
            leader_id: leader_id.to_string(),
            from_slot: coord.next_slot,
        };
        match self
            .prepare_term_quorum(peers, req, &epoch_cfg, coord.quorum_size())
            .await
        {
            Ok(cert) => {
                coord.current_term = cert.term;
                coord.active_term_cert = Some(cert.clone());
                Ok(cert)
            }
            Err(err) => {
                if let ConsensusTransportError::StaleAuthority {
                    highest_observed_term: Some(obs_term),
                    ..
                } = &err
                {
                    coord.step_down_on_observed_higher_term(*obs_term);
                }
                Err(err)
            }
        }
    }

    /// Production coordinator Phase-2 lease-commit entrypoint:
    /// - Refuses immediately if `coord.active_term_cert` is `None` (must run Phase 1 first).
    /// - Automatically invokes `coord.step_down_on_observed_higher_term()` on `StaleAuthority`,
    ///   invalidating `active_term_cert` and preventing further Phase-2 commits until Phase 1
    ///   establishes a fresh quorum-backed term.
    pub async fn propose_and_commit_lease_with_quorum(
        &self,
        coord: &mut CoordinationGroup,
        peers: &[String],
        leader_id: &str,
        lease: &LeaseProposal,
        now: u64,
    ) -> std::result::Result<FencedLease, ConsensusTransportError> {
        let Some(cert) = coord.active_term_cert.clone() else {
            return Err(ConsensusTransportError::QuorumUnavailable {
                received: 0,
                required: coord.quorum_size(),
                timed_out: 0,
                failed: 1,
                errors: vec![(
                    "coordinator".into(),
                    "Coordinator has no active TermCertificate; run prepare_term_for_coordinator() first".into(),
                )],
            });
        };
        let epoch_cfg = MembershipEpochConfig {
            mode: coord.mode,
            members: coord.members.clone(),
        };
        let req = VoteRequest::for_lease(coord.membership_epoch, coord.next_slot, lease.clone())
            .with_term(coord.current_term, leader_id.to_string(), cert);
        let votes = match self
            .collect_votes_quorum(peers, req, &epoch_cfg, coord.quorum_size())
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if let ConsensusTransportError::StaleAuthority {
                    highest_observed_term: Some(obs_term),
                    ..
                } = &err
                {
                    coord.step_down_on_observed_higher_term(*obs_term);
                } else if matches!(err, ConsensusTransportError::StaleAuthority { .. }) {
                    coord.active_term_cert = None;
                }
                return Err(err);
            }
        };
        coord
            .commit_exclusive_lease_proposal(lease, now, votes)
            .await
            .map_err(|e| ConsensusTransportError::QuorumUnavailable {
                received: 0,
                required: coord.quorum_size(),
                timed_out: 0,
                failed: 1,
                errors: vec![("commit".into(), e.to_string())],
            })
    }

    /// Send a coordinator-signed `CapacityRpc` to a physical node's `NodeCapacityAuthority` over
    /// the shared bounded transport (framed TCP or Iroh/QUIC).
    pub async fn send_capacity_rpc(
        &self,
        target_node_id: &str,
        req: SignedCapacityRequest,
    ) -> Result<WireResponse> {
        let deadline = Instant::now() + self.config.round_timeout;
        self.send_single_with_retry(target_node_id, WireRequest::Capacity(req), deadline)
            .await
    }

    /// Send a coordinator-signed, backend-neutral `WorkloadRpc` to a target execution node over
    /// the shared bounded transport (framed TCP or Iroh/QUIC).
    pub async fn send_workload_rpc(
        &self,
        target_node_id: &str,
        req: SignedWorkloadRequest,
    ) -> Result<WireResponse> {
        let deadline = Instant::now() + self.config.round_timeout;
        self.send_single_with_retry(target_node_id, WireRequest::Workload(req), deadline)
            .await
    }

    /// Recovery lock collection: distinguishes unavailable nonessential peers from missing or
    /// contradictory lock evidence. Collects all reachable voter responses up to `round_timeout`
    /// (failing closed if fewer than `quorum_size` peers respond) so `recover_and_commit_slot()`
    /// receives the complete reachable evidence set without hanging forever on a dead peer.
    pub async fn query_slot_locks_for_recovery(
        &self,
        peers: &[String],
        group_id: &str,
        epoch: u64,
        slot: u64,
        quorum_size: usize,
    ) -> std::result::Result<RecoveryLockCollection, ConsensusTransportError> {
        let deadline = Instant::now() + self.config.round_timeout;
        let mut set: JoinSet<(String, Result<WireResponse>)> = JoinSet::new();
        for peer in peers {
            let client = self.clone();
            let pid = peer.clone();
            let r = WireRequest::Consensus(ConsensusRpc::QueryLock {
                group_id: group_id.to_string(),
                epoch,
                slot,
            });
            set.spawn(async move {
                let res = client.send_single_with_retry(&pid, r, deadline).await;
                (pid, res)
            });
        }

        let mut locks = Vec::new();
        let mut responded_peers = Vec::new();
        let mut responded_set = HashSet::new();
        let mut errors: Vec<(String, String)> = Vec::new();
        let mut remaining = peers.len();
        let mut timed_out = 0usize;

        while remaining > 0 {
            let rem_dur = deadline.saturating_duration_since(Instant::now());
            if rem_dur.is_zero() {
                timed_out += remaining;
                break;
            }
            match tokio::time::timeout(rem_dur, set.join_next()).await {
                Ok(Some(Ok((pid, res)))) => {
                    remaining -= 1;
                    match res {
                        Ok(WireResponse::LockFound { entry }) => {
                            if responded_set.insert(pid.clone()) {
                                responded_peers.push(pid);
                                if let Some(pair) = entry {
                                    locks.push(pair);
                                }
                            }
                        }
                        Ok(WireResponse::Err { message }) => {
                            errors.push((pid, message));
                        }
                        Ok(other) => {
                            errors.push((pid, format!("Unexpected response: {:?}", other)));
                        }
                        Err(e) => {
                            errors.push((pid, e.to_string()));
                        }
                    }
                }
                Ok(Some(Err(join_err))) => {
                    remaining -= 1;
                    errors.push(("join".into(), join_err.to_string()));
                }
                Ok(None) => break,
                Err(_) => {
                    timed_out += remaining;
                    break;
                }
            }
        }

        self.abort_and_drain(&mut set).await;
        let unreachable_peers: Vec<String> = peers
            .iter()
            .filter(|p| !responded_set.contains(*p))
            .cloned()
            .collect();

        if responded_peers.len() < quorum_size {
            return Err(ConsensusTransportError::QuorumUnavailable {
                received: responded_peers.len(),
                required: quorum_size,
                timed_out,
                failed: errors.len(),
                errors,
            });
        }

        Ok(RecoveryLockCollection {
            locks,
            responded_peers,
            unreachable_peers,
        })
    }

    /// Dual-quorum membership activation: preserves BOTH old-epoch fencing quorum AND new-epoch
    /// activation quorum (including key-rotation role separation) via
    /// `CoordinationGroup::verify_activation_receipts()`. Never reduced to a single `valid >= quorum`.
    pub async fn install_membership_transition_dual_quorum(
        &self,
        peers: &[String],
        decision: &MembershipTransitionDecision,
        prev_cfg: &MembershipEpochConfig,
        group: &CoordinationGroup,
    ) -> std::result::Result<(Vec<EpochInstallReceipt>, Vec<String>), ConsensusTransportError> {
        let deadline = Instant::now() + self.config.round_timeout;
        let prev_members: Vec<GroupMember> = prev_cfg.members.values().cloned().collect();
        let mut set: JoinSet<(String, Result<WireResponse>)> = JoinSet::new();
        for peer in peers {
            let client = self.clone();
            let pid = peer.clone();
            let r = WireRequest::Consensus(ConsensusRpc::InstallMembershipEpoch {
                decision: decision.clone(),
                prev_members: prev_members.clone(),
            });
            set.spawn(async move {
                let res = client.send_single_with_retry(&pid, r, deadline).await;
                (pid, res)
            });
        }

        let mut receipts = Vec::new();
        let mut errors: Vec<(String, String)> = Vec::new();
        let mut remaining = peers.len();
        let mut timed_out = 0usize;

        while remaining > 0 {
            let rem_dur = deadline.saturating_duration_since(Instant::now());
            if rem_dur.is_zero() {
                timed_out += remaining;
                break;
            }
            match tokio::time::timeout(rem_dur, set.join_next()).await {
                Ok(Some(Ok((pid, res)))) => {
                    remaining -= 1;
                    match res {
                        Ok(WireResponse::EpochInstalled { receipt }) => {
                            receipts.push(receipt);
                            if let Ok(pending_old) =
                                group.verify_activation_receipts(decision, prev_cfg, &receipts)
                            {
                                self.abort_and_drain(&mut set).await;
                                return Ok((receipts, pending_old));
                            }
                        }
                        Ok(WireResponse::Err { message }) => {
                            errors.push((pid, message));
                        }
                        Ok(other) => {
                            errors.push((pid, format!("Unexpected response: {:?}", other)));
                        }
                        Err(e) => {
                            errors.push((pid, e.to_string()));
                        }
                    }
                }
                Ok(Some(Err(join_err))) => {
                    remaining -= 1;
                    errors.push(("join".into(), join_err.to_string()));
                }
                Ok(None) => break,
                Err(_) => {
                    timed_out += remaining;
                    break;
                }
            }
        }

        self.abort_and_drain(&mut set).await;
        match group.verify_activation_receipts(decision, prev_cfg, &receipts) {
            Ok(pending_old) => Ok((receipts, pending_old)),
            Err(verify_err) => {
                errors.push(("dual_quorum_verifier".into(), verify_err.to_string()));
                Err(ConsensusTransportError::QuorumUnavailable {
                    received: receipts.len(),
                    required: prev_cfg
                        .mode
                        .quorum_size(prev_cfg.members.len())
                        .max(decision.proposal.mode.quorum_size(decision.proposal.new_members.len())),
                    timed_out,
                    failed: errors.len(),
                    errors,
                })
            }
        }
    }
}

fn build_stale_authority_err(reasons: Vec<(String, VoterRejectReason)>) -> ConsensusTransportError {
    let mut highest_observed_term: Option<u64> = None;
    let mut highest_observed_epoch: Option<u64> = None;
    let mut barrier_slot: Option<u64> = None;
    for (_, r) in &reasons {
        match r {
            VoterRejectReason::StaleTerm { promised_term, .. } => {
                highest_observed_term = Some(
                    highest_observed_term
                        .map(|t| t.max(*promised_term))
                        .unwrap_or(*promised_term),
                );
            }
            VoterRejectReason::StaleEpoch { min_active_epoch } => {
                highest_observed_epoch = Some(
                    highest_observed_epoch
                        .map(|e| e.max(*min_active_epoch))
                        .unwrap_or(*min_active_epoch),
                );
            }
            VoterRejectReason::EpochBarrier {
                barrier_slot: bs, ..
            } => {
                barrier_slot = Some(barrier_slot.map(|b| b.min(*bs)).unwrap_or(*bs));
            }
        }
    }
    ConsensusTransportError::StaleAuthority {
        highest_observed_term,
        highest_observed_epoch,
        barrier_slot,
        reasons,
    }
}
