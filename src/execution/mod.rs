//! Backend-Neutral Local Execution Contract & Execution Manager (ADR-002 / Prototype Step 1)
//!
//! Architectural boundaries:
//! - `ExecutionBackend` represents the **local host's** execution interface; it has zero
//!   knowledge of consensus, network framing, or remote RPCs.
//! - `ExecutionManager` routes local execution lifecycle operations by `BackendKind` (`Wasm`,
//!   `Container`, `Vm`) without assuming any particular execution backend is compiled in.
//!   A pure fabric node registers zero backends and advertises `execution_backends: []`.
//! - `EnforcementProfile` reports per-dimension enforcement guarantees (`isolation`, `cpu`,
//!   `memory`, `storage`, `network`) honestly — never exaggerating soft limits as hard isolation.
//! - `ExecutionManager` implements `ExecutionStopSupervisor` so `FencedResourceGuard` only signs
//!   `HostExecutionStopAttestation` after the concrete backend confirms the exact lease's instance
//!   has actually terminated.

#[cfg(feature = "runtime-wasm")]
pub mod wasm;
#[cfg(feature = "runtime-wasm")]
pub mod plugins;
#[cfg(feature = "exec-container")]
pub mod container;
#[cfg(feature = "exec-vm")]
pub mod vm;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::mesh::consensus::{ExecutionStopSupervisor, FencedLease};

/// Version of the `ExecutionBackend` contract.
pub const EXECUTION_CONTRACT_VERSION: u16 = 1;

/// Version of the signed `NodeCapabilities` descriptor embedded in `NodeAdvertisement`.
pub const NODE_CAPABILITIES_VERSION: u16 = 1;

/// Supported execution backend families (backend-neutral across WASM, Containers, and VMs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Wasm,
    Container,
    Vm,
}

impl BackendKind {
    pub fn canonical_tag(&self) -> &'static str {
        match self {
            Self::Wasm => "wasm",
            Self::Container => "container",
            Self::Vm => "vm",
        }
    }
}

/// Honest, testable per-dimension enforcement guarantee (ADR-002).
///
/// Ordering: `Advisory < SoftLimit < HardIsolated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    /// Accounting-only or best-effort limits without host-enforced isolation.
    Advisory,
    /// Runtime-enforced limits (e.g. Wasmtime `StoreLimits`, fuel, sandboxed WASI capabilities).
    SoftLimit,
    /// OS/kernel/hypervisor-enforced isolation (e.g. Linux cgroups v2 + namespaces + seccomp, or KVM/QEMU).
    HardIsolated,
}

impl EnforcementLevel {
    pub fn canonical_tag(&self) -> &'static str {
        match self {
            Self::Advisory => "advisory",
            Self::SoftLimit => "soft_limit",
            Self::HardIsolated => "hard_isolated",
        }
    }
}

/// Per-dimension enforcement profile so backends report actual guarantees accurately
/// (e.g. strong VM isolation with advisory network shaping, or soft Wasmtime limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementProfile {
    pub isolation: EnforcementLevel,
    pub cpu: EnforcementLevel,
    pub memory: EnforcementLevel,
    pub storage: EnforcementLevel,
    pub network: EnforcementLevel,
}

impl Default for EnforcementProfile {
    fn default() -> Self {
        Self {
            isolation: EnforcementLevel::Advisory,
            cpu: EnforcementLevel::Advisory,
            memory: EnforcementLevel::Advisory,
            storage: EnforcementLevel::Advisory,
            network: EnforcementLevel::Advisory,
        }
    }
}

impl EnforcementProfile {
    /// Returns true iff every enforcement dimension meets or exceeds `required`.
    pub fn meets_requirement(&self, required: &Self) -> bool {
        self.isolation >= required.isolation
            && self.cpu >= required.cpu
            && self.memory >= required.memory
            && self.storage >= required.storage
            && self.network >= required.network
    }
}

/// Common Cell lifecycle operations declared explicitly by each backend (unsupported ops fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleOp {
    Prepare,
    Activate,
    Inspect,
    Suspend,
    Resume,
    Migrate,
    Terminate,
    Recover,
}

impl LifecycleOp {
    pub fn canonical_tag(&self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::Activate => "activate",
            Self::Inspect => "inspect",
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::Migrate => "migrate",
            Self::Terminate => "terminate",
            Self::Recover => "recover",
        }
    }
}

/// Versioned descriptor advertised by an installed, available, and authorized local execution backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionBackendDescriptor {
    pub contract_version: u16,
    pub backend: BackendKind,
    pub runtime_name: String,
    pub runtime_version: String,
    pub supported_media_types: Vec<String>,
    pub enforcement: EnforcementProfile,
    pub supported_ops: Vec<LifecycleOp>,
}

/// Versioned, cryptographically signed node capabilities embedded in `NodeAdvertisement`.
///
/// A pure non-executing fabric node advertises `execution_backends: []` and empty
/// `backend_slot_capacities`, while still contributing storage, coordination, or networking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapabilities {
    #[serde(default = "default_capabilities_version")]
    pub version: u16,
    #[serde(default)]
    pub execution_backends: Vec<ExecutionBackendDescriptor>,
    /// Backend-neutral execution slot capacities keyed by `BackendKind` (`Wasm`, `Container`, `Vm`).
    #[serde(default)]
    pub backend_slot_capacities: BTreeMap<BackendKind, u32>,
}

fn default_capabilities_version() -> u16 {
    NODE_CAPABILITIES_VERSION
}

impl Default for NodeCapabilities {
    fn default() -> Self {
        Self {
            version: NODE_CAPABILITIES_VERSION,
            execution_backends: Vec::new(),
            backend_slot_capacities: BTreeMap::new(),
        }
    }
}

impl NodeCapabilities {
    pub fn supports_backend(
        &self,
        kind: BackendKind,
        min_enforcement: Option<&EnforcementProfile>,
    ) -> bool {
        self.execution_backends.iter().any(|desc| {
            desc.contract_version == EXECUTION_CONTRACT_VERSION
                && desc.backend == kind
                && min_enforcement
                    .map(|req| desc.enforcement.meets_requirement(req))
                    .unwrap_or(true)
        })
    }

    pub fn slot_capacity_for(&self, kind: BackendKind) -> u32 {
        self.backend_slot_capacities.get(&kind).copied().unwrap_or(0)
    }

    /// Deterministic length-prefixed canonical encoding for inclusion in `NodeAdvertisement::canonical_bytes()`.
    pub fn canonical_encode(&self, buf: &mut Vec<u8>) {
        let push_bytes = |b: &mut Vec<u8>, bytes: &[u8]| {
            b.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            b.extend_from_slice(bytes);
        };
        buf.extend_from_slice(b"NEXUS-NODE-CAPS-v1");
        buf.extend_from_slice(&self.version.to_be_bytes());

        let mut sorted_backends = self.execution_backends.clone();
        sorted_backends.sort_by(|a, b| {
            a.backend
                .cmp(&b.backend)
                .then_with(|| a.runtime_name.cmp(&b.runtime_name))
                .then_with(|| a.runtime_version.cmp(&b.runtime_version))
        });
        buf.extend_from_slice(&(sorted_backends.len() as u32).to_be_bytes());
        for d in &sorted_backends {
            buf.extend_from_slice(&d.contract_version.to_be_bytes());
            push_bytes(buf, d.backend.canonical_tag().as_bytes());
            push_bytes(buf, d.runtime_name.as_bytes());
            push_bytes(buf, d.runtime_version.as_bytes());
            let mut media = d.supported_media_types.clone();
            media.sort();
            buf.extend_from_slice(&(media.len() as u32).to_be_bytes());
            for m in &media {
                push_bytes(buf, m.as_bytes());
            }
            for lvl in [
                d.enforcement.isolation,
                d.enforcement.cpu,
                d.enforcement.memory,
                d.enforcement.storage,
                d.enforcement.network,
            ] {
                push_bytes(buf, lvl.canonical_tag().as_bytes());
            }
            let mut ops = d.supported_ops.clone();
            ops.sort();
            ops.dedup();
            buf.extend_from_slice(&(ops.len() as u32).to_be_bytes());
            for op in &ops {
                push_bytes(buf, op.canonical_tag().as_bytes());
            }
        }

        buf.extend_from_slice(&(self.backend_slot_capacities.len() as u32).to_be_bytes());
        for (kind, slots) in &self.backend_slot_capacities {
            push_bytes(buf, kind.canonical_tag().as_bytes());
            buf.extend_from_slice(&slots.to_be_bytes());
        }
    }
}

/// Backend-neutral local execution specification keeping Cell, Replica, and Execution-Instance
/// identities strictly separate (ADR-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellExecutionSpec {
    pub cell_id: String,
    pub replica_id: String,
    pub instance_id: String,
    pub workload_id: String,
    pub backend: BackendKind,
    /// Immutable verified BLAKE3 CAS CID of the workload artifact.
    pub artifact_cid: String,
    pub artifact_media_type: String,
    pub resource_key: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub gpu_vram_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Preparing,
    Running,
    Stopped,
    Failed,
}

/// Observable status report for a concrete execution instance on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionInstanceReport {
    pub cell_id: String,
    pub replica_id: String,
    pub instance_id: String,
    pub workload_id: String,
    pub resource_key: String,
    pub backend: BackendKind,
    pub status: ExecutionStatus,
    pub lease_id: String,
    pub lease_digest: String,
    pub fencing_epoch: u64,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub memory_used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Consensus-neutral, verifiable execution authorization passed to `ExecutionBackend::launch`.
///
/// For OpenRaft-coordinated daemons, this is constructed strictly on the target host from its
/// locally applied committed reservation (`committed_log_index`, `reservation_key`, `workload_id`,
/// `fencing_epoch`, `holder_node_id`, and a real wall-clock validity window). Contains ZERO
/// fabricated `QuorumCertificate` or legacy consensus fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionAuthorization {
    pub authorization_id: String,
    pub group_id: String,
    pub resource_key: String,
    pub workload_id: String,
    pub holder_node_id: String,
    pub fencing_epoch: u64,
    pub reservation_key: String,
    /// Authoritative OpenRaft log index at which the reservation command committed.
    pub committed_log_index: u64,
    /// Real wall-clock timestamp (ms since Unix epoch) when the reservation was authorized.
    pub authorized_at_ms: u64,
    /// Real wall-clock expiry timestamp (ms since Unix epoch) bounding launch validity.
    pub expires_at_ms: u64,
    /// Optional legacy-transport-only digest override used strictly by the deprecated framed
    /// `FencedLease` path in `mesh::transport` so legacy stop-attestation tests stay compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_digest_override: Option<String>,
}

impl ExecutionAuthorization {
    /// Construct an OpenRaft-derived `ExecutionAuthorization` directly from committed host state.
    #[allow(clippy::too_many_arguments)]
    pub fn from_committed_reservation(
        group_id: impl Into<String>,
        resource_key: impl Into<String>,
        workload_id: impl Into<String>,
        holder_node_id: impl Into<String>,
        fencing_epoch: u64,
        reservation_key: impl Into<String>,
        committed_log_index: u64,
        authorized_at_ms: u64,
        ttl_ms: u64,
    ) -> Self {
        let workload_id = workload_id.into();
        let authorization_id = format!("raft-auth-{}-e{}", workload_id, fencing_epoch);
        let effective_ttl = if ttl_ms == 0 { 120_000 } else { ttl_ms };
        Self {
            authorization_id,
            group_id: group_id.into(),
            resource_key: resource_key.into(),
            workload_id,
            holder_node_id: holder_node_id.into(),
            fencing_epoch,
            reservation_key: reservation_key.into(),
            committed_log_index,
            authorized_at_ms,
            expires_at_ms: authorized_at_ms.saturating_add(effective_ttl),
            legacy_digest_override: None,
        }
    }

    /// Legacy-only adapter isolated to the deprecated `mesh::transport` `FencedLease` path.
    pub(crate) fn from_legacy_fenced_lease(lease: &FencedLease) -> Self {
        let reservation_key = lease
            .requested_resources
            .as_ref()
            .map(|r| r.reservation_key.clone())
            .unwrap_or_default();
        Self {
            authorization_id: lease.lease_id.clone(),
            group_id: lease.group_id.clone(),
            resource_key: lease.resource_key.clone(),
            workload_id: lease.workload_id.clone(),
            holder_node_id: lease.holder_node_id.clone(),
            fencing_epoch: lease.fencing_epoch,
            reservation_key,
            committed_log_index: lease.qc.slot,
            authorized_at_ms: lease.issued_at_ms,
            expires_at_ms: lease.expires_at_ms,
            legacy_digest_override: Some(lease.canonical_digest()),
        }
    }

    /// Deterministic cryptographic digest binding this authorization to its committed reservation
    /// identity, epoch, log index, and active validity window (preserving idempotent backend
    /// launches across retries because `authorized_at_ms` is stamped deterministically before Raft!).
    pub fn canonical_digest(&self) -> String {
        if let Some(ref legacy) = self.legacy_digest_override {
            return legacy.clone();
        }
        let mut buf = Vec::with_capacity(288);
        buf.extend_from_slice(b"NEXUS-EXEC-AUTH-v1");
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, &self.authorization_id);
        push_str(&mut buf, &self.group_id);
        push_str(&mut buf, &self.resource_key);
        push_str(&mut buf, &self.workload_id);
        push_str(&mut buf, &self.holder_node_id);
        buf.extend_from_slice(&self.fencing_epoch.to_be_bytes());
        push_str(&mut buf, &self.reservation_key);
        buf.extend_from_slice(&self.committed_log_index.to_be_bytes());
        buf.extend_from_slice(&self.authorized_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        blake3::hash(&buf).to_hex().to_string()
    }

    /// Default bounded future clock-skew tolerance (5s) between leader proposal timestamp and
    /// target host wall clock for heterogeneous multi-machine fleets.
    pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 5_000;

    /// Fail-closed host-side validation verifying commitment provenance, target identity,
    /// reservation binding, and active wall-clock validity window (with bounded clock skew).
    pub fn validate_for_host(
        &self,
        expected_group_id: &str,
        expected_node_id: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.validate_for_host_with_skew(
            expected_group_id,
            expected_node_id,
            now_ms,
            Self::DEFAULT_MAX_CLOCK_SKEW_MS,
        )
    }

    pub fn validate_for_host_with_skew(
        &self,
        expected_group_id: &str,
        expected_node_id: &str,
        now_ms: u64,
        max_future_skew_ms: u64,
    ) -> Result<()> {
        if self.authorization_id.trim().is_empty() {
            anyhow::bail!("ExecutionAuthorization has empty authorization_id");
        }
        if self.group_id != expected_group_id {
            anyhow::bail!(
                "ExecutionAuthorization group '{}' does not match host group '{}'",
                self.group_id,
                expected_group_id
            );
        }
        if self.holder_node_id != expected_node_id {
            anyhow::bail!(
                "ExecutionAuthorization targets node '{}', not '{}'",
                self.holder_node_id,
                expected_node_id
            );
        }
        if self.fencing_epoch == 0 {
            anyhow::bail!("ExecutionAuthorization fencing_epoch must be >= 1");
        }
        if self.reservation_key.trim().is_empty() {
            anyhow::bail!("ExecutionAuthorization missing committed reservation_key");
        }
        if self.committed_log_index == 0 {
            anyhow::bail!("ExecutionAuthorization missing committed_log_index");
        }
        if self.authorized_at_ms == 0 || self.expires_at_ms <= self.authorized_at_ms {
            anyhow::bail!(
                "ExecutionAuthorization has invalid validity window [{}, {})",
                self.authorized_at_ms,
                self.expires_at_ms
            );
        }
        if self.authorized_at_ms > now_ms.saturating_add(max_future_skew_ms) {
            anyhow::bail!(
                "ExecutionAuthorization '{}' is not yet valid (authorized_at_ms={} > now={} + skew={})",
                self.authorization_id,
                self.authorized_at_ms,
                now_ms,
                max_future_skew_ms
            );
        }
        if now_ms >= self.expires_at_ms {
            anyhow::bail!(
                "ExecutionAuthorization '{}' expired (expires_at_ms={} <= now={})",
                self.authorization_id,
                self.expires_at_ms,
                now_ms
            );
        }
        Ok(())
    }
}

/// Local host execution backend trait implemented by Wasmtime, native Container Manager, and
/// native KVM/QEMU VM Manager.
pub trait ExecutionBackend: Send + Sync {
    fn descriptor(&self) -> ExecutionBackendDescriptor;

    /// Prepare and activate a concrete execution instance from verified `artifact_bytes`.
    ///
    /// **Idempotency invariant:** Re-invoking `launch()` with the exact same
    /// `(cell_id, replica_id, auth.canonical_digest())` MUST return the existing instance report
    /// without creating a duplicate execution.
    fn launch<'a>(
        &'a self,
        spec: &'a CellExecutionSpec,
        auth: &'a ExecutionAuthorization,
        artifact_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>>;

    /// Inspect the current live status and resource usage of `(cell_id, replica_id)`.
    fn inspect<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ExecutionInstanceReport>>> + Send + 'a>>;

    /// Stop and clean up the concrete execution instance bound to `(lease_id, lease_digest, fencing_epoch)`.
    fn terminate<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        lease_id: &'a str,
        lease_digest: &'a str,
        fencing_epoch: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>>;

    /// Synchronous stop confirmation invoked by `ExecutionStopSupervisor` before `FencedResourceGuard`
    /// revokes local authorization and signs `HostExecutionStopAttestation`.
    fn confirm_stopped(
        &self,
        resource_key: &str,
        workload_id: &str,
        lease_id: &str,
        lease_digest: &str,
        fencing_epoch: u64,
    ) -> Result<()>;

    /// Workstream 5: Optional runtime checkpoint hook (e.g. CRIU for containers, QMP `savevm` for VMs).
    /// Fails closed honestly when the concrete backend/host lacks checkpoint support — never fabricates!
    fn checkpoint_instance<'a>(
        &'a self,
        _cell_id: &'a str,
        _replica_id: &'a str,
        _checkpoint_name: &'a str,
        _checkpoint_dir: &'a std::path::Path,
    ) -> Pin<Box<dyn Future<Output = Result<CheckpointOutcome>> + Send + 'a>> {
        let desc = self.descriptor();
        Box::pin(async move {
            anyhow::bail!(
                "Checkpoint not supported by backend {:?} ({})",
                desc.backend,
                desc.runtime_name
            )
        })
    }
}

/// Honest outcome of a runtime checkpoint attempt (`CRIU` or `QMP savevm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointOutcome {
    pub backend: BackendKind,
    pub runtime_name: String,
    pub checkpoint_kind: String,
    pub snapshot_name: String,
    pub live_state_captured: bool,
    pub enforcement: EnforcementProfile,
}

/// Host-local registry of available `ExecutionBackend` implementations.
///
/// A pure non-executing fabric node constructs `ExecutionManager::new()` with zero registered
/// backends; execution-capable nodes register whichever backends their build profile and host
/// facilities support (`Wasm`, `Container`, `Vm`).
#[derive(Default)]
pub struct ExecutionManager {
    backends: HashMap<BackendKind, Arc<dyn ExecutionBackend>>,
}

impl ExecutionManager {
    pub fn new() -> Self {
        Self {
            backends: HashMap::new(),
        }
    }

    pub fn register_backend(&mut self, backend: Arc<dyn ExecutionBackend>) {
        let kind = backend.descriptor().backend;
        self.backends.insert(kind, backend);
    }

    pub fn get(&self, kind: BackendKind) -> Option<Arc<dyn ExecutionBackend>> {
        self.backends.get(&kind).cloned()
    }

    /// Build honest `NodeCapabilities` from the backends actually registered on this host.
    pub fn node_capabilities(&self, slot_capacities: BTreeMap<BackendKind, u32>) -> NodeCapabilities {
        let mut execution_backends: Vec<ExecutionBackendDescriptor> = self
            .backends
            .values()
            .map(|b| b.descriptor())
            .collect();
        execution_backends.sort_by(|a, b| a.backend.cmp(&b.backend));
        let mut filtered_slots = BTreeMap::new();
        for (kind, slots) in slot_capacities {
            if self.backends.contains_key(&kind) && slots > 0 {
                filtered_slots.insert(kind, slots);
            }
        }
        NodeCapabilities {
            version: NODE_CAPABILITIES_VERSION,
            execution_backends,
            backend_slot_capacities: filtered_slots,
        }
    }

    pub async fn launch(
        &self,
        spec: &CellExecutionSpec,
        auth: &ExecutionAuthorization,
        artifact_bytes: &[u8],
    ) -> Result<ExecutionInstanceReport> {
        let backend = self.get(spec.backend).ok_or_else(|| {
            anyhow!(
                "Execution backend {:?} is not available on this node",
                spec.backend
            )
        })?;
        backend.launch(spec, auth, artifact_bytes).await
    }

    pub async fn inspect(
        &self,
        backend_kind: BackendKind,
        cell_id: &str,
        replica_id: &str,
    ) -> Result<Option<ExecutionInstanceReport>> {
        let backend = self.get(backend_kind).ok_or_else(|| {
            anyhow!(
                "Execution backend {:?} is not available on this node",
                backend_kind
            )
        })?;
        backend.inspect(cell_id, replica_id).await
    }

    pub async fn checkpoint_instance(
        &self,
        backend_kind: BackendKind,
        cell_id: &str,
        replica_id: &str,
        checkpoint_name: &str,
        checkpoint_dir: &std::path::Path,
    ) -> Result<CheckpointOutcome> {
        let backend = self.get(backend_kind).ok_or_else(|| {
            anyhow!(
                "Execution backend {:?} is not available on this node",
                backend_kind
            )
        })?;
        backend
            .checkpoint_instance(cell_id, replica_id, checkpoint_name, checkpoint_dir)
            .await
    }

    pub async fn terminate(
        &self,
        backend_kind: BackendKind,
        cell_id: &str,
        replica_id: &str,
        lease_id: &str,
        lease_digest: &str,
        fencing_epoch: u64,
    ) -> Result<ExecutionInstanceReport> {
        let backend = self.get(backend_kind).ok_or_else(|| {
            anyhow!(
                "Execution backend {:?} is not available on this node",
                backend_kind
            )
        })?;
        backend
            .terminate(cell_id, replica_id, lease_id, lease_digest, fencing_epoch)
            .await
    }
}

impl ExecutionStopSupervisor for ExecutionManager {
    fn confirm_workload_stopped(
        &self,
        resource_key: &str,
        workload_id: &str,
        lease_id: &str,
        lease_digest: &str,
        fencing_epoch: u64,
    ) -> Result<()> {
        let mut last_err = None;
        for backend in self.backends.values() {
            match backend.confirm_stopped(
                resource_key,
                workload_id,
                lease_id,
                lease_digest,
                fencing_epoch,
            ) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow!(
                "No registered execution backend confirmed stop for lease '{}' (resource='{}')",
                lease_id,
                resource_key
            )
        }))
    }
}
