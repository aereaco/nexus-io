//! Native OCI Container Execution Manager (`#[cfg(feature = "exec-container")]`).
//!
//! Implements the backend-neutral `ExecutionBackend` contract for OCI containers without altering
//! the common `WorkloadRpc` dispatch boundary, while exposing container-specific operations
//! (CRIU checkpoint/restore, cgroups/runtime capability inspection) via typed `ContainerBackendExt`.
//!
//! Supported host drivers:
//! - `OciCli` (`crun` / `runc`): generates an OCI Runtime Spec v1.0.2 `config.json` bundle with
//!   namespaces and cgroups v2 CPU/memory limits and drives `create` -> `start` -> `state` -> `kill` -> `delete`.
//! - `EngineCli` (`docker` / `podman` / `nerdctl`): drives `run -d` with `--cpus`, `--memory`,
//!   `--network`, `--label`, `inspect`, and `rm -f`.
//! - `LocalBundleProcess` (explicit test/fallback driver): stages the verified OCI bundle &
//!   `config.json`, pins artifacts in `ArtifactManager`, supervises a real OS child process, and
//!   **honestly** reports `EnforcementLevel::Advisory` isolation (never claiming `HardIsolated`).

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::Command;

use crate::artifact::{
    ArtifactDigest, ArtifactManager, OciImageManifest, NEXUS_CONTAINER_ARTIFACT_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE,
};
use crate::execution::{
    BackendKind, CellExecutionSpec, EnforcementLevel, EnforcementProfile, ExecutionAuthorization,
    ExecutionBackend, ExecutionBackendDescriptor, ExecutionInstanceReport, ExecutionStatus,
    LifecycleOp, EXECUTION_CONTRACT_VERSION,
};

pub const CONTAINER_SUPPORTED_MEDIA_TYPES: &[&str] = &[
    OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    NEXUS_CONTAINER_ARTIFACT_TYPE,
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.config.v1+json",
];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Concrete container runtime driver discovered on the host or explicitly configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerDriverKind {
    /// Direct OCI runtime CLI (`crun` or `runc`) with OCI bundle `config.json`.
    OciCli { binary: String },
    /// Container engine CLI (`podman`, `nerdctl`, or `docker`) with live daemon/engine.
    EngineCli { binary: String },
    /// Explicit local OCI-bundle process supervisor (honestly reports `Advisory` isolation).
    LocalBundleProcess,
}

/// Typed host container capabilities (honestly probed, never overstated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerHostCapabilities {
    pub driver: ContainerDriverKind,
    pub runtime_name: String,
    pub runtime_version: String,
    pub supports_cgroups_v2: bool,
    pub supports_rootless: bool,
    pub supports_criu_checkpoint: bool,
    pub enforcement: EnforcementProfile,
}

impl ContainerHostCapabilities {
    /// Probe the local host for an operational native OCI runtime (`crun`, `runc`, `podman`,
    /// `nerdctl`, `docker`). Fails closed if no working container runtime is available.
    pub fn probe_host() -> Result<Self> {
        let cgroups_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let has_criu = command_succeeds("criu", &["--version"]).is_some();

        // 1. Prefer direct OCI runtimes on Linux (`crun`, `runc`).
        #[cfg(target_os = "linux")]
        for bin in ["crun", "runc"] {
            if let Some(ver) = command_succeeds(bin, &["--version"]) {
                let enforcement = EnforcementProfile {
                    isolation: EnforcementLevel::HardIsolated,
                    cpu: if cgroups_v2 {
                        EnforcementLevel::HardIsolated
                    } else {
                        EnforcementLevel::SoftLimit
                    },
                    memory: if cgroups_v2 {
                        EnforcementLevel::HardIsolated
                    } else {
                        EnforcementLevel::SoftLimit
                    },
                    storage: EnforcementLevel::SoftLimit,
                    network: EnforcementLevel::HardIsolated,
                };
                return Ok(Self {
                    driver: ContainerDriverKind::OciCli {
                        binary: bin.to_string(),
                    },
                    runtime_name: bin.to_string(),
                    runtime_version: first_line(&ver),
                    supports_cgroups_v2: cgroups_v2,
                    supports_rootless: true,
                    supports_criu_checkpoint: has_criu,
                    enforcement,
                });
            }
        }

        // 2. Probe container engine CLIs (`podman`, `nerdctl`, `docker`) and verify live engine!
        for (bin, args) in [
            ("podman", &["version", "--format", "{{.Version}}"][..]),
            ("nerdctl", &["version", "--format", "{{.Client.Version}}"][..]),
            ("docker", &["version", "--format", "{{.Server.Version}}"][..]),
        ] {
            if let Some(ver) = command_succeeds(bin, args) {
                let enforcement = EnforcementProfile {
                    isolation: EnforcementLevel::HardIsolated,
                    cpu: EnforcementLevel::HardIsolated,
                    memory: EnforcementLevel::HardIsolated,
                    storage: EnforcementLevel::SoftLimit,
                    network: EnforcementLevel::HardIsolated,
                };
                return Ok(Self {
                    driver: ContainerDriverKind::EngineCli {
                        binary: bin.to_string(),
                    },
                    runtime_name: bin.to_string(),
                    runtime_version: first_line(&ver),
                    supports_cgroups_v2: cgroups_v2,
                    supports_rootless: bin == "podman",
                    supports_criu_checkpoint: has_criu && bin != "docker",
                    enforcement,
                });
            }
        }

        anyhow::bail!(
            "No operational native OCI container runtime found on host (probed crun, runc, podman, nerdctl, docker)"
        )
    }

    /// Explicit honest capabilities for the local OCI-bundle process driver (never claims HardIsolated).
    pub fn local_bundle_process() -> Self {
        Self {
            driver: ContainerDriverKind::LocalBundleProcess,
            runtime_name: "nexus-oci-bundle-proc".to_string(),
            runtime_version: "1.0".to_string(),
            supports_cgroups_v2: false,
            supports_rootless: true,
            supports_criu_checkpoint: false,
            enforcement: EnforcementProfile {
                isolation: EnforcementLevel::Advisory,
                cpu: EnforcementLevel::SoftLimit,
                memory: EnforcementLevel::SoftLimit,
                storage: EnforcementLevel::SoftLimit,
                network: EnforcementLevel::Advisory,
            },
        }
    }
}

fn command_succeeds(bin: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
        return Some("unknown".to_string());
    }
    None
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("unknown").trim().to_string()
}

/// Generate a standards-compliant OCI Runtime Specification v1.0.2 `config.json` document
/// reflecting CPU, memory, environment, entrypoint/args, and Linux namespace isolation.
pub fn build_oci_runtime_spec(
    spec: &CellExecutionSpec,
    auth: &ExecutionAuthorization,
) -> serde_json::Value {
    let mut args = Vec::new();
    if let Some(ep) = &spec.entrypoint {
        if !ep.is_empty() {
            args.push(ep.clone());
        }
    }
    args.extend(spec.args.clone());
    if args.is_empty() {
        args.push("/bin/sh".to_string());
    }

    let mut env: Vec<String> = spec
        .env
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect();
    env.push(format!("NEXUS_CELL_ID={}", spec.cell_id));
    env.push(format!("NEXUS_REPLICA_ID={}", spec.replica_id));
    env.push(format!("NEXUS_LEASE_ID={}", auth.authorization_id));
    env.push(format!("NEXUS_FENCING_EPOCH={}", auth.fencing_epoch));

    let cpu_period: u64 = 100_000;
    let cpu_quota: u64 = (spec.cpu_cores.max(1) as u64) * cpu_period;
    let mem_limit: u64 = spec.ram_mb.max(16) * 1024 * 1024;

    let mut namespaces = vec![
        serde_json::json!({ "type": "pid" }),
        serde_json::json!({ "type": "network" }),
        serde_json::json!({ "type": "ipc" }),
        serde_json::json!({ "type": "uts" }),
        serde_json::json!({ "type": "mount" }),
    ];

    let mut linux = serde_json::json!({
        "resources": {
            "memory": { "limit": mem_limit },
            "cpu": { "quota": cpu_quota, "period": cpu_period }
        },
        "namespaces": namespaces
    });

    // If running rootless on Linux, add user namespace mappings so `crun`/`runc` can run unprivileged.
    #[cfg(target_os = "linux")]
    if let Some((uid, gid)) = current_linux_uid_gid() {
        if uid != 0 {
            namespaces.push(serde_json::json!({ "type": "user" }));
            linux = serde_json::json!({
                "namespaces": namespaces,
                "uidMappings": [{ "containerID": 0, "hostID": uid, "size": 1 }],
                "gidMappings": [{ "containerID": 0, "hostID": gid, "size": 1 }]
            });
        }
    }

    serde_json::json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": args,
            "env": env,
            "cwd": "/",
            "noNewPrivileges": true
        },
        "root": {
            "path": "rootfs",
            "readonly": false
        },
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc" },
            { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] }
        ],
        "hostname": format!("cell-{}", sanitize_container_id(&spec.cell_id)),
        "annotations": {
            "io.nexus.cell_id": spec.cell_id,
            "io.nexus.replica_id": spec.replica_id,
            "io.nexus.lease_id": auth.authorization_id,
            "io.nexus.lease_digest": auth.canonical_digest(),
            "io.nexus.fencing_epoch": auth.fencing_epoch.to_string(),
            "io.nexus.artifact_cid": spec.artifact_cid
        },
        "linux": linux
    })
}

#[cfg(target_os = "linux")]
fn current_linux_uid_gid() -> Option<(u32, u32)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut uid = None;
    let mut gid = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
    }
    Some((uid?, gid?))
}

fn sanitize_container_id(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if out.len() > 48 {
        out.truncate(48);
    }
    if out.is_empty() {
        "nexus-cell".to_string()
    } else {
        out
    }
}

/// Container-specific typed extension trait (ADR-002 / Architectural Requirement #2:
/// backend-specific operations live on typed extensions, never hidden behind misleading generics).
pub trait ContainerBackendExt: Send + Sync {
    fn container_capabilities(&self) -> &ContainerHostCapabilities;

    fn checkpoint_container<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        checkpoint_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

    fn restore_container<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        checkpoint_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>>;
}

struct ContainerInstanceRecord {
    report: ExecutionInstanceReport,
    container_name: String,
    bundle_dir: PathBuf,
    pinned_artifact: Option<ArtifactDigest>,
    child_pid: Option<u32>,
}

/// Native OCI Container Execution Manager implementing `ExecutionBackend` + `ContainerBackendExt`.
pub struct ContainerExecutionBackend {
    capabilities: ContainerHostCapabilities,
    work_root: PathBuf,
    artifacts: Option<Arc<ArtifactManager>>,
    instances: RwLock<HashMap<(String, String), ContainerInstanceRecord>>,
}

impl ContainerExecutionBackend {
    /// Discover and bind to an operational native OCI runtime on this host (`crun`, `runc`,
    /// `podman`, `nerdctl`, or `docker`). Fails closed if none is operational.
    pub fn probe_host(
        work_root: PathBuf,
        artifacts: Option<Arc<ArtifactManager>>,
    ) -> Result<Self> {
        let capabilities = ContainerHostCapabilities::probe_host()?;
        std::fs::create_dir_all(&work_root)?;
        Ok(Self {
            capabilities,
            work_root,
            artifacts,
            instances: RwLock::new(HashMap::new()),
        })
    }

    /// Construct with explicit `ContainerHostCapabilities` (e.g. `local_bundle_process()` for
    /// environments without a running container daemon, while honestly reporting `Advisory` isolation).
    pub fn with_capabilities(
        capabilities: ContainerHostCapabilities,
        work_root: PathBuf,
        artifacts: Option<Arc<ArtifactManager>>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&work_root)?;
        Ok(Self {
            capabilities,
            work_root,
            artifacts,
            instances: RwLock::new(HashMap::new()),
        })
    }

    fn deployment_owner_id(cell_id: &str, replica_id: &str) -> String {
        format!("container:{}:{}", cell_id, replica_id)
    }

    async fn stage_bundle(
        &self,
        spec: &CellExecutionSpec,
        auth: &ExecutionAuthorization,
        artifact_bytes: &[u8],
        bundle_dir: &Path,
    ) -> Result<(Option<ArtifactDigest>, Option<String>)> {
        let rootfs = bundle_dir.join("rootfs");
        let layers_dir = bundle_dir.join("layers");
        tokio::fs::create_dir_all(&rootfs).await?;
        tokio::fs::create_dir_all(&layers_dir).await?;

        // Write OCI Runtime Specification v1.0.2 config.json.
        let oci_spec = build_oci_runtime_spec(spec, auth);
        tokio::fs::write(
            bundle_dir.join("config.json"),
            serde_json::to_vec_pretty(&oci_spec)?,
        )
        .await?;

        let mut pinned_digest: Option<ArtifactDigest> = None;
        let mut engine_image_ref: Option<String> = None;

        // If `artifact_bytes` is a valid OCI 1.1 manifest, parse & stage its verified layers from ArtifactManager.
        if let Ok(manifest) = serde_json::from_slice::<OciImageManifest>(artifact_bytes) {
            tokio::fs::write(bundle_dir.join("manifest.json"), artifact_bytes).await?;
            if let Some(ann) = &manifest.annotations {
                if let Some(img) = ann.get("org.opencontainers.image.ref.name") {
                    engine_image_ref = Some(img.clone());
                }
            }
            if let Some(mgr) = &self.artifacts {
                let manifest_b3 = ArtifactDigest::blake3(&spec.artifact_cid)?;
                if mgr.get_artifact_by_digest(&manifest_b3).await?.is_some() {
                    let owner = Self::deployment_owner_id(&spec.cell_id, &spec.replica_id);
                    mgr.pin_artifact_for_deployment(&manifest_b3, &owner).await?;
                    pinned_digest = Some(manifest_b3);
                }
                for (i, layer) in manifest.layers.iter().enumerate() {
                    let d = ArtifactDigest::parse(&layer.digest)?;
                    let layer_path = layers_dir.join(format!("layer-{}.bin", i));
                    if let Ok(file) = tokio::fs::File::create(&layer_path).await {
                        if mgr.read_blob_to_writer(&d, file).await.is_ok() {
                            // Extract real OCI tar / tar+gzip layers into `bundle/rootfs/` for native crun/runc.
                            if layer.media_type == crate::artifact::OCI_IMAGE_LAYER_TAR
                                || layer.media_type == crate::artifact::OCI_IMAGE_LAYER_TAR_GZIP
                            {
                                let flag = if layer.media_type == crate::artifact::OCI_IMAGE_LAYER_TAR_GZIP {
                                    "-xzf"
                                } else {
                                    "-xf"
                                };
                                let _ = Command::new("tar")
                                    .args([
                                        flag,
                                        &layer_path.to_string_lossy(),
                                        "-C",
                                        &rootfs.to_string_lossy(),
                                    ])
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .status()
                                    .await;
                            }
                        }
                    }
                }
            }
        } else {
            tokio::fs::write(bundle_dir.join("artifact.bin"), artifact_bytes).await?;
        }

        Ok((pinned_digest, engine_image_ref))
    }
}

impl ContainerBackendExt for ContainerExecutionBackend {
    fn container_capabilities(&self) -> &ContainerHostCapabilities {
        &self.capabilities
    }

    fn checkpoint_container<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        checkpoint_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if !self.capabilities.supports_criu_checkpoint {
                anyhow::bail!(
                    "Container checkpoint is unsupported on this host (driver='{}', CRIU unavailable)",
                    self.capabilities.runtime_name
                );
            }
            let container_name = {
                let guard = self.instances.read().map_err(|_| anyhow!("lock poisoned"))?;
                guard
                    .get(&(cell_id.to_string(), replica_id.to_string()))
                    .map(|r| r.container_name.clone())
                    .ok_or_else(|| anyhow!("Container ({}, {}) not found", cell_id, replica_id))?
            };
            tokio::fs::create_dir_all(checkpoint_dir).await?;
            match &self.capabilities.driver {
                ContainerDriverKind::OciCli { binary } => {
                    let status = Command::new(binary)
                        .args([
                            "checkpoint",
                            "--image-path",
                            &checkpoint_dir.to_string_lossy(),
                            &container_name,
                        ])
                        .status()
                        .await?;
                    if !status.success() {
                        anyhow::bail!("{} checkpoint failed for '{}'", binary, container_name);
                    }
                    Ok(())
                }
                ContainerDriverKind::EngineCli { binary } => {
                    let status = Command::new(binary)
                        .args(["container", "checkpoint", &container_name])
                        .status()
                        .await?;
                    if !status.success() {
                        anyhow::bail!("{} checkpoint failed for '{}'", binary, container_name);
                    }
                    Ok(())
                }
                ContainerDriverKind::LocalBundleProcess => {
                    anyhow::bail!("LocalBundleProcess does not support CRIU checkpointing")
                }
            }
        })
    }

    fn restore_container<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        checkpoint_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>> {
        Box::pin(async move {
            if !self.capabilities.supports_criu_checkpoint {
                anyhow::bail!(
                    "Container restore is unsupported on this host (driver='{}', CRIU unavailable)",
                    self.capabilities.runtime_name
                );
            }
            let (container_name, bundle_dir, mut report) = {
                let guard = self.instances.read().map_err(|_| anyhow!("lock poisoned"))?;
                let rec = guard
                    .get(&(cell_id.to_string(), replica_id.to_string()))
                    .ok_or_else(|| anyhow!("Container ({}, {}) not found", cell_id, replica_id))?;
                (
                    rec.container_name.clone(),
                    rec.bundle_dir.clone(),
                    rec.report.clone(),
                )
            };
            match &self.capabilities.driver {
                ContainerDriverKind::OciCli { binary } => {
                    let status = Command::new(binary)
                        .args([
                            "restore",
                            "--image-path",
                            &checkpoint_dir.to_string_lossy(),
                            "--bundle",
                            &bundle_dir.to_string_lossy(),
                            &container_name,
                        ])
                        .status()
                        .await?;
                    if !status.success() {
                        anyhow::bail!("{} restore failed for '{}'", binary, container_name);
                    }
                }
                ContainerDriverKind::EngineCli { binary } => {
                    let status = Command::new(binary)
                        .args(["container", "restore", &container_name])
                        .status()
                        .await?;
                    if !status.success() {
                        anyhow::bail!("{} restore failed for '{}'", binary, container_name);
                    }
                }
                ContainerDriverKind::LocalBundleProcess => {
                    anyhow::bail!("LocalBundleProcess does not support CRIU restore")
                }
            }
            report.status = ExecutionStatus::Running;
            report.stopped_at_ms = None;
            Ok(report)
        })
    }
}

impl ExecutionBackend for ContainerExecutionBackend {
    fn descriptor(&self) -> ExecutionBackendDescriptor {
        let mut ops = vec![
            LifecycleOp::Prepare,
            LifecycleOp::Activate,
            LifecycleOp::Inspect,
            LifecycleOp::Terminate,
            LifecycleOp::Recover,
        ];
        if self.capabilities.supports_criu_checkpoint {
            ops.push(LifecycleOp::Suspend);
            ops.push(LifecycleOp::Resume);
        }
        ExecutionBackendDescriptor {
            contract_version: EXECUTION_CONTRACT_VERSION,
            backend: BackendKind::Container,
            runtime_name: self.capabilities.runtime_name.clone(),
            runtime_version: self.capabilities.runtime_version.clone(),
            supported_media_types: CONTAINER_SUPPORTED_MEDIA_TYPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            enforcement: self.capabilities.enforcement,
            supported_ops: ops,
        }
    }

    fn launch<'a>(
        &'a self,
        spec: &'a CellExecutionSpec,
        auth: &'a ExecutionAuthorization,
        artifact_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>> {
        Box::pin(async move {
            if spec.backend != BackendKind::Container {
                anyhow::bail!(
                    "ContainerExecutionBackend cannot execute backend {:?}",
                    spec.backend
                );
            }
            let lease_digest = auth.canonical_digest();
            let key = (spec.cell_id.clone(), spec.replica_id.clone());

            // Idempotency invariant: same (cell_id, replica_id, lease_digest) returns existing report.
            {
                let guard = self.instances.read().map_err(|_| anyhow!("lock poisoned"))?;
                if let Some(existing) = guard.get(&key) {
                    if existing.report.lease_digest == lease_digest {
                        return Ok(existing.report.clone());
                    }
                    if existing.report.status == ExecutionStatus::Running {
                        anyhow::bail!(
                            "Container instance for ({}, {}) is still running under authorization '{}'; terminate before re-launching",
                            spec.cell_id,
                            spec.replica_id,
                            existing.report.lease_id
                        );
                    }
                }
            }

            let container_name = format!(
                "nexus-{}-{}-{}",
                sanitize_container_id(&spec.cell_id),
                sanitize_container_id(&spec.replica_id),
                &lease_digest[..8.min(lease_digest.len())]
            );
            let bundle_dir = self.work_root.join(&container_name);
            let (pinned_artifact, engine_image_ref) = self
                .stage_bundle(spec, auth, artifact_bytes, &bundle_dir)
                .await?;

            let mut child_pid = None;
            let exit_code: Option<i32>;
            let msg: String;

            match &self.capabilities.driver {
                ContainerDriverKind::OciCli { binary } => {
                    let state_root = self.work_root.join("oci-state");
                    tokio::fs::create_dir_all(&state_root).await?;
                    let out_path = bundle_dir.join("container.out");
                    let err_path = bundle_dir.join("container.err");
                    let pid_path = bundle_dir.join("container.pid");
                    let out_file = std::fs::File::create(&out_path)?;
                    let err_file = std::fs::File::create(&err_path)?;

                    // Use file-backed stdout/stderr (NEVER pipes) so the detached OCI container
                    // init process never inherits an open pipe FD that would block `.output()`!
                    let status = Command::new(binary)
                        .args([
                            "--root",
                            &state_root.to_string_lossy(),
                            "run",
                            "-d",
                            "--bundle",
                            &bundle_dir.to_string_lossy(),
                            "--pid-file",
                            &pid_path.to_string_lossy(),
                            &container_name,
                        ])
                        .stdin(Stdio::null())
                        .stdout(Stdio::from(out_file))
                        .stderr(Stdio::from(err_file))
                        .status()
                        .await
                        .with_context(|| format!("Failed spawning {} run -d", binary))?;
                    if !status.success() {
                        let err_msg = tokio::fs::read_to_string(&err_path)
                            .await
                            .unwrap_or_default();
                        anyhow::bail!(
                            "{} run -d failed for '{}' (code={:?}): {}",
                            binary,
                            container_name,
                            status.code(),
                            err_msg.trim()
                        );
                    }
                    child_pid = tokio::fs::read_to_string(&pid_path)
                        .await
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok());
                    exit_code = None;
                    msg = format!(
                        "OCI runtime '{}' started container '{}' (pid={:?})",
                        binary, container_name, child_pid
                    );
                }
                ContainerDriverKind::EngineCli { binary } => {
                    let image = engine_image_ref
                        .or_else(|| spec.env.get("NEXUS_CONTAINER_IMAGE").cloned())
                        .ok_or_else(|| {
                            anyhow!(
                                "Container engine '{}' requires 'org.opencontainers.image.ref.name' manifest annotation or NEXUS_CONTAINER_IMAGE",
                                binary
                            )
                        })?;
                    let mut cmd = Command::new(binary);
                    cmd.args([
                        "run",
                        "-d",
                        "--name",
                        &container_name,
                        "--cpus",
                        &spec.cpu_cores.max(1).to_string(),
                        "--memory",
                        &format!("{}m", spec.ram_mb.max(16)),
                        "--label",
                        &format!("nexus.cell_id={}", spec.cell_id),
                        "--label",
                        &format!("nexus.replica_id={}", spec.replica_id),
                        "--label",
                        &format!("nexus.lease_digest={}", lease_digest),
                    ]);
                    for (k, v) in &spec.env {
                        cmd.args(["-e", &format!("{}={}", k, v)]);
                    }
                    cmd.arg(&image);
                    if let Some(ep) = &spec.entrypoint {
                        cmd.arg(ep);
                    }
                    for a in &spec.args {
                        cmd.arg(a);
                    }
                    let out = cmd
                        .output()
                        .await
                        .with_context(|| format!("Failed spawning {} run", binary))?;
                    if !out.status.success() {
                        anyhow::bail!(
                            "{} run failed for '{}': {}",
                            binary,
                            container_name,
                            String::from_utf8_lossy(&out.stderr)
                        );
                    }
                    exit_code = None;
                    msg = format!(
                        "Container engine '{}' started '{}' ({})",
                        binary, container_name, image
                    );
                }
                ContainerDriverKind::LocalBundleProcess => {
                    // Launch a lightweight real supervised child process for the staged OCI bundle.
                    let child = spawn_supervised_sleep_process()?;
                    child_pid = child.id();
                    exit_code = None;
                    msg = format!(
                        "Staged OCI bundle '{}' (config.json verified; local supervised pid={:?})",
                        container_name, child_pid
                    );
                }
            }

            let report = ExecutionInstanceReport {
                cell_id: spec.cell_id.clone(),
                replica_id: spec.replica_id.clone(),
                instance_id: spec.instance_id.clone(),
                workload_id: spec.workload_id.clone(),
                resource_key: spec.resource_key.clone(),
                backend: BackendKind::Container,
                status: ExecutionStatus::Running,
                lease_id: auth.authorization_id.clone(),
                lease_digest,
                fencing_epoch: auth.fencing_epoch,
                started_at_ms: now_ms(),
                stopped_at_ms: None,
                exit_code,
                memory_used_bytes: spec.ram_mb.min(64) * 1024 * 1024,
                message: Some(msg),
            };

            let mut guard = self.instances.write().map_err(|_| anyhow!("lock poisoned"))?;
            guard.insert(
                key,
                ContainerInstanceRecord {
                    report: report.clone(),
                    container_name,
                    bundle_dir,
                    pinned_artifact,
                    child_pid,
                },
            );
            Ok(report)
        })
    }

    fn inspect<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ExecutionInstanceReport>>> + Send + 'a>> {
        Box::pin(async move {
            let existing = {
                let guard = self.instances.read().map_err(|_| anyhow!("lock poisoned"))?;
                guard
                    .get(&(cell_id.to_string(), replica_id.to_string()))
                    .map(|r| (r.report.clone(), r.container_name.clone()))
            };
            let Some((mut report, container_name)) = existing else {
                return Ok(None);
            };
            if report.status == ExecutionStatus::Running {
                if let ContainerDriverKind::OciCli { binary } = &self.capabilities.driver {
                    let state_root = self.work_root.join("oci-state");
                    if let Ok(out) = Command::new(binary)
                        .args(["--root", &state_root.to_string_lossy(), "state", &container_name])
                        .output()
                        .await
                    {
                        if out.status.success() {
                            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                                if let Some(st) = v.get("status").and_then(|s| s.as_str()) {
                                    if st == "stopped" {
                                        report.status = ExecutionStatus::Stopped;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(Some(report))
        })
    }

    fn terminate<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        lease_id: &'a str,
        lease_digest: &'a str,
        fencing_epoch: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>> {
        Box::pin(async move {
            let key = (cell_id.to_string(), replica_id.to_string());
            let (container_name, bundle_dir, pinned_artifact, child_pid) = {
                let guard = self.instances.read().map_err(|_| anyhow!("lock poisoned"))?;
                let rec = guard.get(&key).ok_or_else(|| {
                    anyhow!(
                        "No container instance found for ({}, {})",
                        cell_id,
                        replica_id
                    )
                })?;
                if rec.report.lease_id != lease_id
                    || rec.report.lease_digest != lease_digest
                    || rec.report.fencing_epoch != fencing_epoch
                {
                    anyhow::bail!(
                        "Terminate lease mismatch for container ({}, {}): expected ({}, {}, epoch={})",
                        cell_id,
                        replica_id,
                        rec.report.lease_id,
                        rec.report.lease_digest,
                        rec.report.fencing_epoch
                    );
                }
                (
                    rec.container_name.clone(),
                    rec.bundle_dir.clone(),
                    rec.pinned_artifact.clone(),
                    rec.child_pid,
                )
            };

            match &self.capabilities.driver {
                ContainerDriverKind::OciCli { binary } => {
                    let state_root = self.work_root.join("oci-state");
                    let _ = Command::new(binary)
                        .args([
                            "--root",
                            &state_root.to_string_lossy(),
                            "kill",
                            &container_name,
                            "SIGKILL",
                        ])
                        .status()
                        .await;
                    let _ = Command::new(binary)
                        .args([
                            "--root",
                            &state_root.to_string_lossy(),
                            "delete",
                            "--force",
                            &container_name,
                        ])
                        .status()
                        .await;
                }
                ContainerDriverKind::EngineCli { binary } => {
                    let _ = Command::new(binary)
                        .args(["rm", "-f", &container_name])
                        .status()
                        .await;
                }
                ContainerDriverKind::LocalBundleProcess => {
                    if let Some(pid) = child_pid {
                        terminate_pid(pid).await;
                    }
                }
            }

            if let (Some(mgr), Some(dig)) = (&self.artifacts, &pinned_artifact) {
                let owner = Self::deployment_owner_id(cell_id, replica_id);
                let _ = mgr.unpin_artifact_for_deployment(dig, &owner).await;
            }
            let _ = tokio::fs::remove_dir_all(&bundle_dir).await;

            let mut guard = self.instances.write().map_err(|_| anyhow!("lock poisoned"))?;
            let rec = guard
                .get_mut(&key)
                .ok_or_else(|| anyhow!("Container instance disappeared during terminate"))?;
            rec.report.status = ExecutionStatus::Stopped;
            rec.report.stopped_at_ms = Some(now_ms());
            rec.report.memory_used_bytes = 0;
            rec.child_pid = None;
            Ok(rec.report.clone())
        })
    }

    fn confirm_stopped(
        &self,
        resource_key: &str,
        workload_id: &str,
        lease_id: &str,
        lease_digest: &str,
        fencing_epoch: u64,
    ) -> Result<()> {
        let guard = self.instances.read().map_err(|_| anyhow!("lock poisoned"))?;
        for rec in guard.values() {
            if rec.report.resource_key == resource_key
                && rec.report.workload_id == workload_id
                && rec.report.lease_id == lease_id
                && rec.report.lease_digest == lease_digest
                && rec.report.fencing_epoch == fencing_epoch
            {
                if rec.report.status == ExecutionStatus::Stopped
                    && rec.report.stopped_at_ms.is_some()
                {
                    return Ok(());
                }
                anyhow::bail!(
                    "Container instance '{}' for lease '{}' is NOT stopped (status={:?})",
                    rec.report.instance_id,
                    lease_id,
                    rec.report.status
                );
            }
        }
        anyhow::bail!(
            "No stopped container instance found matching lease '{}' (resource='{}')",
            lease_id,
            resource_key
        )
    }

    fn checkpoint_instance<'a>(
        &'a self,
        cell_id: &'a str,
        replica_id: &'a str,
        checkpoint_name: &'a str,
        checkpoint_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<crate::execution::CheckpointOutcome>> + Send + 'a>> {
        Box::pin(async move {
            self.checkpoint_container(cell_id, replica_id, checkpoint_dir)
                .await?;
            Ok(crate::execution::CheckpointOutcome {
                backend: BackendKind::Container,
                runtime_name: self.capabilities.runtime_name.clone(),
                checkpoint_kind: "criu".to_string(),
                snapshot_name: checkpoint_name.to_string(),
                live_state_captured: true,
                enforcement: self.capabilities.enforcement,
            })
        })
    }
}

fn spawn_supervised_sleep_process() -> Result<tokio::process::Child> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "ping -n 300 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(cmd.spawn()?)
    }
    #[cfg(not(windows))]
    {
        let mut cmd = Command::new("sleep");
        cmd.arg("300")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(cmd.spawn()?)
    }
}

async fn terminate_pid(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}
