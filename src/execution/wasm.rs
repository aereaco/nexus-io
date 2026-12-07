//! Wasmtime Reference Execution Backend (`#[cfg(feature = "runtime-wasm")]`)
//!
//! Wraps Wasmtime 51 behind the versioned `ExecutionBackend` contract (ADR-001 / ADR-002):
//! - Declares honest `EnforcementProfile` (`SoftLimit` across dimensions — never claims `HardIsolated`).
//! - Enforces per-instance linear memory limits via `wasmtime::StoreLimitsBuilder`.
//! - Guarantees idempotent `launch()` by `(cell_id, replica_id, lease_digest)`.
//! - Integrates cleanly with `ExecutionStopSupervisor` so `HostExecutionStopAttestation` is only
//!   issued after the concrete instance is confirmed `Stopped`.

use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

use super::{
    BackendKind, CellExecutionSpec, EnforcementLevel, EnforcementProfile, ExecutionAuthorization,
    ExecutionBackend, ExecutionBackendDescriptor, ExecutionInstanceReport, ExecutionStatus,
    LifecycleOp, EXECUTION_CONTRACT_VERSION,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct WasmInstanceState {
    limits: StoreLimits,
}

struct TrackedInstance {
    report: ExecutionInstanceReport,
    _abort_handle: Option<tokio::task::AbortHandle>,
}

/// Wasmtime 51 implementation of the backend-neutral `ExecutionBackend` contract.
pub struct WasmtimeExecutionBackend {
    engine: Engine,
    instances: RwLock<HashMap<(String, String), TrackedInstance>>,
}

impl WasmtimeExecutionBackend {
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).map_err(|e| anyhow!("Wasmtime engine init failed: {}", e))?;
        Ok(Self {
            engine,
            instances: RwLock::new(HashMap::new()),
        })
    }
}

impl ExecutionBackend for WasmtimeExecutionBackend {
    fn descriptor(&self) -> ExecutionBackendDescriptor {
        ExecutionBackendDescriptor {
            contract_version: EXECUTION_CONTRACT_VERSION,
            backend: BackendKind::Wasm,
            runtime_name: "wasmtime".into(),
            runtime_version: "51".into(),
            supported_media_types: vec![
                "application/wasm".into(),
                "application/vnd.wasm.content.layer.v1+wasm".into(),
            ],
            // Honest runtime-enforced limits: Wasmtime provides sandboxed linear memory and fuel
            // metering, not kernel cgroups or hardware virtualization.
            enforcement: EnforcementProfile {
                isolation: EnforcementLevel::SoftLimit,
                cpu: EnforcementLevel::SoftLimit,
                memory: EnforcementLevel::SoftLimit,
                storage: EnforcementLevel::SoftLimit,
                network: EnforcementLevel::SoftLimit,
            },
            supported_ops: vec![
                LifecycleOp::Prepare,
                LifecycleOp::Activate,
                LifecycleOp::Inspect,
                LifecycleOp::Terminate,
                LifecycleOp::Recover,
            ],
        }
    }

    fn launch<'a>(
        &'a self,
        spec: &'a CellExecutionSpec,
        auth: &'a ExecutionAuthorization,
        artifact_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<ExecutionInstanceReport>> + Send + 'a>> {
        Box::pin(async move {
            if spec.backend != BackendKind::Wasm {
                anyhow::bail!(
                    "WasmtimeExecutionBackend cannot execute backend {:?}",
                    spec.backend
                );
            }
            let key = (spec.cell_id.clone(), spec.replica_id.clone());
            let lease_digest = auth.canonical_digest();

            // Idempotency check: exact retry for the same auth digest returns existing report
            // without creating a duplicate execution instance!
            {
                let guard = self
                    .instances
                    .read()
                    .map_err(|_| anyhow!("WasmtimeExecutionBackend instance lock poisoned"))?;
                if let Some(existing) = guard.get(&key) {
                    if existing.report.lease_digest == lease_digest
                        && existing.report.lease_id == auth.authorization_id
                        && existing.report.fencing_epoch == auth.fencing_epoch
                    {
                        return Ok(existing.report.clone());
                    }
                    if existing.report.status == ExecutionStatus::Running {
                        anyhow::bail!(
                            "Cell ({}, {}) already has a Running instance under authorization '{}' (epoch={})",
                            spec.cell_id,
                            spec.replica_id,
                            existing.report.lease_id,
                            existing.report.fencing_epoch
                        );
                    }
                }
            }

            // Compile & validate real Wasm module bytes and instantiate with enforced memory limits!
            let module = Module::new(&self.engine, artifact_bytes)
                .map_err(|e| anyhow!("Wasmtime module compilation failed: {}", e))?;
            let max_mem_bytes = (spec.ram_mb.max(1) as usize).saturating_mul(1024 * 1024);
            let limits = StoreLimitsBuilder::new()
                .memory_size(max_mem_bytes)
                .instances(4)
                .build();
            let mut store = Store::new(&self.engine, WasmInstanceState { limits });
            store.limiter(|s| &mut s.limits);
            store
                .set_fuel(10_000_000)
                .map_err(|e| anyhow!("Wasmtime set_fuel failed: {}", e))?;

            let linker = Linker::new(&self.engine);
            let instance = linker
                .instantiate(&mut store, &module)
                .map_err(|e| anyhow!("Wasmtime instantiation failed: {}", e))?;

            // Execute optional entrypoint (e.g. exported `run` or `_start` returning i32 or ())
            let mut exit_code: Option<i32> = None;
            if let Some(ref entry_name) = spec.entrypoint {
                if let Ok(func) = instance.get_typed_func::<(), i32>(&mut store, entry_name) {
                    let val = func
                        .call(&mut store, ())
                        .map_err(|e| anyhow!("Wasmtime entrypoint '{}' trapped: {}", entry_name, e))?;
                    exit_code = Some(val);
                } else if let Ok(func) = instance.get_typed_func::<(), ()>(&mut store, entry_name) {
                    func.call(&mut store, ())
                        .map_err(|e| anyhow!("Wasmtime entrypoint '{}' trapped: {}", entry_name, e))?;
                    exit_code = Some(0);
                } else {
                    anyhow::bail!(
                        "Wasm module does not export compatible entrypoint '{}'",
                        entry_name
                    );
                }
            }

            let mem_bytes = instance
                .get_memory(&mut store, "memory")
                .map(|m| m.data_size(&store) as u64)
                .unwrap_or(0);

            let report = ExecutionInstanceReport {
                cell_id: spec.cell_id.clone(),
                replica_id: spec.replica_id.clone(),
                instance_id: spec.instance_id.clone(),
                workload_id: spec.workload_id.clone(),
                resource_key: spec.resource_key.clone(),
                backend: BackendKind::Wasm,
                status: ExecutionStatus::Running,
                lease_id: auth.authorization_id.clone(),
                lease_digest,
                fencing_epoch: auth.fencing_epoch,
                started_at_ms: now_ms(),
                stopped_at_ms: None,
                exit_code,
                memory_used_bytes: mem_bytes,
                message: Some("Wasmtime instance active".into()),
            };

            let mut guard = self
                .instances
                .write()
                .map_err(|_| anyhow!("WasmtimeExecutionBackend instance lock poisoned"))?;
            guard.insert(
                key,
                TrackedInstance {
                    report: report.clone(),
                    _abort_handle: None,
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
            let guard = self
                .instances
                .read()
                .map_err(|_| anyhow!("WasmtimeExecutionBackend instance lock poisoned"))?;
            Ok(guard
                .get(&(cell_id.to_string(), replica_id.to_string()))
                .map(|t| t.report.clone()))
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
            let mut guard = self
                .instances
                .write()
                .map_err(|_| anyhow!("WasmtimeExecutionBackend instance lock poisoned"))?;
            let key = (cell_id.to_string(), replica_id.to_string());
            let Some(tracked) = guard.get_mut(&key) else {
                anyhow::bail!(
                    "No Wasmtime execution instance found for cell ({}, {})",
                    cell_id,
                    replica_id
                );
            };
            if tracked.report.lease_id != lease_id
                || tracked.report.lease_digest != lease_digest
                || tracked.report.fencing_epoch != fencing_epoch
            {
                anyhow::bail!(
                    "Terminate lease mismatch for cell ({}, {}): expected lease '{}' (epoch={}), got '{}' (epoch={})",
                    cell_id,
                    replica_id,
                    tracked.report.lease_id,
                    tracked.report.fencing_epoch,
                    lease_id,
                    fencing_epoch
                );
            }
            if let Some(handle) = tracked._abort_handle.take() {
                handle.abort();
            }
            if tracked.report.status != ExecutionStatus::Stopped {
                tracked.report.status = ExecutionStatus::Stopped;
                tracked.report.stopped_at_ms = Some(now_ms());
                tracked.report.message = Some("Wasmtime instance terminated".into());
            }
            Ok(tracked.report.clone())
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
        let guard = self
            .instances
            .read()
            .map_err(|_| anyhow!("WasmtimeExecutionBackend instance lock poisoned"))?;
        let found = guard.values().find(|t| {
            t.report.resource_key == resource_key
                && t.report.workload_id == workload_id
                && t.report.lease_id == lease_id
                && t.report.lease_digest == lease_digest
                && t.report.fencing_epoch == fencing_epoch
        });
        match found {
            Some(t) if t.report.status == ExecutionStatus::Stopped => Ok(()),
            Some(t) => anyhow::bail!(
                "Wasmtime instance '{}' for lease '{}' is still {:?}; cannot confirm stop",
                t.report.instance_id,
                lease_id,
                t.report.status
            ),
            None => anyhow::bail!(
                "No tracked Wasmtime instance matches lease '{}' (resource='{}', epoch={})",
                lease_id,
                resource_key,
                fencing_epoch
            ),
        }
    }
}
