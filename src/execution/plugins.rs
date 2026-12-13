//! Signed Portable WASM Runtime Plugin Manager (`#[cfg(feature = "runtime-wasm")]`)
//!
//! Security, Persistence & Real Capability Contract:
//! - Third-party runtime extensions are portable, sandboxed **WASM modules** — never unrestricted
//!   native `.so`/`.dll` libraries loaded into the daemon address space.
//! - **Cryptographic Manifest Binding:** Every signature covers the canonical bundle
//!   `NEXUS-PLUGIN-BUNDLE-v1\0` || canonical `WasmPluginManifest` JSON || `\0` || `wasm_bytes`.
//!   Tampering with `plugin_id`, `version`, `entrypoint`, `allowed_capabilities`, `max_memory_mb`,
//!   or `max_fuel` after signing is rejected fail-closed!
//! - **Durable Transactional Persistence & Trust-Policy Re-Verification Across Restarts:**
//!   Installed plugin metadata — including the original cryptographic `ArtifactSignatureEnvelope` —
//!   is persisted atomically to `<data_dir>/plugins_manifest.json` BEFORE mutating live registry
//!   state (so failed disk writes NEVER desynchronize live memory from disk on install or remove).
//!   On daemon startup, `restore_from_cas()` re-verifies BOTH the BLAKE3 binary/bundle digest AND
//!   the persisted Ed25519/PQ signature against the LIVE OpenRaft `ArtifactTrustPolicy` (so a
//!   revoked signer or tampered catalog file is rejected fail-closed on restart!).
//! - **Real Wasmtime-Enforced Host Capability Imports (`nexus::kv_put`, `nexus::kv_get`,
//!   `nexus::clock_now_ms`):** Host functions enforce `allowed_capabilities` (`db.write`, `db.read`,
//!   `sys.clock`) inside the Wasmtime linker and operate against the node's real persistent
//!   `NexusDb` isolated per plugin (`ns = "plugins"`, `db = plugin_id`). Unauthorized calls return
//!   `-13` (`EACCES`).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::RwLock;
use wasmtime::{Caller, Config, Engine, Linker, MemoryType, Module, SharedMemory, Store, StoreLimits, StoreLimitsBuilder};

use crate::artifact::{ArtifactSignatureEnvelope, ArtifactTrustPolicy, DualDigest};
use crate::security::now_ms;
use crate::storage::CasStore;

pub const NEXUS_WASM_PLUGIN_ARTIFACT_TYPE: &str = "application/vnd.aerea.nexus.plugin.v1+wasm";
pub const PLUGIN_ERR_EACCES: i32 = -13;
pub const PLUGIN_ERR_EINVAL: i32 = -22;
pub const PLUGIN_ERR_ENOENT: i32 = -2;
pub const PLUGIN_ERR_ENOBUFS: i32 = -105;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WasmPluginManifest {
    pub plugin_id: String,
    pub version: String,
    #[serde(default = "default_plugin_entrypoint")]
    pub entrypoint: String,
    #[serde(default)]
    pub allowed_capabilities: BTreeSet<String>,
    #[serde(default = "default_plugin_max_mem_mb")]
    pub max_memory_mb: u32,
    #[serde(default = "default_plugin_max_fuel")]
    pub max_fuel: u64,
    #[serde(default)]
    pub description: String,
}

fn default_plugin_entrypoint() -> String {
    "handle".to_string()
}

fn default_plugin_max_mem_mb() -> u32 {
    16
}

fn default_plugin_max_fuel() -> u64 {
    5_000_000
}

/// Compute the deterministic, tamper-evident `DualDigest` cryptographically binding BOTH the
/// canonical `WasmPluginManifest` (ID, version, entrypoint, capabilities, memory/fuel limits) AND
/// the raw `.wasm` binary bytes!
pub fn compute_signed_plugin_digest(manifest: &WasmPluginManifest, wasm_bytes: &[u8]) -> DualDigest {
    let canonical_manifest = serde_json::json!({
        "allowed_capabilities": &manifest.allowed_capabilities,
        "description": &manifest.description,
        "entrypoint": &manifest.entrypoint,
        "max_fuel": manifest.max_fuel,
        "max_memory_mb": manifest.max_memory_mb,
        "plugin_id": &manifest.plugin_id,
        "version": &manifest.version,
    });
    let manifest_bytes = serde_json::to_vec(&canonical_manifest).unwrap_or_default();
    let mut bundle = Vec::with_capacity(24 + manifest_bytes.len() + 1 + wasm_bytes.len());
    bundle.extend_from_slice(b"NEXUS-PLUGIN-BUNDLE-v1\0");
    bundle.extend_from_slice(&manifest_bytes);
    bundle.push(0);
    bundle.extend_from_slice(wasm_bytes);
    DualDigest::compute_bytes(&bundle)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledWasmPluginInfo {
    pub manifest: WasmPluginManifest,
    /// BLAKE3 CID of the raw WASM binary stored in `CasStore`.
    pub cid_blake3: String,
    /// SHA-256 of the raw WASM binary.
    pub sha256: String,
    /// BLAKE3 digest of the canonical manifest+binary signed bundle (`compute_signed_plugin_digest`).
    pub bundle_blake3: String,
    /// Original cryptographic signature envelope persisted so restart restoration re-verifies
    /// against the LIVE OpenRaft `ArtifactTrustPolicy` (including post-install key revocations!).
    #[serde(default)]
    pub signature: Option<ArtifactSignatureEnvelope>,
    pub signer_id: String,
    pub org_id: String,
    pub uses_shared_memory: bool,
    pub size_bytes: usize,
    pub installed_at_ms: u64,
    pub invocations: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPluginCatalog {
    version: u16,
    plugins: BTreeMap<String, InstalledWasmPluginInfo>,
}

struct LoadedWasmPlugin {
    info: InstalledWasmPluginInfo,
    wasm_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInvokeResult {
    pub plugin_id: String,
    pub version: String,
    pub cid_blake3: String,
    pub bundle_blake3: String,
    pub transport_mode: String,
    pub output_bytes: Vec<u8>,
    pub fuel_consumed: u64,
    pub elapsed_us: u64,
}

/// Optional live host backing store passed when invoking plugins inside `NexusNodeDaemon`.
#[derive(Clone, Default)]
pub struct PluginHostContext {
    pub nexus_db: Option<nexus_db::NexusDb>,
}

/// Live hot-loadable, durably persisted, signed WASM plugin registry embedded in `NexusNodeDaemon`.
pub struct WasmPluginRegistry {
    plugins: RwLock<BTreeMap<String, LoadedWasmPlugin>>,
    manifest_store_path: Option<PathBuf>,
}

impl Default for WasmPluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmPluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: RwLock::new(BTreeMap::new()),
            manifest_store_path: None,
        }
    }

    /// Create a durable plugin registry backed by `<manifest_store_path>` + `CasStore`.
    pub fn with_persistence(manifest_store_path: PathBuf) -> Self {
        Self {
            plugins: RwLock::new(BTreeMap::new()),
            manifest_store_path: Some(manifest_store_path),
        }
    }

    fn persist_catalog_entries(&self, entries: &BTreeMap<String, InstalledWasmPluginInfo>) -> Result<()> {
        use std::io::Write;
        let Some(ref path) = self.manifest_store_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let catalog = PersistedPluginCatalog {
            version: 1,
            plugins: entries.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&catalog)?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            if let Ok(dir_f) = std::fs::File::open(parent) {
                let _ = dir_f.sync_all();
            }
        }
        Ok(())
    }

    /// Restore all durably installed plugins from `<data_dir>/plugins_manifest.json` + `CasStore`
    /// on daemon startup, re-verifying BOTH the BLAKE3 binary/bundle digest AND the persisted
    /// cryptographic signature against the LIVE `ArtifactTrustPolicy` (blocking tampered catalogs
    /// and signers revoked while the node was offline!).
    ///
    /// Invalid or revoked entries are rejected fail-closed and skipped (logging a warning) so a
    /// single revoked plugin does not prevent valid signed plugins from restoring; returns
    /// `(restored_count, rejected_plugin_ids)`.
    pub async fn restore_from_cas(
        &self,
        cas: &CasStore,
        trust_policy: &ArtifactTrustPolicy,
        allow_unsigned_dev: bool,
    ) -> Result<(usize, Vec<String>)> {
        let Some(ref path) = self.manifest_store_path else {
            return Ok((0, Vec::new()));
        };
        if !path.exists() {
            return Ok((0, Vec::new()));
        }
        let raw = std::fs::read(path)?;
        let catalog: PersistedPluginCatalog = serde_json::from_slice(&raw)
            .map_err(|e| anyhow!("Corrupt plugins_manifest.json: {}", e))?;

        let mut loaded = Vec::new();
        let mut rejected = Vec::new();
        for (pid, info) in catalog.plugins {
            let blob = match cas
                .get_verified_blob("plugins", "blobs/", &info.cid_blake3)
                .await
            {
                Ok(b) => b,
                Err(_) => {
                    rejected.push(pid);
                    continue;
                }
            };
            let recomputed_bundle = compute_signed_plugin_digest(&info.manifest, &blob);
            if recomputed_bundle.blake3 != info.bundle_blake3 {
                rejected.push(pid);
                continue;
            }
            // Re-verify cryptographic signature against the LIVE OpenRaft `ArtifactTrustPolicy`!
            if !(allow_unsigned_dev && info.signature.is_none()) {
                if trust_policy
                    .verify_provenance_scoped(
                        &recomputed_bundle,
                        Some(NEXUS_WASM_PLUGIN_ARTIFACT_TYPE),
                        info.signature.as_ref(),
                    )
                    .is_err()
                {
                    rejected.push(pid);
                    continue;
                }
            }
            loaded.push((
                pid,
                LoadedWasmPlugin {
                    info,
                    wasm_bytes: blob.to_vec(),
                },
            ));
        }
        let restored = loaded.len();
        let mut guard = self
            .plugins
            .write()
            .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
        for (pid, p) in loaded {
            guard.insert(pid, p);
        }
        Ok((restored, rejected))
    }

    /// Pure verify-before-store cryptographic check of manifest + binary + signature against live
    /// `ArtifactTrustPolicy` without touching CAS, disk catalog, or live memory.
    pub fn verify_signed_bundle(
        manifest: &WasmPluginManifest,
        wasm_bytes: &[u8],
        signature: Option<&ArtifactSignatureEnvelope>,
        trust_policy: &ArtifactTrustPolicy,
        allow_unsigned_dev: bool,
    ) -> Result<()> {
        if manifest.plugin_id.trim().is_empty()
            || !manifest
                .plugin_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            anyhow::bail!("Invalid plugin_id '{}'", manifest.plugin_id);
        }
        if wasm_bytes.is_empty() || wasm_bytes.len() > 16 * 1024 * 1024 {
            anyhow::bail!("WASM plugin size out of bounds (1..=16 MiB)");
        }
        let bundle_digest = compute_signed_plugin_digest(manifest, wasm_bytes);
        if !(allow_unsigned_dev && signature.is_none()) {
            trust_policy.verify_provenance_scoped(
                &bundle_digest,
                Some(NEXUS_WASM_PLUGIN_ARTIFACT_TYPE),
                signature,
            )?;
            if signature.is_none() {
                anyhow::bail!(
                    "Plugin '{}' rejected: cryptographic ArtifactSignatureEnvelope is required",
                    manifest.plugin_id
                );
            }
        }
        Ok(())
    }

    /// Cryptographically verify manifest+binary signature, compile-validate, enforce shared-memory
    /// ceiling, persist to disk, and hot-install (or upgrade) a portable WASM plugin!
    pub fn install_signed(
        &self,
        manifest: WasmPluginManifest,
        wasm_bytes: Vec<u8>,
        signature: Option<&ArtifactSignatureEnvelope>,
        trust_policy: &ArtifactTrustPolicy,
        allow_unsigned_dev: bool,
    ) -> Result<InstalledWasmPluginInfo> {
        if manifest.plugin_id.trim().is_empty()
            || !manifest
                .plugin_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            anyhow::bail!("Invalid plugin_id '{}'", manifest.plugin_id);
        }
        if wasm_bytes.is_empty() || wasm_bytes.len() > 16 * 1024 * 1024 {
            anyhow::bail!("WASM plugin size out of bounds (1..=16 MiB)");
        }

        // Cryptographically bind BOTH manifest fields AND wasm binary bytes into the verified digest!
        let bundle_digest = compute_signed_plugin_digest(&manifest, &wasm_bytes);
        let raw_digest = DualDigest::compute_bytes(&wasm_bytes);

        let (signer_id, org_id) = if allow_unsigned_dev && signature.is_none() {
            ("dev-unsigned".to_string(), "dev".to_string())
        } else {
            trust_policy.verify_provenance_scoped(
                &bundle_digest,
                Some(NEXUS_WASM_PLUGIN_ARTIFACT_TYPE),
                signature,
            )?;
            let sig = signature.ok_or_else(|| {
                anyhow!(
                    "Plugin '{}' rejected: cryptographic ArtifactSignatureEnvelope is required",
                    manifest.plugin_id
                )
            })?;
            (sig.key_id.clone(), sig.org_id.clone())
        };

        // Compile, validate entrypoint, and strictly check declared memory ceiling BEFORE activation!
        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        let engine = Engine::new(&cfg)
            .map_err(|e| anyhow!("Wasmtime plugin engine init failed: {}", e))?;
        let module = Module::new(&engine, &wasm_bytes)
            .map_err(|e| anyhow!("WASM plugin compilation failed: {}", e))?;

        let max_pages = (manifest.max_memory_mb.max(1) as u64) * 16;
        let mut uses_shared_memory = false;
        for imp in module.imports() {
            if imp.module() == "env" && imp.name() == "memory" {
                if let wasmtime::ExternType::Memory(mt) = imp.ty() {
                    if mt.is_shared() {
                        if mt.minimum() > max_pages {
                            anyhow::bail!(
                                "Plugin '{}' rejected: shared memory minimum ({} pages) exceeds manifest max_memory_mb ({} pages)",
                                manifest.plugin_id,
                                mt.minimum(),
                                max_pages
                            );
                        }
                        uses_shared_memory = true;
                    }
                }
            }
        }
        let has_entry = module.exports().any(|e| e.name() == manifest.entrypoint);
        if !has_entry {
            anyhow::bail!(
                "WASM plugin '{}' does not export entrypoint '{}'",
                manifest.plugin_id,
                manifest.entrypoint
            );
        }

        let info = InstalledWasmPluginInfo {
            manifest: manifest.clone(),
            cid_blake3: raw_digest.blake3,
            sha256: raw_digest.sha256,
            bundle_blake3: bundle_digest.blake3,
            signature: signature.cloned(),
            signer_id,
            org_id,
            uses_shared_memory,
            size_bytes: wasm_bytes.len(),
            installed_at_ms: now_ms(),
            invocations: 0,
        };

        // Transactional commit: persist the candidate catalog to disk BEFORE mutating live memory!
        // If persistence fails, live registry state remains 100% untouched.
        let mut guard = self
            .plugins
            .write()
            .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
        let mut candidate: BTreeMap<String, InstalledWasmPluginInfo> = guard
            .iter()
            .map(|(k, v)| (k.clone(), v.info.clone()))
            .collect();
        candidate.insert(manifest.plugin_id.clone(), info.clone());
        self.persist_catalog_entries(&candidate)?;

        guard.insert(
            manifest.plugin_id.clone(),
            LoadedWasmPlugin {
                info: info.clone(),
                wasm_bytes,
            },
        );
        Ok(info)
    }

    pub fn list(&self) -> Vec<InstalledWasmPluginInfo> {
        self.plugins
            .read()
            .map(|g| g.values().map(|p| p.info.clone()).collect())
            .unwrap_or_default()
    }

    pub fn uninstall(&self, plugin_id: &str) -> Result<InstalledWasmPluginInfo> {
        // Transactional removal: persist updated catalog BEFORE removing from live memory!
        let mut guard = self
            .plugins
            .write()
            .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
        if !guard.contains_key(plugin_id) {
            anyhow::bail!("Plugin '{}' is not installed", plugin_id);
        }
        let mut candidate: BTreeMap<String, InstalledWasmPluginInfo> = guard
            .iter()
            .filter(|(k, _)| k.as_str() != plugin_id)
            .map(|(k, v)| (k.clone(), v.info.clone()))
            .collect();
        // Ensure removed key is absent in persisted snapshot
        candidate.remove(plugin_id);
        self.persist_catalog_entries(&candidate)?;

        let removed = guard
            .remove(plugin_id)
            .map(|p| p.info)
            .ok_or_else(|| anyhow!("Plugin '{}' is not installed", plugin_id))?;
        Ok(removed)
    }

    /// Re-verify an already-installed plugin's canonical manifest+binary digest and persisted
    /// cryptographic signature against the LIVE fresh OpenRaft `ArtifactTrustPolicy`.
    /// Rejects plugins whose signer was revoked after install (or while the node was offline!).
    pub fn verify_installed_against_policy(
        &self,
        plugin_id: &str,
        trust_policy: &ArtifactTrustPolicy,
        allow_unsigned_dev: bool,
    ) -> Result<()> {
        let guard = self
            .plugins
            .read()
            .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
        let Some(p) = guard.get(plugin_id) else {
            anyhow::bail!("Plugin '{}' is not installed", plugin_id);
        };
        let recomputed = compute_signed_plugin_digest(&p.info.manifest, &p.wasm_bytes);
        if recomputed.blake3 != p.info.bundle_blake3 {
            anyhow::bail!("Plugin '{}' in-memory bundle digest integrity failure", plugin_id);
        }
        if allow_unsigned_dev && p.info.signature.is_none() {
            return Ok(());
        }
        trust_policy.verify_provenance_scoped(
            &recomputed,
            Some(NEXUS_WASM_PLUGIN_ARTIFACT_TYPE),
            p.info.signature.as_ref(),
        )
    }

    /// Invoke an installed WASM plugin with capability fencing, real Wasmtime host capability
    /// bindings (`nexus::kv_put`, `nexus::kv_get`, `nexus::clock_now_ms`), fuel/memory limits,
    /// and shared-memory zero-copy execution when imported!
    pub fn invoke(
        &self,
        plugin_id: &str,
        input: &[u8],
        required_capability: Option<&str>,
    ) -> Result<PluginInvokeResult> {
        self.invoke_with_host(plugin_id, input, required_capability, PluginHostContext::default())
    }

    pub fn invoke_with_host(
        &self,
        plugin_id: &str,
        input: &[u8],
        required_capability: Option<&str>,
        host_ctx: PluginHostContext,
    ) -> Result<PluginInvokeResult> {
        let (manifest, cid, bundle_cid, uses_shm, wasm_bytes) = {
            let guard = self
                .plugins
                .read()
                .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
            let Some(p) = guard.get(plugin_id) else {
                anyhow::bail!("Plugin '{}' is not installed", plugin_id);
            };
            if let Some(cap) = required_capability {
                if !p.info.manifest.allowed_capabilities.contains(cap) {
                    anyhow::bail!(
                        "Plugin '{}' is not authorized for capability '{}' (granted: {:?})",
                        plugin_id,
                        cap,
                        p.info.manifest.allowed_capabilities
                    );
                }
            }
            (
                p.info.manifest.clone(),
                p.info.cid_blake3.clone(),
                p.info.bundle_blake3.clone(),
                p.info.uses_shared_memory,
                p.wasm_bytes.clone(),
            )
        };

        let result = execute_plugin_sandboxed(
            &manifest,
            &cid,
            &bundle_cid,
            uses_shm,
            &wasm_bytes,
            input,
            host_ctx,
        )?;

        if let Ok(mut guard) = self.plugins.write() {
            if let Some(p) = guard.get_mut(plugin_id) {
                p.info.invocations = p.info.invocations.saturating_add(1);
            }
        }
        Ok(result)
    }
}

struct PluginSandboxState {
    limits: StoreLimits,
    plugin_id: String,
    allowed_capabilities: BTreeSet<String>,
    nexus_db: Option<nexus_db::NexusDb>,
    shared_mem: Option<SharedMemory>,
}

fn read_guest_bytes(caller: &mut Caller<'_, PluginSandboxState>, ptr: i32, len: i32) -> Result<Vec<u8>, i32> {
    if ptr < 0 || len < 0 || len > 1024 * 1024 {
        return Err(PLUGIN_ERR_EINVAL);
    }
    let start = ptr as usize;
    let end = start.checked_add(len as usize).ok_or(PLUGIN_ERR_EINVAL)?;
    if let Some(ref shm) = caller.data().shared_mem {
        let cells = shm.data();
        if end > cells.len() {
            return Err(PLUGIN_ERR_EINVAL);
        }
        let mut out = vec![0u8; len as usize];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = unsafe { *cells[start + i].get() };
        }
        return Ok(out);
    }
    let Some(wasmtime::Extern::Memory(mem)) = caller.get_export("memory") else {
        return Err(PLUGIN_ERR_EINVAL);
    };
    if end > mem.data_size(&*caller) {
        return Err(PLUGIN_ERR_EINVAL);
    }
    let mut out = vec![0u8; len as usize];
    mem.read(&*caller, start, &mut out).map_err(|_| PLUGIN_ERR_EINVAL)?;
    Ok(out)
}

fn write_guest_bytes(caller: &mut Caller<'_, PluginSandboxState>, ptr: i32, cap: i32, data: &[u8]) -> Result<i32, i32> {
    if ptr < 0 || cap < 0 {
        return Err(PLUGIN_ERR_EINVAL);
    }
    if data.len() > cap as usize {
        return Err(PLUGIN_ERR_ENOBUFS);
    }
    let start = ptr as usize;
    let end = start.checked_add(data.len()).ok_or(PLUGIN_ERR_EINVAL)?;
    if let Some(ref shm) = caller.data().shared_mem {
        let cells = shm.data();
        if end > cells.len() {
            return Err(PLUGIN_ERR_EINVAL);
        }
        for (i, &b) in data.iter().enumerate() {
            unsafe {
                *cells[start + i].get() = b;
            }
        }
        return Ok(data.len() as i32);
    }
    let Some(wasmtime::Extern::Memory(mem)) = caller.get_export("memory") else {
        return Err(PLUGIN_ERR_EINVAL);
    };
    if end > mem.data_size(&*caller) {
        return Err(PLUGIN_ERR_EINVAL);
    }
    mem.write(&mut *caller, start, data).map_err(|_| PLUGIN_ERR_EINVAL)?;
    Ok(data.len() as i32)
}

fn link_nexus_capability_host_fns(linker: &mut Linker<PluginSandboxState>) -> Result<()> {
    // 1. `nexus::clock_now_ms() -> i64` (requires `sys.clock`)
    linker
        .func_wrap("nexus", "clock_now_ms", |caller: Caller<'_, PluginSandboxState>| -> i64 {
            if !caller.data().allowed_capabilities.contains("sys.clock") {
                return PLUGIN_ERR_EACCES as i64;
            }
            now_ms() as i64
        })
        .map_err(|e| anyhow!("{}", e))?;

    // 2. `nexus::kv_put(k_ptr, k_len, v_ptr, v_len) -> i32` (requires `db.write`, isolated to plugin DB!)
    linker
        .func_wrap(
            "nexus",
            "kv_put",
            |mut caller: Caller<'_, PluginSandboxState>, k_ptr: i32, k_len: i32, v_ptr: i32, v_len: i32| -> i32 {
                if !caller.data().allowed_capabilities.contains("db.write") {
                    return PLUGIN_ERR_EACCES;
                }
                let Ok(k_bytes) = read_guest_bytes(&mut caller, k_ptr, k_len) else {
                    return PLUGIN_ERR_EINVAL;
                };
                let Ok(v_bytes) = read_guest_bytes(&mut caller, v_ptr, v_len) else {
                    return PLUGIN_ERR_EINVAL;
                };
                let Ok(key) = std::str::from_utf8(&k_bytes) else {
                    return PLUGIN_ERR_EINVAL;
                };
                let Some(ref db) = caller.data().nexus_db else {
                    return PLUGIN_ERR_ENOENT;
                };
                let plugin_id = caller.data().plugin_id.clone();
                let (term, _) = db.wal_head().unwrap_or((1, 0));
                let len_written = v_bytes.len() as i32;
                match db.kv_put_raw_wal(term.max(1), "plugins", &plugin_id, key, v_bytes) {
                    Ok(_) => len_written,
                    Err(_) => PLUGIN_ERR_EINVAL,
                }
            },
        )
        .map_err(|e| anyhow!("{}", e))?;

    // 3. `nexus::kv_get(k_ptr, k_len, out_ptr, out_cap) -> i32` (requires `db.read`, isolated to plugin DB!)
    linker
        .func_wrap(
            "nexus",
            "kv_get",
            |mut caller: Caller<'_, PluginSandboxState>, k_ptr: i32, k_len: i32, out_ptr: i32, out_cap: i32| -> i32 {
                if !caller.data().allowed_capabilities.contains("db.read") {
                    return PLUGIN_ERR_EACCES;
                }
                let Ok(k_bytes) = read_guest_bytes(&mut caller, k_ptr, k_len) else {
                    return PLUGIN_ERR_EINVAL;
                };
                let Ok(key) = std::str::from_utf8(&k_bytes) else {
                    return PLUGIN_ERR_EINVAL;
                };
                let Some(ref db) = caller.data().nexus_db else {
                    return PLUGIN_ERR_ENOENT;
                };
                let plugin_id = caller.data().plugin_id.clone();
                match db.kv_get_raw("plugins", &plugin_id, key) {
                    Ok(Some(val)) => match write_guest_bytes(&mut caller, out_ptr, out_cap, &val) {
                        Ok(n) => n,
                        Err(code) => code,
                    },
                    Ok(None) => PLUGIN_ERR_ENOENT,
                    Err(_) => PLUGIN_ERR_EINVAL,
                }
            },
        )
        .map_err(|e| anyhow!("{}", e))?;

    Ok(())
}

fn execute_plugin_sandboxed(
    manifest: &WasmPluginManifest,
    cid: &str,
    bundle_cid: &str,
    uses_shm: bool,
    wasm_bytes: &[u8],
    input: &[u8],
    host_ctx: PluginHostContext,
) -> Result<PluginInvokeResult> {
    let started = std::time::Instant::now();
    let mut cfg = Config::new();
    cfg.consume_fuel(true);
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    let engine = Engine::new(&cfg).map_err(|e| anyhow!("{}", e))?;
    let module = Module::new(&engine, wasm_bytes).map_err(|e| anyhow!("{}", e))?;

    let max_pages = (manifest.max_memory_mb.max(1) * 16).max(1);
    let needed_pages = (((input.len() + 4096) + 65535) / 65536).max(1) as u32;
    if needed_pages > max_pages {
        anyhow::bail!(
            "Plugin '{}' input ({} bytes) exceeds max_memory_mb ({} MiB)",
            manifest.plugin_id,
            input.len(),
            manifest.max_memory_mb
        );
    }

    let shared_mem = if uses_shm {
        let (min_p, max_p) = module
            .imports()
            .find_map(|imp| {
                if imp.module() == "env" && imp.name() == "memory" {
                    if let wasmtime::ExternType::Memory(mt) = imp.ty() {
                        if mt.is_shared() {
                            return Some((mt.minimum(), mt.maximum()));
                        }
                    }
                }
                None
            })
            .ok_or_else(|| anyhow!("Shared-memory plugin missing (\"env\", \"memory\") import"))?;
        if min_p > max_pages as u64 {
            anyhow::bail!(
                "Plugin '{}' shared memory minimum ({} pages) exceeds ceiling ({} pages)",
                manifest.plugin_id,
                min_p,
                max_pages
            );
        }
        let alloc_min = (min_p as u32).max(needed_pages);
        let alloc_max = max_p.map(|m| (m as u32).min(max_pages)).unwrap_or(max_pages);
        if alloc_min > alloc_max {
            anyhow::bail!("Plugin '{}' shared memory bounds exceed ceiling", manifest.plugin_id);
        }
        let ty = MemoryType::shared(alloc_min, alloc_max).map_err(|e| anyhow!("{}", e))?;
        let sm = SharedMemory::new(&engine, ty).map_err(|e| anyhow!("{}", e))?;
        {
            let cells = sm.data();
            if input.len() > cells.len() {
                anyhow::bail!("Input exceeds allocated shared memory");
            }
            for (i, &b) in input.iter().enumerate() {
                unsafe {
                    *cells[i].get() = b;
                }
            }
        }
        Some(sm)
    } else {
        None
    };

    let limits = StoreLimitsBuilder::new()
        .memory_size((max_pages as usize).saturating_mul(65536))
        .instances(4)
        .build();
    let mut store = Store::new(
        &engine,
        PluginSandboxState {
            limits,
            plugin_id: manifest.plugin_id.clone(),
            allowed_capabilities: manifest.allowed_capabilities.clone(),
            nexus_db: host_ctx.nexus_db,
            shared_mem: shared_mem.clone(),
        },
    );
    store.limiter(|s| &mut s.limits);
    let budget = manifest.max_fuel.max(10_000);
    store.set_fuel(budget).map_err(|e| anyhow!("{}", e))?;

    let mut linker = Linker::new(&engine);
    link_nexus_capability_host_fns(&mut linker)?;
    if let Some(ref sm) = shared_mem {
        linker
            .define(&store, "env", "memory", sm.clone())
            .map_err(|e| anyhow!("{}", e))?;
    }

    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| anyhow!("{}", e))?;

    if shared_mem.is_none() {
        let mem = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| anyhow!("Linear plugin '{}' must export `memory`", manifest.plugin_id))?;
        if input.len() > mem.data_size(&store) {
            anyhow::bail!("Input exceeds plugin linear memory size");
        }
        mem.write(&mut store, 0, input).map_err(|e| anyhow!("{}", e))?;
    }

    let func = instance
        .get_typed_func::<(i32, i32), i32>(&mut store, &manifest.entrypoint)
        .map_err(|e| anyhow!("{}", e))?;
    let out_len_i32 = func
        .call(&mut store, (0i32, input.len() as i32))
        .map_err(|e| anyhow!("{}", e))?;
    if out_len_i32 < 0 {
        anyhow::bail!(
            "Plugin '{}' returned host/guest error code {}",
            manifest.plugin_id,
            out_len_i32
        );
    }
    let out_len = out_len_i32 as usize;

    let output_bytes = if let Some(ref sm) = shared_mem {
        let cells = sm.data();
        if out_len > cells.len() {
            anyhow::bail!("Plugin output length {} exceeds shared memory bounds", out_len);
        }
        let mut out = vec![0u8; out_len];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = unsafe { *cells[i].get() };
        }
        out
    } else {
        let mem = instance.get_memory(&mut store, "memory").unwrap();
        if out_len > mem.data_size(&store) {
            anyhow::bail!("Plugin output length {} exceeds linear memory bounds", out_len);
        }
        let mut out = vec![0u8; out_len];
        mem.read(&store, 0, &mut out).map_err(|e| anyhow!("{}", e))?;
        out
    };

    let fuel_consumed = budget.saturating_sub(store.get_fuel().unwrap_or(0));
    Ok(PluginInvokeResult {
        plugin_id: manifest.plugin_id.clone(),
        version: manifest.version.clone(),
        cid_blake3: cid.to_string(),
        bundle_blake3: bundle_cid.to_string(),
        transport_mode: if uses_shm {
            "shared_memory_zero_copy".to_string()
        } else {
            "linear_memory_bounded".to_string()
        },
        output_bytes,
        fuel_consumed,
        elapsed_us: started.elapsed().as_micros() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::wasm::execute_wasm_shared_memory_zero_copy;
    use crate::security::{init_artifact_signer_identity, ArtifactSignerScope};

    const SHM_XOR_PLUGIN_WAT: &str = r#"
(module
  (import "env" "memory" (memory 1 4 shared))
  (func (export "handle") (param $off i32) (param $len i32) (result i32)
    (local $i i32)
    (local $addr i32)
    (local.set $i (i32.const 0))
    (block $done
      (loop $next
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $addr (i32.add (local.get $off) (local.get $i)))
        (i32.store8
          (local.get $addr)
          (i32.xor (i32.load8_u (local.get $addr)) (i32.const 0x5A)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $next)
      )
    )
    (local.get $len)
  )
)
"#;

    /// Real WAT plugin calling `nexus::kv_put` + `nexus::kv_get` to prove Wasmtime-enforced
    /// host capability binding directly against persistent `NexusDb`!
    const HOST_KV_PLUGIN_WAT: &str = r#"
(module
  (import "nexus" "kv_put" (func $kv_put (param i32 i32 i32 i32) (result i32)))
  (import "nexus" "kv_get" (func $kv_get (param i32 i32 i32 i32) (result i32)))
  (import "env" "memory" (memory 1 4 shared))
  (data (i32.const 1024) "greeting")
  (func (export "handle") (param $off i32) (param $len i32) (result i32)
    (local $rc i32)
    ;; Write input bytes to key "greeting" in NexusDb
    (local.set $rc (call $kv_put (i32.const 1024) (i32.const 8) (local.get $off) (local.get $len)))
    (if (i32.lt_s (local.get $rc) (i32.const 0))
      (then (return (local.get $rc)))
    )
    ;; Read back key "greeting" from NexusDb into offset 0!
    (call $kv_get (i32.const 1024) (i32.const 8) (i32.const 0) (i32.const 512))
  )
)
"#;

    #[test]
    fn shared_memory_ceiling_rejects_oversized_guest_minimum_fail_closed() {
        let oversized_wat = r#"
(module
  (import "env" "memory" (memory 64 128 shared))
  (func (export "handle") (param i32 i32) (result i32) (i32.const 0))
)
"#;
        // Ceiling = 1 MiB = 16 pages; guest demands 64 pages -> MUST BE REJECTED!
        let err = execute_wasm_shared_memory_zero_copy(
            oversized_wat.as_bytes(),
            "handle",
            b"hi",
            1,
            100_000,
        )
        .expect_err("Oversized shared memory module MUST fail closed!");
        assert!(
            err.to_string().contains("exceeds configured limit"),
            "Unexpected error: {}",
            err
        );
    }

    #[tokio::test]
    async fn signed_plugin_binds_manifest_enforces_real_host_capabilities_and_survives_restart() {
        let dir = std::env::temp_dir().join(format!("nexus_plugin_sec_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut orgs = BTreeSet::new();
        orgs.insert("org-aerea".into());
        let mut types = BTreeSet::new();
        types.insert(NEXUS_WASM_PLUGIN_ARTIFACT_TYPE.into());
        let (signer, signer_pub) = init_artifact_signer_identity(
            &dir.join("signer.key.json"),
            Some(&dir.join("signer.pub.json")),
            "signer-plugins",
            "org-aerea",
            ArtifactSignerScope {
                allowed_orgs: orgs,
                allowed_artifact_types: types,
            },
        )
        .unwrap();

        let mut policy = ArtifactTrustPolicy::default();
        policy.require_signature = true;
        policy.scoped_signers.insert(
            signer_pub.key_id.clone(),
            crate::artifact::ScopedArtifactSigner {
                pubkey_b64: signer_pub.ed25519_pubkey.clone(),
                sig_alg: crate::security::SignatureAlgorithm::Ed25519,
                scope: signer_pub.scope.clone(),
                revoked: false,
            },
        );

        let manifest_path = dir.join("plugins_manifest.json");
        let ndb = nexus_db::NexusDb::open_disk(dir.join("nexus.db")).unwrap();
        let db_arc = std::sync::Arc::new(crate::db::Database::from_nexus_db(ndb.clone()));
        let bb = std::sync::Arc::new(
            crate::storage::BlobBridge::new_in(db_arc, &dir.join("cas"))
                .await
                .unwrap(),
        );
        let cas = CasStore::new(bb);
        let reg = WasmPluginRegistry::with_persistence(manifest_path.clone());

        // 1. Sign a manifest with ONLY `db.read` (NO `db.write`!)
        let manifest_ro = WasmPluginManifest {
            plugin_id: "kv-demo".into(),
            version: "1.0.0".into(),
            entrypoint: "handle".into(),
            allowed_capabilities: BTreeSet::from(["db.read".to_string()]),
            max_memory_mb: 4,
            max_fuel: 1_000_000,
            description: "Host KV capability test".into(),
        };
        let bundle_ro = compute_signed_plugin_digest(&manifest_ro, HOST_KV_PLUGIN_WAT.as_bytes());
        let sig_ro = ArtifactSignatureEnvelope::sign(
            &signer.key_id,
            &signer.org_id,
            &signer.ed25519_pubkey,
            &signer.ed25519_privkey,
            &bundle_ro.oci_digest(),
        )
        .unwrap();

        // 2. TAMPERING with manifest (`allowed_capabilities` escalation to add `db.write`) MUST FAIL!
        let mut tampered = manifest_ro.clone();
        tampered.allowed_capabilities.insert("db.write".into());
        assert!(
            reg.install_signed(
                tampered,
                HOST_KV_PLUGIN_WAT.as_bytes().to_vec(),
                Some(&sig_ro),
                &policy,
                false,
            )
            .is_err(),
            "Manifest capability escalation after signing MUST be rejected!"
        );

        // 3. Install valid read-only plugin -> calling `nexus::kv_put` inside Wasm MUST fail with -13!
        reg.install_signed(
            manifest_ro,
            HOST_KV_PLUGIN_WAT.as_bytes().to_vec(),
            Some(&sig_ro),
            &policy,
            false,
        )
        .unwrap();
        let denied = reg
            .invoke_with_host(
                "kv-demo",
                b"should-fail",
                None,
                PluginHostContext {
                    nexus_db: Some(ndb.clone()),
                },
            )
            .expect_err("Wasm host kv_put without db.write MUST return -13!");
        assert!(denied.to_string().contains("-13"), "Expected -13 EACCES, got: {}", denied);

        // 4. Sign & install upgraded plugin WITH BOTH `db.read` + `db.write`, persist blob to CAS!
        let manifest_rw = WasmPluginManifest {
            plugin_id: "kv-demo".into(),
            version: "1.1.0".into(),
            entrypoint: "handle".into(),
            allowed_capabilities: BTreeSet::from(["db.read".to_string(), "db.write".to_string()]),
            max_memory_mb: 4,
            max_fuel: 1_000_000,
            description: "Host KV RW plugin".into(),
        };
        let bundle_rw = compute_signed_plugin_digest(&manifest_rw, HOST_KV_PLUGIN_WAT.as_bytes());
        let sig_rw = ArtifactSignatureEnvelope::sign(
            &signer.key_id,
            &signer.org_id,
            &signer.ed25519_pubkey,
            &signer.ed25519_privkey,
            &bundle_rw.oci_digest(),
        )
        .unwrap();
        cas.put_verified_blob(
            "plugins",
            "blobs/",
            bytes::Bytes::from_static(HOST_KV_PLUGIN_WAT.as_bytes()),
        )
        .await
        .unwrap();
        reg.install_signed(
            manifest_rw,
            HOST_KV_PLUGIN_WAT.as_bytes().to_vec(),
            Some(&sig_rw),
            &policy,
            false,
        )
        .unwrap();

        // 5. Simulate FULL DAEMON RESTART with brand-new empty WasmPluginRegistry!
        let reg_after_restart = WasmPluginRegistry::with_persistence(manifest_path.clone());
        assert!(reg_after_restart.list().is_empty());
        let (restored, rejected) = reg_after_restart
            .restore_from_cas(&cas, &policy, false)
            .await
            .unwrap();
        assert_eq!(restored, 1);
        assert!(rejected.is_empty());

        // 6. Invoke restored plugin -> writes to REAL NexusDb via `nexus::kv_put` and reads back via `nexus::kv_get`!
        let res = reg_after_restart
            .invoke_with_host(
                "kv-demo",
                b"Persisted-In-NexusDb!",
                None,
                PluginHostContext {
                    nexus_db: Some(ndb.clone()),
                },
            )
            .unwrap();
        assert_eq!(res.transport_mode, "shared_memory_zero_copy");
        assert_eq!(res.output_bytes, b"Persisted-In-NexusDb!");
        assert_eq!(
            ndb.kv_get_raw("plugins", "kv-demo", "greeting").unwrap(),
            Some(b"Persisted-In-NexusDb!".to_vec())
        );

        // 7. OFFLINE SIGNER REVOCATION: revoke signer in live ArtifactTrustPolicy -> restart MUST reject plugin!
        let mut revoked_policy = policy.clone();
        revoked_policy
            .scoped_signers
            .get_mut(&signer_pub.key_id)
            .unwrap()
            .revoked = true;
        let reg_after_revoke = WasmPluginRegistry::with_persistence(manifest_path.clone());
        let (rev_restored, rev_rejected) = reg_after_revoke
            .restore_from_cas(&cas, &revoked_policy, false)
            .await
            .unwrap();
        assert_eq!(rev_restored, 0, "Revoked signer's plugin MUST NOT restore after restart!");
        assert_eq!(rev_rejected, vec!["kv-demo".to_string()]);
        assert!(reg_after_revoke.list().is_empty());
        // Live invocation re-check against revoked policy MUST also fail closed!
        assert!(
            reg_after_restart
                .verify_installed_against_policy("kv-demo", &revoked_policy, false)
                .is_err(),
            "Live verification against revoked signer policy MUST fail closed!"
        );

        // 8. ON-DISK CATALOG TAMPERING (even if attacker recomputes bundle_blake3!) MUST fail signature re-verification!
        let mut catalog_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        catalog_json["plugins"]["kv-demo"]["manifest"]["allowed_capabilities"] =
            serde_json::json!(["db.read", "db.write", "sys.clock"]);
        let tampered_manifest: WasmPluginManifest =
            serde_json::from_value(catalog_json["plugins"]["kv-demo"]["manifest"].clone()).unwrap();
        let fake_bundle = compute_signed_plugin_digest(&tampered_manifest, HOST_KV_PLUGIN_WAT.as_bytes());
        catalog_json["plugins"]["kv-demo"]["bundle_blake3"] =
            serde_json::json!(fake_bundle.blake3);
        std::fs::write(&manifest_path, serde_json::to_vec_pretty(&catalog_json).unwrap()).unwrap();
        let reg_after_tamper = WasmPluginRegistry::with_persistence(manifest_path.clone());
        let (tamp_restored, tamp_rejected) = reg_after_tamper
            .restore_from_cas(&cas, &policy, false)
            .await
            .unwrap();
        assert_eq!(
            tamp_restored, 0,
            "On-disk catalog tamper with recomputed digest MUST fail Ed25519 signature re-verification!"
        );
        assert_eq!(tamp_rejected, vec!["kv-demo".to_string()]);

        let _ = SHM_XOR_PLUGIN_WAT;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn post_quantum_ml_dsa_65_plugin_signature_and_offline_revocation_on_restart() {
        use crate::security::crypto::{generate_signing_keypair, SignatureAlgorithm};
        let dir = std::env::temp_dir().join(format!("nexus_plugin_mldsa_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let (pq_sk, pq_pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa65).unwrap();
        let mut policy = ArtifactTrustPolicy::default();
        policy.require_signature = true;
        policy.scoped_signers.insert(
            "signer-pq-65".into(),
            crate::artifact::ScopedArtifactSigner {
                pubkey_b64: pq_pk.clone(),
                sig_alg: SignatureAlgorithm::MlDsa65,
                scope: ArtifactSignerScope {
                    allowed_orgs: BTreeSet::from(["org-aerea".into()]),
                    allowed_artifact_types: BTreeSet::from([NEXUS_WASM_PLUGIN_ARTIFACT_TYPE.into()]),
                },
                revoked: false,
            },
        );

        let manifest_path = dir.join("plugins_manifest.json");
        let ndb = nexus_db::NexusDb::open_disk(dir.join("nexus.db")).unwrap();
        let db_arc = std::sync::Arc::new(crate::db::Database::from_nexus_db(ndb));
        let bb = std::sync::Arc::new(
            crate::storage::BlobBridge::new_in(db_arc, &dir.join("cas"))
                .await
                .unwrap(),
        );
        let cas = CasStore::new(bb);
        let reg = WasmPluginRegistry::with_persistence(manifest_path.clone());

        let manifest = WasmPluginManifest {
            plugin_id: "pq-xor".into(),
            version: "1.0.0".into(),
            entrypoint: "handle".into(),
            allowed_capabilities: BTreeSet::from(["transform.xor".into()]),
            max_memory_mb: 4,
            max_fuel: 1_000_000,
            description: "ML-DSA-65 signed plugin".into(),
        };
        let bundle = compute_signed_plugin_digest(&manifest, SHM_XOR_PLUGIN_WAT.as_bytes());
        let pq_sig = ArtifactSignatureEnvelope::sign_with_alg(
            SignatureAlgorithm::MlDsa65,
            "signer-pq-65",
            "org-aerea",
            &pq_pk,
            &pq_sk,
            &bundle.oci_digest(),
        )
        .unwrap();

        cas.put_verified_blob(
            "plugins",
            "blobs/",
            bytes::Bytes::from_static(SHM_XOR_PLUGIN_WAT.as_bytes()),
        )
        .await
        .unwrap();
        reg.install_signed(
            manifest,
            SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(),
            Some(&pq_sig),
            &policy,
            false,
        )
        .expect("ML-DSA-65 signed plugin must install cleanly");

        // Restart with active ML-DSA-65 signer -> restores cleanly!
        let reg2 = WasmPluginRegistry::with_persistence(manifest_path.clone());
        let (ok_cnt, rej) = reg2.restore_from_cas(&cas, &policy, false).await.unwrap();
        assert_eq!(ok_cnt, 1);
        assert!(rej.is_empty());

        // Revoke ML-DSA-65 signer offline -> restart MUST fail closed!
        let mut revoked = policy.clone();
        revoked.scoped_signers.get_mut("signer-pq-65").unwrap().revoked = true;
        let reg3 = WasmPluginRegistry::with_persistence(manifest_path.clone());
        let (rev_cnt, rev_rej) = reg3.restore_from_cas(&cas, &revoked, false).await.unwrap();
        assert_eq!(rev_cnt, 0);
        assert_eq!(rev_rej, vec!["pq-xor".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn transactional_plugin_persistence_failure_injection_crash_and_concurrency() {
        let dir = std::env::temp_dir().join(format!("nexus_plugin_tx_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let policy = ArtifactTrustPolicy::default();

        // 1. Catalog WRITE FAILURE on install: point manifest path inside a regular file (impossible parent dir)
        let blocker_file = dir.join("not_a_dir");
        std::fs::write(&blocker_file, b"block").unwrap();
        let bad_reg = WasmPluginRegistry::with_persistence(blocker_file.join("plugins_manifest.json"));
        let mk_manifest = |id: &str| WasmPluginManifest {
            plugin_id: id.into(),
            version: "1.0.0".into(),
            entrypoint: "handle".into(),
            allowed_capabilities: BTreeSet::new(),
            max_memory_mb: 4,
            max_fuel: 1_000_000,
            description: "tx test".into(),
        };
        assert!(
            bad_reg
                .install_signed(mk_manifest("fail-install"), SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(), None, &policy, true)
                .is_err(),
            "Install MUST fail when catalog cannot be persisted"
        );
        assert!(
            bad_reg.list().is_empty(),
            "Failed persistence MUST leave live registry empty (transactional!)"
        );

        // 2. Interrupted crash `.tmp` recovery + uninstall persistence failure consistency
        let good_path = dir.join("plugins_manifest.json");
        let ndb = nexus_db::NexusDb::open_disk(dir.join("nexus.db")).unwrap();
        let db_arc = std::sync::Arc::new(crate::db::Database::from_nexus_db(ndb));
        let bb = std::sync::Arc::new(
            crate::storage::BlobBridge::new_in(db_arc, &dir.join("cas"))
                .await
                .unwrap(),
        );
        let cas = CasStore::new(bb);
        cas.put_verified_blob(
            "plugins",
            "blobs/",
            bytes::Bytes::from_static(SHM_XOR_PLUGIN_WAT.as_bytes()),
        )
        .await
        .unwrap();

        let reg = std::sync::Arc::new(WasmPluginRegistry::with_persistence(good_path.clone()));
        reg.install_signed(mk_manifest("p-base"), SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(), None, &policy, true)
            .unwrap();
        // Simulate process kill leaving a corrupt partial `.json.tmp` behind during next op!
        std::fs::write(good_path.with_extension("json.tmp"), b"{corrupt-partial-crash").unwrap();
        let after_crash = WasmPluginRegistry::with_persistence(good_path.clone());
        let (restored, rej) = after_crash.restore_from_cas(&cas, &policy, true).await.unwrap();
        assert_eq!(restored, 1);
        assert!(rej.is_empty());
        assert_eq!(after_crash.list()[0].manifest.plugin_id, "p-base");

        // 3. Failure-injection on UNINSTALL: replace target path with a non-empty directory so rename fails!
        let uninstall_dir = dir.join("uninstall_fail");
        std::fs::create_dir_all(&uninstall_dir).unwrap();
        let u_path = uninstall_dir.join("plugins_manifest.json");
        let u_reg = WasmPluginRegistry::with_persistence(u_path.clone());
        u_reg
            .install_signed(mk_manifest("p-keep"), SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(), None, &policy, true)
            .unwrap();
        std::fs::remove_file(&u_path).unwrap();
        std::fs::create_dir_all(u_path.join("nested")).unwrap(); // makes atomic rename over `u_path` fail!
        assert!(
            u_reg.uninstall("p-keep").is_err(),
            "Uninstall MUST fail when atomic rename fails"
        );
        assert_eq!(
            u_reg.list().len(),
            1,
            "Failed uninstall persistence MUST preserve plugin in live registry (no divergence!)"
        );

        // 4. Multi-threaded CONCURRENT install + uninstall: live registry and on-disk catalog MUST agree 100%!
        let mut handles = Vec::new();
        for t in 0..8usize {
            let r = reg.clone();
            let pol = policy.clone();
            handles.push(std::thread::spawn(move || {
                let id = format!("conc-{}", t);
                let m = WasmPluginManifest {
                    plugin_id: id.clone(),
                    version: "1.0.0".into(),
                    entrypoint: "handle".into(),
                    allowed_capabilities: BTreeSet::new(),
                    max_memory_mb: 4,
                    max_fuel: 1_000_000,
                    description: "conc".into(),
                };
                r.install_signed(m, SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(), None, &pol, true)
                    .unwrap();
                if t % 2 == 0 {
                    r.uninstall(&id).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let live_ids: BTreeSet<String> = reg.list().into_iter().map(|p| p.manifest.plugin_id).collect();
        let disk_cat: PersistedPluginCatalog =
            serde_json::from_slice(&std::fs::read(&good_path).unwrap()).unwrap();
        let disk_ids: BTreeSet<String> = disk_cat.plugins.keys().cloned().collect();
        assert_eq!(
            live_ids, disk_ids,
            "After concurrent install/remove, live registry and persisted catalog MUST match identically!"
        );
        assert_eq!(live_ids.len(), 5); // p-base + 4 odd conc-* plugins!
        let _ = std::fs::remove_dir_all(&dir);
    }
}
