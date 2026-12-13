//! Signed Portable WASM Runtime Plugin Manager (`#[cfg(feature = "runtime-wasm")]`)
//!
//! Architectural contract (Zero-Trust Extensibility):
//! - Third-party runtime extensions are portable, sandboxed **WASM modules/components**, NEVER
//!   unrestricted native `.so`/`.dll` libraries loaded into the daemon's address space.
//! - Every plugin MUST carry a cryptographic signature (`ArtifactSignatureEnvelope`) verified
//!   against the cluster's authoritative OpenRaft `SYS_KEY_REGISTRY` before activation.
//! - Unsigned, tampered, wrong-org, or revoked-signer plugins are rejected fail-closed.
//! - Every invocation enforces declared `allowed_capabilities`, `max_memory_mb`, and `max_fuel`,
//!   and uses **true `wasmtime::SharedMemory` zero-copy transport** whenever the plugin imports
//!   `("env", "memory")` as shared memory!

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use crate::artifact::{ArtifactSignatureEnvelope, ArtifactTrustPolicy, DualDigest};
use crate::execution::wasm::execute_wasm_shared_memory_zero_copy;
use crate::security::now_ms;

pub const NEXUS_WASM_PLUGIN_ARTIFACT_TYPE: &str = "application/vnd.aerea.nexus.plugin.v1+wasm";

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledWasmPluginInfo {
    pub manifest: WasmPluginManifest,
    pub cid_blake3: String,
    pub sha256: String,
    pub signer_id: String,
    pub org_id: String,
    pub uses_shared_memory: bool,
    pub size_bytes: usize,
    pub installed_at_ms: u64,
    pub invocations: u64,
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
    pub transport_mode: String,
    pub output_bytes: Vec<u8>,
    pub fuel_consumed: u64,
    pub elapsed_us: u64,
}

/// Live hot-loadable signed WASM plugin registry embedded in `NexusNodeDaemon`.
pub struct WasmPluginRegistry {
    plugins: RwLock<BTreeMap<String, LoadedWasmPlugin>>,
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
        }
    }

    /// Cryptographically verify, compile-validate, and hot-install (or hot-upgrade) a signed WASM
    /// plugin WITHOUT restarting the daemon.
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

        let digest = DualDigest::compute_bytes(&wasm_bytes);
        let (signer_id, org_id) = if allow_unsigned_dev && signature.is_none() {
            ("dev-unsigned".to_string(), "dev".to_string())
        } else {
            trust_policy.verify_provenance_scoped(
                &digest,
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

        // Compile & validate Wasm module BEFORE activating!
        let mut cfg = wasmtime::Config::new();
        cfg.consume_fuel(true);
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        let engine = wasmtime::Engine::new(&cfg)
            .map_err(|e| anyhow!("Wasmtime plugin engine init failed: {}", e))?;
        let module = wasmtime::Module::new(&engine, &wasm_bytes)
            .map_err(|e| anyhow!("WASM plugin compilation failed: {}", e))?;

        let uses_shared_memory = module.imports().any(|imp| {
            imp.module() == "env"
                && imp.name() == "memory"
                && matches!(imp.ty(), wasmtime::ExternType::Memory(mt) if mt.is_shared())
        });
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
            cid_blake3: digest.blake3.clone(),
            sha256: digest.sha256.clone(),
            signer_id,
            org_id,
            uses_shared_memory,
            size_bytes: wasm_bytes.len(),
            installed_at_ms: now_ms(),
            invocations: 0,
        };

        let mut guard = self
            .plugins
            .write()
            .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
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
        let mut guard = self
            .plugins
            .write()
            .map_err(|_| anyhow!("WasmPluginRegistry lock poisoned"))?;
        guard
            .remove(plugin_id)
            .map(|p| p.info)
            .ok_or_else(|| anyhow!("Plugin '{}' is not installed", plugin_id))
    }

    /// Invoke an installed WASM plugin with capability fencing, fuel metering, and shared-memory
    /// zero-copy execution when imported.
    pub fn invoke(
        &self,
        plugin_id: &str,
        input: &[u8],
        required_capability: Option<&str>,
    ) -> Result<PluginInvokeResult> {
        let (manifest, cid, uses_shm, wasm_bytes) = {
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
                p.info.uses_shared_memory,
                p.wasm_bytes.clone(),
            )
        };

        let result = if uses_shm {
            let r = execute_wasm_shared_memory_zero_copy(
                &wasm_bytes,
                &manifest.entrypoint,
                input,
                manifest.max_memory_mb,
                manifest.max_fuel,
            )?;
            PluginInvokeResult {
                plugin_id: manifest.plugin_id.clone(),
                version: manifest.version.clone(),
                cid_blake3: cid,
                transport_mode: r.transport_mode.to_string(),
                output_bytes: r.output_bytes,
                fuel_consumed: r.fuel_consumed,
                elapsed_us: r.elapsed_us,
            }
        } else {
            execute_linear_memory_plugin(&manifest, &cid, &wasm_bytes, input)?
        };

        if let Ok(mut guard) = self.plugins.write() {
            if let Some(p) = guard.get_mut(plugin_id) {
                p.info.invocations = p.info.invocations.saturating_add(1);
            }
        }
        Ok(result)
    }
}

fn execute_linear_memory_plugin(
    manifest: &WasmPluginManifest,
    cid: &str,
    wasm_bytes: &[u8],
    input: &[u8],
) -> Result<PluginInvokeResult> {
    let started = std::time::Instant::now();
    let mut cfg = wasmtime::Config::new();
    cfg.consume_fuel(true);
    let engine = wasmtime::Engine::new(&cfg).map_err(|e| anyhow!("{}", e))?;
    let module = wasmtime::Module::new(&engine, wasm_bytes).map_err(|e| anyhow!("{}", e))?;
    let limits = wasmtime::StoreLimitsBuilder::new()
        .memory_size((manifest.max_memory_mb.max(1) as usize).saturating_mul(1024 * 1024))
        .instances(4)
        .build();
    let mut store = wasmtime::Store::new(&engine, limits);
    store.limiter(|l| l);
    let budget = manifest.max_fuel.max(10_000);
    store.set_fuel(budget).map_err(|e| anyhow!("{}", e))?;
    let linker = wasmtime::Linker::new(&engine);
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| anyhow!("{}", e))?;
    let mem = instance
        .get_memory(&mut store, "memory")
        .ok_or_else(|| anyhow!("Linear plugin '{}' must export `memory`", manifest.plugin_id))?;
    if input.len() > mem.data_size(&store) {
        anyhow::bail!("Input exceeds plugin linear memory size");
    }
    mem.write(&mut store, 0, input).map_err(|e| anyhow!("{}", e))?;
    let func = instance
        .get_typed_func::<(i32, i32), i32>(&mut store, &manifest.entrypoint)
        .map_err(|e| anyhow!("{}", e))?;
    let out_len = func
        .call(&mut store, (0i32, input.len() as i32))
        .map_err(|e| anyhow!("{}", e))?;
    if out_len < 0 || (out_len as usize) > mem.data_size(&store) {
        anyhow::bail!("Plugin returned invalid output length {}", out_len);
    }
    let mut out = vec![0u8; out_len as usize];
    mem.read(&store, 0, &mut out).map_err(|e| anyhow!("{}", e))?;
    let fuel_consumed = budget.saturating_sub(store.get_fuel().unwrap_or(0));
    Ok(PluginInvokeResult {
        plugin_id: manifest.plugin_id.clone(),
        version: manifest.version.clone(),
        cid_blake3: cid.to_string(),
        transport_mode: "linear_memory_bounded".to_string(),
        output_bytes: out,
        fuel_consumed,
        elapsed_us: started.elapsed().as_micros() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{init_artifact_signer_identity, ArtifactSignerScope};

    /// Real WAT module importing `wasmtime::SharedMemory` and XOR-transforming bytes in place
    /// (zero host↔guest copy!).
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

    #[test]
    fn signed_wasm_shared_memory_plugin_install_verify_invoke_capability_and_uninstall() {
        let dir = std::env::temp_dir().join(format!("nexus_plugin_test_{}", uuid::Uuid::new_v4()));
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

        let reg = WasmPluginRegistry::new();
        let manifest = WasmPluginManifest {
            plugin_id: "xor-codec".into(),
            version: "1.0.0".into(),
            entrypoint: "handle".into(),
            allowed_capabilities: BTreeSet::from(["transform.xor".to_string()]),
            max_memory_mb: 4,
            max_fuel: 1_000_000,
            description: "Zero-copy shared-memory XOR codec plugin".into(),
        };

        // 1. Unsigned plugin MUST be rejected fail-closed!
        assert!(
            reg.install_signed(manifest.clone(), SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(), None, &policy, false)
                .is_err(),
            "Unsigned WASM plugin must be rejected when allow_unsigned_dev=false"
        );

        // 2. Sign digest and install!
        let digest = DualDigest::compute_bytes(SHM_XOR_PLUGIN_WAT.as_bytes());
        let sig = ArtifactSignatureEnvelope::sign(
            &signer.key_id,
            &signer.org_id,
            &signer.ed25519_pubkey,
            &signer.ed25519_privkey,
            &digest.oci_digest(),
        )
        .unwrap();

        let info = reg
            .install_signed(
                manifest.clone(),
                SHM_XOR_PLUGIN_WAT.as_bytes().to_vec(),
                Some(&sig),
                &policy,
                false,
            )
            .expect("Signed shared-memory WASM plugin must install cleanly");
        assert!(info.uses_shared_memory);

        // 3. Unauthorized capability MUST be blocked!
        assert!(reg
            .invoke("xor-codec", b"hello", Some("net.egress"))
            .is_err());

        // 4. Authorized invocation runs via `shared_memory_zero_copy`!
        let res = reg
            .invoke("xor-codec", b"Nexus-IO ZCZS!", Some("transform.xor"))
            .unwrap();
        assert_eq!(res.transport_mode, "shared_memory_zero_copy");
        let expected: Vec<u8> = b"Nexus-IO ZCZS!".iter().map(|b| b ^ 0x5A).collect();
        assert_eq!(res.output_bytes, expected);
        assert!(res.fuel_consumed > 0);

        // 5. Hot-unload without daemon restart!
        let removed = reg.uninstall("xor-codec").unwrap();
        assert_eq!(removed.invocations, 1);
        assert!(reg.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
