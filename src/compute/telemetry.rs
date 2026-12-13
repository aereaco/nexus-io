use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sysinfo::{Disks, System};

fn default_vram_measured() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    pub vram_total: u64,
    pub vram_free: u64,
    /// `true` when reported by hardware telemetry (NVML/`nvidia-smi`); `false` when derived from
    /// portable `wgpu` adapter buffer-binding limits (honestly marked as upper-bound estimate).
    #[serde(default = "default_vram_measured")]
    pub vram_measured: bool,
    #[serde(default)]
    pub backend: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeResources {
    pub cpu_cores: u32,
    #[serde(default)]
    pub cpu_load_pct: u32,
    pub memory_total: u64,
    pub memory_free: u64,
    #[serde(default)]
    pub storage_total: u64,
    #[serde(default)]
    pub storage_free: u64,
    #[serde(default)]
    pub gpus: Vec<GpuInfo>,
    #[serde(default)]
    pub is_green: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub timestamp: i64,
}

impl NodeResources {
    pub fn scan() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();

        // 1. Core CPU & Memory Telemetry
        let cpu_cores = System::physical_core_count().unwrap_or(1).max(1) as u32;
        let cpu_load_pct = (sys.global_cpu_usage().clamp(0.0, 100.0) as u32).min(100);
        let memory_total = sys.total_memory();
        let memory_free = sys.available_memory().max(sys.free_memory());

        // 2. Storage Telemetry (Available disk capacity across active volumes)
        let disks = Disks::new_with_refreshed_list();
        let mut storage_total: u64 = 0;
        let mut storage_free: u64 = 0;
        for d in &disks {
            storage_total = storage_total.saturating_add(d.total_space());
            storage_free = storage_free.saturating_add(d.available_space());
        }

        // 3. GPU Telemetry: NVML (`ops-gpu`) -> vendor-neutral `wgpu` (`exec-gpu`: Vulkan/DX12/Metal
        //    covering NVIDIA, AMD, Intel, Apple Silicon) -> `nvidia-smi` fallback in `core`.
        #[allow(unused_mut)]
        let mut gpus = vec![];
        #[cfg(all(feature = "ops-gpu", not(any(target_os = "android", target_os = "ios"))))]
        if let Ok(nvml) = nvml_wrapper::Nvml::init() {
            if let Ok(count) = nvml.device_count() {
                for i in 0..count {
                    if let Ok(device) = nvml.device_by_index(i) {
                        let name = device.name().unwrap_or_else(|_| "Unknown GPU".to_string());
                        let mem = device.memory_info().map(|m| (m.total, m.free)).unwrap_or((0, 0));

                        gpus.push(GpuInfo {
                            name,
                            vram_total: mem.0,
                            vram_free: mem.1,
                            vram_measured: true,
                            backend: Some("NVML".to_string()),
                        });
                    }
                }
            }
        }
        #[cfg(feature = "exec-gpu")]
        if gpus.is_empty() {
            gpus.extend(crate::compute::gpu_compute::discover_wgpu_gpu_info());
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if gpus.is_empty() {
            if let Ok(out) = std::process::Command::new("nvidia-smi")
                .args([
                    "--query-gpu=name,memory.total,memory.free",
                    "--format=csv,noheader,nounits",
                ])
                .output()
            {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    for line in stdout.lines() {
                        let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                        if parts.len() >= 3 {
                            let total_mb = parts[1].parse::<u64>().unwrap_or(0);
                            let free_mb = parts[2].parse::<u64>().unwrap_or(0);
                            if total_mb > 0 {
                                gpus.push(GpuInfo {
                                    name: parts[0].to_string(),
                                    vram_total: total_mb.saturating_mul(1024 * 1024),
                                    vram_free: free_mb.saturating_mul(1024 * 1024),
                                    vram_measured: true,
                                    backend: Some("nvidia-smi".to_string()),
                                });
                            }
                        }
                    }
                }
            }
        }

        // 4. Sustainability Flag & Node Capability Labels
        let is_green = std::env::var("NEXUS_GREEN").map(|v| v == "1").unwrap_or(false);
        let mut labels = BTreeMap::new();
        labels.insert("os".to_string(), std::env::consts::OS.to_string());
        labels.insert("arch".to_string(), std::env::consts::ARCH.to_string());
        if !gpus.is_empty() {
            labels.insert("gpu".to_string(), "true".to_string());
        }
        if storage_free > 0 {
            labels.insert("persistent".to_string(), "true".to_string());
        }
        if is_green {
            labels.insert("green".to_string(), "true".to_string());
        }

        Self {
            cpu_cores,
            cpu_load_pct,
            memory_total,
            memory_free,
            storage_total,
            storage_free,
            gpus,
            is_green,
            labels,
            timestamp: chrono::Utc::now().timestamp(),
        }
    }

    pub fn total_vram_total_mb(&self) -> u64 {
        self.gpus.iter().map(|g| g.vram_total / 1024 / 1024).sum()
    }

    pub fn total_vram_free_mb(&self) -> u64 {
        self.gpus.iter().map(|g| g.vram_free / 1024 / 1024).sum()
    }

    /// Combine real hardware telemetry with explicit daemon capacity ceilings, GPU declarations,
    /// sustainability flag, and operator labels.
    pub fn with_daemon_overrides(
        mut self,
        cpu_cores: u32,
        ram_mb: u64,
        advertised_gpus: Option<&[GpuInfo]>,
        is_green_override: Option<bool>,
        extra_labels: &BTreeMap<String, String>,
    ) -> Self {
        if cpu_cores > 0 {
            self.cpu_cores = cpu_cores;
        }
        if ram_mb > 0 {
            let bytes = ram_mb.saturating_mul(1024 * 1024);
            let prev_total = self.memory_total;
            self.memory_total = bytes;
            if prev_total == 0 && self.memory_free == 0 {
                // Synthetic / unscanned resource struct initialized strictly from daemon config
                self.memory_free = bytes;
            } else {
                // Cap observed host free memory at the configured daemon ceiling; never inflate!
                self.memory_free = self.memory_free.min(bytes);
            }
        }
        if let Some(gpus) = advertised_gpus {
            self.gpus = gpus.to_vec();
        }
        if let Some(g) = is_green_override {
            self.is_green = g;
        }
        if self.gpus.is_empty() {
            self.labels.remove("gpu");
        } else {
            self.labels.insert("gpu".to_string(), "true".to_string());
        }
        if self.is_green {
            self.labels.insert("green".to_string(), "true".to_string());
        } else {
            self.labels.remove("green");
        }
        for (k, v) in extra_labels {
            self.labels.insert(k.clone(), v.clone());
        }
        self
    }

    pub fn memory_free_mb(&self) -> u64 {
        self.memory_free / 1024 / 1024
    }

    pub fn storage_free_mb(&self) -> u64 {
        self.storage_free / 1024 / 1024
    }

    /// Project live CPU/RAM/Storage/GPU telemetry into the `pinned` `nexus::system` `sys::gpu` table.
    pub async fn project_to_state(
        &self,
        engine: &dyn crate::db::StateEngine,
        node_id: &str,
    ) -> anyhow::Result<()> {
        let total_vram_free: u64 = self.gpus.iter().map(|g| g.vram_free).sum();
        let total_vram: u64 = self.gpus.iter().map(|g| g.vram_total).sum();
        let surql = "DEFINE TABLE IF NOT EXISTS `sys::gpu` SCHEMALESS;
                     UPSERT type::record('sys::gpu', $id) SET
                         node_id = $id,
                         cpu_cores = $cpu,
                         cpu_load_pct = $cpu_load,
                         memory_total = $mem_total,
                         memory_free = $mem_free,
                         storage_total = $disk_total,
                         storage_free = $disk_free,
                         vram_total = $vram_total,
                         vram_free = $vram_free,
                         is_green = $green,
                         updated_at = time::now();";
        let bindings = vec![
            ("id".to_string(), nexus_db::Value::String(node_id.to_string())),
            ("cpu".to_string(), nexus_db::Value::Int(self.cpu_cores as i64)),
            ("cpu_load".to_string(), nexus_db::Value::Int(self.cpu_load_pct as i64)),
            ("mem_total".to_string(), nexus_db::Value::Int(self.memory_total as i64)),
            ("mem_free".to_string(), nexus_db::Value::Int(self.memory_free as i64)),
            ("disk_total".to_string(), nexus_db::Value::Int(self.storage_total as i64)),
            ("disk_free".to_string(), nexus_db::Value::Int(self.storage_free as i64)),
            ("vram_total".to_string(), nexus_db::Value::Int(total_vram as i64)),
            ("vram_free".to_string(), nexus_db::Value::Int(total_vram_free as i64)),
            ("green".to_string(), nexus_db::Value::Bool(self.is_green)),
        ];
        engine.query_scoped("nexus", "system", surql, bindings).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_resources(total_mb: u64, free_mb: u64) -> NodeResources {
        NodeResources {
            cpu_cores: 8,
            cpu_load_pct: 25,
            memory_total: total_mb * 1024 * 1024,
            memory_free: free_mb * 1024 * 1024,
            storage_total: 100 * 1024 * 1024 * 1024,
            storage_free: 50 * 1024 * 1024 * 1024,
            gpus: vec![],
            is_green: false,
            labels: BTreeMap::new(),
            timestamp: 0,
        }
    }

    #[test]
    fn daemon_ram_override_caps_free_memory_and_never_inflates() {
        let empty = BTreeMap::new();

        // Ceiling below total AND above free: free MUST stay at observed 2048 MiB (never inflated to 8192 MiB!)
        let capped_high = sample_resources(16384, 2048).with_daemon_overrides(0, 8192, None, None, &empty);
        assert_eq!(capped_high.memory_total, 8192 * 1024 * 1024);
        assert_eq!(capped_high.memory_free_mb(), 2048);

        // Ceiling below both total AND free: free MUST clamp down to ceiling (4096 MiB)
        let capped_low = sample_resources(16384, 10240).with_daemon_overrides(0, 4096, None, None, &empty);
        assert_eq!(capped_low.memory_total, 4096 * 1024 * 1024);
        assert_eq!(capped_low.memory_free_mb(), 4096);

        // Ceiling above host total: free MUST stay at observed 3072 MiB (never inflated to 32768 MiB!)
        let above_host = sample_resources(8192, 3072).with_daemon_overrides(0, 32768, None, None, &empty);
        assert_eq!(above_host.memory_total, 32768 * 1024 * 1024);
        assert_eq!(above_host.memory_free_mb(), 3072);

        // Zero RAM override leaves observed memory untouched
        let unchanged = sample_resources(16384, 6144).with_daemon_overrides(4, 0, None, Some(true), &empty);
        assert_eq!(unchanged.cpu_cores, 4);
        assert_eq!(unchanged.memory_total, 16384 * 1024 * 1024);
        assert_eq!(unchanged.memory_free_mb(), 6144);
        assert!(unchanged.is_green);
        assert_eq!(unchanged.labels.get("green").map(String::as_str), Some("true"));

        // Synthetic zero-initialized struct adopts override as initial free capacity
        let synthetic = sample_resources(0, 0).with_daemon_overrides(2, 2048, None, None, &empty);
        assert_eq!(synthetic.memory_total, 2048 * 1024 * 1024);
        assert_eq!(synthetic.memory_free_mb(), 2048);
    }
}
