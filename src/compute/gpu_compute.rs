//! Vendor-Neutral Distributed GPU Compute Engine (`#[cfg(feature = "exec-gpu")]`) +
//! Zero-Copy Binary Mesh Framing (`NXGP` v1 — always compiled in `core` for mesh routing).
//!
//! Architecture:
//! - Uses `wgpu` (Vulkan on Linux/Android/Windows, DirectX 12 on Windows, Metal on macOS/iOS) so
//!   **every** GPU vendor (NVIDIA, AMD, Intel, Apple Silicon, plus software Vulkan/WARP fallback)
//!   is a first-class distributed compute resource in Nexus-IO — never locked to NVIDIA-only CUDA.
//! - Binary mesh protocol `NXGP` v1 transfers raw WGSL shader bytes + raw input/output tensor/buffer
//!   bytes directly over `/mesh/v1/compute/gpu/run` with ZERO Base64 or JSON wrapping.

use anyhow::{anyhow, Result};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

pub const NXGP_MAGIC: [u8; 4] = *b"NXGP";
pub const NXGP_VERSION: u16 = 1;
pub const NXGP_REQ_HEADER_LEN: usize = 40;
pub const NXGP_RESP_HEADER_LEN: usize = 28;
pub const NXGP_FLAG_ALLOW_FALLBACK: u16 = 1 << 0;

pub const MAX_GPU_SHADER_BYTES: usize = 256 * 1024;
pub const MAX_GPU_BUFFER_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuAdapterSummary {
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub device_type: String,
    pub backend: String,
    pub driver: String,
    pub driver_info: String,
    pub max_storage_buffer_binding_size: u64,
    pub max_compute_invocations_per_workgroup: u32,
    pub estimated_vram_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct GpuComputeDispatch {
    pub entry_point: String,
    pub wgsl_source: String,
    pub input_bytes: Bytes,
    pub output_len: usize,
    pub workgroups: [u32; 3],
    pub allow_fallback_adapter: bool,
}

#[derive(Debug, Clone)]
pub struct GpuComputeResult {
    pub output_bytes: Bytes,
    pub adapter_name: String,
    pub backend: String,
    pub elapsed_us: u64,
}

/// Encode a GPU compute dispatch into a compact, zero-Base64 `NXGP` v1 binary mesh frame.
pub fn encode_nxgp_request(req: &GpuComputeDispatch) -> Result<Bytes> {
    let entry = req.entry_point.as_bytes();
    let wgsl = req.wgsl_source.as_bytes();
    if entry.is_empty() || entry.len() > 256 {
        anyhow::bail!("GPU shader entry_point must be 1..=256 bytes");
    }
    if wgsl.is_empty() || wgsl.len() > MAX_GPU_SHADER_BYTES {
        anyhow::bail!(
            "GPU WGSL shader length {} out of bounds (1..={})",
            wgsl.len(),
            MAX_GPU_SHADER_BYTES
        );
    }
    if req.input_bytes.len() > MAX_GPU_BUFFER_BYTES || req.output_len > MAX_GPU_BUFFER_BYTES {
        anyhow::bail!("GPU buffer size exceeds {} byte safety cap", MAX_GPU_BUFFER_BYTES);
    }
    if req.workgroups[0] == 0 || req.workgroups[1] == 0 || req.workgroups[2] == 0 {
        anyhow::bail!("GPU workgroups (x, y, z) must each be >= 1");
    }

    let flags = if req.allow_fallback_adapter {
        NXGP_FLAG_ALLOW_FALLBACK
    } else {
        0
    };
    let total = NXGP_REQ_HEADER_LEN + entry.len() + wgsl.len() + req.input_bytes.len();
    let mut buf = BytesMut::with_capacity(total);
    buf.put_slice(&NXGP_MAGIC);
    buf.put_u16_le(NXGP_VERSION);
    buf.put_u16_le(flags);
    buf.put_u32_le(req.workgroups[0]);
    buf.put_u32_le(req.workgroups[1]);
    buf.put_u32_le(req.workgroups[2]);
    buf.put_u32_le(req.output_len as u32);
    buf.put_u32_le(entry.len() as u32);
    buf.put_u32_le(wgsl.len() as u32);
    buf.put_u32_le(req.input_bytes.len() as u32);
    buf.put_u32_le(0); // reserved
    buf.put_slice(entry);
    buf.put_slice(wgsl);
    buf.put_slice(&req.input_bytes);
    Ok(buf.freeze())
}

/// Zero-copy decode of an `NXGP` v1 binary mesh request (slices `input_bytes` directly from `Bytes`).
pub fn decode_nxgp_request(raw: Bytes) -> Result<GpuComputeDispatch> {
    if raw.len() < NXGP_REQ_HEADER_LEN {
        anyhow::bail!("NXGP request too short ({} < {})", raw.len(), NXGP_REQ_HEADER_LEN);
    }
    if raw[0..4] != NXGP_MAGIC {
        anyhow::bail!("Invalid NXGP magic");
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != NXGP_VERSION {
        anyhow::bail!("Unsupported NXGP version {} (expected {})", version, NXGP_VERSION);
    }
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    let wx = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let wy = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let wz = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let output_len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
    let entry_len = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
    let wgsl_len = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]) as usize;
    let input_len = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]) as usize;

    let expected = NXGP_REQ_HEADER_LEN
        .checked_add(entry_len)
        .and_then(|v| v.checked_add(wgsl_len))
        .and_then(|v| v.checked_add(input_len))
        .ok_or_else(|| anyhow!("NXGP request length overflow"))?;
    if raw.len() != expected {
        anyhow::bail!("NXGP request length mismatch ({} != {})", raw.len(), expected);
    }
    if wgsl_len == 0 || wgsl_len > MAX_GPU_SHADER_BYTES {
        anyhow::bail!("NXGP WGSL size {} out of bounds", wgsl_len);
    }
    if input_len > MAX_GPU_BUFFER_BYTES || output_len > MAX_GPU_BUFFER_BYTES {
        anyhow::bail!("NXGP buffer size exceeds limit");
    }
    if wx == 0 || wy == 0 || wz == 0 {
        anyhow::bail!("NXGP workgroups must each be >= 1");
    }

    let entry_start = NXGP_REQ_HEADER_LEN;
    let wgsl_start = entry_start + entry_len;
    let input_start = wgsl_start + wgsl_len;
    let entry_point = std::str::from_utf8(&raw[entry_start..wgsl_start])
        .map_err(|e| anyhow!("Invalid UTF-8 entry_point: {}", e))?
        .to_string();
    let wgsl_source = std::str::from_utf8(&raw[wgsl_start..input_start])
        .map_err(|e| anyhow!("Invalid UTF-8 WGSL shader: {}", e))?
        .to_string();
    let input_bytes = raw.slice(input_start..expected);

    Ok(GpuComputeDispatch {
        entry_point,
        wgsl_source,
        input_bytes,
        output_len,
        workgroups: [wx, wy, wz],
        allow_fallback_adapter: (flags & NXGP_FLAG_ALLOW_FALLBACK) != 0,
    })
}

/// Encode a GPU compute result into a raw binary `NXGP` v1 response frame.
pub fn encode_nxgp_response(res: &GpuComputeResult) -> Bytes {
    let adapter = res.adapter_name.as_bytes();
    let backend = res.backend.as_bytes();
    let total = NXGP_RESP_HEADER_LEN + adapter.len() + backend.len() + res.output_bytes.len();
    let mut buf = BytesMut::with_capacity(total);
    buf.put_slice(&NXGP_MAGIC);
    buf.put_u16_le(NXGP_VERSION);
    buf.put_u16_le(0);
    buf.put_u64_le(res.elapsed_us);
    buf.put_u32_le(adapter.len() as u32);
    buf.put_u32_le(backend.len() as u32);
    buf.put_u32_le(res.output_bytes.len() as u32);
    buf.put_slice(adapter);
    buf.put_slice(backend);
    buf.put_slice(&res.output_bytes);
    buf.freeze()
}

/// Zero-copy decode of an `NXGP` v1 binary response (slices `output_bytes` directly from `Bytes`).
pub fn decode_nxgp_response(raw: Bytes) -> Result<GpuComputeResult> {
    if raw.len() < NXGP_RESP_HEADER_LEN {
        anyhow::bail!("NXGP response too short");
    }
    if raw[0..4] != NXGP_MAGIC {
        anyhow::bail!("Invalid NXGP response magic");
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != NXGP_VERSION {
        anyhow::bail!("Unsupported NXGP response version {}", version);
    }
    let elapsed_us = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let adapter_len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
    let backend_len = u32::from_le_bytes(raw[20..24].try_into().unwrap()) as usize;
    let output_len = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;

    let expected = NXGP_RESP_HEADER_LEN
        .checked_add(adapter_len)
        .and_then(|v| v.checked_add(backend_len))
        .and_then(|v| v.checked_add(output_len))
        .ok_or_else(|| anyhow!("NXGP response length overflow"))?;
    if raw.len() != expected {
        anyhow::bail!("NXGP response length mismatch ({} != {})", raw.len(), expected);
    }
    let a_start = NXGP_RESP_HEADER_LEN;
    let b_start = a_start + adapter_len;
    let o_start = b_start + backend_len;
    let adapter_name = std::str::from_utf8(&raw[a_start..b_start])
        .map_err(|e| anyhow!("Invalid UTF-8 adapter name: {}", e))?
        .to_string();
    let backend = std::str::from_utf8(&raw[b_start..o_start])
        .map_err(|e| anyhow!("Invalid UTF-8 backend name: {}", e))?
        .to_string();
    let output_bytes = raw.slice(o_start..expected);
    Ok(GpuComputeResult {
        output_bytes,
        adapter_name,
        backend,
        elapsed_us,
    })
}

/// Enumerate all locally available GPU compute adapters (Vulkan / DX12 / Metal).
#[cfg(feature = "exec-gpu")]
pub fn enumerate_gpu_adapters() -> Vec<GpuAdapterSummary> {
    let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
        backends: wgpu::Backends::PRIMARY,
        ..Default::default()
    });
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for adapter in instance.enumerate_adapters(wgpu::Backends::PRIMARY) {
        let info = adapter.get_info();
        let limits = adapter.limits();
        let key = (info.vendor, info.device, info.name.clone(), format!("{:?}", info.backend));
        if !seen.insert(key) {
            continue;
        }
        // wgpu does not expose live OS VRAM counters (and some Vulkan drivers report `u64::MAX`
        // for `max_buffer_size`); keep `estimated_vram_bytes` honestly `0` rather than fabricating
        // a 512 MiB floor or overflowing to exabytes. Real VRAM is reported via NVML/`nvidia-smi`
        // with `vram_measured = true`.
        let estimated_vram_bytes = 0u64;
        out.push(GpuAdapterSummary {
            name: info.name,
            vendor_id: info.vendor,
            device_id: info.device,
            device_type: format!("{:?}", info.device_type),
            backend: format!("{:?}", info.backend),
            driver: info.driver,
            driver_info: info.driver_info,
            max_storage_buffer_binding_size: limits.max_storage_buffer_binding_size as u64,
            max_compute_invocations_per_workgroup: limits.max_compute_invocations_per_workgroup,
            estimated_vram_bytes,
        });
    }
    out
}

#[cfg(not(feature = "exec-gpu"))]
pub fn enumerate_gpu_adapters() -> Vec<GpuAdapterSummary> {
    Vec::new()
}

/// Probe real kernel-exposed VRAM counters on Linux DRM devices (`/sys/class/drm/card*/device/mem_info_vram_*`)
/// matching PCI vendor/device IDs (supports AMD `amdgpu` and DRM drivers with zero external crates).
#[cfg(all(feature = "exec-gpu", target_os = "linux"))]
fn probe_linux_drm_vram(vendor_id: u32, device_id: u32) -> Option<(u64, u64)> {
    let entries = std::fs::read_dir("/sys/class/drm").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let dev = entry.path().join("device");
        let v_hex = std::fs::read_to_string(dev.join("vendor")).ok()?;
        let d_hex = std::fs::read_to_string(dev.join("device")).ok()?;
        let v = u32::from_str_radix(v_hex.trim().trim_start_matches("0x"), 16).ok()?;
        let d = u32::from_str_radix(d_hex.trim().trim_start_matches("0x"), 16).ok()?;
        if v == vendor_id && d == device_id {
            let total: u64 = std::fs::read_to_string(dev.join("mem_info_vram_total"))
                .ok()?
                .trim()
                .parse()
                .ok()?;
            let used: u64 = std::fs::read_to_string(dev.join("mem_info_vram_used"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            if total > 0 {
                return Some((total, total.saturating_sub(used)));
            }
        }
    }
    None
}

/// Convert discovered `wgpu` adapters into `GpuInfo` telemetry records for 4D placement.
#[cfg(feature = "exec-gpu")]
pub fn discover_wgpu_gpu_info() -> Vec<crate::compute::telemetry::GpuInfo> {
    let mut seen_hw = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for a in enumerate_gpu_adapters() {
        // Prefer real hardware adapters (DiscreteGpu / IntegratedGpu / VirtualGpu) over pure CPU software fallback
        if a.device_type.eq_ignore_ascii_case("Cpu") {
            continue;
        }
        if !seen_hw.insert((a.vendor_id, a.device_id, a.name.clone())) {
            continue;
        }
        #[cfg(target_os = "linux")]
        let measured = probe_linux_drm_vram(a.vendor_id, a.device_id);
        #[cfg(not(target_os = "linux"))]
        let measured: Option<(u64, u64)> = None;

        let (vram_total, vram_free, vram_measured) = match measured {
            Some((total, free)) => (total, free, true),
            None => (a.estimated_vram_bytes, a.estimated_vram_bytes, false),
        };
        out.push(crate::compute::telemetry::GpuInfo {
            name: format!("{} ({})", a.name, a.backend),
            vram_total,
            vram_free,
            vram_measured,
            backend: Some(a.backend),
        });
    }
    out
}

/// Execute a real WGSL compute shader on a local GPU (Vulkan / DX12 / Metal) using
/// `@group(0) @binding(0) var<storage, read>` input and `@group(0) @binding(1) var<storage, read_write>` output.
#[cfg(feature = "exec-gpu")]
pub async fn execute_wgsl_compute(req: GpuComputeDispatch) -> Result<GpuComputeResult> {
    if req.wgsl_source.is_empty() || req.wgsl_source.len() > MAX_GPU_SHADER_BYTES {
        anyhow::bail!("WGSL shader length out of bounds");
    }
    if req.input_bytes.len() > MAX_GPU_BUFFER_BYTES || req.output_len > MAX_GPU_BUFFER_BYTES {
        anyhow::bail!("GPU buffer size exceeds {} bytes", MAX_GPU_BUFFER_BYTES);
    }
    if req.workgroups[0] == 0 || req.workgroups[1] == 0 || req.workgroups[2] == 0 {
        anyhow::bail!("Workgroup dimensions must each be >= 1");
    }

    let started = std::time::Instant::now();
    let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
        backends: wgpu::Backends::PRIMARY,
        ..Default::default()
    });

    // Prefer high-performance hardware GPU; optionally fall back to software Vulkan/WARP adapter.
    let mut adapter = instance
        .request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
        })
        .await;
    if adapter.is_none() && req.allow_fallback_adapter {
        adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::LowPower,
                compatible_surface: None,
                force_fallback_adapter: true,
            })
            .await;
    }
    let adapter = adapter.ok_or_else(|| {
        anyhow!("No compatible GPU compute adapter (Vulkan/DX12/Metal) available on this host")
    })?;
    let info = adapter.get_info();

    let (device, queue) = adapter
        .request_device(
            &wgpu::DeviceDescriptor {
                label: Some("nexus-io-gpu-compute"),
                required_features: wgpu::Features::empty(),
                required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
                memory_hints: wgpu::MemoryHints::Performance,
            },
            None,
        )
        .await
        .map_err(|e| anyhow!("wgpu request_device failed: {}", e))?;

    // Validate WGSL compilation errors cleanly instead of panicking!
    device.push_error_scope(wgpu::ErrorFilter::Validation);
    let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("nexus-io-wgsl-shader"),
        source: wgpu::ShaderSource::Wgsl(req.wgsl_source.into()),
    });

    // Align storage buffers to 4-byte boundary (WebGPU/WGSL requirement, min 4 bytes).
    let align4 = |n: usize| -> usize { ((n.max(4) + 3) / 4) * 4 };
    let in_size = align4(req.input_bytes.len()) as u64;
    let out_size = align4(req.output_len) as u64;

    let input_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("nexus-gpu-input"),
        size: in_size,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    if !req.input_bytes.is_empty() {
        if req.input_bytes.len() as u64 == in_size {
            queue.write_buffer(&input_buf, 0, &req.input_bytes);
        } else {
            let mut padded = vec![0u8; in_size as usize];
            padded[..req.input_bytes.len()].copy_from_slice(&req.input_bytes);
            queue.write_buffer(&input_buf, 0, &padded);
        }
    }

    let output_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("nexus-gpu-output"),
        size: out_size,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let staging_buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("nexus-gpu-staging"),
        size: out_size,
        usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });

    let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
        label: Some("nexus-gpu-bgl"),
        entries: &[
            wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: true },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
            wgpu::BindGroupLayoutEntry {
                binding: 1,
                visibility: wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: false },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
        ],
    });

    let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
        label: Some("nexus-gpu-pl"),
        bind_group_layouts: &[&bind_group_layout],
        push_constant_ranges: &[],
    });

    let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("nexus-gpu-pipeline"),
        layout: Some(&pipeline_layout),
        module: &shader,
        entry_point: Some(req.entry_point.as_str()),
        compilation_options: wgpu::PipelineCompilationOptions::default(),
        cache: None,
    });

    let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("nexus-gpu-bg"),
        layout: &bind_group_layout,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: input_buf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: output_buf.as_entire_binding(),
            },
        ],
    });

    let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
        label: Some("nexus-gpu-encoder"),
    });
    {
        let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
            label: Some("nexus-gpu-pass"),
            timestamp_writes: None,
        });
        pass.set_pipeline(&pipeline);
        pass.set_bind_group(0, &bind_group, &[]);
        pass.dispatch_workgroups(req.workgroups[0], req.workgroups[1], req.workgroups[2]);
    }
    encoder.copy_buffer_to_buffer(&output_buf, 0, &staging_buf, 0, out_size);
    queue.submit(Some(encoder.finish()));

    if let Some(err) = device.pop_error_scope().await {
        anyhow::bail!("GPU shader/pipeline validation error: {}", err);
    }

    let slice = staging_buf.slice(..);
    let (tx, rx) = tokio::sync::oneshot::channel();
    slice.map_async(wgpu::MapMode::Read, move |res| {
        let _ = tx.send(res);
    });
    device.poll(wgpu::Maintain::Wait);
    rx.await
        .map_err(|_| anyhow!("GPU map_async callback channel dropped"))?
        .map_err(|e| anyhow!("GPU staging buffer map failed: {:?}", e))?;

    let mapped = slice.get_mapped_range();
    let out_bytes = Bytes::copy_from_slice(&mapped[..req.output_len]);
    drop(mapped);
    staging_buf.unmap();

    Ok(GpuComputeResult {
        output_bytes: out_bytes,
        adapter_name: info.name,
        backend: format!("{:?}", info.backend),
        elapsed_us: started.elapsed().as_micros() as u64,
    })
}

#[cfg(not(feature = "exec-gpu"))]
pub async fn execute_wgsl_compute(_req: GpuComputeDispatch) -> Result<GpuComputeResult> {
    anyhow::bail!("GPU shader execution requires compiling Nexus-IO with `--features exec-gpu`")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nxgp_v1_binary_roundtrip_is_exact() {
        let req = GpuComputeDispatch {
            entry_point: "main".into(),
            wgsl_source: "@compute @workgroup_size(1) fn main() {}".into(),
            input_bytes: Bytes::from_static(&[1, 2, 3, 4, 5, 6, 7, 8]),
            output_len: 8,
            workgroups: [2, 1, 1],
            allow_fallback_adapter: true,
        };
        let encoded = encode_nxgp_request(&req).unwrap();
        let decoded = decode_nxgp_request(encoded).unwrap();
        assert_eq!(decoded.entry_point, "main");
        assert_eq!(decoded.wgsl_source, req.wgsl_source);
        assert_eq!(decoded.input_bytes, req.input_bytes);
        assert_eq!(decoded.output_len, 8);
        assert_eq!(decoded.workgroups, [2, 1, 1]);
        assert!(decoded.allow_fallback_adapter);

        let resp = GpuComputeResult {
            output_bytes: Bytes::from_static(&[9, 8, 7, 6]),
            adapter_name: "Intel(R) Iris(R) Plus Graphics".into(),
            backend: "Vulkan".into(),
            elapsed_us: 420,
        };
        let enc_r = encode_nxgp_response(&resp);
        let dec_r = decode_nxgp_response(enc_r).unwrap();
        assert_eq!(dec_r.output_bytes, resp.output_bytes);
        assert_eq!(dec_r.adapter_name, resp.adapter_name);
        assert_eq!(dec_r.backend, "Vulkan");
        assert_eq!(dec_r.elapsed_us, 420);
    }

    #[cfg(feature = "exec-gpu")]
    #[tokio::test]
    async fn real_gpu_wgsl_vector_scale_and_add_executes_on_hardware_or_fallback() {
        // Real WGSL compute shader: out[i] = in[i] * 3.0 + 1.5
        let wgsl = r#"
@group(0) @binding(0) var<storage, read> input_data: array<f32>;
@group(0) @binding(1) var<storage, read_write> output_data: array<f32>;

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let idx = gid.x;
    if (idx < arrayLength(&output_data)) {
        output_data[idx] = input_data[idx] * 3.0 + 1.5;
    }
}
"#;
        let input_f32: Vec<f32> = (0..128).map(|i| i as f32).collect();
        let mut raw_in = Vec::with_capacity(input_f32.len() * 4);
        for v in &input_f32 {
            raw_in.extend_from_slice(&v.to_le_bytes());
        }
        let res = execute_wgsl_compute(GpuComputeDispatch {
            entry_point: "main".into(),
            wgsl_source: wgsl.into(),
            input_bytes: Bytes::from(raw_in),
            output_len: input_f32.len() * 4,
            workgroups: [2, 1, 1],
            allow_fallback_adapter: true,
        })
        .await
        .expect("Real wgpu WGSL compute execution failed");

        assert_eq!(res.output_bytes.len(), input_f32.len() * 4);
        for (i, chunk) in res.output_bytes.chunks_exact(4).enumerate() {
            let got = f32::from_le_bytes(chunk.try_into().unwrap());
            let expected = (i as f32) * 3.0 + 1.5;
            assert!(
                (got - expected).abs() < 1e-4,
                "GPU lane {} mismatch: got={}, expected={} (adapter={} backend={})",
                i,
                got,
                expected,
                res.adapter_name,
                res.backend
            );
        }
        println!(
            "REAL GPU COMPUTE VERIFIED: adapter='{}' backend='{}' elapsed={}us",
            res.adapter_name, res.backend, res.elapsed_us
        );
    }
}
