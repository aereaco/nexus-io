//! Workstream 6 — Runtime-Probed OS Resource Enforcement (Linux cgroup v2 `cpu.max`/`memory.max`
//! + GPU Device Isolation `CUDA_VISIBLE_DEVICES`/`ROCR_VISIBLE_DEVICES`) with Honest Reporting.
//!
//! Honesty Invariant:
//! - NEVER infers hard OS enforcement from OpenRaft reservation records or static config!
//! - Actually probes `/sys/fs/cgroup` writability on Linux and applies real `cpu.max` / `memory.max`
//!   when permitted by the host kernel/delegation; otherwise honestly reports `SoftLimit` or `Advisory`.
//! - Applies `CUDA_VISIBLE_DEVICES` / `ROCR_VISIBLE_DEVICES` for pinned GPU worker processes and
//!   reports `gpu_enforcement` honestly (`SoftLimit` for device visibility pinning, `Advisory` when
//!   no hardware GPU devices exist — never falsely claiming hardware VRAM slicing when absent!).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::execution::EnforcementLevel;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResourceEnforcementReport {
    pub os: String,
    pub cgroup_v2_mounted: bool,
    pub cgroup_v2_writable: bool,
    pub cgroup_path: Option<String>,
    pub cpu_enforcement: EnforcementLevel,
    pub memory_enforcement: EnforcementLevel,
    pub gpu_isolation_mode: String,
    pub gpu_enforcement: EnforcementLevel,
    pub applied_env: BTreeMap<String, String>,
}

#[cfg(target_os = "windows")]
mod win_job {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    pub type Handle = *mut c_void;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION_CLASS: u32 = 15;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    const JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: u32 = 0x0000_0001;
    const JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: u32 = 0x0000_0004;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_TERMINATE: u32 = 0x0001;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    struct JobObjectCpuRateControlInformation {
        control_flags: u32,
        cpu_rate: u32, // in units of 1/100th of a percent (1..=10000)
    }

    extern "system" {
        fn CreateJobObjectW(security_attrs: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, pid: u32) -> Handle;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    pub struct WindowsJobObject {
        handle: Handle,
    }

    unsafe impl Send for WindowsJobObject {}
    unsafe impl Sync for WindowsJobObject {}

    impl WindowsJobObject {
        pub fn create_with_limits(cpu_cores: u32, ram_mb: u64) -> Result<(Self, bool, bool), String> {
            let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if handle.is_null() {
                return Err("CreateJobObjectW returned NULL".to_string());
            }
            let mut ext: JobObjectExtendedLimitInformation = unsafe { zeroed() };
            ext.basic_limit_information.limit_flags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.job_memory_limit = (ram_mb.max(16).saturating_mul(1024 * 1024)) as usize;
            let mem_ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &ext as *const _ as *const c_void,
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            } != 0;

            let total_cpus = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1)
                .max(1);
            let cpu_pct_hundredths =
                ((cpu_cores.max(1) as u64 * 10_000) / total_cpus as u64).clamp(100, 10_000) as u32;
            let cpu_ctrl = JobObjectCpuRateControlInformation {
                control_flags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                cpu_rate: cpu_pct_hundredths,
            };
            let cpu_ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION_CLASS,
                    &cpu_ctrl as *const _ as *const c_void,
                    size_of::<JobObjectCpuRateControlInformation>() as u32,
                )
            } != 0;

            Ok((Self { handle }, cpu_ok, mem_ok))
        }

        pub fn assign_pid(&self, pid: u32) -> Result<(), String> {
            let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_handle.is_null() {
                return Err(format!("OpenProcess({}) failed", pid));
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) } != 0;
            unsafe { CloseHandle(proc_handle) };
            if ok {
                Ok(())
            } else {
                Err(format!("AssignProcessToJobObject({}) failed", pid))
            }
        }
    }

    impl Drop for WindowsJobObject {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { CloseHandle(self.handle) };
            }
        }
    }
}

/// RAII handle representing any OS kernel isolation container (Linux cgroup v2 leaf or Windows
/// Job Object) created for a compute stage or workload.
pub struct ProcessEnforcementHandle {
    pub report: HostResourceEnforcementReport,
    cgroup_leaf_dir: Option<PathBuf>,
    #[cfg(target_os = "windows")]
    win_job: Option<win_job::WindowsJobObject>,
}

impl ProcessEnforcementHandle {
    /// Attach a spawned OS child process PID into this hard kernel resource envelope
    /// (`cgroup.procs` on Linux cgroup v2; `AssignProcessToJobObject` on Windows).
    pub fn assign_pid(&self, pid: u32) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        if let Some(ref dir) = self.cgroup_leaf_dir {
            return std::fs::write(dir.join("cgroup.procs"), format!("{}\n", pid))
                .map_err(|e| format!("Failed writing cgroup.procs: {}", e));
        }
        #[cfg(target_os = "windows")]
        if let Some(ref job) = self.win_job {
            return job.assign_pid(pid);
        }
        let _ = pid;
        Err("No hard kernel isolation handle active on this host".to_string())
    }
}

impl Drop for ProcessEnforcementHandle {
    fn drop(&mut self) {
        if let Some(ref dir) = self.cgroup_leaf_dir {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn find_writable_cgroup_v2_base() -> Option<PathBuf> {
    if !std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return None;
    }
    let mut candidates = vec![PathBuf::from("/sys/fs/cgroup")];
    if let Ok(self_cg) = std::fs::read_to_string("/proc/self/cgroup") {
        for line in self_cg.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let rel_trimmed = rel.trim().trim_start_matches('/');
                if !rel_trimmed.is_empty() {
                    candidates.insert(0, PathBuf::from("/sys/fs/cgroup").join(rel_trimmed));
                }
            }
        }
    }
    for base in candidates {
        let probe_dir = base.join(format!("nexus-probe-{}", std::process::id()));
        if std::fs::create_dir(&probe_dir).is_ok() {
            let _ = std::fs::remove_dir(&probe_dir);
            return Some(base);
        }
    }
    None
}

/// Empirically probe host OS kernel isolation (Linux cgroup v2 / Windows Job Objects) & GPU device
/// isolation capabilities without fabricating claims.
pub fn probe_host_resource_enforcement(gpu_count: usize) -> HostResourceEnforcementReport {
    #[cfg(target_os = "linux")]
    let (cgroup_v2_mounted, cgroup_v2_writable, cgroup_path) = {
        let mounted = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let base = find_writable_cgroup_v2_base();
        (mounted, base.is_some(), base.map(|p| p.display().to_string()))
    };
    #[cfg(not(target_os = "linux"))]
    let (cgroup_v2_mounted, cgroup_v2_writable, cgroup_path) = (false, false, None);

    #[cfg(target_os = "windows")]
    let (cpu_enforcement, memory_enforcement) = match win_job::WindowsJobObject::create_with_limits(1, 256) {
        Ok((_job, cpu_ok, mem_ok)) => (
            if cpu_ok { EnforcementLevel::HardIsolated } else { EnforcementLevel::SoftLimit },
            if mem_ok { EnforcementLevel::HardIsolated } else { EnforcementLevel::SoftLimit },
        ),
        Err(_) => (EnforcementLevel::SoftLimit, EnforcementLevel::SoftLimit),
    };

    #[cfg(not(target_os = "windows"))]
    let (cpu_enforcement, memory_enforcement) = if cgroup_v2_writable {
        (EnforcementLevel::HardIsolated, EnforcementLevel::HardIsolated)
    } else {
        (EnforcementLevel::SoftLimit, EnforcementLevel::SoftLimit)
    };

    let (gpu_isolation_mode, gpu_enforcement) = if gpu_count > 0 {
        (
            "cuda_visible_devices+rocr_visible_devices".to_string(),
            EnforcementLevel::SoftLimit,
        )
    } else {
        (
            "advisory_no_gpu_devices".to_string(),
            EnforcementLevel::Advisory,
        )
    };

    HostResourceEnforcementReport {
        os: std::env::consts::OS.to_string(),
        cgroup_v2_mounted,
        cgroup_v2_writable,
        cgroup_path,
        cpu_enforcement,
        memory_enforcement,
        gpu_isolation_mode,
        gpu_enforcement,
        applied_env: BTreeMap::new(),
    }
}

/// Apply real host OS resource enforcement for a compute stage or worker process:
/// - On Linux with writable cgroup v2 (root or delegated systemd user slice): creates a leaf
///   cgroup and writes real `cpu.max`, `memory.max`, and `pids.max` (64).
/// - On Windows: creates a real kernel Job Object with `JOB_OBJECT_LIMIT_JOB_MEMORY`,
///   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP`.
/// - Always returns an honest `HostResourceEnforcementReport` reflecting what actually succeeded!
pub fn apply_process_resource_limits(
    workload_id: &str,
    cpu_cores: u32,
    ram_mb: u64,
    gpu_indices: &[usize],
) -> ProcessEnforcementHandle {
    let mut report = probe_host_resource_enforcement(gpu_indices.len());
    #[allow(unused_mut)]
    let mut cgroup_leaf_dir: Option<PathBuf> = None;
    #[cfg(target_os = "windows")]
    let mut win_job: Option<win_job::WindowsJobObject> = None;

    let mut env_map = BTreeMap::new();
    if !gpu_indices.is_empty() {
        let joined = gpu_indices
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        env_map.insert("CUDA_VISIBLE_DEVICES".to_string(), joined.clone());
        env_map.insert("ROCR_VISIBLE_DEVICES".to_string(), joined);
        report.gpu_isolation_mode = "cuda_visible_devices+rocr_visible_devices".to_string();
        report.gpu_enforcement = EnforcementLevel::SoftLimit;
    } else {
        env_map.insert("CUDA_VISIBLE_DEVICES".to_string(), String::new());
        env_map.insert("ROCR_VISIBLE_DEVICES".to_string(), String::new());
    }
    report.applied_env = env_map;

    #[cfg(target_os = "linux")]
    if let Some(base) = find_writable_cgroup_v2_base() {
        let safe_id: String = workload_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(48)
            .collect();
        let leaf = base.join(format!("nexus-{}", safe_id));
        if std::fs::create_dir_all(&leaf).is_ok() {
            let quota_us = (cpu_cores.max(1) as u64).saturating_mul(100_000);
            let mem_bytes = ram_mb.max(16).saturating_mul(1024 * 1024);
            let cpu_ok = std::fs::write(leaf.join("cpu.max"), format!("{} 100000\n", quota_us)).is_ok();
            let mem_ok = std::fs::write(leaf.join("memory.max"), format!("{}\n", mem_bytes)).is_ok();
            let _ = std::fs::write(leaf.join("pids.max"), "64\n");
            report.cpu_enforcement = if cpu_ok {
                EnforcementLevel::HardIsolated
            } else {
                EnforcementLevel::SoftLimit
            };
            report.memory_enforcement = if mem_ok {
                EnforcementLevel::HardIsolated
            } else {
                EnforcementLevel::SoftLimit
            };
            report.cgroup_path = Some(leaf.display().to_string());
            cgroup_leaf_dir = Some(leaf);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = workload_id;
        if let Ok((job, cpu_ok, mem_ok)) = win_job::WindowsJobObject::create_with_limits(cpu_cores, ram_mb) {
            report.cpu_enforcement = if cpu_ok {
                EnforcementLevel::HardIsolated
            } else {
                EnforcementLevel::SoftLimit
            };
            report.memory_enforcement = if mem_ok {
                EnforcementLevel::HardIsolated
            } else {
                EnforcementLevel::SoftLimit
            };
            report.cgroup_path = Some("windows://job-object".to_string());
            win_job = Some(job);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let _ = (workload_id, cpu_cores, ram_mb);

    ProcessEnforcementHandle {
        report,
        cgroup_leaf_dir,
        #[cfg(target_os = "windows")]
        win_job,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_resource_enforcement_probes_and_applies_kernel_limits() {
        let handle = apply_process_resource_limits("test-cell-enforce", 1, 256, &[]);
        #[cfg(target_os = "windows")]
        {
            assert_eq!(handle.report.cpu_enforcement, EnforcementLevel::HardIsolated);
            assert_eq!(handle.report.memory_enforcement, EnforcementLevel::HardIsolated);
            assert_eq!(handle.report.cgroup_path.as_deref(), Some("windows://job-object"));
        }
        assert!(!handle.report.os.is_empty());
    }
}
