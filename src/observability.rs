use once_cell::sync::Lazy;
use serde::Serialize;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Canonical OpenMetrics 1.0 media type.
pub const OPENMETRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

static PROCESS_START: Lazy<Instant> = Lazy::new(Instant::now);

/// Monotonic process uptime in seconds (non-decreasing).
pub fn process_uptime_seconds() -> f64 {
    PROCESS_START.elapsed().as_secs_f64()
}

/// Zero-dependency, lock-free cumulative counter registry shared across all Nexus-IO subsystems:
/// Compute (Wasmtime), Cells, Database, BlobBridge/CAS, S3, Runtime Registry, Gateway, and IAM.
#[derive(Default)]
pub struct NexusMetrics {
    pub compute_executions: AtomicU64,
    pub compute_fuel_consumed: AtomicU64,
    pub compute_traps: AtomicU64,
    pub cells_wakes: AtomicU64,
    pub cells_hibernations: AtomicU64,
    pub cells_failures: AtomicU64,
    pub db_queries: AtomicU64,
    pub db_errors: AtomicU64,
    pub blob_reads: AtomicU64,
    pub blob_writes: AtomicU64,
    pub blob_cas_conflicts: AtomicU64,
    pub blob_corrupt_reads: AtomicU64,
    pub s3_get_requests: AtomicU64,
    pub s3_put_requests: AtomicU64,
    pub s3_head_requests: AtomicU64,
    pub s3_delete_requests: AtomicU64,
    pub s3_list_requests: AtomicU64,
    pub registry_pulls: AtomicU64,
    pub registry_registrations: AtomicU64,
    pub registry_aot_failures: AtomicU64,
    pub gateway_requests: AtomicU64,
    pub iam_auth_failures: AtomicU64,
    pub iam_auth_denials: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub compute_executions: u64,
    pub compute_fuel_consumed: u64,
    pub compute_traps: u64,
    pub cells_wakes: u64,
    pub cells_hibernations: u64,
    pub cells_failures: u64,
    pub db_queries: u64,
    pub db_errors: u64,
    pub blob_reads: u64,
    pub blob_writes: u64,
    pub blob_cas_conflicts: u64,
    pub blob_corrupt_reads: u64,
    pub s3_get_requests: u64,
    pub s3_put_requests: u64,
    pub s3_head_requests: u64,
    pub s3_delete_requests: u64,
    pub s3_list_requests: u64,
    pub registry_pulls: u64,
    pub registry_registrations: u64,
    pub registry_aot_failures: u64,
    pub gateway_requests: u64,
    pub iam_auth_failures: u64,
    pub iam_auth_denials: u64,
}

/// Point-in-time local node / gateway runtime gauges rendered alongside cumulative counters.
/// Every gauge represents this local node's actual observed state (never mislabeled as an
/// aggregated cluster-wide total) and contains zero credentials, tokens, or unbounded labels.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RuntimeMetricsGauges {
    pub storage_ready: Option<bool>,
    pub local_storage_buckets: Option<u64>,
    pub local_storage_objects: Option<u64>,
    pub local_storage_bytes: Option<u64>,
    pub local_storage_tombstones: Option<u64>,
    pub local_active_cells: Option<u64>,
    pub overlay_interface_up: Option<bool>,
    pub node_raft_term: Option<u64>,
    pub node_raft_commit_index: Option<u64>,
    pub node_raft_applied_index: Option<u64>,
    pub node_raft_is_leader: Option<bool>,
    pub node_raft_voters: Option<u64>,
    pub node_raft_learners: Option<u64>,
    pub node_db_wal_lsn: Option<u64>,
    pub node_host_guard_active_holds: Option<u64>,
    pub node_replicated_storage_objects: Option<u64>,
    pub node_peers_configured: Option<u64>,
    pub node_peers_healthy: Option<u64>,
    pub node_overlay_peers_active: Option<u64>,
}

static GLOBAL_METRICS: Lazy<NexusMetrics> = Lazy::new(|| {
    let _ = *PROCESS_START;
    NexusMetrics::default()
});

pub fn global_metrics() -> &'static NexusMetrics {
    &GLOBAL_METRICS
}

impl NexusMetrics {
    pub fn inc_compute_exec(&self, fuel: u64) {
        self.compute_executions.fetch_add(1, Ordering::Relaxed);
        self.compute_fuel_consumed.fetch_add(fuel, Ordering::Relaxed);
    }
    pub fn inc_compute_trap(&self) {
        self.compute_traps.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cell_wake(&self) {
        self.cells_wakes.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cell_hibernate(&self) {
        self.cells_hibernations.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cell_failure(&self) {
        self.cells_failures.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_db_query(&self) {
        self.db_queries.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_db_error(&self) {
        self.db_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_blob_read(&self) {
        self.blob_reads.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_blob_write(&self) {
        self.blob_writes.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cas_conflict(&self) {
        self.blob_cas_conflicts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_corrupt_read(&self) {
        self.blob_corrupt_reads.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_s3_get(&self) {
        self.s3_get_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_s3_put(&self) {
        self.s3_put_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_s3_head(&self) {
        self.s3_head_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_s3_delete(&self) {
        self.s3_delete_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_s3_list(&self) {
        self.s3_list_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_registry_pull(&self) {
        self.registry_pulls.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_registry_register(&self) {
        self.registry_registrations.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_registry_aot_failure(&self) {
        self.registry_aot_failures.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_gateway_request(&self) {
        self.gateway_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_iam_auth_failure(&self) {
        self.iam_auth_failures.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_iam_auth_denial(&self) {
        self.iam_auth_denials.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            compute_executions: self.compute_executions.load(Ordering::Relaxed),
            compute_fuel_consumed: self.compute_fuel_consumed.load(Ordering::Relaxed),
            compute_traps: self.compute_traps.load(Ordering::Relaxed),
            cells_wakes: self.cells_wakes.load(Ordering::Relaxed),
            cells_hibernations: self.cells_hibernations.load(Ordering::Relaxed),
            cells_failures: self.cells_failures.load(Ordering::Relaxed),
            db_queries: self.db_queries.load(Ordering::Relaxed),
            db_errors: self.db_errors.load(Ordering::Relaxed),
            blob_reads: self.blob_reads.load(Ordering::Relaxed),
            blob_writes: self.blob_writes.load(Ordering::Relaxed),
            blob_cas_conflicts: self.blob_cas_conflicts.load(Ordering::Relaxed),
            blob_corrupt_reads: self.blob_corrupt_reads.load(Ordering::Relaxed),
            s3_get_requests: self.s3_get_requests.load(Ordering::Relaxed),
            s3_put_requests: self.s3_put_requests.load(Ordering::Relaxed),
            s3_head_requests: self.s3_head_requests.load(Ordering::Relaxed),
            s3_delete_requests: self.s3_delete_requests.load(Ordering::Relaxed),
            s3_list_requests: self.s3_list_requests.load(Ordering::Relaxed),
            registry_pulls: self.registry_pulls.load(Ordering::Relaxed),
            registry_registrations: self.registry_registrations.load(Ordering::Relaxed),
            registry_aot_failures: self.registry_aot_failures.load(Ordering::Relaxed),
            gateway_requests: self.gateway_requests.load(Ordering::Relaxed),
            iam_auth_failures: self.iam_auth_failures.load(Ordering::Relaxed),
            iam_auth_denials: self.iam_auth_denials.load(Ordering::Relaxed),
        }
    }

    /// Serialize cumulative counters and point-in-time local node/gateway gauges in strict
    /// **OpenMetrics 1.0** exposition text format (`# HELP`, `# TYPE`, `_total`, `# EOF\n`).
    pub fn render_openmetrics(&self, gauges: &RuntimeMetricsGauges) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(3072);

        // Process gauge
        let _ = writeln!(
            out,
            "# HELP nexus_process_uptime_seconds Seconds elapsed since this Nexus-IO process started."
        );
        let _ = writeln!(out, "# TYPE nexus_process_uptime_seconds gauge");
        let _ = writeln!(out, "nexus_process_uptime_seconds {:.3}", process_uptime_seconds());

        // Cumulative counters
        let counters: [(&str, &str, u64); 18] = [
            ("nexus_compute_executions", "Total Wasmtime compute executions completed.", s.compute_executions),
            ("nexus_compute_fuel_consumed", "Total Wasmtime compute fuel units consumed.", s.compute_fuel_consumed),
            ("nexus_compute_traps", "Total Wasmtime compute execution traps.", s.compute_traps),
            ("nexus_cells_wakes", "Total Wasm cell wake transitions.", s.cells_wakes),
            ("nexus_cells_hibernations", "Total Wasm cell hibernation transitions.", s.cells_hibernations),
            ("nexus_cells_failures", "Total Wasm cell invocation failures.", s.cells_failures),
            ("nexus_db_queries", "Total NexusDb queries executed.", s.db_queries),
            ("nexus_db_errors", "Total NexusDb query errors.", s.db_errors),
            ("nexus_blob_reads", "Total CAS blob reads attempted.", s.blob_reads),
            ("nexus_blob_writes", "Total CAS blob writes committed.", s.blob_writes),
            ("nexus_blob_cas_conflicts", "Total CAS precondition (If-Match/If-None-Match) conflicts.", s.blob_cas_conflicts),
            ("nexus_blob_corrupt_reads", "Total CAS blob reads rejected due to BLAKE3 integrity mismatch or missing file.", s.blob_corrupt_reads),
            ("nexus_registry_pulls", "Total OCI/Wasm registry pulls.", s.registry_pulls),
            ("nexus_registry_registrations", "Total OCI/Wasm registry registrations.", s.registry_registrations),
            ("nexus_registry_aot_failures", "Total Wasm AOT compilation failures in registry.", s.registry_aot_failures),
            ("nexus_gateway_requests", "Total authenticated/routed HTTP gateway requests.", s.gateway_requests),
            ("nexus_iam_auth_failures", "Total IAM authentication failures (401).", s.iam_auth_failures),
            ("nexus_iam_auth_denials", "Total IAM capability/authorization denials (403).", s.iam_auth_denials),
        ];
        for (name, help, val) in counters {
            let _ = writeln!(out, "# HELP {} {}", name, help);
            let _ = writeln!(out, "# TYPE {} counter", name);
            let _ = writeln!(out, "{}_total {}", name, val);
        }

        // Bounded low-cardinality S3 operation counter family
        let _ = writeln!(out, "# HELP nexus_s3_requests Total S3 API requests handled by operation.");
        let _ = writeln!(out, "# TYPE nexus_s3_requests counter");
        let _ = writeln!(out, "nexus_s3_requests_total{{op=\"get\"}} {}", s.s3_get_requests);
        let _ = writeln!(out, "nexus_s3_requests_total{{op=\"put\"}} {}", s.s3_put_requests);
        let _ = writeln!(out, "nexus_s3_requests_total{{op=\"head\"}} {}", s.s3_head_requests);
        let _ = writeln!(out, "nexus_s3_requests_total{{op=\"delete\"}} {}", s.s3_delete_requests);
        let _ = writeln!(out, "nexus_s3_requests_total{{op=\"list\"}} {}", s.s3_list_requests);

        // Point-in-time local node / gateway gauges
        let mut emit_gauge = |name: &str, help: &str, val: u64| {
            let _ = writeln!(out, "# HELP {} {}", name, help);
            let _ = writeln!(out, "# TYPE {} gauge", name);
            let _ = writeln!(out, "{} {}", name, val);
        };

        if let Some(v) = gauges.storage_ready {
            emit_gauge("nexus_gateway_storage_ready", "1 if local gateway boot storage recovery is complete, else 0.", u64::from(v));
        }
        if let Some(v) = gauges.local_storage_buckets {
            emit_gauge("nexus_local_storage_buckets", "Number of local storage buckets recorded on this node.", v);
        }
        if let Some(v) = gauges.local_storage_objects {
            emit_gauge("nexus_local_storage_objects", "Number of active non-deleted objects in this node's local CAS index.", v);
        }
        if let Some(v) = gauges.local_storage_bytes {
            emit_gauge("nexus_local_storage_bytes", "Total bytes of active objects indexed in this node's local CAS store.", v);
        }
        if let Some(v) = gauges.local_storage_tombstones {
            emit_gauge("nexus_local_storage_tombstones", "Number of tombstoned deleted objects in this node's local CAS index.", v);
        }
        if let Some(v) = gauges.local_active_cells {
            emit_gauge("nexus_local_active_cells", "Number of currently active Wasm cells on this node.", v);
        }
        if let Some(v) = gauges.overlay_interface_up {
            emit_gauge("nexus_overlay_interface_up", "1 if a usable WireGuard overlay interface (nexus0/configured) is detected locally.", u64::from(v));
        }
        if let Some(v) = gauges.node_raft_term {
            emit_gauge("nexus_node_raft_term", "Local node's current OpenRaft term.", v);
        }
        if let Some(v) = gauges.node_raft_commit_index {
            emit_gauge("nexus_node_raft_commit_index", "Local node's latest known OpenRaft committed log index.", v);
        }
        if let Some(v) = gauges.node_raft_applied_index {
            emit_gauge("nexus_node_raft_applied_index", "Local node's latest OpenRaft applied state-machine index.", v);
        }
        if let Some(v) = gauges.node_raft_is_leader {
            emit_gauge("nexus_node_raft_is_leader", "1 if this local node is currently the OpenRaft leader, else 0.", u64::from(v));
        }
        if let Some(v) = gauges.node_raft_voters {
            emit_gauge("nexus_node_raft_voters", "Number of OpenRaft voting members in this node's local membership config.", v);
        }
        if let Some(v) = gauges.node_raft_learners {
            emit_gauge("nexus_node_raft_learners", "Number of OpenRaft learner members in this node's local membership config.", v);
        }
        if let Some(v) = gauges.node_db_wal_lsn {
            emit_gauge("nexus_node_db_wal_lsn", "Local node's committed NexusDb WAL head LSN.", v);
        }
        if let Some(v) = gauges.node_host_guard_active_holds {
            emit_gauge("nexus_node_host_guard_active_holds", "Number of active OpenRaftHostGuard capacity holds on this node.", v);
        }
        if let Some(v) = gauges.node_replicated_storage_objects {
            emit_gauge("nexus_node_replicated_storage_objects", "Number of active replicated storage objects in this node's applied OpenRaft state.", v);
        }
        if let Some(v) = gauges.node_peers_configured {
            emit_gauge("nexus_node_peers_configured", "Number of cluster nodes configured in this node's directory.", v);
        }
        if let Some(v) = gauges.node_peers_healthy {
            emit_gauge("nexus_node_peers_healthy", "Number of cluster nodes currently observed healthy by this node.", v);
        }
        if let Some(v) = gauges.node_overlay_peers_active {
            emit_gauge("nexus_node_overlay_peers_active", "Number of active WireGuard overlay peers mounted in this node's dataplane.", v);
        }

        out.push_str("# EOF\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openmetrics_format_distinguishes_counters_and_gauges_and_terminates_eof() {
        let m = NexusMetrics::default();
        m.inc_db_query();
        m.inc_db_query();
        m.inc_db_error();
        m.inc_blob_write();
        m.inc_s3_put();
        m.inc_s3_get();
        m.inc_iam_auth_denial();

        let gauges = RuntimeMetricsGauges {
            storage_ready: Some(true),
            local_storage_objects: Some(12),
            node_raft_term: Some(4),
            node_raft_is_leader: Some(true),
            node_peers_configured: Some(3),
            node_peers_healthy: Some(2),
            ..Default::default()
        };

        let text = m.render_openmetrics(&gauges);
        assert!(text.ends_with("# EOF\n"), "OpenMetrics must terminate with # EOF\\n");
        assert!(text.contains("# TYPE nexus_db_queries counter\nnexus_db_queries_total 2\n"));
        assert!(text.contains("# TYPE nexus_db_errors counter\nnexus_db_errors_total 1\n"));
        assert!(text.contains("# TYPE nexus_s3_requests counter\n"));
        assert!(text.contains("nexus_s3_requests_total{op=\"put\"} 1\n"));
        assert!(text.contains("nexus_s3_requests_total{op=\"get\"} 1\n"));
        assert!(text.contains("# TYPE nexus_node_raft_term gauge\nnexus_node_raft_term 4\n"));
        assert!(text.contains("# TYPE nexus_local_storage_objects gauge\nnexus_local_storage_objects 12\n"));
        assert!(text.contains("# TYPE nexus_node_peers_configured gauge\nnexus_node_peers_configured 3\n"));
        assert!(text.contains("# TYPE nexus_node_peers_healthy gauge\nnexus_node_peers_healthy 2\n"));
        assert!(!text.contains("TODO"), "OpenMetrics must never contain TODO placeholders");
    }
}
