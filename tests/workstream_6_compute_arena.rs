//! Workstream 6 E2E Verification:
//! 1. Real OS-Backed Cross-Process `NexusSharedArena` (`TransportMode::SharedMemory`:
//!    `shm_open`+`mmap` on Unix, `CreateFileMappingW`+`MapViewOfFile` on Windows)
//! 2. Runtime-Probed Honest Resource Enforcement (`GET /api/v1/compute/enforcement` + cgroup v2 / GPU env)
//! 3. Multi-Stage Heterogeneous CPU + GPU `DistributedPipeline` over Raw Binary `/mesh/v1/compute/run-stage`
//! 4. Concurrent `ParallelInferBatch` Fan-Out Across Multi-Node CPU + GPU Inference Servers

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use nexus_io::arena::{ArenaError, NexusSharedArena, OsSharedMemoryMapping, TransportMode};
use nexus_io::compute::telemetry::GpuInfo;
use nexus_io::daemon::client::{daemon_api_json_signed_tls, DaemonTlsClientConfig};
use nexus_io::daemon::{
    init_cluster_bootstrap_from_public, spawn_node_daemon, NodeDaemonConfig, SpawnedDaemonHandle,
};
use nexus_io::security::{init_node_identity, init_operator_identity, OperatorRole};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn pick_free_port() -> u16 {
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        if let Some(rp) = port.checked_add(1000) {
            if std::net::TcpListener::bind(("127.0.0.1", rp)).is_ok() {
                return port;
            }
        }
    }
}

fn generate_test_tls_chain(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join("w6-ca.key");
    let ca_cert = dir.join("w6-ca.crt");
    let srv_key = dir.join("w6-srv.key");
    let srv_csr = dir.join("w6-srv.csr");
    let srv_cert = dir.join("w6-srv.crt");
    let ext_file = dir.join("w6-srv.ext");

    assert!(Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=Nexus-W6-Test-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .unwrap()
        .success());

    assert!(Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .unwrap()
        .success());

    std::fs::write(
        &ext_file,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    assert!(Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .unwrap()
        .success());

    (
        std::fs::read(&ca_cert).unwrap(),
        std::fs::read(&srv_cert).unwrap(),
        std::fs::read(&srv_key).unwrap(),
    )
}

async fn spawn_mock_openai_server(tag: String) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let tag_c = tag.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = serde_json::json!({
                    "id": "chatcmpl-w6",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": format!("reply-from-{}", tag_c) },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 12, "completion_tokens": 18, "total_tokens": 30 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{}", addr), handle)
}

#[test]
fn workstream_6_os_backed_shared_memory_arena_ipc() {
    let arena = NexusSharedArena::new();
    let owner = arena.mint_owner_id("compute", "gpu-ipc").as_canonical();

    let lease = arena
        .alloc_buffer(&owner, "tensor.ipc", 16 * 1024, TransportMode::SharedMemory)
        .expect("OS shared-memory buffer allocation must succeed");
    let shm_name = lease.shm_name.clone().expect("OS shm_name must be present");
    let region = arena.get_buffer(lease.handle, Some(&owner)).unwrap();

    // Write raw f32 tensor bytes via ArenaRegion -> read via independent OS attach() mapping (zero copy!)
    let tensor: [f32; 4] = [1.5, 2.5, 4.0, 8.0];
    let mut raw = Vec::with_capacity(16);
    for v in tensor {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    region.write_at(0, &raw).unwrap();

    let mut attached = OsSharedMemoryMapping::attach(&shm_name, 16 * 1024).unwrap();
    assert_eq!(&attached.as_slice()[..16], raw.as_slice());

    // Mutate via the attached handle -> immediately visible in ArenaRegion's zero-copy read borrow!
    attached.as_mut_slice()[16..28].copy_from_slice(b"IPC-RETURN!!");
    let observed = region
        .with_read_slice(|slice| slice[16..28].to_vec())
        .unwrap();
    assert_eq!(observed.as_slice(), b"IPC-RETURN!!");

    drop(attached);
    assert_eq!(arena.revoke_owner(&owner), 1);
    assert_eq!(region.write_at(0, b"x").err(), Some(ArenaError::Revoked));
}

#[tokio::test]
async fn workstream_6_distributed_cpu_gpu_pipeline_parallel_infer_and_honest_enforcement() {
    let root = std::env::temp_dir().join(format!("nexus_w6_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&root).unwrap();
    let (ca_pem, srv_pem, key_pem) = generate_test_tls_chain(&root);
    let tls = DaemonTlsClientConfig {
        ca_cert_pem: ca_pem.clone(),
        server_name: Some("localhost".to_string()),
    };

    let (admin, admin_pub) = init_operator_identity(
        &root.join("admin.json"),
        None,
        "op-w6-admin",
        "org-compute",
        OperatorRole::ClusterAdmin,
    )
    .unwrap();

    let mut node_pubs = Vec::new();
    let mut node_dirs = Vec::new();
    let names = ["cpu-node-1", "gpu-node-2", "gpu-node-3"];
    for name in names {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let mesh_addr = format!("127.0.0.1:{}", pick_free_port());
        let api_addr = format!("127.0.0.1:{}", pick_free_port());
        let (_loc, np) = init_node_identity(&dir, name, "org-compute", &mesh_addr, &api_addr, None)
            .unwrap();
        node_pubs.push(np);
        node_dirs.push(dir);
    }

    let cluster_file = root.join("cluster.json");
    init_cluster_bootstrap_from_public(
        &cluster_file,
        "grp-compute",
        "org-compute",
        &admin,
        &node_pubs,
        &[admin_pub],
        &[],
    )
    .unwrap();

    let (inf1_url, inf1_h) = spawn_mock_openai_server("cpu-node-1".to_string()).await;
    let (inf2_url, inf2_h) = spawn_mock_openai_server("gpu-node-2".to_string()).await;
    let (inf3_url, inf3_h) = spawn_mock_openai_server("gpu-node-3".to_string()).await;
    let inf_urls = [inf1_url, inf2_url, inf3_url];

    let mut futs = Vec::new();
    for i in 0..3 {
        let mut cfg = NodeDaemonConfig::minimal(
            node_pubs[i].node_id.clone(),
            cluster_file.clone(),
            node_dirs[i].clone(),
        );
        cfg.tls_cert_pem = Some(srv_pem.clone());
        cfg.tls_key_pem = Some(key_pem.clone());
        cfg.tls_ca_pem = Some(ca_pem.clone());
        cfg.cpu_cores = 8;
        cfg.ram_mb = 8192;
        cfg.inference_endpoint = Some(inf_urls[i].clone());
        if i == 0 {
            cfg.advertised_gpus = Some(vec![]);
        } else if i == 1 {
            cfg.advertised_gpus = Some(vec![GpuInfo {
                name: "NVIDIA RTX 4090".to_string(),
                vram_total: 24 * 1024 * 1024 * 1024,
                vram_free: 24 * 1024 * 1024 * 1024,
                vram_measured: true,
                backend: Some("NVML".into()),
            }]);
            cfg.is_green = Some(true);
        } else {
            cfg.advertised_gpus = Some(vec![GpuInfo {
                name: "NVIDIA A100 80GB".to_string(),
                vram_total: 80 * 1024 * 1024 * 1024,
                vram_free: 80 * 1024 * 1024 * 1024,
                vram_measured: true,
                backend: Some("NVML".into()),
            }]);
        }
        futs.push(spawn_node_daemon(cfg));
    }
    let daemons: Vec<SpawnedDaemonHandle> = futures::future::try_join_all(futs)
        .await
        .expect("spawn w6 daemons");

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let leaders: Vec<Option<u64>> = daemons
            .iter()
            .map(|d| d.state.openraft.raft.metrics().borrow().current_leader)
            .collect();
        let all_same_leader = leaders[0].is_some() && leaders.iter().all(|l| *l == leaders[0]);
        let all_keys = daemons.iter().all(|d| {
            d.state
                .openraft
                .state_machine
                .read_applied_state()
                .is_ok_and(|(_, s)| s.key_registry.len() >= 4)
        });
        if all_same_leader && all_keys {
            break;
        }
        assert!(Instant::now() < deadline, "Cluster ready timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let url0 = daemons[0].api_url.clone();
    let url1 = daemons[1].api_url.clone();

    // =========================================================================
    // 1. Empirically Probed Honest Resource Enforcement (`GET /api/v1/compute/enforcement`)
    // =========================================================================
    let (st, enf_cpu) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/compute/enforcement",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "enforcement cpu probe failed: {}", enf_cpu);
    assert_eq!(enf_cpu["gpu_count"], 0);
    assert_eq!(enf_cpu["enforcement"]["gpu_enforcement"], "advisory");

    let (st, enf_gpu) = daemon_api_json_signed_tls(
        "GET",
        &url1,
        "/api/v1/compute/enforcement",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "enforcement gpu probe failed: {}", enf_gpu);
    assert_eq!(enf_gpu["gpu_count"], 1);
    assert_eq!(enf_gpu["enforcement"]["gpu_enforcement"], "soft_limit");

    // =========================================================================
    // 2. Multi-Stage Heterogeneous CPU -> GPU -> CPU `DistributedPipeline`
    //    over Raw Binary `application/octet-stream` `/mesh/v1/compute/run-stage`!
    // =========================================================================
    let initial_f32: [f32; 4] = [1.0, 2.0, 3.0, 4.0];
    let mut initial_bytes = Vec::with_capacity(16);
    for v in initial_f32 {
        initial_bytes.extend_from_slice(&v.to_le_bytes());
    }
    // Expected after stage 1 (*3.0) and stage 2 (*2.0) = [6.0, 12.0, 18.0, 24.0], then blake3!
    let mut expected_scaled = Vec::with_capacity(16);
    for v in [6.0f32, 12.0, 18.0, 24.0] {
        expected_scaled.extend_from_slice(&v.to_le_bytes());
    }
    let expected_digest = blake3::hash(&expected_scaled);

    let (st, pipe_resp) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/compute/jobs",
        Some(&serde_json::json!({
            "kind": "distributed_pipeline",
            "job_id": "pipe-w6-cpu-gpu",
            "input_b64": B64.encode(&initial_bytes),
            "developer_id": "dev-tensor",
            "stages": [
                {
                    "stage_id": "s1-cpu-prep",
                    "hardware": "cpu",
                    "min_cpu": 1,
                    "min_ram_mb": 64,
                    "operation": "scale_f32",
                    "param": "3.0"
                },
                {
                    "stage_id": "s2-gpu-kernel",
                    "hardware": "gpu",
                    "min_cpu": 2,
                    "min_ram_mb": 128,
                    "min_vram_mb": 16384,
                    "operation": "scale_f32",
                    "param": "2.0"
                },
                {
                    "stage_id": "s3-cpu-digest",
                    "hardware": "cpu",
                    "min_cpu": 1,
                    "min_ram_mb": 64,
                    "operation": "blake3_digest"
                }
            ]
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "DistributedPipeline failed: {}", pipe_resp);
    assert_eq!(pipe_resp["stage_count"], 3);
    let stages = pipe_resp["stages"].as_array().unwrap();
    assert_eq!(stages[1]["hardware_class"], "gpu");
    assert!(
        stages[1]["executed_on"] == "gpu-node-2" || stages[1]["executed_on"] == "gpu-node-3",
        "GPU stage MUST execute on a GPU-equipped node: {}",
        stages[1]
    );
    assert_eq!(
        stages[1]["enforcement"]["applied_env"]["CUDA_VISIBLE_DEVICES"],
        "0"
    );
    let actual_out = B64
        .decode(pipe_resp["output_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        actual_out.as_slice(),
        expected_digest.as_bytes(),
        "Pipeline binary stage output mismatch"
    );

    // =========================================================================
    // 3. Concurrent `ParallelInferBatch` Across Multi-Node Inference Endpoints
    // =========================================================================
    let (st, batch_resp) = daemon_api_json_signed_tls(
        "POST",
        &url0,
        "/api/v1/compute/jobs",
        Some(&serde_json::json!({
            "kind": "parallel_infer_batch",
            "job_id": "batch-w6-01",
            "model": "llama-3.2",
            "prompts": ["p0", "p1", "p2", "p3"],
            "hardware_preference": "any",
            "developer_id": "dev-ai"
        })),
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "ParallelInferBatch failed: {}", batch_resp);
    assert_eq!(batch_resp["batch_size"], 4);
    assert_eq!(batch_resp["total_tokens"], 120);
    assert!(
        batch_resp["nodes_used"].as_array().unwrap().len() >= 2,
        "ParallelInferBatch should distribute across multiple cluster nodes: {}",
        batch_resp
    );

    // Verify Economic Kernel metered BOTH CPU & GPU pipeline stages AND AI inference batch!
    let (st_led, ledger_resp) = daemon_api_json_signed_tls(
        "GET",
        &url0,
        "/api/v1/economy/ledger",
        None,
        &admin.key_id,
        &admin.ed25519_privkey,
        Some(&tls),
    )
    .await
    .unwrap();
    assert_eq!(st_led, 200);
    let ledger = ledger_resp["ledger"].as_array().unwrap();
    assert!(ledger.iter().any(|e| e["event_kind"] == "cpu_compute_job"));
    assert!(ledger.iter().any(|e| e["event_kind"] == "gpu_compute_job"));
    assert!(ledger.iter().any(|e| e["event_kind"] == "ai_inference"));

    inf1_h.abort();
    inf2_h.abort();
    inf3_h.abort();
    for d in daemons {
        d.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
