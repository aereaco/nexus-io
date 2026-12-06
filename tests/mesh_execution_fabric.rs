//! Prototype Step 1: Live Multi-Node Heterogeneous Execution Fabric Integration Suite
//!
//! Proves the core Nexus-IO architectural premise end-to-end over live framed TCP:
//! 1. **Pure non-executing fabric node (`core` with zero execution backends):** joins the mesh,
//!    votes in consensus, advertises `execution_backends: []`, and is never selected for workloads.
//! 2. **Signed `NodeCapabilities` & `EnforcementProfile`:** tampering breaks signature verification;
//!    scheduling enforces both `BackendKind` and per-dimension `EnforcementLevel`.
//! 3. **End-to-end remote workload dispatch (backend-neutral `WorkloadRpc`):**
//!    submit -> schedule (skipping higher-CPU non-executing Node 3!) -> voter-enrolled
//!    `NodeCapacityAuthority` hold & bind (with backend-neutral `backend_slots`) -> quorum lease ->
//!    authenticated `WorkloadRpc::Launch` -> verified `CasStore` artifact fetch -> real Wasmtime
//!    execution (`run() -> 42`) -> idempotent retry -> live `WorkloadRpc::Inspect` ->
//!    `WorkloadRpc::Terminate` with supervisor-confirmed `HostExecutionStopAttestation` ->
//!    capacity reclamation back to 0!
//! 4. **M4.1.1.1 production trust boundary:** unenrolled `NodeCapacityAuthority::bind_committed_lease_now()`
//!    fails closed without a locally enrolled `VoterNode`.

use nexus_io::db::Database;
use nexus_io::execution::{BackendKind, ExecutionManager, NodeCapabilities};
use nexus_io::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedResourceGuard,
    GenesisProvisioningOrder, GroupMember, LeaseProposal, LeaseResourceSpec, VoterNode,
};
use nexus_io::mesh::resources::{
    derive_reservation_key, GpuCapability, NodeAdvertisement, NodeCapacityAuthority,
    NodeCapacityCeiling, ResourceMeshCrdt,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[cfg(feature = "exec-wasm")]
use nexus_io::execution::{
    CellExecutionSpec, EnforcementLevel, EnforcementProfile, ExecutionStatus,
};
#[cfg(feature = "exec-wasm")]
use nexus_io::mesh::resources::{
    schedule_and_lease_workload_via_client, VerifiedReleaseProof, WorkloadSpec,
};
#[cfg(feature = "exec-wasm")]
use nexus_io::mesh::transport::{
    serve_framed_fabric_node_listener, ConsensusTransportConfig, FramedPeerTransport,
    MeshConsensusClient, ServerTransportLimits, SignedWorkloadRequest, WireResponse, WorkloadRpc,
    MAX_RPC_FRAME_BYTES,
};
#[cfg(feature = "exec-wasm")]
use nexus_io::storage::cas_store::CasStore;
#[cfg(feature = "exec-wasm")]
use nexus_io::storage::BlobBridge;
#[cfg(feature = "exec-wasm")]
use std::time::Duration;
#[cfg(feature = "exec-wasm")]
use tokio::net::TcpListener;

/// Minimal valid WebAssembly binary module exporting `run() -> i32` returning `42`:
/// `(module (func (export "run") (result i32) (i32.const 42)))`
#[cfg(feature = "exec-wasm")]
const WASM_RETURN_42: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, // \0asm magic
    0x01, 0x00, 0x00, 0x00, // version 1
    // Type section (id=1, size=5): 1 type: () -> i32
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    // Function section (id=3, size=2): 1 func using type 0
    0x03, 0x02, 0x01, 0x00,
    // Export section (id=7, size=7): export "run" as func 0
    0x07, 0x07, 0x01, 0x03, b'r', b'u', b'n', 0x00, 0x00,
    // Code section (id=10, size=6): 1 body: i32.const 42; end
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
];

fn build_signed_adv(
    member: &GroupMember,
    sk: &str,
    group_id: &str,
    cpu: u32,
    ram_mb: u64,
    capabilities: NodeCapabilities,
    verified_cids: Vec<String>,
    now: u64,
) -> NodeAdvertisement {
    let mut adv = NodeAdvertisement {
        node_id: member.node_id.clone(),
        identity_id: member.identity_id.clone(),
        org_id: member.org_id.clone(),
        group_id: group_id.to_string(),
        region: "us-east".into(),
        ed25519_pubkey: member.ed25519_pubkey.clone(),
        cpu_arch: "x86_64".into(),
        cpu_cores: cpu,
        available_cpu_cores: cpu,
        ram_mb,
        available_ram_mb: ram_mb,
        shared_arena_mb: 1024,
        cas_storage_gb: 250,
        verified_local_cas_cids: verified_cids,
        advertised_cas_cids: vec![],
        gpus: vec![GpuCapability {
            vendor: "None".into(),
            model: "None".into(),
            vram_mb: 0,
            free_vram_mb: 0,
            apis: vec![],
        }],
        wasm_slots: capabilities.slot_capacity_for(BackendKind::Wasm),
        capabilities,
        healthy: true,
        tombstone: false,
        expires_at_ms: now + 120_000,
        lamport_ts: 1,
        signature: String::new(),
    };
    adv.sign(sk).unwrap();
    adv
}

/// Runs even under pure `--no-default-features --features core` (ZERO Wasmtime/Cranelift compiled in!)
#[tokio::test]
async fn pure_core_non_executing_fabric_node_participates_and_unenrolled_bind_fails_closed() {
    let (op_sk, op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-core".to_string(), op_pk);

    let (sk1, pk1) = nexus_db::auth::ed25519_generate_keypair();
    let member = GroupMember {
        node_id: "storage-node-1".into(),
        identity_id: "id-storage-node-1".into(),
        org_id: "org-fabric".into(),
        ed25519_pubkey: pk1,
    };
    let order = GenesisProvisioningOrder::new_signed(
        "pool:pure-core",
        ConsensusMode::CftFastPath,
        vec![member.clone()],
        "op-core",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    let db = Arc::new(Database::open_mem());
    let voter = Arc::new(
        VoterNode::new("storage-node-1", sk1.clone(), db.clone()).with_authorized_operators(ops),
    );
    let guard = Arc::new(
        FencedResourceGuard::new(db.clone())
            .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );
    voter.provision_genesis_signed(&order).await.unwrap();
    let receipt = voter.genesis_agreement_receipt("pool:pure-core").await.unwrap();

    // Pure non-executing ExecutionManager advertises ZERO execution backends!
    let exec_mgr = Arc::new(ExecutionManager::new());
    let caps = exec_mgr.node_capabilities(BTreeMap::new());
    assert!(caps.execution_backends.is_empty());
    assert!(!caps.supports_backend(BackendKind::Wasm, None));
    assert!(!caps.supports_backend(BackendKind::Container, None));
    assert!(!caps.supports_backend(BackendKind::Vm, None));

    // Verify signed NodeCapabilities tamper detection:
    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &order,
        &[receipt],
    )
    .await
    .unwrap();
    let now = CoordinationGroup::now_ms();
    let mut adv = build_signed_adv(&member, &sk1, "pool:pure-core", 32, 64_000, caps, vec![], now);
    let mut crdt = ResourceMeshCrdt::new();
    assert!(crdt.merge_advertisement(adv.clone(), &coord, now).unwrap());

    // Tampering with capabilities without re-signing MUST fail signature verification!
    adv.capabilities.backend_slot_capacities.insert(BackendKind::Wasm, 8);
    assert!(
        crdt.merge_advertisement(adv, &coord, now).is_err(),
        "Tampering with NodeCapabilities in NodeAdvertisement MUST fail Ed25519 signature verification!"
    );

    // M4.1.1.1 production trust boundary: unenrolled NodeCapacityAuthority MUST reject bind_committed_lease_now!
    let unenrolled_auth = NodeCapacityAuthority::new(
        "storage-node-1",
        Arc::new(Database::open_mem()),
        NodeCapacityCeiling {
            max_cpu_cores: 32,
            max_ram_mb: 64_000,
            max_gpu_vram_mb: 0,
            max_wasm_slots: 0,
            max_backend_slots: BTreeMap::new(),
        },
    )
    .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000));

    let p = voter
        .prepare_term(&nexus_io::mesh::consensus::PrepareTermRequest {
            group_id: "pool:pure-core".into(),
            epoch: 1,
            term: 1,
            leader_id: "c1".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    let cert = nexus_io::mesh::consensus::TermCertificate {
        group_id: "pool:pure-core".into(),
        epoch: 1,
        term: 1,
        leader_id: "c1".into(),
        from_slot: 1,
        mode: ConsensusMode::CftFastPath,
        promises: vec![p],
    };
    let prop = LeaseProposal {
        group_id: "pool:pure-core".into(),
        lease_id: "lse-unenrolled".into(),
        resource_key: "disk:0".into(),
        holder_node_id: "storage-node-1".into(),
        workload_id: "wl-unenrolled".into(),
        fencing_epoch: 1,
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: derive_reservation_key("pool:pure-core", "wl-unenrolled"),
            cpu_cores: 1,
            ram_mb: 512,
            gpu_vram_mb: 0,
            wasm_slots: 0,
            backend_slots: BTreeMap::new(),
        }),
    };
    let v = voter
        .cast_vote(&nexus_io::mesh::consensus::VoteRequest::for_lease(1, 1, prop.clone()).with_term(1, "c1", cert))
        .await
        .unwrap();
    let lease = coord.commit_exclusive_lease_proposal(&prop, now, vec![v]).await.unwrap();
    assert!(
        unenrolled_auth.bind_committed_lease_now(&coord, &lease).await.is_err(),
        "Production bind_committed_lease_now() MUST fail closed when NodeCapacityAuthority is not enrolled with a local VoterNode!"
    );
    let _ = guard;
}

/// Full live 3-node heterogeneous fabric test (requires `exec-wasm` for Node 2's Wasmtime backend).
#[cfg(feature = "exec-wasm")]
#[tokio::test]
async fn prototype_step1_three_node_heterogeneous_fabric_remote_wasm_and_non_executing_node() {
    use nexus_io::execution::wasm::WasmtimeExecutionBackend;

    let (op_sk, op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-proto1".to_string(), op_pk);

    let nodes: Vec<(String, String, String)> = (1..=3)
        .map(|i| {
            let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
            (format!("node-{}", i), sk, pk)
        })
        .collect();
    let members: Vec<GroupMember> = nodes
        .iter()
        .map(|(nid, _, pk)| GroupMember {
            node_id: nid.clone(),
            identity_id: format!("id-{}", nid),
            org_id: "org-proto1".into(),
            ed25519_pubkey: pk.clone(),
        })
        .collect();

    let order = GenesisProvisioningOrder::new_signed(
        "pool:proto1-fabric",
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-proto1",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    let cas_dir = std::env::temp_dir().join(format!("nexus_proto1_cas_{}", uuid::Uuid::new_v4().simple()));
    let blob_bridge = Arc::new(
        BlobBridge::new_in(Arc::new(Database::open_mem()), &cas_dir)
            .await
            .unwrap(),
    );
    let cas_store = Arc::new(CasStore::new(blob_bridge));

    // Upload real compiled Wasm binary (`run() -> 42`) to CasStore and obtain its verified BLAKE3 CID!
    let wasm_cid = cas_store
        .put_verified_blob(
            nexus_io::registry::REGISTRY_BUCKET,
            "blobs/",
            bytes::Bytes::from_static(WASM_RETURN_42),
        )
        .await
        .unwrap();

    let mut voters = Vec::new();
    let mut receipts = Vec::new();
    let mut peer_ids = Vec::new();
    let mut peer_addrs = HashMap::new();
    let mut authorities = HashMap::new();
    let mut node_caps: Vec<NodeCapabilities> = Vec::new();
    let mut _handles = Vec::new();

    for (idx, (nid, sk, _pk)) in nodes.iter().enumerate() {
        let db = Arc::new(Database::open_mem());
        let voter = Arc::new(
            VoterNode::new(nid.clone(), sk.clone(), db.clone()).with_authorized_operators(ops.clone()),
        );
        let guard = Arc::new(
            FencedResourceGuard::new(db.clone())
                .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
        );
        voter.provision_genesis_signed(&order).await.unwrap();
        receipts.push(voter.genesis_agreement_receipt("pool:proto1-fabric").await.unwrap());

        // Node 2 (idx == 1) is the WASM-capable node; Node 1 (coordinator) and Node 3 (storage/voter)
        // have ZERO execution backends!
        let mut exec_mgr = ExecutionManager::new();
        let mut slot_caps = BTreeMap::new();
        let (cpu_ceil, ram_ceil) = if idx == 1 {
            exec_mgr.register_backend(Arc::new(WasmtimeExecutionBackend::new().unwrap()));
            slot_caps.insert(BackendKind::Wasm, 4);
            (8, 16_000)
        } else {
            // Node 3 has 4x MORE CPU & RAM than Node 2 — proving scheduler respects backend capabilities!
            (32, 64_000)
        };
        let caps = exec_mgr.node_capabilities(slot_caps.clone());
        let exec_mgr = Arc::new(exec_mgr);
        node_caps.push(caps);

        let authority = Arc::new(
            NodeCapacityAuthority::new(
                nid.clone(),
                db,
                NodeCapacityCeiling {
                    max_cpu_cores: cpu_ceil,
                    max_ram_mb: ram_ceil,
                    max_gpu_vram_mb: 0,
                    max_wasm_slots: slot_caps.get(&BackendKind::Wasm).copied().unwrap_or(0),
                    max_backend_slots: slot_caps,
                },
            )
            .with_trusted_host_from_voter(&voter, "pool:proto1-fabric", 1)
            .await
            .unwrap()
            .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let h = tokio::spawn(serve_framed_fabric_node_listener(
            listener,
            voter.clone(),
            guard,
            Some(authority.clone()),
            if idx == 1 { Some(exec_mgr) } else { None },
            Some(cas_store.clone()),
            ServerTransportLimits::default(),
        ));
        _handles.push(h);
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid.clone(), addr);
        authorities.insert(nid.clone(), (*authority).clone());
        voters.push(voter);
    }

    // Coordinator on Node 1 opens verified durable group & acquires Term 1 across all 3 live nodes!
    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &order,
        &receipts,
    )
    .await
    .unwrap();
    let client = MeshConsensusClient::new(
        Arc::new(FramedPeerTransport::new(
            peer_addrs,
            Duration::from_millis(500),
            MAX_RPC_FRAME_BYTES,
            8,
        )),
        ConsensusTransportConfig::default(),
    );
    let _cert = client
        .prepare_term_for_coordinator(&mut coord, &peer_ids, "node-1")
        .await
        .unwrap();

    // Populate CRDT with signed advertisements from Node 2 (WASM, 8 CPU) and Node 3 (non-executing, 32 CPU)
    let now = CoordinationGroup::now_ms();
    let mut crdt = ResourceMeshCrdt::new();
    let adv2 = build_signed_adv(
        &members[1],
        &nodes[1].1,
        "pool:proto1-fabric",
        8,
        16_000,
        node_caps[1].clone(),
        vec![wasm_cid.clone()],
        now,
    );
    let adv3 = build_signed_adv(
        &members[2],
        &nodes[2].1,
        "pool:proto1-fabric",
        32,
        64_000,
        node_caps[2].clone(),
        vec![wasm_cid.clone()],
        now,
    );
    crdt.merge_advertisement(adv2, &coord, now).unwrap();
    crdt.merge_advertisement(adv3, &coord, now).unwrap();

    // 1. Submitting a Container workload MUST fail closed (no node advertises Container)!
    let container_spec = WorkloadSpec {
        workload_id: "wl-container-none".into(),
        required_org_id: "org-proto1".into(),
        min_cpu_cores: 2,
        min_ram_mb: 1024,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 0,
        required_backend: Some(BackendKind::Container),
        min_enforcement: None,
        required_backend_slots: 1,
        preferred_region: None,
        input_cas_cid: None,
        require_verified_cas_locality: false,
    };
    assert!(
        schedule_and_lease_workload_via_client(
            &crdt,
            &authorities,
            &client,
            &mut coord,
            &peer_ids,
            "node-1",
            &container_spec,
            "cell:container-none",
            30_000,
            5_000,
        )
        .await
        .is_err(),
        "Scheduler MUST NOT place a Container workload onto WASM-only or non-executing nodes!"
    );

    // 2. Submitting a WASM workload demanding HardIsolated MUST fail closed (Node 2 honestly advertises SoftLimit)!
    let hard_wasm_spec = WorkloadSpec {
        workload_id: "wl-wasm-hard".into(),
        required_org_id: "org-proto1".into(),
        min_cpu_cores: 2,
        min_ram_mb: 1024,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 1,
        required_backend: Some(BackendKind::Wasm),
        min_enforcement: Some(EnforcementProfile {
            isolation: EnforcementLevel::HardIsolated,
            cpu: EnforcementLevel::SoftLimit,
            memory: EnforcementLevel::SoftLimit,
            storage: EnforcementLevel::SoftLimit,
            network: EnforcementLevel::SoftLimit,
        }),
        required_backend_slots: 1,
        preferred_region: None,
        input_cas_cid: None,
        require_verified_cas_locality: false,
    };
    assert!(
        schedule_and_lease_workload_via_client(
            &crdt,
            &authorities,
            &client,
            &mut coord,
            &peer_ids,
            "node-1",
            &hard_wasm_spec,
            "cell:wasm-hard",
            30_000,
            5_000,
        )
        .await
        .is_err(),
        "Scheduler MUST reject HardIsolated requirement when node only advertises SoftLimit!"
    );

    // 3. Submit WASM workload (SoftLimit) without selecting a machine -> skips 32-CPU Node 3, picks Node 2!
    let wasm_spec = WorkloadSpec {
        workload_id: "wl-wasm-42".into(),
        required_org_id: "org-proto1".into(),
        min_cpu_cores: 2,
        min_ram_mb: 512,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 1,
        required_backend: Some(BackendKind::Wasm),
        min_enforcement: Some(EnforcementProfile {
            isolation: EnforcementLevel::SoftLimit,
            cpu: EnforcementLevel::SoftLimit,
            memory: EnforcementLevel::SoftLimit,
            storage: EnforcementLevel::SoftLimit,
            network: EnforcementLevel::SoftLimit,
        }),
        required_backend_slots: 1,
        preferred_region: Some("us-east".into()),
        input_cas_cid: Some(wasm_cid.clone()),
        require_verified_cas_locality: true,
    };
    let decision = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &peer_ids,
        "node-1",
        &wasm_spec,
        "cell:wasm-42",
        60_000,
        10_000,
    )
    .await
    .unwrap();
    assert_eq!(
        decision.selected_node_id, "node-2",
        "Scheduler MUST skip higher-CPU non-executing Node 3 and place WASM on Node 2!"
    );
    let reserved_before = authorities["node-2"].reserved_capacity_now().await.unwrap();
    assert_eq!(reserved_before.cpu_cores, 2);
    assert_eq!(reserved_before.backend_slots.get(&BackendKind::Wasm), Some(&1));

    // 4. Remote WorkloadRpc::Launch over live TCP to Node 2 -> executes real Wasmtime module (`run() -> 42`)!
    let exec_spec = CellExecutionSpec {
        cell_id: "cell-42".into(),
        replica_id: "rep-0".into(),
        instance_id: "inst-42-0".into(),
        workload_id: "wl-wasm-42".into(),
        backend: BackendKind::Wasm,
        artifact_cid: wasm_cid,
        artifact_media_type: "application/wasm".into(),
        resource_key: "cell:wasm-42".into(),
        cpu_cores: 2,
        ram_mb: 512,
        gpu_vram_mb: 0,
        entrypoint: Some("run".into()),
        args: vec![],
        env: BTreeMap::new(),
    };
    let launch_req = SignedWorkloadRequest::sign(
        "pool:proto1-fabric",
        1,
        "node-1",
        "op-launch-42",
        WorkloadRpc::Launch {
            spec: exec_spec.clone(),
            lease: decision.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let launch_report = match client.send_workload_rpc("node-2", launch_req.clone()).await.unwrap() {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected WorkloadOk, got {:?}", other),
    };
    assert_eq!(launch_report.status, ExecutionStatus::Running);
    assert_eq!(launch_report.exit_code, Some(42));
    assert_eq!(launch_report.backend, BackendKind::Wasm);

    // 5. Retry idempotency: re-sending Launch with same lease returns identical instance (no duplicate!)
    let retry_report = match client.send_workload_rpc("node-2", launch_req).await.unwrap() {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected idempotent WorkloadOk on retry, got {:?}", other),
    };
    assert_eq!(retry_report.started_at_ms, launch_report.started_at_ms);
    assert_eq!(retry_report.instance_id, launch_report.instance_id);

    // 6. Live Inspect over TCP:
    let inspect_req = SignedWorkloadRequest::sign(
        "pool:proto1-fabric",
        1,
        "node-1",
        "op-inspect-42",
        WorkloadRpc::Inspect {
            backend: BackendKind::Wasm,
            cell_id: "cell-42".into(),
            replica_id: "rep-0".into(),
        },
        &nodes[0].1,
    )
    .unwrap();
    match client.send_workload_rpc("node-2", inspect_req).await.unwrap() {
        WireResponse::WorkloadInspectOk { report: Some(r) } => {
            assert_eq!(r.status, ExecutionStatus::Running);
            assert_eq!(r.exit_code, Some(42));
        }
        other => panic!("Expected Running WorkloadInspectOk, got {:?}", other),
    }

    // 7. Terminate over live TCP -> returns supervisor-confirmed HostExecutionStopAttestation -> reclaim capacity!
    let term_req = SignedWorkloadRequest::sign(
        "pool:proto1-fabric",
        1,
        "node-1",
        "op-term-42",
        WorkloadRpc::Terminate {
            backend: BackendKind::Wasm,
            cell_id: "cell-42".into(),
            replica_id: "rep-0".into(),
            lease: decision.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let (term_report, stop_att) = match client.send_workload_rpc("node-2", term_req).await.unwrap() {
        WireResponse::WorkloadTerminatedOk {
            report,
            stop_attestation,
        } => (report, stop_attestation),
        other => panic!("Expected WorkloadTerminatedOk, got {:?}", other),
    };
    assert_eq!(term_report.status, ExecutionStatus::Stopped);

    assert!(
        authorities["node-2"]
            .release_reservation_now(
                "pool:proto1-fabric",
                "wl-wasm-42",
                VerifiedReleaseProof::HostExecutionStopped(&stop_att),
            )
            .await
            .unwrap()
    );
    let reserved_after = authorities["node-2"].reserved_capacity_now().await.unwrap();
    assert_eq!(reserved_after.cpu_cores, 0);
    assert_eq!(reserved_after.backend_slots.get(&BackendKind::Wasm).copied().unwrap_or(0), 0);

    let _ = std::fs::remove_dir_all(&cas_dir);
}
