//! Prototype Step 2 Integrated Acceptance Test:
//! Four operational participants in ONE live coordinated Nexus-IO fabric:
//! 1. Node 1 — Non-executing fabric node (pure coordinator/voter, 0 execution backends, 32 CPU)
//! 2. Node 2 — WASM / Wasmtime node (`exec-wasm`)
//! 3. Node 3 — OCI Container node (`exec-container`)
//! 4. Node 4 — KVM / QEMU VM node (`exec-vm`)
//!
//! All four share the same Ed25519 identity, durable CFT consensus & fencing, signed capability
//! discovery, OCI 1.1 Artifact Manager & verified CAS, backend-neutral `WorkloadRpc` dispatch,
//! supervisor-confirmed `HostExecutionStopAttestation`, and capacity reclamation.

#![cfg(all(
    feature = "exec-wasm",
    feature = "exec-container",
    feature = "exec-vm"
))]

use bytes::Bytes;
use nexus_db::auth::ed25519_generate_keypair;
use nexus_io::artifact::{
    ArtifactManager, ArtifactTrustPolicy, PublishLayerInput, NEXUS_CONTAINER_ARTIFACT_TYPE,
    NEXUS_VM_DISK_ARTIFACT_TYPE, NEXUS_VM_DISK_QCOW2_MEDIA_TYPE, NEXUS_VM_KERNEL_MEDIA_TYPE,
    OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_LAYER_TAR_GZIP,
};
use nexus_io::db::Database;
use nexus_io::execution::container::{
    ContainerBackendExt, ContainerExecutionBackend, ContainerHostCapabilities,
};
use nexus_io::execution::vm::{QemuVmExecutionBackend, VmBackendExt, VmHostCapabilities};
use nexus_io::execution::wasm::WasmtimeExecutionBackend;
use nexus_io::execution::{
    BackendKind, CellExecutionSpec, EnforcementLevel, EnforcementProfile, ExecutionManager,
    ExecutionStatus, NodeCapabilities,
};
use nexus_io::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedResourceGuard,
    GenesisProvisioningOrder, GroupMember, VoterNode,
};
use nexus_io::mesh::resources::{
    schedule_and_lease_workload_via_client, NodeAdvertisement, NodeCapacityAuthority,
    NodeCapacityCeiling, ResourceMeshCrdt, VerifiedReleaseProof, WorkloadSpec,
};
use nexus_io::mesh::transport::{
    serve_framed_fabric_node_listener, ConsensusTransportConfig, FramedPeerTransport,
    MeshConsensusClient, ServerTransportLimits, SignedWorkloadRequest, WireResponse, WorkloadRpc,
    MAX_RPC_FRAME_BYTES,
};
use nexus_io::registry::REGISTRY_BUCKET;
use nexus_io::storage::{BlobBridge, CasStore};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// Minimal valid WebAssembly binary exporting `run() -> i32` returning `42`.
const MINIMAL_WASM_RETURN_42: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, 0x03,
    0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, 0x0a, 0x06, 0x01, 0x04,
    0x00, 0x41, 0x2a, 0x0b,
];

fn build_signed_adv(
    member: &GroupMember,
    sk: &str,
    group_id: &str,
    avail_cpu: u32,
    avail_ram_mb: u64,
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
        cpu_cores: avail_cpu,
        available_cpu_cores: avail_cpu,
        ram_mb: avail_ram_mb,
        available_ram_mb: avail_ram_mb,
        shared_arena_mb: 2048,
        cas_storage_gb: 500,
        verified_local_cas_cids: verified_cids,
        advertised_cas_cids: vec![],
        gpus: vec![],
        wasm_slots: capabilities.slot_capacity_for(BackendKind::Wasm),
        healthy: true,
        tombstone: false,
        expires_at_ms: now + 120_000,
        lamport_ts: 1,
        capabilities,
        signature: String::new(),
    };
    adv.sign(sk).unwrap();
    adv
}

#[tokio::test]
async fn prototype_step2_four_participant_heterogeneous_fabric_wasm_container_vm_and_core() {
    let run_id = uuid::Uuid::new_v4();
    let work_dir = std::env::temp_dir().join(format!("nexus_proto2_4node_{}", run_id));
    let cas_dir = work_dir.join("cas");
    let container_work = work_dir.join("containers");
    let vm_work = work_dir.join("vms");

    // Shared verified CAS + OCI 1.1 ArtifactManager with IAM Ed25519 provenance trust!
    let blob_bridge = Arc::new(
        BlobBridge::new_in(Arc::new(Database::open_mem()), &cas_dir)
            .await
            .unwrap(),
    );
    let cas_store = Arc::new(CasStore::new(blob_bridge));

    let (iam_signer_sk, iam_signer_pk) = ed25519_generate_keypair();
    let mut trusted_signers = BTreeMap::new();
    trusted_signers.insert("iam-release-key".to_string(), iam_signer_pk.clone());
    let artifact_mgr = Arc::new(ArtifactManager::new(
        (*cas_store).clone(),
        ArtifactTrustPolicy {
            allowed_registries: vec!["ghcr.io".into()],
            allow_any_registry_dev: false,
            require_signature: true,
            trusted_signer_pubkeys: trusted_signers,
            ..Default::default()
        },
    ));

    // Publish all 3 workload artifacts into verified CAS:
    // (a) WASM binary
    let wasm_cid = cas_store
        .put_verified_blob(
            REGISTRY_BUCKET,
            "blobs/",
            Bytes::from_static(MINIMAL_WASM_RETURN_42),
        )
        .await
        .unwrap();

    // (b) OCI 1.1 Container Image manifest + config + rootfs layer (signed via IAM key)
    let container_rec = artifact_mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/service-api:1.0".into()),
            Some(NEXUS_CONTAINER_ARTIFACT_TYPE.into()),
            OCI_IMAGE_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["/app"]}}"#),
            vec![PublishLayerInput {
                media_type: OCI_IMAGE_LAYER_TAR_GZIP.into(),
                data: Bytes::from_static(b"VERIFIED_CONTAINER_ROOTFS_LAYER_V1"),
                annotations: BTreeMap::new(),
            }],
            BTreeMap::new(),
            Some(("iam-release-key", "org-proto2", &iam_signer_pk, &iam_signer_sk)),
        )
        .await
        .unwrap();
    let container_cid = container_rec.manifest_digest.blake3.clone();

    // (c) OCI 1.1 VM Disk manifest + qcow2 disk + kernel layer (signed via IAM key)
    let vm_rec = artifact_mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/vm-worker:1.0".into()),
            Some(NEXUS_VM_DISK_ARTIFACT_TYPE.into()),
            OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(b"{}"),
            vec![
                PublishLayerInput {
                    media_type: NEXUS_VM_DISK_QCOW2_MEDIA_TYPE.into(),
                    data: Bytes::from_static(b"QFI\xfbVERIFIED_VM_DISK_IMAGE_V1"),
                    annotations: BTreeMap::new(),
                },
                PublishLayerInput {
                    media_type: NEXUS_VM_KERNEL_MEDIA_TYPE.into(),
                    data: Bytes::from_static(b"VERIFIED_VMLINUZ_KERNEL_V1"),
                    annotations: BTreeMap::new(),
                },
            ],
            BTreeMap::new(),
            Some(("iam-release-key", "org-proto2", &iam_signer_pk, &iam_signer_sk)),
        )
        .await
        .unwrap();
    let vm_cid = vm_rec.manifest_digest.blake3.clone();

    // Build 4-node membership (node-1: non-exec, node-2: wasm, node-3: container, node-4: vm)
    let nodes: Vec<(String, String, String)> = (1..=4)
        .map(|i| {
            let (sk, pk) = ed25519_generate_keypair();
            (format!("node-{}", i), sk, pk)
        })
        .collect();
    let (op_sk, op_pk) = ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-1".to_string(), op_pk);

    let members: Vec<GroupMember> = nodes
        .iter()
        .map(|(nid, _, pk)| GroupMember {
            node_id: nid.clone(),
            identity_id: format!("id-{}", nid),
            org_id: "org-proto2".into(),
            ed25519_pubkey: pk.clone(),
        })
        .collect();
    let group_id = "pool:proto2-heterogeneous";
    let order = GenesisProvisioningOrder::new_signed(
        group_id,
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-1",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    let mut receipts = Vec::new();
    let mut peer_ids = Vec::new();
    let mut peer_addrs = HashMap::new();
    let mut node_caps = Vec::new();
    let mut authorities: HashMap<String, NodeCapacityAuthority> = HashMap::new();
    let mut handles = Vec::new();

    // Keep direct Arc handles to container & VM backends so we can verify typed extensions too!
    let container_backend = Arc::new(
        ContainerExecutionBackend::with_capabilities(
            ContainerHostCapabilities::local_bundle_process(),
            container_work,
            Some(artifact_mgr.clone()),
        )
        .unwrap(),
    );
    let vm_backend = Arc::new(
        QemuVmExecutionBackend::with_capabilities(
            VmHostCapabilities::local_qmp_supervised(),
            vm_work,
            Some(artifact_mgr.clone()),
        )
        .unwrap(),
    );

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
        receipts.push(voter.genesis_agreement_receipt(group_id).await.unwrap());

        let mut exec_mgr = ExecutionManager::new();
        let mut slot_caps = BTreeMap::new();
        let (cpu_ceil, ram_ceil) = match idx {
            0 => {
                // Node 1: Pure non-executing fabric node (highest CPU/RAM to prove scheduler skips it!)
                (32, 64_000)
            }
            1 => {
                // Node 2: WASM / Wasmtime
                exec_mgr.register_backend(Arc::new(WasmtimeExecutionBackend::new().unwrap()));
                slot_caps.insert(BackendKind::Wasm, 4);
                (8, 16_000)
            }
            2 => {
                // Node 3: OCI Containers
                exec_mgr.register_backend(container_backend.clone());
                slot_caps.insert(BackendKind::Container, 4);
                (8, 16_000)
            }
            _ => {
                // Node 4: KVM / QEMU VM
                exec_mgr.register_backend(vm_backend.clone());
                slot_caps.insert(BackendKind::Vm, 2);
                (16, 32_000)
            }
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
            .with_trusted_host_from_voter(&voter, group_id, 1)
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
            if idx == 0 { None } else { Some(exec_mgr) },
            Some(cas_store.clone()),
            ServerTransportLimits::default(),
        ));
        handles.push(h);
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid.clone(), addr);
        authorities.insert(nid.clone(), (*authority).clone());
    }

    // Coordinator on Node 1 acquires Term 1 across all 4 live nodes!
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
            Duration::from_millis(1000),
            MAX_RPC_FRAME_BYTES,
            16,
        )),
        ConsensusTransportConfig::default(),
    );
    let _cert = client
        .prepare_term_for_coordinator(&mut coord, &peer_ids, "node-1")
        .await
        .unwrap();

    // Merge signed capability advertisements for all 4 nodes into CRDT.
    let now = CoordinationGroup::now_ms();
    let mut crdt = ResourceMeshCrdt::new();
    let all_cids = vec![wasm_cid.clone(), container_cid.clone(), vm_cid.clone()];
    for (idx, (cpu, ram)) in [(32, 64_000), (8, 16_000), (8, 16_000), (16, 32_000)]
        .into_iter()
        .enumerate()
    {
        let adv = build_signed_adv(
            &members[idx],
            &nodes[idx].1,
            group_id,
            cpu,
            ram,
            node_caps[idx].clone(),
            all_cids.clone(),
            now,
        );
        crdt.merge_advertisement(adv, &coord, now).unwrap();
    }

    // 1. Enforcement honesty check: requesting HardIsolated Container MUST fail closed because
    //    Node 3 honestly advertises Advisory isolation under LocalBundleProcess!
    let strict_container = WorkloadSpec {
        workload_id: "wl-container-hard".into(),
        required_org_id: "org-proto2".into(),
        min_cpu_cores: 2,
        min_ram_mb: 512,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 0,
        required_backend: Some(BackendKind::Container),
        min_enforcement: Some(EnforcementProfile {
            isolation: EnforcementLevel::HardIsolated,
            ..Default::default()
        }),
        required_backend_slots: 1,
        preferred_region: None,
        input_cas_cid: Some(container_cid.clone()),
        require_verified_cas_locality: true,
    };
    assert!(
        schedule_and_lease_workload_via_client(
            &crdt,
            &authorities,
            &client,
            &mut coord,
            &peer_ids,
            "node-1",
            &strict_container,
            "cell:container-hard",
            60_000,
            5_000,
        )
        .await
        .is_err(),
        "HardIsolated container must fail closed when host only advertises Advisory isolation"
    );

    // 2. Schedule & execute WASM Cell -> MUST land on Node 2!
    let wasm_wl = WorkloadSpec {
        workload_id: "wl-wasm-42".into(),
        required_org_id: "org-proto2".into(),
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
        preferred_region: None,
        input_cas_cid: Some(wasm_cid.clone()),
        require_verified_cas_locality: true,
    };
    let wasm_dec = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &peer_ids,
        "node-1",
        &wasm_wl,
        "cell:wasm-42",
        60_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(wasm_dec.selected_node_id, "node-2");

    // 3. Schedule & execute OCI Container Cell -> MUST land on Node 3!
    let container_wl = WorkloadSpec {
        workload_id: "wl-container-api".into(),
        required_org_id: "org-proto2".into(),
        min_cpu_cores: 2,
        min_ram_mb: 512,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 0,
        required_backend: Some(BackendKind::Container),
        min_enforcement: None,
        required_backend_slots: 1,
        preferred_region: None,
        input_cas_cid: Some(container_cid.clone()),
        require_verified_cas_locality: true,
    };
    let container_dec = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &peer_ids,
        "node-1",
        &container_wl,
        "cell:container-api",
        60_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(container_dec.selected_node_id, "node-3");

    // 4. Schedule & execute KVM/QEMU VM Cell -> MUST land on Node 4!
    let vm_wl = WorkloadSpec {
        workload_id: "wl-vm-worker".into(),
        required_org_id: "org-proto2".into(),
        min_cpu_cores: 4,
        min_ram_mb: 1024,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 0,
        required_backend: Some(BackendKind::Vm),
        min_enforcement: None,
        required_backend_slots: 1,
        preferred_region: None,
        input_cas_cid: Some(vm_cid.clone()),
        require_verified_cas_locality: true,
    };
    let vm_dec = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &peer_ids,
        "node-1",
        &vm_wl,
        "cell:vm-worker",
        60_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(vm_dec.selected_node_id, "node-4");

    // 5. Launch all 3 heterogeneous Cells over the EXACT SAME `WorkloadRpc::Launch` wire contract!
    // (a) WASM on Node 2
    let wasm_spec = CellExecutionSpec {
        cell_id: "cell-wasm-42".into(),
        replica_id: "rep-1".into(),
        instance_id: "inst-wasm-1".into(),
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
    let wasm_launch_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-launch-wasm",
        WorkloadRpc::Launch {
            spec: wasm_spec.clone(),
            lease: wasm_dec.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let wasm_rep = match client
        .send_workload_rpc("node-2", wasm_launch_req.clone())
        .await
        .unwrap()
    {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected WASM WorkloadOk, got {:?}", other),
    };
    assert_eq!(wasm_rep.status, ExecutionStatus::Running);
    assert_eq!(wasm_rep.exit_code, Some(42));
    // Non-executing Node 1 MUST reject WorkloadRpc::Launch!
    assert!(matches!(
        client
            .send_workload_rpc("node-1", wasm_launch_req)
            .await
            .unwrap(),
        WireResponse::Err { .. }
    ));

    // (b) OCI Container on Node 3
    let container_spec = CellExecutionSpec {
        cell_id: "cell-container-api".into(),
        replica_id: "rep-1".into(),
        instance_id: "inst-ctr-1".into(),
        workload_id: "wl-container-api".into(),
        backend: BackendKind::Container,
        artifact_cid: container_cid,
        artifact_media_type: NEXUS_CONTAINER_ARTIFACT_TYPE.into(),
        resource_key: "cell:container-api".into(),
        cpu_cores: 2,
        ram_mb: 512,
        gpu_vram_mb: 0,
        entrypoint: Some("/app".into()),
        args: vec!["--serve".into()],
        env: BTreeMap::new(),
    };
    let ctr_launch_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-launch-ctr",
        WorkloadRpc::Launch {
            spec: container_spec.clone(),
            lease: container_dec.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let ctr_rep = match client
        .send_workload_rpc("node-3", ctr_launch_req.clone())
        .await
        .unwrap()
    {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected Container WorkloadOk, got {:?}", other),
    };
    assert_eq!(ctr_rep.status, ExecutionStatus::Running);
    assert_eq!(ctr_rep.backend, BackendKind::Container);
    // Idempotent retry on Container!
    let ctr_retry = match client
        .send_workload_rpc("node-3", ctr_launch_req)
        .await
        .unwrap()
    {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected idempotent Container WorkloadOk, got {:?}", other),
    };
    assert_eq!(ctr_retry.started_at_ms, ctr_rep.started_at_ms);

    // Typed ContainerBackendExt: CRIU checkpoint fails closed honestly when CRIU is absent!
    assert!(container_backend
        .checkpoint_container("cell-container-api", "rep-1", &work_dir.join("ckpt"))
        .await
        .is_err());

    // (c) KVM/QEMU VM on Node 4
    let vm_spec = CellExecutionSpec {
        cell_id: "cell-vm-worker".into(),
        replica_id: "rep-1".into(),
        instance_id: "inst-vm-1".into(),
        workload_id: "wl-vm-worker".into(),
        backend: BackendKind::Vm,
        artifact_cid: vm_cid,
        artifact_media_type: NEXUS_VM_DISK_ARTIFACT_TYPE.into(),
        resource_key: "cell:vm-worker".into(),
        cpu_cores: 4,
        ram_mb: 1024,
        gpu_vram_mb: 0,
        entrypoint: None,
        args: vec![],
        env: BTreeMap::new(),
    };
    let vm_launch_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-launch-vm",
        WorkloadRpc::Launch {
            spec: vm_spec.clone(),
            lease: vm_dec.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let vm_rep = match client
        .send_workload_rpc("node-4", vm_launch_req.clone())
        .await
        .unwrap()
    {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected VM WorkloadOk, got {:?}", other),
    };
    assert_eq!(vm_rep.status, ExecutionStatus::Running);
    assert_eq!(vm_rep.backend, BackendKind::Vm);
    // Idempotent retry on VM!
    let vm_retry = match client
        .send_workload_rpc("node-4", vm_launch_req)
        .await
        .unwrap()
    {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("Expected idempotent VM WorkloadOk, got {:?}", other),
    };
    assert_eq!(vm_retry.started_at_ms, vm_rep.started_at_ms);

    // Typed VmBackendExt: QMP snapshot succeeds over live TCP QMP; live migration fails closed honestly!
    vm_backend
        .snapshot_vm("cell-vm-worker", "rep-1", "snap-before-upgrade")
        .await
        .unwrap();
    assert!(vm_backend
        .migrate_vm("cell-vm-worker", "rep-1", "tcp:127.0.0.1:4444")
        .await
        .is_err());

    // 6. Dispatch Security Boundary: Rogue-signed WorkloadRpc MUST be rejected by target node!
    let (rogue_sk, _) = ed25519_generate_keypair();
    let forged_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-forged",
        WorkloadRpc::Inspect {
            backend: BackendKind::Vm,
            cell_id: "cell-vm-worker".into(),
            replica_id: "rep-1".into(),
        },
        &rogue_sk,
    )
    .unwrap();
    assert!(matches!(
        client
            .send_workload_rpc("node-4", forged_req)
            .await
            .unwrap(),
        WireResponse::Err { .. }
    ));

    // 7. Terminate ALL 3 heterogeneous Cells -> verify HostExecutionStopAttestation + full capacity reclamation!
    for (target, backend, cell_id, wl_id, lease, op_id) in [
        ("node-2", BackendKind::Wasm, "cell-wasm-42", "wl-wasm-42", wasm_dec.lease, "op-term-wasm"),
        (
            "node-3",
            BackendKind::Container,
            "cell-container-api",
            "wl-container-api",
            container_dec.lease,
            "op-term-ctr",
        ),
        ("node-4", BackendKind::Vm, "cell-vm-worker", "wl-vm-worker", vm_dec.lease, "op-term-vm"),
    ] {
        let term_req = SignedWorkloadRequest::sign(
            group_id,
            1,
            "node-1",
            op_id,
            WorkloadRpc::Terminate {
                backend,
                cell_id: cell_id.into(),
                replica_id: "rep-1".into(),
                lease: lease.clone(),
            },
            &nodes[0].1,
        )
        .unwrap();
        let (rep, stop_att) = match client.send_workload_rpc(target, term_req).await.unwrap() {
            WireResponse::WorkloadTerminatedOk {
                report,
                stop_attestation,
            } => (report, stop_attestation),
            other => panic!("Expected WorkloadTerminatedOk on {}, got {:?}", target, other),
        };
        assert_eq!(rep.status, ExecutionStatus::Stopped);
        assert!(rep.stopped_at_ms.is_some());

        // Release capacity on target node using the verified HostExecutionStopAttestation!
        let auth = authorities.get(target).unwrap();
        let released = auth
            .release_reservation_now(
                group_id,
                wl_id,
                VerifiedReleaseProof::HostExecutionStopped(&stop_att),
            )
            .await
            .unwrap();
        assert!(released);
        let reserved = auth.reserved_capacity_now().await.unwrap();
        assert_eq!(reserved.cpu_cores, 0, "CPU on {} must reclaim to 0", target);
        assert_eq!(reserved.ram_mb, 0, "RAM on {} must reclaim to 0", target);
        assert_eq!(
            reserved.backend_slots.get(&backend).copied().unwrap_or(0),
            0,
            "{:?} slots on {} must reclaim to 0",
            backend,
            target
        );
    }

    for h in handles {
        h.abort();
    }
    let _ = std::fs::remove_dir_all(&work_dir);
}
