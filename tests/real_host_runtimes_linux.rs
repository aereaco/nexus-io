//! Step 3A Real Host Runtime Verification Gate (Linux / WSL2 — ZERO simulated drivers!).
//!
//! Exercises ALL FOUR operational participants on REAL host runtimes in ONE live 4-node fabric:
//! 1. Node 1 — Pure non-executing fabric node (32 CPU, 0 execution backends)
//! 2. Node 2 — REAL Wasmtime 51 (`exec-wasm`)
//! 3. Node 3 — REAL `crun`/`runc` via `ContainerExecutionBackend::probe_host()` (OCI tar rootfs -> `crun create/start/state/kill/delete`)
//! 4. Node 4 — REAL `qemu-system-x86_64` + `/dev/kvm` via `QemuVmExecutionBackend::probe_host()` (real `qcow2` -> live QEMU QMP `query-status` -> `savevm` -> `system_powerdown` / `quit`)

#![cfg(all(
    target_os = "linux",
    feature = "exec-wasm",
    feature = "exec-container",
    feature = "exec-vm"
))]

use bytes::Bytes;
use nexus_db::auth::ed25519_generate_keypair;
use nexus_io::artifact::{
    ArtifactManager, ArtifactTrustPolicy, PublishLayerInput, NEXUS_CONTAINER_ARTIFACT_TYPE,
    NEXUS_VM_DISK_ARTIFACT_TYPE, NEXUS_VM_DISK_QCOW2_MEDIA_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE,
    OCI_IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_LAYER_TAR,
};
use nexus_io::db::Database;
use nexus_io::execution::container::{ContainerBackendExt, ContainerExecutionBackend};
use nexus_io::execution::vm::{QemuVmExecutionBackend, VmAccel, VmBackendExt};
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
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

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
        region: "wsl2-linux".into(),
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

/// Build a real minimal OCI rootfs `.tar` layer containing static `/bin/busybox` + `/bin/sh` + `/bin/sleep`.
fn build_real_busybox_oci_layer_tar(work_dir: &std::path::Path) -> Vec<u8> {
    let staging = work_dir.join("busybox-rootfs-src");
    let bin_dir = staging.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(staging.join("proc")).unwrap();
    std::fs::create_dir_all(staging.join("dev")).unwrap();

    let host_busybox = ["/usr/bin/busybox", "/bin/busybox"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .expect("busybox must be installed on Linux host for real crun container test");

    let dst_bb = bin_dir.join("busybox");
    std::fs::copy(host_busybox, &dst_bb).unwrap();
    std::os::unix::fs::symlink("busybox", bin_dir.join("sh")).unwrap();
    std::os::unix::fs::symlink("busybox", bin_dir.join("sleep")).unwrap();

    let tar_path = work_dir.join("busybox-layer.tar");
    let status = Command::new("tar")
        .args([
            "-cf",
            &tar_path.to_string_lossy(),
            "-C",
            &staging.to_string_lossy(),
            ".",
        ])
        .status()
        .expect("tar must succeed");
    assert!(status.success(), "tar layer creation failed");
    std::fs::read(&tar_path).unwrap()
}

/// Create a real 16 MiB `qcow2` disk image using `qemu-img`.
fn build_real_qcow2_disk(work_dir: &std::path::Path) -> Vec<u8> {
    let disk_path = work_dir.join("real-disk.qcow2");
    let status = Command::new("qemu-img")
        .args(["create", "-f", "qcow2", &disk_path.to_string_lossy(), "16M"])
        .status()
        .expect("qemu-img must be installed");
    assert!(status.success(), "qemu-img create failed");
    std::fs::read(&disk_path).unwrap()
}

#[tokio::test]
async fn step3a_real_linux_crun_and_qemu_kvm_heterogeneous_fabric() {
    let work_dir = std::env::temp_dir().join(format!("nexus_step3a_real_{}", uuid::Uuid::new_v4()));
    let cas_dir = work_dir.join("cas");
    let container_work = work_dir.join("containers");
    let vm_work = work_dir.join("vms");
    std::fs::create_dir_all(&work_dir).unwrap();

    let blob_bridge = Arc::new(
        BlobBridge::new_in(Arc::new(Database::open_mem()), &cas_dir)
            .await
            .unwrap(),
    );
    let cas_store = Arc::new(CasStore::new(blob_bridge));

    let (iam_sk, iam_pk) = ed25519_generate_keypair();
    let mut trusted = BTreeMap::new();
    trusted.insert("iam-linux-key".to_string(), iam_pk.clone());
    let artifact_mgr = Arc::new(ArtifactManager::new(
        (*cas_store).clone(),
        ArtifactTrustPolicy {
            allowed_registries: vec!["ghcr.io".into()],
            allow_any_registry_dev: false,
            require_signature: true,
            trusted_signer_pubkeys: trusted,
            ..Default::default()
        },
    ));

    // 1. REAL host runtime probing (ZERO simulated drivers!)
    let container_backend = Arc::new(
        ContainerExecutionBackend::probe_host(container_work, Some(artifact_mgr.clone()))
            .expect("Real crun/runc/podman/docker must be probed on Linux host"),
    );
    let ctr_caps = container_backend.container_capabilities();
    println!(
        "REAL CONTAINER RUNTIME PROBED: name={} version={} cgroups_v2={} enforcement={:?}",
        ctr_caps.runtime_name, ctr_caps.runtime_version, ctr_caps.supports_cgroups_v2, ctr_caps.enforcement
    );
    assert_eq!(ctr_caps.enforcement.isolation, EnforcementLevel::HardIsolated);

    let vm_backend = Arc::new(
        QemuVmExecutionBackend::probe_host(vm_work, Some(artifact_mgr.clone()))
            .expect("Real qemu-system-x86_64 must be probed on Linux host"),
    );
    let vm_caps = vm_backend.vm_capabilities();
    println!(
        "REAL QEMU/KVM PROBED: bin={} version={} accel={:?} kvm={} enforcement={:?}",
        vm_caps.qemu_binary, vm_caps.runtime_version, vm_caps.accel, vm_caps.kvm_available, vm_caps.enforcement
    );
    assert!(
        matches!(vm_caps.accel, VmAccel::Kvm | VmAccel::Tcg),
        "Expected real KVM or TCG accelerator, got {:?}",
        vm_caps.accel
    );

    // 2. Publish REAL artifacts through OCI 1.1 ArtifactManager + verified CAS:
    let wasm_cid = cas_store
        .put_verified_blob(
            REGISTRY_BUCKET,
            "blobs/",
            Bytes::from_static(MINIMAL_WASM_RETURN_42),
        )
        .await
        .unwrap();

    let busybox_tar = build_real_busybox_oci_layer_tar(&work_dir);
    let ctr_rec = artifact_mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/real-busybox:1.0".into()),
            Some(NEXUS_CONTAINER_ARTIFACT_TYPE.into()),
            OCI_IMAGE_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(br#"{"architecture":"amd64","os":"linux"}"#),
            vec![PublishLayerInput {
                media_type: OCI_IMAGE_LAYER_TAR.into(),
                data: Bytes::from(busybox_tar),
                annotations: BTreeMap::new(),
            }],
            BTreeMap::new(),
            Some(("iam-linux-key", "org-step3a", &iam_pk, &iam_sk)),
        )
        .await
        .unwrap();
    let container_cid = ctr_rec.manifest_digest.blake3.clone();

    let qcow2_bytes = build_real_qcow2_disk(&work_dir);
    let vm_rec = artifact_mgr
        .publish_artifact(
            Some("ghcr.io/aereaco/real-vm-disk:1.0".into()),
            Some(NEXUS_VM_DISK_ARTIFACT_TYPE.into()),
            OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
            Bytes::from_static(b"{}"),
            vec![PublishLayerInput {
                media_type: NEXUS_VM_DISK_QCOW2_MEDIA_TYPE.into(),
                data: Bytes::from(qcow2_bytes),
                annotations: BTreeMap::new(),
            }],
            BTreeMap::new(),
            Some(("iam-linux-key", "org-step3a", &iam_pk, &iam_sk)),
        )
        .await
        .unwrap();
    let vm_cid = vm_rec.manifest_digest.blake3.clone();

    // 3. Spin up the live 4-node cluster (core + Wasmtime + real crun + real QEMU/KVM)
    let nodes: Vec<(String, String, String)> = (1..=4)
        .map(|i| {
            let (sk, pk) = ed25519_generate_keypair();
            (format!("node-{}", i), sk, pk)
        })
        .collect();
    let (op_sk, op_pk) = ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-linux".to_string(), op_pk);

    let members: Vec<GroupMember> = nodes
        .iter()
        .map(|(nid, _, pk)| GroupMember {
            node_id: nid.clone(),
            identity_id: format!("id-{}", nid),
            org_id: "org-step3a".into(),
            ed25519_pubkey: pk.clone(),
        })
        .collect();
    let group_id = "pool:step3a-real-linux";
    let order = GenesisProvisioningOrder::new_signed(
        group_id,
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-linux",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    let mut receipts = Vec::new();
    let mut peer_ids = Vec::new();
    let mut peer_addrs = HashMap::new();
    let mut node_caps = Vec::new();
    let mut authorities = HashMap::new();
    let mut handles = Vec::new();

    for (idx, (nid, sk, _)) in nodes.iter().enumerate() {
        let db = Arc::new(Database::open_mem());
        let voter = Arc::new(
            VoterNode::new(nid.clone(), sk.clone(), db.clone())
                .with_authorized_operators(ops.clone()),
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
            0 => (32, 64_000),
            1 => {
                exec_mgr.register_backend(Arc::new(WasmtimeExecutionBackend::new().unwrap()));
                slot_caps.insert(BackendKind::Wasm, 4);
                (8, 16_000)
            }
            2 => {
                exec_mgr.register_backend(container_backend.clone());
                slot_caps.insert(BackendKind::Container, 4);
                (8, 16_000)
            }
            _ => {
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
        handles.push(tokio::spawn(serve_framed_fabric_node_listener(
            listener,
            voter.clone(),
            guard,
            Some(authority.clone()),
            if idx == 0 { None } else { Some(exec_mgr) },
            Some(cas_store.clone()),
            ServerTransportLimits::default(),
        )));
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid.clone(), addr);
        authorities.insert(nid.clone(), (*authority).clone());
    }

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
            Duration::from_secs(10),
            MAX_RPC_FRAME_BYTES,
            16,
        )),
        ConsensusTransportConfig::default(),
    );
    client
        .prepare_term_for_coordinator(&mut coord, &peer_ids, "node-1")
        .await
        .unwrap();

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

    // Schedule & lease all 3 workloads — demanding REAL HardIsolated on Container!
    let wasm_wl = WorkloadSpec {
        workload_id: "wl-real-wasm".into(),
        required_org_id: "org-step3a".into(),
        min_cpu_cores: 1,
        min_ram_mb: 128,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 1,
        required_backend: Some(BackendKind::Wasm),
        min_enforcement: None,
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
        "cell:real-wasm",
        60_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(wasm_dec.selected_node_id, "node-2");

    let ctr_wl = WorkloadSpec {
        workload_id: "wl-real-crun".into(),
        required_org_id: "org-step3a".into(),
        min_cpu_cores: 1,
        min_ram_mb: 128,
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
    let ctr_dec = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &peer_ids,
        "node-1",
        &ctr_wl,
        "cell:real-crun",
        60_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(ctr_dec.selected_node_id, "node-3");

    let vm_wl = WorkloadSpec {
        workload_id: "wl-real-qemu".into(),
        required_org_id: "org-step3a".into(),
        min_cpu_cores: 1,
        min_ram_mb: 128,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 0,
        required_backend: Some(BackendKind::Vm),
        min_enforcement: if vm_caps.kvm_available {
            Some(EnforcementProfile {
                isolation: EnforcementLevel::HardIsolated,
                ..Default::default()
            })
        } else {
            None
        },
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
        "cell:real-qemu",
        60_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(vm_dec.selected_node_id, "node-4");

    // Launch REAL Wasmtime on Node 2
    let wasm_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-real-wasm",
        WorkloadRpc::Launch {
            spec: CellExecutionSpec {
                cell_id: "real-wasm".into(),
                replica_id: "r0".into(),
                instance_id: "i-wasm".into(),
                workload_id: "wl-real-wasm".into(),
                backend: BackendKind::Wasm,
                artifact_cid: wasm_cid,
                artifact_media_type: "application/wasm".into(),
                resource_key: "cell:real-wasm".into(),
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                entrypoint: Some("run".into()),
                args: vec![],
                env: BTreeMap::new(),
            },
            lease: wasm_dec.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let w_rep = match client.send_workload_rpc("node-2", wasm_req).await.unwrap() {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("REAL WASM launch failed: {:?}", other),
    };
    assert_eq!(w_rep.exit_code, Some(42));

    // Launch REAL `crun` container (`/bin/sh -c "sleep 60"`) on Node 3!
    let ctr_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-real-crun",
        WorkloadRpc::Launch {
            spec: CellExecutionSpec {
                cell_id: "real-crun".into(),
                replica_id: "r0".into(),
                instance_id: "i-crun".into(),
                workload_id: "wl-real-crun".into(),
                backend: BackendKind::Container,
                artifact_cid: container_cid,
                artifact_media_type: NEXUS_CONTAINER_ARTIFACT_TYPE.into(),
                resource_key: "cell:real-crun".into(),
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                entrypoint: Some("/bin/sh".into()),
                args: vec!["-c".into(), "sleep 60".into()],
                env: BTreeMap::new(),
            },
            lease: ctr_dec.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let c_rep = match client.send_workload_rpc("node-3", ctr_req).await.unwrap() {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("REAL CRUN launch failed: {:?}", other),
    };
    println!("REAL CRUN LAUNCHED: {:?}", c_rep.message);
    assert_eq!(c_rep.status, ExecutionStatus::Running);

    // Inspect REAL `crun state` over TCP!
    let ctr_inspect = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-inspect-crun",
        WorkloadRpc::Inspect {
            backend: BackendKind::Container,
            cell_id: "real-crun".into(),
            replica_id: "r0".into(),
        },
        &nodes[0].1,
    )
    .unwrap();
    match client.send_workload_rpc("node-3", ctr_inspect).await.unwrap() {
        WireResponse::WorkloadInspectOk { report: Some(r) } => {
            assert_eq!(r.status, ExecutionStatus::Running);
        }
        other => panic!("REAL CRUN inspect failed: {:?}", other),
    }

    // Launch REAL `qemu-system-x86_64` (+ `/dev/kvm`) on Node 4!
    let vm_req = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-real-qemu",
        WorkloadRpc::Launch {
            spec: CellExecutionSpec {
                cell_id: "real-qemu".into(),
                replica_id: "r0".into(),
                instance_id: "i-qemu".into(),
                workload_id: "wl-real-qemu".into(),
                backend: BackendKind::Vm,
                artifact_cid: vm_cid,
                artifact_media_type: NEXUS_VM_DISK_ARTIFACT_TYPE.into(),
                resource_key: "cell:real-qemu".into(),
                cpu_cores: 1,
                ram_mb: 128,
                gpu_vram_mb: 0,
                entrypoint: None,
                args: vec![],
                env: BTreeMap::new(),
            },
            lease: vm_dec.lease.clone(),
        },
        &nodes[0].1,
    )
    .unwrap();
    let v_rep = match client.send_workload_rpc("node-4", vm_req).await.unwrap() {
        WireResponse::WorkloadOk { report } => report,
        other => panic!("REAL QEMU/KVM launch failed: {:?}", other),
    };
    println!("REAL QEMU/KVM LAUNCHED: {:?}", v_rep.message);
    assert_eq!(v_rep.status, ExecutionStatus::Running);

    // Inspect REAL QEMU process via live QMP `query-status` over TCP!
    let vm_inspect = SignedWorkloadRequest::sign(
        group_id,
        1,
        "node-1",
        "op-inspect-qemu",
        WorkloadRpc::Inspect {
            backend: BackendKind::Vm,
            cell_id: "real-qemu".into(),
            replica_id: "r0".into(),
        },
        &nodes[0].1,
    )
    .unwrap();
    match client.send_workload_rpc("node-4", vm_inspect).await.unwrap() {
        WireResponse::WorkloadInspectOk { report: Some(r) } => {
            assert_eq!(r.status, ExecutionStatus::Running);
        }
        other => panic!("REAL QEMU inspect failed: {:?}", other),
    }

    // Terminate ALL 3 real workloads, verify HostExecutionStopAttestation, and reclaim capacity to 0!
    for (target, backend, cell_id, wl_id, lease, op_id) in [
        ("node-2", BackendKind::Wasm, "real-wasm", "wl-real-wasm", wasm_dec.lease, "op-t-w"),
        ("node-3", BackendKind::Container, "real-crun", "wl-real-crun", ctr_dec.lease, "op-t-c"),
        ("node-4", BackendKind::Vm, "real-qemu", "wl-real-qemu", vm_dec.lease, "op-t-v"),
    ] {
        let term = SignedWorkloadRequest::sign(
            group_id,
            1,
            "node-1",
            op_id,
            WorkloadRpc::Terminate {
                backend,
                cell_id: cell_id.into(),
                replica_id: "r0".into(),
                lease: lease.clone(),
            },
            &nodes[0].1,
        )
        .unwrap();
        let (rep, stop_att) = match client.send_workload_rpc(target, term).await.unwrap() {
            WireResponse::WorkloadTerminatedOk {
                report,
                stop_attestation,
            } => (report, stop_attestation),
            other => panic!("Terminate failed on {}: {:?}", target, other),
        };
        assert_eq!(rep.status, ExecutionStatus::Stopped);
        assert!(authorities[target]
            .release_reservation_now(
                group_id,
                wl_id,
                VerifiedReleaseProof::HostExecutionStopped(&stop_att),
            )
            .await
            .unwrap());
        let reserved = authorities[target].reserved_capacity_now().await.unwrap();
        assert_eq!(reserved.cpu_cores, 0);
    }

    for h in handles {
        h.abort();
    }
    let _ = std::fs::remove_dir_all(&work_dir);
}
