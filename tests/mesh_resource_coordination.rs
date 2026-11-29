//! Milestone 4 & 4.1 Shared Durable Resource Coordination Integration & Adversarial Suite
//!
//! Verifies all Milestone 4 & 4.1 invariants and acceptance criteria:
//! 1. Cross-process / independent-coordinator atomic admission over live framed TCP `CapacityRpc`
//!    with coordinator Ed25519 authentication & unauthorized/forged caller rejection (P0.1)
//! 2. Durable node-wide recovery block surviving full on-disk `Database` + `NodeCapacityAuthority`
//!    drop and restart (P0.2)
//! 3. Complete cross-group reconciliation across all registered & referenced groups (no caller
//!    boolean; missing group retains durable block) (P0.3)
//! 4. Independently verified release proofs (`HostExecutionStopped` signed by pinned host key,
//!    `FencingSuperseded` with QC verification, `PreCommitRejected` with quorum `TermCertificate`
//!    adoption check) + rejection of forged/weak proofs (P0.4)
//! 5. Atomic DB transaction supersession + bind + revision CAS (P0.5 & P0.6)
//! 6. Quorum-certified `LeaseResourceSpec` (`requested_resources`) bound into `FencedLease` digest
//!    for exact recovery without caller-supplied fallback vectors (P0.7)
//! 7. Commit-before-bind retry recovery in `schedule_and_lease_workload_via_client()` preserving
//!    original `fencing_epoch` (P1.1)
//! 8. Independent `NodeAdvertisement` signature/freshness validation inside `NodeCapacityAuthority`
//!    + clamping by authoritative `NodeCapacityCeiling` (P1.2)

use nexus_io::db::Database;
use nexus_io::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedResourceGuard,
    GenesisProvisioningOrder, GroupMember, HostExecutionStopAttestation, LeaseProposal,
    LeaseResourceSpec, MembershipEpochConfig, PrepareTermRequest, TermCertificate, VoteRequest,
    VoterNode,
};
use nexus_io::mesh::resources::{
    derive_deterministic_lease_id, derive_reservation_key, schedule_and_lease_workload_via_client,
    GpuCapability, NodeAdvertisement, NodeCapacityAuthority, NodeCapacityCeiling, NodeReservation,
    ReservationState, ResourceMeshCrdt, VerifiedReleaseProof, WorkloadSpec,
};
use nexus_io::mesh::transport::{
    serve_framed_consensus_and_capacity_listener, serve_framed_consensus_listener, CapacityRpc,
    ConsensusTransportConfig, FramedPeerTransport, MeshConsensusClient, ServerTransportLimits,
    SignedCapacityRequest, WireResponse, MAX_RPC_FRAME_BYTES,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

struct MiniGroup {
    group_id: String,
    members: Vec<GroupMember>,
    voters: Vec<Arc<VoterNode>>,
    guards: Vec<Arc<FencedResourceGuard>>,
    peer_ids: Vec<String>,
    peer_addrs: HashMap<String, String>,
    order: GenesisProvisioningOrder,
    receipts: Vec<nexus_io::mesh::consensus::GenesisAgreementReceipt>,
    sks: Vec<String>,
    _handles: Vec<tokio::task::JoinHandle<()>>,
}

async fn spawn_group(group_id: &str, shared_members: Option<&[(String, String, String)]>) -> MiniGroup {
    let (op_sk, op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-m4".to_string(), op_pk);

    let triples: Vec<(String, String, String)> = match shared_members {
        Some(m) => m.to_vec(),
        None => (1..=3)
            .map(|i| {
                let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
                (format!("node-{}", i), sk, pk)
            })
            .collect(),
    };

    let mut members = Vec::new();
    let mut sks = Vec::new();
    for (nid, sk, pk) in &triples {
        members.push(GroupMember {
            node_id: nid.clone(),
            identity_id: format!("id-{}", nid),
            org_id: "org-m4".into(),
            ed25519_pubkey: pk.clone(),
        });
        sks.push(sk.clone());
    }

    let order = GenesisProvisioningOrder::new_signed(
        group_id,
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-m4",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    let mut voters = Vec::new();
    let mut guards = Vec::new();
    let mut receipts = Vec::new();
    let mut peer_ids = Vec::new();
    let mut peer_addrs = HashMap::new();
    let mut handles = Vec::new();

    for (nid, sk, _) in triples {
        let db = Arc::new(Database::open_mem());
        let voter = Arc::new(
            VoterNode::new(nid.clone(), sk, db.clone()).with_authorized_operators(ops.clone()),
        );
        let guard = Arc::new(
            FencedResourceGuard::new(db).with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
        );
        voter.provision_genesis_signed(&order).await.unwrap();
        receipts.push(voter.genesis_agreement_receipt(group_id).await.unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let h = tokio::spawn(serve_framed_consensus_listener(
            listener,
            voter.clone(),
            guard.clone(),
            ServerTransportLimits::default(),
        ));
        handles.push(h);
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid, addr);
        voters.push(voter);
        guards.push(guard);
    }

    MiniGroup {
        group_id: group_id.to_string(),
        members,
        voters,
        guards,
        peer_ids,
        peer_addrs,
        order,
        receipts,
        sks,
        _handles: handles,
    }
}

fn signed_adv(
    member: &GroupMember,
    sk: &str,
    group_id: &str,
    avail_cpu: u32,
    avail_ram_mb: u64,
    free_vram_mb: u64,
    wasm_slots: u32,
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
        shared_arena_mb: 4096,
        cas_storage_gb: 500,
        verified_local_cas_cids: verified_cids,
        advertised_cas_cids: vec![],
        gpus: vec![GpuCapability {
            vendor: "NVIDIA".into(),
            model: "RTX 4090".into(),
            vram_mb: free_vram_mb,
            free_vram_mb,
            apis: vec!["cuda".into()],
        }],
        wasm_slots,
        healthy: true,
        tombstone: false,
        expires_at_ms: now + 120_000,
        lamport_ts: 1,
        signature: String::new(),
    };
    adv.sign(sk).unwrap();
    adv
}

#[tokio::test]
async fn m4_cross_coordinator_cross_group_admission_clamping_and_verified_proofs() {
    let shared_nodes: Vec<(String, String, String)> = (1..=3)
        .map(|i| {
            let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
            (format!("node-{}", i), sk, pk)
        })
        .collect();
    let grp_a = spawn_group("pool:m4-group-a", Some(&shared_nodes)).await;
    let grp_b = spawn_group("pool:m4-group-b", Some(&shared_nodes)).await;
    let t0 = CoordinationGroup::now_ms();

    let (mut coord_a, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &grp_a.order,
        &grp_a.receipts,
    )
    .await
    .unwrap();
    let (mut coord_b, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &grp_b.order,
        &grp_b.receipts,
    )
    .await
    .unwrap();

    // Node-1 authoritative physical capacity ceiling: 10 CPU, 32_000 MB RAM, 20_000 MB GPU, 4 Wasm
    let node1_db = Arc::new(Database::open_mem());
    let auth_untrusted = NodeCapacityAuthority::new(
        "node-1",
        node1_db.clone(),
        NodeCapacityCeiling {
            max_cpu_cores: 10,
            max_ram_mb: 32_000,
            max_gpu_vram_mb: 20_000,
            max_wasm_slots: 4,
        },
    )
    .with_host_pubkey(shared_nodes[0].2.clone());

    // Stale/over-optimistic CRDT advertisement claims 64 CPU cores (exceeds authoritative ceiling 10!)
    let adv_a = signed_adv(
        &grp_a.members[0],
        &grp_a.sks[0],
        &grp_a.group_id,
        64,
        128_000,
        48_000,
        16,
        vec![],
        t0,
    );
    let adv_b = signed_adv(
        &grp_b.members[0],
        &grp_b.sks[0],
        &grp_b.group_id,
        64,
        128_000,
        48_000,
        16,
        vec![],
        t0,
    );

    // 1. Fail-closed Untrusted clock policy MUST reject admission out of the box!
    assert!(
        auth_untrusted
            .try_hold_capacity_at_for_test(
                &coord_a,
                "wl-untrusted",
                "res:a:0",
                &adv_a,
                NodeReservation {
                    cpu_cores: 2,
                    ram_mb: 1024,
                    gpu_vram_mb: 0,
                    wasm_slots: 1,
                },
                t0 + 10_000,
                t0,
            )
            .await
            .is_err(),
        "NodeCapacityAuthority with default Untrusted clock policy MUST fail closed!"
    );

    let auth = auth_untrusted.with_clock_skew_policy(ClockSkewPolicy::bounded(1_000, 1_000));

    // 2. P1.2: Expired, unhealthy, and forged-signature advertisements MUST be rejected directly!
    let mut bad_sig_adv = adv_a.clone();
    bad_sig_adv.available_cpu_cores = 10; // tamper without re-signing
    assert!(
        auth.try_hold_capacity_at_for_test(
            &coord_a,
            "wl-forged-adv",
            "res:a:forged",
            &bad_sig_adv,
            NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 },
            t0 + 10_000,
            t0,
        )
        .await
        .is_err(),
        "Forged/tampered NodeAdvertisement MUST be rejected inside NodeCapacityAuthority!"
    );
    let mut expired_adv = adv_a.clone();
    expired_adv.expires_at_ms = t0.saturating_sub(1);
    expired_adv.sign(&grp_a.sks[0]).unwrap();
    assert!(
        auth.try_hold_capacity_at_for_test(
            &coord_a,
            "wl-expired-adv",
            "res:a:expired",
            &expired_adv,
            NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 },
            t0 + 10_000,
            t0,
        )
        .await
        .is_err(),
        "Expired NodeAdvertisement MUST be rejected inside NodeCapacityAuthority!"
    );

    // 3. Over-optimistic CRDT advertisement (64 cores) MUST be clamped by authoritative ceiling (10 cores)!
    assert!(
        auth.try_hold_capacity_at_for_test(
            &coord_a,
            "wl-too-big",
            "res:a:big",
            &adv_a,
            NodeReservation {
                cpu_cores: 12,
                ram_mb: 1024,
                gpu_vram_mb: 0,
                wasm_slots: 1,
            },
            t0 + 10_000,
            t0,
        )
        .await
        .is_err(),
        "Stale/over-optimistic CRDT advertisement MUST NOT override authoritative NodeCapacityCeiling!"
    );

    // 4. Cross-group concurrent admission on SAME physical node-1 (6 + 6 = 12 > 10 -> EXACTLY ONE succeeds!)
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (res_a, res_b) = tokio::join!(
        {
            let b = barrier.clone();
            let a = auth.clone();
            let ca = coord_a.clone();
            let adv = adv_a.clone();
            async move {
                b.wait().await;
                a.try_hold_capacity_at_for_test(
                    &ca,
                    "wl-cross-a",
                    "res:shared-name",
                    &adv,
                    NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 },
                    t0 + 10_000,
                    t0,
                )
                .await
            }
        },
        {
            let b = barrier.clone();
            let a = auth.clone();
            let cb = coord_b.clone();
            let adv = adv_b.clone();
            async move {
                b.wait().await;
                a.try_hold_capacity_at_for_test(
                    &cb,
                    "wl-cross-b",
                    "res:shared-name",
                    &adv,
                    NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 },
                    t0 + 10_000,
                    t0,
                )
                .await
            }
        }
    );
    assert_eq!(
        usize::from(res_a.is_ok()) + usize::from(res_b.is_ok()),
        1,
        "Cross-group concurrent admission exceeding physical node ceiling MUST admit at most ONE!"
    );

    // 5. Deterministic 256-bit identity:
    let rkey = derive_reservation_key(&grp_a.group_id, "wl-cross-a");
    assert_eq!(rkey.len(), 64);
    let lid = derive_deterministic_lease_id(
        &grp_a.group_id,
        "wl-cross-a",
        &rkey,
        "res:shared-name",
        "node-1",
        1,
        &NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 },
    );
    assert_eq!(lid.len(), 68);

    // 6. Group A (epoch 1) vs Group B (epoch 2) fencing isolation + P0.4 VerifiedReleaseProof tests:
    let iso_db = Arc::new(Database::open_mem());
    let iso_auth = NodeCapacityAuthority::new(
        "node-1",
        iso_db,
        NodeCapacityCeiling {
            max_cpu_cores: 10,
            max_ram_mb: 32_000,
            max_gpu_vram_mb: 20_000,
            max_wasm_slots: 4,
        },
    )
    .with_host_pubkey(shared_nodes[0].2.clone())
    .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000));

    let req4 = NodeReservation {
        cpu_cores: 4,
        ram_mb: 4_000,
        gpu_vram_mb: 4_000,
        wasm_slots: 1,
    };
    let hold_a = iso_auth
        .try_hold_capacity_at_for_test(&coord_a, "wl-a1", "gpu:0", &adv_a, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    // Exact retry succeeds idempotently; mutated CPU request fails closed!
    iso_auth
        .try_hold_capacity_at_for_test(&coord_a, "wl-a1", "gpu:0", &adv_a, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    assert!(
        iso_auth
            .try_hold_capacity_at_for_test(
                &coord_a,
                "wl-a1",
                "gpu:0",
                &adv_a,
                NodeReservation { cpu_cores: 5, ..req4.clone() },
                t0 + 10_000,
                t0,
            )
            .await
            .is_err(),
        "Retry MUST NOT mutate requested capacity!"
    );

    let pa1 = grp_a.voters[0].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "ca".into(), from_slot: 1 }).await.unwrap();
    let pa2 = grp_a.voters[1].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "ca".into(), from_slot: 1 }).await.unwrap();
    let cert_a = TermCertificate { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "ca".into(), from_slot: 1, mode: ConsensusMode::CftFastPath, promises: vec![pa1, pa2] };
    let prop_a = LeaseProposal {
        group_id: grp_a.group_id.clone(),
        lease_id: "lse-a-1".into(),
        resource_key: "gpu:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-a1".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 10_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: hold_a.reservation_key.clone(),
            cpu_cores: req4.cpu_cores,
            ram_mb: req4.ram_mb,
            gpu_vram_mb: req4.gpu_vram_mb,
            wasm_slots: req4.wasm_slots,
        }),
    };
    let va1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop_a.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let va2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop_a.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let lease_a = coord_a.commit_exclusive_lease_proposal(&prop_a, t0, vec![va1, va2]).await.unwrap();
    iso_auth.bind_committed_lease_at_for_test(&coord_a, &lease_a, t0).await.unwrap();

    // Commit Group B lease at fencing_epoch=2 on same resource_key string "gpu:0" -> MUST NOT supersede Group A!
    let hold_b = iso_auth
        .try_hold_capacity_at_for_test(&coord_b, "wl-b2", "gpu:0", &adv_b, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    coord_b.max_fencing_epoch.insert("gpu:0".into(), 1);
    let pb1 = grp_b.voters[0].prepare_term(&PrepareTermRequest { group_id: grp_b.group_id.clone(), epoch: 1, term: 1, leader_id: "cb".into(), from_slot: 1 }).await.unwrap();
    let pb2 = grp_b.voters[1].prepare_term(&PrepareTermRequest { group_id: grp_b.group_id.clone(), epoch: 1, term: 1, leader_id: "cb".into(), from_slot: 1 }).await.unwrap();
    let cert_b = TermCertificate { group_id: grp_b.group_id.clone(), epoch: 1, term: 1, leader_id: "cb".into(), from_slot: 1, mode: ConsensusMode::CftFastPath, promises: vec![pb1, pb2] };
    let prop_b = LeaseProposal {
        group_id: grp_b.group_id.clone(),
        lease_id: "lse-b-2".into(),
        resource_key: "gpu:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-b2".into(),
        fencing_epoch: 2,
        issued_at_ms: t0,
        expires_at_ms: t0 + 10_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: hold_b.reservation_key.clone(),
            cpu_cores: req4.cpu_cores,
            ram_mb: req4.ram_mb,
            gpu_vram_mb: req4.gpu_vram_mb,
            wasm_slots: req4.wasm_slots,
        }),
    };
    let vb1 = grp_b.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop_b.clone()).with_term(1, "cb", cert_b.clone())).await.unwrap();
    let vb2 = grp_b.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop_b.clone()).with_term(1, "cb", cert_b)).await.unwrap();
    let lease_b = coord_b.commit_exclusive_lease_proposal(&prop_b, t0, vec![vb1, vb2]).await.unwrap();
    iso_auth.bind_committed_lease_at_for_test(&coord_b, &lease_b, t0).await.unwrap();

    assert_eq!(
        iso_auth.get_reservation(&grp_a.group_id, "wl-a1").await.unwrap().unwrap().state,
        ReservationState::Bound,
        "Higher fencing_epoch in Group B MUST NOT supersede Group A's Bound reservation!"
    );
    assert_eq!(iso_auth.reserved_capacity_at_for_test(t0).await.unwrap().cpu_cores, 8);

    // P0.4: Forged HostExecutionStopAttestation (signed with wrong key: node-2 instead of node-1!) MUST fail!
    let forged_stop = grp_a.guards[0]
        .attest_execution_stopped("node-1", &shared_nodes[1].1, &lease_a)
        .await
        .unwrap();
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a1",
                VerifiedReleaseProof::HostExecutionStopped(&forged_stop),
                t0 + 100,
            )
            .await
            .is_err(),
        "HostExecutionStopAttestation signed by wrong key MUST be rejected!"
    );

    // P0.4: Uncertified/cross-group FencingSuperseded MUST fail!
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a1",
                VerifiedReleaseProof::FencingSuperseded {
                    group: &coord_b,
                    superseding_lease: &lease_b,
                },
                t0 + 100,
            )
            .await
            .is_err(),
        "Cross-group FencingSuperseded proof MUST be rejected!"
    );

    // P0.4: Authentic HostExecutionStopAttestation signed by node-1's pinned key IS accepted!
    let valid_stop: HostExecutionStopAttestation = grp_a.guards[0]
        .attest_execution_stopped("node-1", &shared_nodes[0].1, &lease_a)
        .await
        .unwrap();
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a1",
                VerifiedReleaseProof::HostExecutionStopped(&valid_stop),
                t0 + 100,
            )
            .await
            .unwrap()
    );

    // P0.4: Pending hold release requires quorum-backed higher-term TermCertificate excluding the proposal!
    iso_auth
        .try_hold_capacity_at_for_test(
            &coord_a,
            "wl-pending-reject",
            "gpu:pending",
            &adv_a,
            NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 },
            t0 + 10_000,
            t0,
        )
        .await
        .unwrap();
    let epoch_cfg_a = MembershipEpochConfig {
        mode: coord_a.mode,
        members: coord_a.members.clone(),
    };
    // Lower/equal term cert (term 1 <= rejected_term 1) MUST be rejected!
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-pending-reject",
                VerifiedReleaseProof::PreCommitRejected {
                    rejected_term: 1,
                    slot: 2,
                    higher_term_cert: &cert_a,
                    epoch_cfg: &epoch_cfg_a,
                },
                t0 + 100,
            )
            .await
            .is_err(),
        "PreCommitRejected with non-higher TermCertificate MUST fail closed!"
    );
    // Real quorum TermCertificate at term=2 for slot=2 (no voter adopted wl-pending-reject) IS accepted!
    let p2_1 = grp_a.voters[0].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 2, leader_id: "ca2".into(), from_slot: 2 }).await.unwrap();
    let p2_2 = grp_a.voters[1].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 2, leader_id: "ca2".into(), from_slot: 2 }).await.unwrap();
    let cert_a_t2 = TermCertificate {
        group_id: grp_a.group_id.clone(),
        epoch: 1,
        term: 2,
        leader_id: "ca2".into(),
        from_slot: 2,
        mode: ConsensusMode::CftFastPath,
        promises: vec![p2_1, p2_2],
    };
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-pending-reject",
                VerifiedReleaseProof::PreCommitRejected {
                    rejected_term: 1,
                    slot: 2,
                    higher_term_cert: &cert_a_t2,
                    epoch_cfg: &epoch_cfg_a,
                },
                t0 + 100,
            )
            .await
            .unwrap()
    );

    // Group B still consumes 4 CPU until conservative reclaim deadline (expires_at + 510ms):
    assert_eq!(iso_auth.reserved_capacity_at_for_test(lease_b.expires_at_ms + 509).await.unwrap().cpu_cores, 4);
    assert_eq!(iso_auth.reserved_capacity_at_for_test(lease_b.expires_at_ms + 510).await.unwrap().cpu_cores, 0);
}

#[tokio::test]
async fn m41_independent_coordinators_live_tcp_capacity_rpc_and_auth() {
    // Milestone 4.1 P0.1: Two completely independent coordinators (separate DBs, separate
    // CoordinationGroups) concurrently calling ONE physical node's NodeCapacityAuthority over
    // live framed TCP (`CapacityRpc::TryHold`).
    let (op_sk, op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-tcp".to_string(), op_pk);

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
            org_id: "org-tcp".into(),
            ed25519_pubkey: pk.clone(),
        })
        .collect();

    let order_a = GenesisProvisioningOrder::new_signed(
        "pool:m41-tcp-a",
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-tcp",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();
    let order_b = GenesisProvisioningOrder::new_signed(
        "pool:m41-tcp-b",
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-tcp",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    // Physical node-1 hosts ONE VoterNode + ONE FencedResourceGuard + ONE NodeCapacityAuthority DB!
    let node1_db = Arc::new(Database::open_mem());
    let node1_voter = Arc::new(
        VoterNode::new("node-1", nodes[0].1.clone(), node1_db.clone())
            .with_authorized_operators(ops),
    );
    let node1_guard = Arc::new(
        FencedResourceGuard::new(node1_db.clone())
            .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000)),
    );
    node1_voter.provision_genesis_signed(&order_a).await.unwrap();
    node1_voter.provision_genesis_signed(&order_b).await.unwrap();

    let node1_authority = Arc::new(
        NodeCapacityAuthority::new(
            "node-1",
            node1_db,
            NodeCapacityCeiling {
                max_cpu_cores: 10,
                max_ram_mb: 32_000,
                max_gpu_vram_mb: 20_000,
                max_wasm_slots: 4,
            },
        )
        .with_host_pubkey(nodes[0].2.clone())
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node1_addr = listener.local_addr().unwrap().to_string();
    let _srv = tokio::spawn(serve_framed_consensus_and_capacity_listener(
        listener,
        node1_voter,
        node1_guard,
        Some(node1_authority),
        ServerTransportLimits::default(),
    ));

    let mut addrs = HashMap::new();
    addrs.insert("node-1".to_string(), node1_addr);
    let client_a = MeshConsensusClient::new(
        Arc::new(FramedPeerTransport::new(addrs.clone(), Duration::from_millis(500), MAX_RPC_FRAME_BYTES, 8)),
        ConsensusTransportConfig::default(),
    );
    let client_b = MeshConsensusClient::new(
        Arc::new(FramedPeerTransport::new(addrs, Duration::from_millis(500), MAX_RPC_FRAME_BYTES, 8)),
        ConsensusTransportConfig::default(),
    );

    let now = CoordinationGroup::now_ms();
    let adv_a = signed_adv(&members[0], &nodes[0].1, "pool:m41-tcp-a", 10, 32_000, 20_000, 4, vec![], now);
    let adv_b = signed_adv(&members[0], &nodes[0].1, "pool:m41-tcp-b", 10, 32_000, 20_000, 4, vec![], now);

    // 1. Unauthorized / forged coordinator signature MUST be rejected over live TCP!
    let (rogue_sk, _) = nexus_db::auth::ed25519_generate_keypair();
    let forged_req = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        CapacityRpc::TryHold {
            workload_id: "wl-rogue".into(),
            resource_key: "gpu:0".into(),
            advertisement: adv_a.clone(),
            requested: NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 },
            hold_ttl_ms: 10_000,
        },
        &rogue_sk, // WRONG key for node-2!
    )
    .unwrap();
    let rogue_resp = client_a.send_capacity_rpc("node-1", forged_req).await.unwrap();
    assert!(
        matches!(rogue_resp, WireResponse::Err { .. }),
        "Forged coordinator signature on CapacityRpc MUST be rejected over live TCP! got: {:?}",
        rogue_resp
    );

    // 2. Concurrent live TCP TryHold from independent Coordinator A (node-2, Group A) and
    //    Coordinator B (node-3, Group B) each requesting 6 CPU (6 + 6 = 12 > 10) -> EXACTLY ONE succeeds!
    let req_a = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        CapacityRpc::TryHold {
            workload_id: "wl-tcp-a".into(),
            resource_key: "gpu:shared".into(),
            advertisement: adv_a,
            requested: NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 },
            hold_ttl_ms: 30_000,
        },
        &nodes[1].1, // node-2's authentic Ed25519 secret key
    )
    .unwrap();
    let req_b = SignedCapacityRequest::sign(
        "pool:m41-tcp-b",
        1,
        "node-3",
        CapacityRpc::TryHold {
            workload_id: "wl-tcp-b".into(),
            resource_key: "gpu:shared".into(),
            advertisement: adv_b,
            requested: NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 },
            hold_ttl_ms: 30_000,
        },
        &nodes[2].1, // node-3's authentic Ed25519 secret key
    )
    .unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (resp_a, resp_b) = tokio::join!(
        {
            let b = barrier.clone();
            let c = client_a.clone();
            async move {
                b.wait().await;
                c.send_capacity_rpc("node-1", req_a).await.unwrap()
            }
        },
        {
            let b = barrier.clone();
            let c = client_b.clone();
            async move {
                b.wait().await;
                c.send_capacity_rpc("node-1", req_b).await.unwrap()
            }
        }
    );

    let admitted = usize::from(matches!(resp_a, WireResponse::ReservationOk { .. }))
        + usize::from(matches!(resp_b, WireResponse::ReservationOk { .. }));
    assert_eq!(
        admitted, 1,
        "Concurrent live-TCP TryHold from independent coordinators exceeding ceiling MUST admit exactly ONE! a={:?}, b={:?}",
        resp_a, resp_b
    );

    // 3. ReservedCapacity RPC over live TCP reports exactly 6 CPU!
    let cap_req = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        CapacityRpc::ReservedCapacity,
        &nodes[1].1,
    )
    .unwrap();
    match client_a.send_capacity_rpc("node-1", cap_req).await.unwrap() {
        WireResponse::CapacityOk { reserved } => assert_eq!(reserved.cpu_cores, 6),
        other => panic!("Expected CapacityOk, got {:?}", other),
    }
}

#[tokio::test]
async fn m4_crash_recovery_reconciliation_durable_block_and_exact_qc_resources() {
    let shared_nodes: Vec<(String, String, String)> = (1..=3)
        .map(|i| {
            let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
            (format!("node-{}", i), sk, pk)
        })
        .collect();
    let grp_a = spawn_group("pool:m4-crash-a", Some(&shared_nodes)).await;
    let grp_b = spawn_group("pool:m4-crash-b", Some(&shared_nodes)).await;
    let t0 = CoordinationGroup::now_ms();
    let adv_a = signed_adv(&grp_a.members[0], &grp_a.sks[0], &grp_a.group_id, 8, 16_000, 16_000, 4, vec![], t0);

    let coord_a_dir = std::env::temp_dir().join(format!("nexus_m41_ca_{}", uuid::Uuid::new_v4().simple()));
    let coord_b_dir = std::env::temp_dir().join(format!("nexus_m41_cb_{}", uuid::Uuid::new_v4().simple()));
    let auth_dir = std::env::temp_dir().join(format!("nexus_m41_auth_{}", uuid::Uuid::new_v4().simple()));

    let p1 = grp_a.voters[0].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1 }).await.unwrap();
    let p2 = grp_a.voters[1].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1 }).await.unwrap();
    let cert = TermCertificate { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1, mode: ConsensusMode::CftFastPath, promises: vec![p1, p2] };

    // Phase 1: Register BOTH Group A and Group B on disk; orphan wl-orphan (4 CPU) + commit wl-crash-bind (6 CPU) without binding!
    {
        let cdb_a = Arc::new(Database::init_in(&coord_a_dir).await);
        let cdb_b = Arc::new(Database::init_in(&coord_b_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let (mut coord_a, _) = CoordinationGroup::open_durable_with_verified_genesis(cdb_a, &grp_a.order, &grp_a.receipts).await.unwrap();
        let (_coord_b, _) = CoordinationGroup::open_durable_with_verified_genesis(cdb_b, &grp_b.order, &grp_b.receipts).await.unwrap();

        let auth1 = NodeCapacityAuthority::new(
            "node-1",
            adb,
            NodeCapacityCeiling {
                max_cpu_cores: 8,
                max_ram_mb: 16_000,
                max_gpu_vram_mb: 16_000,
                max_wasm_slots: 4,
            },
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        // Durably register Group B even though Group B has NO reservation rows yet! (P0.3)
        auth1.register_group(&grp_b.group_id).await.unwrap();

        // Orphaned Pending hold (expires at t0 + 5_000) in Group A
        auth1
            .try_hold_capacity_at_for_test(
                &coord_a,
                "wl-orphan",
                "gpu:orphan",
                &adv_a,
                NodeReservation { cpu_cores: 4, ram_mb: 4_000, gpu_vram_mb: 4_000, wasm_slots: 1 },
                t0 + 5_000,
                t0,
            )
            .await
            .unwrap();

        // Commit lease for wl-crash-bind WITH quorum-certified requested_resources (6 CPU) WITHOUT binding it!
        let rkey_cb = derive_reservation_key(&grp_a.group_id, "wl-crash-bind");
        let prop = LeaseProposal {
            group_id: grp_a.group_id.clone(),
            lease_id: "lse-crash-bind".into(),
            resource_key: "gpu:crash-bind".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-crash-bind".into(),
            fencing_epoch: 1,
            issued_at_ms: t0,
            expires_at_ms: t0 + 30_000,
            requested_resources: Some(LeaseResourceSpec {
                reservation_key: rkey_cb,
                cpu_cores: 6,
                ram_mb: 8_000,
                gpu_vram_mb: 8_000,
                wasm_slots: 1,
            }),
        };
        let v1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let v2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let _ = coord_a.commit_exclusive_lease_proposal(&prop, t0, vec![v1, v2]).await.unwrap();
    }

    // Phase 2: Reopen & attempt INCOMPLETE reconciliation (only Group A, missing registered Group B!) -> persists durable block!
    {
        let cdb_a = Arc::new(Database::init_in(&coord_a_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let coord_a = CoordinationGroup::open_existing_durable(cdb_a, &grp_a.group_id).await.unwrap();
        let auth2 = NodeCapacityAuthority::new(
            "node-1",
            adb,
            NodeCapacityCeiling { max_cpu_cores: 8, max_ram_mb: 16_000, max_gpu_vram_mb: 16_000, max_wasm_slots: 4 },
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        let inc_rep = auth2.reconcile_all_groups_at_for_test(&[&coord_a], t0 + 6_000).await.unwrap();
        assert!(inc_rep.blocked_for_recovery, "Missing registered Group B MUST fail closed and block!");
        assert!(auth2.durable_blocked_reason().await.unwrap().is_some());
    }

    // Phase 3 (P0.2): FULL RESTART after durable block — block MUST persist across Database drop & reopen!
    {
        let cdb_a = Arc::new(Database::init_in(&coord_a_dir).await);
        let cdb_b = Arc::new(Database::init_in(&coord_b_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let coord_a = CoordinationGroup::open_existing_durable(cdb_a, &grp_a.group_id).await.unwrap();
        let coord_b = CoordinationGroup::open_existing_durable(cdb_b, &grp_b.group_id).await.unwrap();
        let auth3 = NodeCapacityAuthority::new(
            "node-1",
            adb,
            NodeCapacityCeiling { max_cpu_cores: 8, max_ram_mb: 16_000, max_gpu_vram_mb: 16_000, max_wasm_slots: 4 },
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        assert!(
            auth3.durable_blocked_reason().await.unwrap().is_some(),
            "Durable recovery block MUST survive full on-disk Database + NodeCapacityAuthority restart!"
        );
        assert!(
            auth3
                .try_hold_capacity_at_for_test(
                    &coord_a,
                    "wl-blocked-after-restart",
                    "gpu:blocked",
                    &adv_a,
                    NodeReservation { cpu_cores: 1, ram_mb: 512, gpu_vram_mb: 0, wasm_slots: 1 },
                    t0 + 10_000,
                    t0 + 6_000,
                )
                .await
                .is_err(),
            "Durably blocked authority MUST reject new admission even after process restart!"
        );

        // Complete cross-group reconciliation across BOTH Group A & Group B reconstructs exact 6 CPU
        // purely from QC-verified `requested_resources` (no fallback_req!) and clears durable block!
        let ok_rep = auth3
            .reconcile_all_groups_at_for_test(&[&coord_a, &coord_b], t0 + 6_000)
            .await
            .unwrap();
        assert!(!ok_rep.blocked_for_recovery);
        assert_eq!(ok_rep.expired_pending, 1);
        assert_eq!(ok_rep.materialized_missing, 1);
        assert!(auth3.durable_blocked_reason().await.unwrap().is_none());
        assert_eq!(auth3.reserved_capacity_at_for_test(t0 + 6_000).await.unwrap().cpu_cores, 6);

        // P0.7: Legacy lease without `requested_resources` MUST be rejected by bind_committed_lease!
        let mut coord_late = coord_a.clone();
        let no_res_prop = LeaseProposal {
            group_id: grp_a.group_id.clone(),
            lease_id: "lse-no-res".into(),
            resource_key: "gpu:no-res".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-no-res".into(),
            fencing_epoch: 1,
            issued_at_ms: t0 + 6_000,
            expires_at_ms: t0 + 36_000,
            requested_resources: None,
        };
        let nv1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 2, no_res_prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let nv2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 2, no_res_prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let no_res_lease = coord_late.commit_exclusive_lease_proposal(&no_res_prop, t0 + 6_000, vec![nv1, nv2]).await.unwrap();
        assert!(
            auth3.bind_committed_lease_at_for_test(&coord_late, &no_res_lease, t0 + 6_000).await.is_err(),
            "Committed lease missing quorum-certified requested_resources MUST be rejected!"
        );

        // Late-committing lease exceeding ceiling (6 + 4 = 10 > 8) MUST fail closed AND persist durable block!
        let rkey_late = derive_reservation_key(&grp_a.group_id, "wl-late");
        let late_prop = LeaseProposal {
            group_id: grp_a.group_id.clone(),
            lease_id: "lse-late-overflow".into(),
            resource_key: "gpu:late".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-late".into(),
            fencing_epoch: 1,
            issued_at_ms: t0 + 6_000,
            expires_at_ms: t0 + 36_000,
            requested_resources: Some(LeaseResourceSpec {
                reservation_key: rkey_late,
                cpu_cores: 4,
                ram_mb: 4_000,
                gpu_vram_mb: 4_000,
                wasm_slots: 1,
            }),
        };
        let lv1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 3, late_prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let lv2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 3, late_prop.clone()).with_term(1, "c1", cert)).await.unwrap();
        let late_lease = coord_late.commit_exclusive_lease_proposal(&late_prop, t0 + 6_000, vec![lv1, lv2]).await.unwrap();
        assert!(
            auth3.bind_committed_lease_at_for_test(&coord_late, &late_lease, t0 + 6_000).await.is_err(),
            "Late-committing lease exceeding physical capacity ceiling MUST fail closed!"
        );
        assert!(
            auth3.durable_blocked_reason().await.unwrap().is_some(),
            "Capacity overflow on late-committing lease MUST persist durable block!"
        );
    }

    let _ = std::fs::remove_dir_all(&coord_a_dir);
    let _ = std::fs::remove_dir_all(&coord_b_dir);
    let _ = std::fs::remove_dir_all(&auth_dir);
}

#[tokio::test]
async fn m4_end_to_end_schedule_and_lease_via_mesh_consensus_client_and_commit_before_bind_recovery() {
    let grp = spawn_group("pool:m4-e2e", None).await;
    let t0 = CoordinationGroup::now_ms();

    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &grp.order,
        &grp.receipts,
    )
    .await
    .unwrap();

    let raw = Arc::new(FramedPeerTransport::new(
        grp.peer_addrs.clone(),
        Duration::from_millis(200),
        MAX_RPC_FRAME_BYTES,
        8,
    ));
    let client = MeshConsensusClient::new(raw, ConsensusTransportConfig::default());
    let _cert = client
        .prepare_term_for_coordinator(&mut coord, &grp.peer_ids, "coord-m4")
        .await
        .unwrap();

    // Populate CRDT with verified CAS locality on node-2
    let mut crdt = ResourceMeshCrdt::new();
    let adv1 = signed_adv(&grp.members[0], &grp.sks[0], &grp.group_id, 8, 16_000, 16_000, 4, vec![], t0);
    let adv2 = signed_adv(
        &grp.members[1],
        &grp.sks[1],
        &grp.group_id,
        8,
        16_000,
        16_000,
        4,
        vec!["blake3:dataset-alpha".into()],
        t0,
    );
    crdt.merge_advertisement(adv1.clone(), &coord, t0).unwrap();
    crdt.merge_advertisement(adv2, &coord, t0).unwrap();

    let mut authorities = HashMap::new();
    for nid in ["node-1", "node-2"] {
        authorities.insert(
            nid.to_string(),
            NodeCapacityAuthority::new(
                nid,
                Arc::new(Database::open_mem()),
                NodeCapacityCeiling {
                    max_cpu_cores: 8,
                    max_ram_mb: 16_000,
                    max_gpu_vram_mb: 16_000,
                    max_wasm_slots: 4,
                },
            )
            .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000)),
        );
    }

    let spec = WorkloadSpec {
        workload_id: "wl-e2e-1".into(),
        required_org_id: "org-m4".into(),
        min_cpu_cores: 6,
        min_ram_mb: 8_000,
        min_gpu_vram_mb: 8_000,
        required_gpu_api: Some("cuda".into()),
        required_wasm_slots: 1,
        preferred_region: Some("us-east".into()),
        input_cas_cid: Some("blake3:dataset-alpha".into()),
        require_verified_cas_locality: true,
    };

    // 1. Schedules onto node-2 (verified CAS locality), holds Pending, commits quorum lease with
    //    quorum-certified requested_resources, binds Bound!
    let p1 = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &grp.peer_ids,
        "coord-m4",
        &spec,
        "gpu:e2e:0",
        30_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(p1.selected_node_id, "node-2");
    assert!(p1.verified_cas_local);
    assert!(p1.lease.requested_resources.is_some());
    assert_eq!(
        authorities["node-2"].get_reservation(&grp.group_id, "wl-e2e-1").await.unwrap().unwrap().state,
        ReservationState::Bound
    );
    assert_eq!(authorities["node-2"].reserved_capacity_now().await.unwrap().cpu_cores, 6);

    // 2. Exact retry is strictly idempotent (same lease digest, capacity stays 6 CPU)!
    let p1_retry = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &grp.peer_ids,
        "coord-m4",
        &spec,
        "gpu:e2e:0",
        30_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(p1_retry.lease.canonical_digest(), p1.lease.canonical_digest());
    assert_eq!(authorities["node-2"].reserved_capacity_now().await.unwrap().cpu_cores, 6);

    // 3. P1.1 (Commit-Before-Bind Retry Recovery):
    //    Acquire Pending hold + commit FencedLease on node-1 WITHOUT binding, then retry via
    //    schedule_and_lease_workload_via_client() -> MUST bind the ORIGINAL committed lease with
    //    its exact original fencing_epoch (no new vote or epoch bump)!
    let rec_req = NodeReservation { cpu_cores: 2, ram_mb: 2_000, gpu_vram_mb: 0, wasm_slots: 1 };
    let rec_hold = authorities["node-1"]
        .try_hold_capacity_now(&coord, "wl-e2e-recover", "cpu:rec:0", &adv1, rec_req.clone(), 30_000)
        .await
        .unwrap();
    let rec_now = CoordinationGroup::now_ms();
    let rec_prop = LeaseProposal {
        group_id: grp.group_id.clone(),
        lease_id: derive_deterministic_lease_id(
            &grp.group_id,
            "wl-e2e-recover",
            &rec_hold.reservation_key,
            "cpu:rec:0",
            "node-1",
            1,
            &rec_req,
        ),
        resource_key: "cpu:rec:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-e2e-recover".into(),
        fencing_epoch: 1,
        issued_at_ms: rec_now,
        expires_at_ms: rec_now + 30_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: rec_hold.reservation_key.clone(),
            cpu_cores: rec_req.cpu_cores,
            ram_mb: rec_req.ram_mb,
            gpu_vram_mb: rec_req.gpu_vram_mb,
            wasm_slots: rec_req.wasm_slots,
        }),
    };
    let original_committed = client
        .propose_and_commit_lease_with_quorum(&mut coord, &grp.peer_ids, "coord-m4", &rec_prop, rec_now)
        .await
        .unwrap();
    assert_eq!(original_committed.fencing_epoch, 1);
    assert_eq!(
        authorities["node-1"].get_reservation(&grp.group_id, "wl-e2e-recover").await.unwrap().unwrap().state,
        ReservationState::Pending
    );

    let rec_spec = WorkloadSpec {
        workload_id: "wl-e2e-recover".into(),
        required_org_id: "org-m4".into(),
        min_cpu_cores: 2,
        min_ram_mb: 2_000,
        min_gpu_vram_mb: 0,
        required_gpu_api: None,
        required_wasm_slots: 1,
        preferred_region: Some("us-east".into()),
        input_cas_cid: None,
        require_verified_cas_locality: false,
    };
    let recovered = schedule_and_lease_workload_via_client(
        &crdt,
        &authorities,
        &client,
        &mut coord,
        &grp.peer_ids,
        "coord-m4",
        &rec_spec,
        "cpu:rec:0",
        30_000,
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(recovered.lease.fencing_epoch, 1, "Commit-before-bind retry MUST preserve original fencing_epoch!");
    assert_eq!(recovered.lease.canonical_digest(), original_committed.canonical_digest());
    assert_eq!(
        authorities["node-1"].get_reservation(&grp.group_id, "wl-e2e-recover").await.unwrap().unwrap().state,
        ReservationState::Bound
    );

    // 4. Second workload requiring 4 more CPU + verified CAS on node-2 (6 + 4 = 10 > 8) is REJECTED!
    let spec2 = WorkloadSpec {
        workload_id: "wl-e2e-2".into(),
        min_cpu_cores: 4,
        ..spec
    };
    assert!(
        schedule_and_lease_workload_via_client(
            &crdt,
            &authorities,
            &client,
            &mut coord,
            &grp.peer_ids,
            "coord-m4",
            &spec2,
            "gpu:e2e:1",
            30_000,
            5_000,
        )
        .await
        .is_err(),
        "Second workload exceeding remaining durable capacity on node-2 MUST be rejected!"
    );
}
