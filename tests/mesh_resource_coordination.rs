//! Milestone 4 Shared Durable Resource Coordination Integration & Adversarial Suite
//!
//! Verifies all Milestone 4 invariants and refinements:
//! 1. Cross-coordinator & cross-group node-scoped admission (independent coordinators & distinct
//!    coordination groups sharing one physical node's `NodeCapacityAuthority`; zero double-booking)
//! 2. Cross-group fencing isolation (higher fencing_epoch in Group A never supersedes Group B!)
//! 3. Fail-closed `ClockSkewPolicy::Untrusted` default + conservative skew+drift reclamation
//! 4. Premature release rejection on active `Bound` reservations (requires expiry, supersession,
//!    or `HostExecutionStopped` proof)
//! 5. Crash BEFORE consensus commit (orphaned `Pending` hold reaped after `hold_expires_at_ms`)
//! 6. Crash BETWEEN consensus commit and reservation bind (standby coordinator recovers & reconciles
//!    committed lease into a capacity-consuming `Bound` reservation; incomplete view fails closed!)
//! 7. Expired `Pending` hold + late-committing lease (re-validates capacity; marks `blocked_for_recovery`
//!    on overflow rather than bypassing admission!)
//! 8. Stale/over-optimistic CRDT advertisement clamped by authoritative `NodeCapacityCeiling`
//! 9. Full 256-bit deterministic `reservation_key` & `lease_id` + retry idempotency & mutation rejection
//! 10. End-to-end `schedule_and_lease_workload_via_client()` over live `MeshConsensusClient` +
//!     `FramedPeerTransport` + `ResourceMeshCrdt` + `NodeCapacityAuthority`

use nexus_io::db::Database;
use nexus_io::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedResourceGuard,
    GenesisProvisioningOrder, GroupMember, LeaseProposal, PrepareTermRequest, TermCertificate,
    VoteRequest, VoterNode,
};
use nexus_io::mesh::resources::{
    derive_deterministic_lease_id, derive_reservation_key, schedule_and_lease_workload_via_client,
    GpuCapability, NodeAdvertisement, NodeCapacityAuthority, NodeCapacityCeiling, NodeReservation,
    ReleaseProof, ReservationState, ResourceMeshCrdt, WorkloadSpec,
};
use nexus_io::mesh::transport::{
    serve_framed_consensus_listener, ConsensusTransportConfig, FramedPeerTransport,
    MeshConsensusClient, ServerTransportLimits, MAX_RPC_FRAME_BYTES,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

struct MiniGroup {
    group_id: String,
    members: Vec<GroupMember>,
    voters: Vec<Arc<VoterNode>>,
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
            guard,
            ServerTransportLimits::default(),
        ));
        handles.push(h);
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid, addr);
        voters.push(voter);
    }

    MiniGroup {
        group_id: group_id.to_string(),
        members,
        voters,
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
async fn m4_cross_coordinator_cross_group_admission_clamping_and_isolation() {
    let shared_nodes: Vec<(String, String, String)> = (1..=3)
        .map(|i| {
            let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
            (format!("node-{}", i), sk, pk)
        })
        .collect();
    let grp_a = spawn_group("pool:m4-group-a", Some(&shared_nodes)).await;
    let grp_b = spawn_group("pool:m4-group-b", Some(&shared_nodes)).await;
    let t0 = CoordinationGroup::now_ms();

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
    );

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
                &grp_a.group_id,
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

    // 2. Over-optimistic CRDT advertisement (64 cores) MUST be clamped by authoritative ceiling (10 cores)!
    assert!(
        auth.try_hold_capacity_at_for_test(
            &grp_a.group_id,
            "wl-too-big",
            "res:a:big",
            &adv_a,
            NodeReservation {
                cpu_cores: 12, // > authoritative ceiling 10, even though CRDT claims 64!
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

    // 3. Cross-coordinator & cross-group concurrent admission on the SAME physical node-1:
    //    Independent Coordinator A (Group A) and Independent Coordinator B (Group B) each request
    //    6 CPU cores (6 + 6 = 12 > 10 ceiling!) concurrently -> EXACTLY ONE succeeds!
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (res_a, res_b) = tokio::join!(
        {
            let b = barrier.clone();
            let a = auth.clone();
            let gid = grp_a.group_id.clone();
            let adv = adv_a.clone();
            async move {
                b.wait().await;
                a.try_hold_capacity_at_for_test(
                    &gid,
                    "wl-cross-a",
                    "res:shared-name",
                    &adv,
                    NodeReservation {
                        cpu_cores: 6,
                        ram_mb: 8_000,
                        gpu_vram_mb: 8_000,
                        wasm_slots: 1,
                    },
                    t0 + 10_000,
                    t0,
                )
                .await
            }
        },
        {
            let b = barrier.clone();
            let a = auth.clone();
            let gid = grp_b.group_id.clone();
            let adv = adv_b.clone();
            async move {
                b.wait().await;
                a.try_hold_capacity_at_for_test(
                    &gid,
                    "wl-cross-b",
                    "res:shared-name",
                    &adv,
                    NodeReservation {
                        cpu_cores: 6,
                        ram_mb: 8_000,
                        gpu_vram_mb: 8_000,
                        wasm_slots: 1,
                    },
                    t0 + 10_000,
                    t0,
                )
                .await
            }
        }
    );
    let ok_count = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
    assert_eq!(
        ok_count, 1,
        "Cross-group concurrent admission exceeding physical node ceiling MUST admit at most ONE!"
    );

    // 4. Deterministic 256-bit identity & retry idempotency / mutation rejection:
    let rkey = derive_reservation_key(&grp_a.group_id, "wl-cross-a");
    assert_eq!(rkey.len(), 64, "Reservation key must be full 256-bit hex digest");
    let lid = derive_deterministic_lease_id(
        &grp_a.group_id,
        "wl-cross-a",
        &rkey,
        "res:shared-name",
        "node-1",
        1,
        &NodeReservation {
            cpu_cores: 6,
            ram_mb: 8_000,
            gpu_vram_mb: 8_000,
            wasm_slots: 1,
        },
    );
    assert_eq!(lid.len(), 68, "Lease ID must be 'lse_' + full 256-bit hex digest");

    // Cleanly test Group A (epoch 1) vs Group B (epoch 2) isolation on the same resource_key name:
    // Group A holds 4 CPU, Group B holds 4 CPU (4 + 4 = 8 <= 10) -> BOTH succeed, and binding
    // Group B at fencing_epoch=2 MUST NOT supersede Group A's Bound reservation at fencing_epoch=1!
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
    .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000));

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

    // Commit Group A lease (epoch 1) and bind
    let req4 = NodeReservation {
        cpu_cores: 4,
        ram_mb: 4_000,
        gpu_vram_mb: 4_000,
        wasm_slots: 1,
    };
    iso_auth
        .try_hold_capacity_at_for_test(&grp_a.group_id, "wl-a1", "gpu:0", &adv_a, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    // Exact retry succeeds idempotently; mutated CPU request fails closed!
    iso_auth
        .try_hold_capacity_at_for_test(&grp_a.group_id, "wl-a1", "gpu:0", &adv_a, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    assert!(
        iso_auth
            .try_hold_capacity_at_for_test(
                &grp_a.group_id,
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
    };
    let va1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop_a.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let va2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop_a.clone()).with_term(1, "ca", cert_a)).await.unwrap();
    let lease_a = coord_a.commit_exclusive_lease(&prop_a.lease_id, &prop_a.resource_key, &prop_a.holder_node_id, &prop_a.workload_id, prop_a.issued_at_ms, prop_a.expires_at_ms, t0, vec![va1, va2]).await.unwrap();
    iso_auth.bind_committed_lease_at_for_test(&coord_a, &lease_a, None, t0).await.unwrap();

    // Commit Group B lease at fencing_epoch=2 on same resource_key string "gpu:0" -> MUST NOT supersede Group A!
    iso_auth
        .try_hold_capacity_at_for_test(&grp_b.group_id, "wl-b2", "gpu:0", &adv_b, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    coord_b.max_fencing_epoch.insert("gpu:0".into(), 1); // next will be fencing_epoch=2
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
    };
    let vb1 = grp_b.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop_b.clone()).with_term(1, "cb", cert_b.clone())).await.unwrap();
    let vb2 = grp_b.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop_b.clone()).with_term(1, "cb", cert_b)).await.unwrap();
    let lease_b = coord_b.commit_exclusive_lease(&prop_b.lease_id, &prop_b.resource_key, &prop_b.holder_node_id, &prop_b.workload_id, prop_b.issued_at_ms, prop_b.expires_at_ms, t0, vec![vb1, vb2]).await.unwrap();
    iso_auth.bind_committed_lease_at_for_test(&coord_b, &lease_b, None, t0).await.unwrap();

    // BOTH Group A (4 CPU) and Group B (4 CPU) MUST remain Bound (total = 8 CPU)!
    assert_eq!(
        iso_auth.get_reservation(&grp_a.group_id, "wl-a1").await.unwrap().unwrap().state,
        ReservationState::Bound,
        "Higher fencing_epoch in Group B MUST NOT supersede Group A's Bound reservation!"
    );
    assert_eq!(
        iso_auth.reserved_capacity_at_for_test(t0).await.unwrap().cpu_cores,
        8
    );

    // 5. Premature release safety + conservative skew+drift reclaim deadline:
    //    validity = 10_000ms, skew = 500ms, drift = 1_000ppm (10ms) -> reclaim_at = expires_at + 510ms!
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a1",
                ReleaseProof::PreCommitRejected,
                lease_a.expires_at_ms + 509,
            )
            .await
            .is_err(),
        "Premature release of active Bound reservation before conservative reclaim deadline MUST fail closed!"
    );
    // Explicit HostExecutionStopped proof IS accepted immediately:
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a1",
                ReleaseProof::HostExecutionStopped { verified_at_ms: t0 + 100 },
                t0 + 100,
            )
            .await
            .unwrap()
    );
    // Group B still consumes 4 CPU until expires_at + 510ms:
    assert_eq!(
        iso_auth.reserved_capacity_at_for_test(lease_b.expires_at_ms + 509).await.unwrap().cpu_cores,
        4
    );
    assert_eq!(
        iso_auth.reserved_capacity_at_for_test(lease_b.expires_at_ms + 510).await.unwrap().cpu_cores,
        0
    );
}

#[tokio::test]
async fn m4_crash_recovery_reconciliation_and_late_commit_overflow_blocks_admission() {
    let grp = spawn_group("pool:m4-crash", None).await;
    let t0 = CoordinationGroup::now_ms();
    let adv = signed_adv(&grp.members[0], &grp.sks[0], &grp.group_id, 8, 16_000, 16_000, 4, vec![], t0);

    let coord_dir = std::env::temp_dir().join(format!("nexus_m4_coord_{}", uuid::Uuid::new_v4().simple()));
    let auth_dir = std::env::temp_dir().join(format!("nexus_m4_auth_{}", uuid::Uuid::new_v4().simple()));

    let p1 = grp.voters[0].prepare_term(&PrepareTermRequest { group_id: grp.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1 }).await.unwrap();
    let p2 = grp.voters[1].prepare_term(&PrepareTermRequest { group_id: grp.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1 }).await.unwrap();
    let cert = TermCertificate { group_id: grp.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1, mode: ConsensusMode::CftFastPath, promises: vec![p1, p2] };

    // Simulate:
    // (a) Coordinator 1 acquires Pending hold for wl-orphan (4 CPU), then crashes BEFORE committing!
    // (b) Coordinator 1 commits lease for wl-crash-bind (6 CPU) to durable consensus DB, then crashes
    //     BEFORE binding the reservation on NodeCapacityAuthority!
    {
        let cdb = Arc::new(Database::init_in(&coord_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let (mut coord1, _) = CoordinationGroup::open_durable_with_verified_genesis(
            cdb,
            &grp.order,
            &grp.receipts,
        )
        .await
        .unwrap();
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

        // Orphaned Pending hold (expires at t0 + 5_000)
        auth1
            .try_hold_capacity_at_for_test(
                &grp.group_id,
                "wl-orphan",
                "gpu:orphan",
                &adv,
                NodeReservation { cpu_cores: 4, ram_mb: 4_000, gpu_vram_mb: 4_000, wasm_slots: 1 },
                t0 + 5_000,
                t0,
            )
            .await
            .unwrap();

        // Commit lease for wl-crash-bind WITHOUT binding it on auth1 (simulating crash between commit & bind!)
        let prop = LeaseProposal {
            group_id: grp.group_id.clone(),
            lease_id: "lse-crash-bind".into(),
            resource_key: "gpu:crash-bind".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-crash-bind".into(),
            fencing_epoch: 1,
            issued_at_ms: t0,
            expires_at_ms: t0 + 30_000,
        };
        let v1 = grp.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let v2 = grp.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let _ = coord1
            .commit_exclusive_lease(
                &prop.lease_id,
                &prop.resource_key,
                &prop.holder_node_id,
                &prop.workload_id,
                prop.issued_at_ms,
                prop.expires_at_ms,
                t0,
                vec![v1, v2],
            )
            .await
            .unwrap();
    }

    // Standby coordinator & reopened NodeCapacityAuthority recover from disk!
    {
        let cdb_re = Arc::new(Database::init_in(&coord_dir).await);
        let adb_re = Arc::new(Database::init_in(&auth_dir).await);
        let coord2 = CoordinationGroup::open_existing_durable(cdb_re, &grp.group_id)
            .await
            .unwrap();
        let auth2 = NodeCapacityAuthority::new(
            "node-1",
            adb_re,
            NodeCapacityCeiling {
                max_cpu_cores: 8,
                max_ram_mb: 16_000,
                max_gpu_vram_mb: 16_000,
                max_wasm_slots: 4,
            },
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        // 1. Incomplete consensus view MUST fail closed and block new admission!
        let inc_rep = auth2
            .reconcile_with_committed_leases_at_for_test(&coord2, None, false, t0 + 6_000)
            .await
            .unwrap();
        assert!(inc_rep.blocked_for_recovery);
        assert!(auth2.is_blocked_for_recovery().is_some());
        assert!(
            auth2
                .try_hold_capacity_at_for_test(
                    &grp.group_id,
                    "wl-blocked",
                    "gpu:blocked",
                    &adv,
                    NodeReservation { cpu_cores: 1, ram_mb: 512, gpu_vram_mb: 0, wasm_slots: 1 },
                    t0 + 10_000,
                    t0 + 6_000,
                )
                .await
                .is_err(),
            "Blocked authority MUST reject new admission until complete reconciliation succeeds!"
        );

        // 2. Complete reconciliation at t0 + 6_000 (past orphan hold_expires_at_ms = t0 + 5_000):
        //    - Expires wl-orphan (4 CPU)
        //    - Materializes wl-crash-bind (6 CPU) as Bound
        //    - Unblocks node-1 cleanly!
        let ok_rep = auth2
            .reconcile_with_committed_leases_at_for_test(
                &coord2,
                Some(NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 }),
                true,
                t0 + 6_000,
            )
            .await
            .unwrap();
        assert!(!ok_rep.blocked_for_recovery);
        assert_eq!(ok_rep.expired_pending, 1);
        assert_eq!(ok_rep.materialized_missing, 1);
        assert_eq!(auth2.reserved_capacity_at_for_test(t0 + 6_000).await.unwrap().cpu_cores, 6);

        // 3. Expired Pending hold + late-committing lease exceeding ceiling (6 + 4 = 10 > 8):
        //    MUST fail closed AND mark `blocked_for_recovery` rather than bypassing admission!
        let mut coord_late = coord2.clone();
        let late_prop = LeaseProposal {
            group_id: grp.group_id.clone(),
            lease_id: "lse-late-overflow".into(),
            resource_key: "gpu:late".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-late".into(),
            fencing_epoch: 1,
            issued_at_ms: t0 + 6_000,
            expires_at_ms: t0 + 36_000,
        };
        let lv1 = grp.voters[0].cast_vote(&VoteRequest::for_lease(1, 2, late_prop.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let lv2 = grp.voters[1].cast_vote(&VoteRequest::for_lease(1, 2, late_prop.clone()).with_term(1, "c1", cert)).await.unwrap();
        let late_lease = coord_late
            .commit_exclusive_lease(
                &late_prop.lease_id,
                &late_prop.resource_key,
                &late_prop.holder_node_id,
                &late_prop.workload_id,
                late_prop.issued_at_ms,
                late_prop.expires_at_ms,
                t0 + 6_000,
                vec![lv1, lv2],
            )
            .await
            .unwrap();
        assert!(
            auth2
                .bind_committed_lease_at_for_test(
                    &coord_late,
                    &late_lease,
                    Some(NodeReservation { cpu_cores: 4, ram_mb: 4_000, gpu_vram_mb: 4_000, wasm_slots: 1 }),
                    t0 + 6_000,
                )
                .await
                .is_err(),
            "Late-committing lease exceeding physical capacity ceiling MUST fail closed!"
        );
        assert!(
            auth2.is_blocked_for_recovery().is_some(),
            "Capacity overflow on late-committing lease MUST mark node blocked_for_recovery!"
        );
    }

    let _ = std::fs::remove_dir_all(&coord_dir);
    let _ = std::fs::remove_dir_all(&auth_dir);
}

#[tokio::test]
async fn m4_end_to_end_schedule_and_lease_via_mesh_consensus_client() {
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
    crdt.merge_advertisement(adv1, &coord, t0).unwrap();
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

    // 1. Schedules onto node-2 (verified CAS locality), holds Pending, commits quorum lease, binds Bound!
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
    assert_eq!(
        authorities["node-2"]
            .get_reservation(&grp.group_id, "wl-e2e-1")
            .await
            .unwrap()
            .unwrap()
            .state,
        ReservationState::Bound
    );
    assert_eq!(
        authorities["node-2"].reserved_capacity_now().await.unwrap().cpu_cores,
        6
    );

    // 2. Exact retry is strictly idempotent (same lease digest, capacity stays 6 CPU — never 12)!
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
    assert_eq!(
        authorities["node-2"].reserved_capacity_now().await.unwrap().cpu_cores,
        6
    );

    // 3. Second workload requiring 4 more CPU + verified CAS on node-2 (6 + 4 = 10 > 8) is REJECTED!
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
