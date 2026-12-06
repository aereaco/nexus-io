//! Milestone 4, 4.1 & 4.1.1 Shared Durable Resource Coordination Integration & Adversarial Suite
//!
//! Verifies all Milestone 4.1.1 acceptance conditions:
//! 1. Cross-process / independent-coordinator atomic admission over live framed TCP `CapacityRpc`
//!    with coordinator Ed25519 authentication, signed `operation_id` atomic deduplication
//!    (expired `TryHold` replay does NOT renew capacity; mutated payload with same `operation_id`
//!    fails closed), and forged-signature rejection (P0.1 / P1.1)
//! 2. Ordinary `BindLease` fails closed while authority is durably blocked — even with an
//!    existing unexpired `Pending` hold (4.1.1 P0.1)
//! 3. `HostExecutionStopAttestation` requires active local lease entry + `ExecutionStopSupervisor`
//!    confirmation bound to exact `(resource_key, workload_id, lease_id, lease_digest, fencing_epoch)`
//!    BEFORE revoking local authorization & signing, and host key pinned from enrolled `VoterNode`
//!    (4.1.1 P0.2)
//! 4. `FencingSuperseded` requires BOTH a valid superseding QC AND this physical host's signed
//!    `LocalFenceInstallReceipt` (a QC alone or receipt from another host is rejected) (4.1.1 P0.3)
//! 5. Node-wide reconciliation accepts ONLY opaque `VerifiedGroupRecoverySnapshot`s validated
//!    against the local `VoterNode` genesis/epoch chain + complete contiguous durable decision
//!    history (gapped/corrupt history fails closed and retains durable block across restarts)
//!    (4.1.1 P0.4)
//! 6. `PreCommitRejected` requires the exact `(pending_epoch, pending_slot, pending_proposal_digest)`
//!    durably bound before voting, and rejects mismatched slot/epoch or adopting certificates
//!    (4.1.1 P1.2)
//! 7. End-to-end `schedule_and_lease_workload_via_client()` with commit-before-bind retry recovery

use anyhow::Result;
use nexus_io::db::Database;
use nexus_io::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, ExecutionStopSupervisor,
    FencedResourceGuard, GenesisProvisioningOrder, GroupMember, HostExecutionStopAttestation,
    LeaseProposal, LeaseResourceSpec, MembershipEpochConfig, PrepareTermRequest, TermCertificate,
    VoteRequest, VoterNode,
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

struct TestStopSupervisor {
    allow_stop: AtomicBool,
    expected_lease_id: String,
    expected_digest: String,
}

impl ExecutionStopSupervisor for TestStopSupervisor {
    fn confirm_workload_stopped(
        &self,
        _resource_key: &str,
        _workload_id: &str,
        lease_id: &str,
        lease_digest: &str,
        _fencing_epoch: u64,
    ) -> Result<()> {
        if !self.allow_stop.load(Ordering::SeqCst) {
            anyhow::bail!("Supervisor reports worker process still running");
        }
        if lease_id != self.expected_lease_id || lease_digest != self.expected_digest {
            anyhow::bail!("Supervisor lease identity mismatch");
        }
        Ok(())
    }
}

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
        capabilities: Default::default(),
        signature: String::new(),
    };
    adv.sign(sk).unwrap();
    adv
}

#[tokio::test]
async fn m4_cross_coordinator_admission_stop_attestation_fence_receipt_and_precommit_binding() {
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
    let (coord_b, _) = CoordinationGroup::open_durable_with_verified_genesis(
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
            max_wasm_slots: 4, max_backend_slots: Default::default()
        },
    )
    .with_trusted_host_from_voter(&grp_a.voters[0], &grp_a.group_id, 1)
    .await
    .unwrap();

    let adv_a = signed_adv(&grp_a.members[0], &grp_a.sks[0], &grp_a.group_id, 64, 128_000, 48_000, 16, vec![], t0);
    let adv_b = signed_adv(&grp_b.members[0], &grp_b.sks[0], &grp_b.group_id, 64, 128_000, 48_000, 16, vec![], t0);

    // 1. Fail-closed Untrusted clock policy MUST reject admission out of the box!
    assert!(
        auth_untrusted
            .try_hold_capacity_at_for_test(
                &coord_a,
                "wl-untrusted",
                "res:a:0",
                &adv_a,
                NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
                t0 + 10_000,
                t0,
            )
            .await
            .is_err()
    );

    let auth = auth_untrusted.with_clock_skew_policy(ClockSkewPolicy::bounded(1_000, 1_000));

    // 2. P1.2: Forged and expired advertisements rejected directly inside NodeCapacityAuthority!
    let mut bad_sig_adv = adv_a.clone();
    bad_sig_adv.available_cpu_cores = 10;
    assert!(
        auth.try_hold_capacity_at_for_test(
            &coord_a,
            "wl-forged-adv",
            "res:a:forged",
            &bad_sig_adv,
            NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            t0 + 10_000,
            t0,
        )
        .await
        .is_err()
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
            NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            t0 + 10_000,
            t0,
        )
        .await
        .is_err()
    );

    // 3. Over-optimistic CRDT advertisement (64 cores) clamped by ceiling (10 cores)!
    assert!(
        auth.try_hold_capacity_at_for_test(
            &coord_a,
            "wl-too-big",
            "res:a:big",
            &adv_a,
            NodeReservation { cpu_cores: 12, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            t0 + 10_000,
            t0,
        )
        .await
        .is_err()
    );

    // 4. Cross-group concurrent admission on SAME physical node-1 (6 + 6 > 10 -> EXACTLY ONE succeeds!)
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
                    NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 , backend_slots: Default::default()},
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
                    NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 , backend_slots: Default::default()},
                    t0 + 10_000,
                    t0,
                )
                .await
            }
        }
    );
    assert_eq!(usize::from(res_a.is_ok()) + usize::from(res_b.is_ok()), 1);

    // 5. Group A vs Group B isolation + 4.1.1 P0.2 (Supervisor-confirmed stop attestation)
    //    + 4.1.1 P0.3 (LocalFenceInstallReceipt) + 4.1.1 P1.2 (Exact PreCommitRejected binding):
    let iso_db = Arc::new(Database::open_mem());
    let iso_auth = NodeCapacityAuthority::new(
        "node-1",
        iso_db,
        NodeCapacityCeiling { max_cpu_cores: 10, max_ram_mb: 32_000, max_gpu_vram_mb: 20_000, max_wasm_slots: 4 , max_backend_slots: Default::default()},
    )
    .with_trusted_host_from_voter(&grp_a.voters[0], &grp_a.group_id, 1)
    .await
    .unwrap()
    .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 1_000));

    let req4 = NodeReservation { cpu_cores: 4, ram_mb: 4_000, gpu_vram_mb: 4_000, wasm_slots: 1 , backend_slots: Default::default()};
    let hold_a = iso_auth
        .try_hold_capacity_at_for_test(&coord_a, "wl-a1", "gpu:0", &adv_a, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();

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
        expires_at_ms: t0 + 60_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: hold_a.reservation_key.clone(),
            cpu_cores: req4.cpu_cores,
            ram_mb: req4.ram_mb,
            gpu_vram_mb: req4.gpu_vram_mb,
            wasm_slots: req4.wasm_slots, backend_slots: Default::default()
        }),
    };
    let va1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop_a.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let va2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop_a.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let lease_a = coord_a.commit_exclusive_lease_proposal(&prop_a, t0, vec![va1, va2]).await.unwrap();
    iso_auth.bind_committed_lease_at_for_test(&coord_a, &lease_a, t0).await.unwrap();

    // 4.1.1 P0.2: attest_execution_stopped MUST fail when lease_a was never locally installed on node-1's guard!
    let supervisor = TestStopSupervisor {
        allow_stop: AtomicBool::new(false),
        expected_lease_id: lease_a.lease_id.clone(),
        expected_digest: lease_a.canonical_digest(),
    };
    assert!(
        grp_a.guards[0]
            .attest_execution_stopped(&supervisor, &grp_a.voters[0], &lease_a)
            .await
            .is_err(),
        "attest_execution_stopped MUST fail closed when no local accepted entry exists!"
    );

    // Install lease_a onto node-1's FencedResourceGuard:
    grp_a.guards[0]
        .install_lease_authorized_by_voter(&grp_a.voters[0], &lease_a, Some("node-1"))
        .await
        .unwrap();
    assert!(grp_a.guards[0].authorize_local_exec_now("gpu:0", "node-1", 1).await.is_ok());

    // Supervisor still reports worker running -> attest_execution_stopped MUST fail closed & preserve auth!
    assert!(
        grp_a.guards[0]
            .attest_execution_stopped(&supervisor, &grp_a.voters[0], &lease_a)
            .await
            .is_err(),
        "attest_execution_stopped MUST fail closed when supervisor has not confirmed stop!"
    );
    assert!(
        grp_a.guards[0].authorize_local_exec_now("gpu:0", "node-1", 1).await.is_ok(),
        "Failed stop attestation must not spuriously revoke still-running execution before supervisor confirms stop"
    );

    // Supervisor confirms stop bound to exact lease -> revokes local auth & signs valid attestation!
    supervisor.allow_stop.store(true, Ordering::SeqCst);
    let valid_stop: HostExecutionStopAttestation = grp_a.guards[0]
        .attest_execution_stopped(&supervisor, &grp_a.voters[0], &lease_a)
        .await
        .unwrap();
    assert!(
        grp_a.guards[0].authorize_local_exec_now("gpu:0", "node-1", 1).await.is_err(),
        "Local execution authorization MUST be revoked after attest_execution_stopped succeeds!"
    );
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

    // 4.1.1.1: Untrusted / independently constructed CoordinationGroup::new(...) with attacker keys
    // MUST NOT authorize bind_committed_lease on a voter-enrolled NodeCapacityAuthority!
    {
        let (rsk1, rpk1) = nexus_db::auth::ed25519_generate_keypair();
        let (rsk2, rpk2) = nexus_db::auth::ed25519_generate_keypair();
        let rogue_members = vec![
            grp_a.members[0].clone(),
            GroupMember {
                node_id: "rogue-1".into(),
                identity_id: "id-rogue-1".into(),
                org_id: "org-m4".into(),
                ed25519_pubkey: rpk1,
            },
            GroupMember {
                node_id: "rogue-2".into(),
                identity_id: "id-rogue-2".into(),
                org_id: "org-m4".into(),
                ed25519_pubkey: rpk2,
            },
        ];
        let mut rogue_group = CoordinationGroup::new(
            &grp_a.group_id,
            ConsensusMode::CftFastPath,
            rogue_members.clone(),
        );
        let rv1 = VoterNode::new("rogue-1", rsk1, Arc::new(Database::open_mem()))
            .with_legacy_term_zero_compat();
        let rv2 = VoterNode::new("rogue-2", rsk2, Arc::new(Database::open_mem()))
            .with_legacy_term_zero_compat();
        let forged_rkey = derive_reservation_key(&grp_a.group_id, "wl-rogue-bind");
        let forged_prop = LeaseProposal {
            group_id: grp_a.group_id.clone(),
            lease_id: "lse-rogue-bind".into(),
            resource_key: "gpu:rogue".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-rogue-bind".into(),
            fencing_epoch: 1,
            issued_at_ms: t0,
            expires_at_ms: t0 + 30_000,
            requested_resources: Some(LeaseResourceSpec {
                reservation_key: forged_rkey,
                cpu_cores: 2,
                ram_mb: 2_000,
                gpu_vram_mb: 0,
                wasm_slots: 1, backend_slots: Default::default()
            }),
        };
        let rv_vote1 = rv1.cast_vote(&VoteRequest::for_lease(1, 1, forged_prop.clone())).await.unwrap();
        let rv_vote2 = rv2.cast_vote(&VoteRequest::for_lease(1, 1, forged_prop.clone())).await.unwrap();
        let forged_lease = rogue_group
            .commit_exclusive_lease_proposal(&forged_prop, t0, vec![rv_vote1, rv_vote2])
            .await
            .unwrap();
        // Sanity check: the rogue group itself considers its own forged QC valid...
        assert!(rogue_group.verify_qc(&forged_lease.qc).is_ok());
        // ...but voter-enrolled iso_auth MUST reject it using locally trusted VoterNode membership!
        assert!(
            iso_auth
                .bind_committed_lease_at_for_test(&rogue_group, &forged_lease, t0)
                .await
                .is_err(),
            "Voter-enrolled NodeCapacityAuthority MUST reject a lease certified only by an untrusted CoordinationGroup::new(...)!"
        );
    }

    // 4.1.1 P0.3: FencingSuperseded requires BOTH superseding QC AND THIS host's LocalFenceInstallReceipt!
    let hold_a2 = iso_auth
        .try_hold_capacity_at_for_test(&coord_a, "wl-a2", "gpu:1", &adv_a, req4.clone(), t0 + 10_000, t0)
        .await
        .unwrap();
    let prop_a2 = LeaseProposal {
        group_id: grp_a.group_id.clone(),
        lease_id: "lse-a-2".into(),
        resource_key: "gpu:1".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-a2".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: hold_a2.reservation_key.clone(),
            cpu_cores: req4.cpu_cores,
            ram_mb: req4.ram_mb,
            gpu_vram_mb: req4.gpu_vram_mb,
            wasm_slots: req4.wasm_slots, backend_slots: Default::default()
        }),
    };
    let va2_1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 2, prop_a2.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let va2_2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 2, prop_a2.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let lease_a2 = coord_a.commit_exclusive_lease_proposal(&prop_a2, t0, vec![va2_1, va2_2]).await.unwrap();
    iso_auth.bind_committed_lease_at_for_test(&coord_a, &lease_a2, t0).await.unwrap();

    // Commit superseding epoch=2 lease on gpu:1 targeting node-2 at t_sup = t0 + 60_001
    // (past lease_a2.expires_at_ms on coordinator, yet STILL before node-1's conservative reclaim
    // deadline t0 + 60_000 + 560ms!):
    let t_sup = t0 + 60_001;
    let rkey_a3 = derive_reservation_key(&grp_a.group_id, "wl-a3-on-node2");
    let prop_a3 = LeaseProposal {
        group_id: grp_a.group_id.clone(),
        lease_id: "lse-a-3".into(),
        resource_key: "gpu:1".into(),
        holder_node_id: "node-2".into(),
        workload_id: "wl-a3-on-node2".into(),
        fencing_epoch: 2,
        issued_at_ms: t_sup,
        expires_at_ms: t_sup + 60_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: rkey_a3,
            cpu_cores: req4.cpu_cores,
            ram_mb: req4.ram_mb,
            gpu_vram_mb: req4.gpu_vram_mb,
            wasm_slots: req4.wasm_slots, backend_slots: Default::default()
        }),
    };
    let va3_1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 3, prop_a3.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let va3_2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 3, prop_a3.clone()).with_term(1, "ca", cert_a.clone())).await.unwrap();
    let lease_a3 = coord_a.commit_exclusive_lease_proposal(&prop_a3, t_sup, vec![va3_1, va3_2]).await.unwrap();

    // Receipt from node-2 (wrong host!) MUST be rejected by node-1's authority!
    let (_ep_n2, wrong_host_receipt) = grp_a.guards[1]
        .install_lease_and_attest_fence_authorized_by_voter_with_clocks_for_test(
            &grp_a.voters[1],
            &lease_a3,
            Some("node-2"),
            t_sup,
            std::time::Instant::now(),
        )
        .await
        .unwrap();
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a2",
                VerifiedReleaseProof::FencingSuperseded {
                    group: &coord_a,
                    superseding_lease: &lease_a3,
                    local_fence_receipt: &wrong_host_receipt,
                },
                t_sup + 100, // still < conservative reclaim deadline (t0 + 60_560)
            )
            .await
            .is_err(),
        "LocalFenceInstallReceipt from another host (node-2) MUST NOT release node-1's reservation!"
    );

    // Once node-1 itself durably installs the epoch=2 fence and signs its LocalFenceInstallReceipt, release succeeds!
    let (ep_n1, node1_receipt) = grp_a.guards[0]
        .install_lease_and_attest_fence_authorized_by_voter_with_clocks_for_test(
            &grp_a.voters[0],
            &lease_a3,
            Some("node-1"),
            t_sup,
            std::time::Instant::now(),
        )
        .await
        .unwrap();
    assert_eq!(ep_n1, 2);
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-a2",
                VerifiedReleaseProof::FencingSuperseded {
                    group: &coord_a,
                    superseding_lease: &lease_a3,
                    local_fence_receipt: &node1_receipt,
                },
                t_sup + 100,
            )
            .await
            .unwrap()
    );

    // 4.1.1 P1.2: Exact PreCommitRejected binding to (pending_epoch, pending_slot, pending_proposal_digest)!
    let pending_hold = iso_auth
        .try_hold_capacity_at_for_test(
            &coord_a,
            "wl-pending-reject",
            "gpu:pending",
            &adv_a,
            NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            t0 + 10_000,
            t0,
        )
        .await
        .unwrap();
    let epoch_cfg_a = MembershipEpochConfig {
        mode: coord_a.mode,
        members: coord_a.members.clone(),
    };
    let p2_1 = grp_a.voters[0].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 2, leader_id: "ca2".into(), from_slot: 4 }).await.unwrap();
    let p2_2 = grp_a.voters[1].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 2, leader_id: "ca2".into(), from_slot: 4 }).await.unwrap();
    let cert_a_t2_s4 = TermCertificate {
        group_id: grp_a.group_id.clone(),
        epoch: 1,
        term: 2,
        leader_id: "ca2".into(),
        from_slot: 4,
        mode: ConsensusMode::CftFastPath,
        promises: vec![p2_1, p2_2],
    };
    // Unbound Pending hold MUST reject PreCommitRejected!
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-pending-reject",
                VerifiedReleaseProof::PreCommitRejected {
                    rejected_term: 1,
                    slot: 4,
                    higher_term_cert: &cert_a_t2_s4,
                    epoch_cfg: &epoch_cfg_a,
                },
                t0 + 100,
            )
            .await
            .is_err(),
        "Unbound Pending hold MUST reject PreCommitRejected!"
    );

    // Durably bind pending attempt (epoch=1, slot=4, proposal_digest):
    let pending_prop = LeaseProposal {
        group_id: grp_a.group_id.clone(),
        lease_id: "lse-pending-s4".into(),
        resource_key: "gpu:pending".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-pending-reject".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 30_000,
        requested_resources: Some(LeaseResourceSpec {
            reservation_key: pending_hold.reservation_key.clone(),
            cpu_cores: 2,
            ram_mb: 1024,
            gpu_vram_mb: 0,
            wasm_slots: 1, backend_slots: Default::default()
        }),
    };
    iso_auth
        .bind_pending_proposal_at_for_test(
            &grp_a.group_id,
            "wl-pending-reject",
            1,
            4,
            &pending_prop.canonical_digest(),
            t0 + 50,
        )
        .await
        .unwrap();

    // Certificate for a DIFFERENT slot (slot=5 != bound slot 4) MUST fail closed!
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-pending-reject",
                VerifiedReleaseProof::PreCommitRejected {
                    rejected_term: 1,
                    slot: 5,
                    higher_term_cert: &cert_a_t2_s4,
                    epoch_cfg: &epoch_cfg_a,
                },
                t0 + 100,
            )
            .await
            .is_err(),
        "PreCommitRejected for wrong slot MUST fail closed!"
    );

    // Exact matching (group, epoch=1, slot=4, term=2 > 1) non-adopting certificate SUCCEEDS!
    assert!(
        iso_auth
            .release_reservation_at_for_test(
                &grp_a.group_id,
                "wl-pending-reject",
                VerifiedReleaseProof::PreCommitRejected {
                    rejected_term: 1,
                    slot: 4,
                    higher_term_cert: &cert_a_t2_s4,
                    epoch_cfg: &epoch_cfg_a,
                },
                t0 + 100,
            )
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn m41_independent_coordinators_live_tcp_capacity_rpc_auth_and_atomic_op_dedup() {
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
            NodeCapacityCeiling { max_cpu_cores: 10, max_ram_mb: 32_000, max_gpu_vram_mb: 20_000, max_wasm_slots: 4 , max_backend_slots: Default::default()},
        )
        .with_trusted_host_from_voter(&node1_voter, "pool:m41-tcp-a", 1)
        .await
        .unwrap()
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
        "op-rogue-1",
        CapacityRpc::TryHold {
            workload_id: "wl-rogue".into(),
            resource_key: "gpu:0".into(),
            advertisement: adv_a.clone(),
            requested: NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            hold_ttl_ms: 10_000,
        },
        &rogue_sk,
    )
    .unwrap();
    assert!(matches!(
        client_a.send_capacity_rpc("node-1", forged_req).await.unwrap(),
        WireResponse::Err { .. }
    ));

    // 2. 4.1.1 P1.1: Signed operation_id atomic deduplication:
    //    - Acquire short-lived 100ms TryHold with op_id = "op-expire-replay" (2 CPU).
    //    - Reuse "op-expire-replay" with DIFFERENT payload (4 CPU) -> MUST fail closed!
    //    - Sleep 180ms so hold expires -> replay exact same signed "op-expire-replay" -> returns
    //      persisted record WITHOUT recreating/extending capacity (ReservedCapacity MUST be 0)!
    let short_req = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        "op-expire-replay",
        CapacityRpc::TryHold {
            workload_id: "wl-short".into(),
            resource_key: "gpu:short".into(),
            advertisement: adv_a.clone(),
            requested: NodeReservation { cpu_cores: 2, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            hold_ttl_ms: 100,
        },
        &nodes[1].1,
    )
    .unwrap();
    let first_rec = match client_a.send_capacity_rpc("node-1", short_req.clone()).await.unwrap() {
        WireResponse::ReservationOk { record } => record,
        other => panic!("Expected ReservationOk, got {:?}", other),
    };
    let mutated_same_op = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        "op-expire-replay",
        CapacityRpc::TryHold {
            workload_id: "wl-short".into(),
            resource_key: "gpu:short".into(),
            advertisement: adv_a.clone(),
            requested: NodeReservation { cpu_cores: 4, ram_mb: 1024, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()},
            hold_ttl_ms: 100,
        },
        &nodes[1].1,
    )
    .unwrap();
    assert!(
        matches!(
            client_a.send_capacity_rpc("node-1", mutated_same_op).await.unwrap(),
            WireResponse::Err { .. }
        ),
        "Reusing operation_id with a different payload MUST fail closed!"
    );

    tokio::time::sleep(Duration::from_millis(180)).await;
    // Replay the exact signed request AFTER hold expiration: MUST return cached record with original
    // hold_expires_at_ms and NOT reserve new capacity!
    let replayed_rec = match client_a.send_capacity_rpc("node-1", short_req).await.unwrap() {
        WireResponse::ReservationOk { record } => record,
        other => panic!("Expected cached ReservationOk on replay, got {:?}", other),
    };
    assert_eq!(replayed_rec.hold_expires_at_ms, first_rec.hold_expires_at_ms);
    let cap_after_replay = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        "op-cap-check-1",
        CapacityRpc::ReservedCapacity,
        &nodes[1].1,
    )
    .unwrap();
    match client_a.send_capacity_rpc("node-1", cap_after_replay).await.unwrap() {
        WireResponse::CapacityOk { reserved } => assert_eq!(
            reserved.cpu_cores, 0,
            "Replaying an expired TryHold MUST NOT recreate or extend capacity!"
        ),
        other => panic!("Expected CapacityOk, got {:?}", other),
    }

    // 3. Concurrent live TCP TryHold from independent Coordinator A & B (6 + 6 > 10 -> EXACTLY ONE!)
    let req_a = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        "op-concurrent-a",
        CapacityRpc::TryHold {
            workload_id: "wl-tcp-a".into(),
            resource_key: "gpu:shared".into(),
            advertisement: adv_a,
            requested: NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 , backend_slots: Default::default()},
            hold_ttl_ms: 30_000,
        },
        &nodes[1].1,
    )
    .unwrap();
    let req_b = SignedCapacityRequest::sign(
        "pool:m41-tcp-b",
        1,
        "node-3",
        "op-concurrent-b",
        CapacityRpc::TryHold {
            workload_id: "wl-tcp-b".into(),
            resource_key: "gpu:shared".into(),
            advertisement: adv_b,
            requested: NodeReservation { cpu_cores: 6, ram_mb: 8_000, gpu_vram_mb: 8_000, wasm_slots: 1 , backend_slots: Default::default()},
            hold_ttl_ms: 30_000,
        },
        &nodes[2].1,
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
    assert_eq!(admitted, 1);

    let cap_req = SignedCapacityRequest::sign(
        "pool:m41-tcp-a",
        1,
        "node-2",
        "op-cap-check-2",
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
async fn m4_recovery_snapshot_completeness_block_enforced_on_bind_and_restart() {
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

    let coord_a_dir = std::env::temp_dir().join(format!("nexus_m411_ca_{}", uuid::Uuid::new_v4().simple()));
    let coord_b_dir = std::env::temp_dir().join(format!("nexus_m411_cb_{}", uuid::Uuid::new_v4().simple()));
    let auth_dir = std::env::temp_dir().join(format!("nexus_m411_auth_{}", uuid::Uuid::new_v4().simple()));

    let p1 = grp_a.voters[0].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1 }).await.unwrap();
    let p2 = grp_a.voters[1].prepare_term(&PrepareTermRequest { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1 }).await.unwrap();
    let cert = TermCertificate { group_id: grp_a.group_id.clone(), epoch: 1, term: 1, leader_id: "c1".into(), from_slot: 1, mode: ConsensusMode::CftFastPath, promises: vec![p1, p2] };

    // Phase 1: Register Group B, hold wl-orphan + wl-unexpired-hold, commit wl-crash-bind (slot 1)
    // and wl-unexpired-hold (slot 2) without binding!
    let lease_for_blocked_bind;
    {
        let cdb_a = Arc::new(Database::init_in(&coord_a_dir).await);
        let cdb_b = Arc::new(Database::init_in(&coord_b_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let (mut coord_a, _) = CoordinationGroup::open_durable_with_verified_genesis(cdb_a, &grp_a.order, &grp_a.receipts).await.unwrap();
        let (_coord_b, _) = CoordinationGroup::open_durable_with_verified_genesis(cdb_b, &grp_b.order, &grp_b.receipts).await.unwrap();

        let auth1 = NodeCapacityAuthority::new(
            "node-1",
            adb,
            NodeCapacityCeiling { max_cpu_cores: 8, max_ram_mb: 16_000, max_gpu_vram_mb: 16_000, max_wasm_slots: 4 , max_backend_slots: Default::default()},
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        auth1.register_group(&grp_b.group_id).await.unwrap();
        // Orphaned Pending hold (expires at t0 + 5_000)
        auth1
            .try_hold_capacity_at_for_test(
                &coord_a,
                "wl-orphan",
                "gpu:orphan",
                &adv_a,
                NodeReservation { cpu_cores: 4, ram_mb: 4_000, gpu_vram_mb: 4_000, wasm_slots: 1 , backend_slots: Default::default()},
                t0 + 5_000,
                t0,
            )
            .await
            .unwrap();
        // Unexpired Pending hold (expires at t0 + 60_000) to test 4.1.1 P0.1!
        let unexp_hold = auth1
            .try_hold_capacity_at_for_test(
                &coord_a,
                "wl-unexpired-hold",
                "gpu:unexp",
                &adv_a,
                NodeReservation { cpu_cores: 2, ram_mb: 2_000, gpu_vram_mb: 2_000, wasm_slots: 1 , backend_slots: Default::default()},
                t0 + 60_000,
                t0,
            )
            .await
            .unwrap();

        // Slot 1: commit wl-crash-bind (6 CPU) WITHOUT binding!
        let rkey_cb = derive_reservation_key(&grp_a.group_id, "wl-crash-bind");
        let prop1 = LeaseProposal {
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
                wasm_slots: 1, backend_slots: Default::default()
            }),
        };
        let v1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 1, prop1.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let v2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 1, prop1.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let _ = coord_a.commit_exclusive_lease_proposal(&prop1, t0, vec![v1, v2]).await.unwrap();

        // Slot 2: commit wl-unexpired-hold (2 CPU) WITHOUT binding!
        let prop2 = LeaseProposal {
            group_id: grp_a.group_id.clone(),
            lease_id: "lse-unexp-hold".into(),
            resource_key: "gpu:unexp".into(),
            holder_node_id: "node-1".into(),
            workload_id: "wl-unexpired-hold".into(),
            fencing_epoch: 1,
            issued_at_ms: t0,
            expires_at_ms: t0 + 30_000,
            requested_resources: Some(LeaseResourceSpec {
                reservation_key: unexp_hold.reservation_key,
                cpu_cores: 2,
                ram_mb: 2_000,
                gpu_vram_mb: 2_000,
                wasm_slots: 1, backend_slots: Default::default()
            }),
        };
        let v2_1 = grp_a.voters[0].cast_vote(&VoteRequest::for_lease(1, 2, prop2.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        let v2_2 = grp_a.voters[1].cast_vote(&VoteRequest::for_lease(1, 2, prop2.clone()).with_term(1, "c1", cert.clone())).await.unwrap();
        lease_for_blocked_bind = coord_a.commit_exclusive_lease_proposal(&prop2, t0, vec![v2_1, v2_2]).await.unwrap();
    }

    // Phase 2: Reopen & attempt incomplete reconciliation (only snap_a, missing snap_b!) -> persists durable block!
    {
        let cdb_a = Arc::new(Database::init_in(&coord_a_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let snap_a = CoordinationGroup::build_verified_recovery_snapshot(
            cdb_a,
            &grp_a.voters[0],
            &grp_a.group_id,
        )
        .await
        .unwrap();
        let auth2 = NodeCapacityAuthority::new(
            "node-1",
            adb,
            NodeCapacityCeiling { max_cpu_cores: 8, max_ram_mb: 16_000, max_gpu_vram_mb: 16_000, max_wasm_slots: 4 , max_backend_slots: Default::default()},
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        let inc_rep = auth2.reconcile_all_groups_at_for_test(&[snap_a], t0 + 6_000).await.unwrap();
        assert!(inc_rep.blocked_for_recovery);
        assert!(auth2.durable_blocked_reason().await.unwrap().is_some());
    }

    // Phase 3 (4.1.1 P0.1 & P0.2 & P0.4):
    //   - Durable block survives full on-disk restart!
    //   - Ordinary BindLease MUST fail closed while blocked EVEN FOR wl-unexpired-hold (had_active_hold = true)!
    //   - Complete reconciliation with VerifiedGroupRecoverySnapshots [snap_a, snap_b] clears block & binds both (6 + 2 = 8 CPU)!
    {
        let cdb_a = Arc::new(Database::init_in(&coord_a_dir).await);
        let cdb_b = Arc::new(Database::init_in(&coord_b_dir).await);
        let adb = Arc::new(Database::init_in(&auth_dir).await);
        let coord_a = CoordinationGroup::open_existing_durable(cdb_a.clone(), &grp_a.group_id).await.unwrap();
        let auth3 = NodeCapacityAuthority::new(
            "node-1",
            adb,
            NodeCapacityCeiling { max_cpu_cores: 8, max_ram_mb: 16_000, max_gpu_vram_mb: 16_000, max_wasm_slots: 4 , max_backend_slots: Default::default()},
        )
        .with_clock_skew_policy(ClockSkewPolicy::bounded(500, 0));

        assert!(auth3.durable_blocked_reason().await.unwrap().is_some());
        // 4.1.1 P0.1: Ordinary BindLease MUST fail closed while blocked, even with unexpired Pending hold!
        assert!(
            auth3
                .bind_committed_lease_at_for_test(&coord_a, &lease_for_blocked_bind, t0 + 6_000)
                .await
                .is_err(),
            "Ordinary BindLease MUST fail closed while authority is durably blocked, even when an unexpired Pending hold exists!"
        );

        let snap_a = CoordinationGroup::build_verified_recovery_snapshot(
            cdb_a.clone(),
            &grp_a.voters[0],
            &grp_a.group_id,
        )
        .await
        .unwrap();
        let snap_b = CoordinationGroup::build_verified_recovery_snapshot(
            cdb_b,
            &grp_b.voters[0],
            &grp_b.group_id,
        )
        .await
        .unwrap();

        let ok_rep = auth3
            .reconcile_all_groups_at_for_test(&[snap_a, snap_b], t0 + 6_000)
            .await
            .unwrap();
        assert!(!ok_rep.blocked_for_recovery);
        assert_eq!(ok_rep.expired_pending, 1);
        assert_eq!(ok_rep.materialized_missing, 1);
        assert_eq!(ok_rep.promoted_pending, 1);
        assert!(auth3.durable_blocked_reason().await.unwrap().is_none());
        assert_eq!(auth3.reserved_capacity_at_for_test(t0 + 6_000).await.unwrap().cpu_cores, 8);

        // 4.1.1 P0.4: Corrupt/gapped durable decision history MUST fail snapshot construction!
        // Delete slot 1 from sys_mesh_decision_log while slot 2 remains -> build_verified_recovery_snapshot MUST fail!
        cdb_a
            .client
            .query("DELETE sys_mesh_decision_log WHERE qc.slot == 1;")
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(
            CoordinationGroup::build_verified_recovery_snapshot(
                cdb_a.clone(),
                &grp_a.voters[0],
                &grp_a.group_id,
            )
            .await
            .is_err(),
            "Gapped durable decision history (slot 1 missing while slot 2 exists) MUST fail VerifiedGroupRecoverySnapshot construction!"
        );

        // 4.1.1.1: Delete ALL remaining decision records while next_slot == 3 -> MUST ALSO fail closed!
        cdb_a
            .client
            .query("DELETE sys_mesh_decision_log;")
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(
            CoordinationGroup::build_verified_recovery_snapshot(
                cdb_a,
                &grp_a.voters[0],
                &grp_a.group_id,
            )
            .await
            .is_err(),
            "Wiped durable decision history (0 records while next_slot == 3) MUST fail VerifiedGroupRecoverySnapshot construction!"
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
    for (idx, nid) in ["node-1", "node-2"].iter().enumerate() {
        authorities.insert(
            (*nid).to_string(),
            NodeCapacityAuthority::new(
                *nid,
                Arc::new(Database::open_mem()),
                NodeCapacityCeiling { max_cpu_cores: 8, max_ram_mb: 16_000, max_gpu_vram_mb: 16_000, max_wasm_slots: 4 , max_backend_slots: Default::default()},
            )
            .with_trusted_host_from_voter(&grp.voters[idx], &grp.group_id, 1)
            .await
            .unwrap()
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
        require_verified_cas_locality: true, required_backend: None, min_enforcement: None, required_backend_slots: 0
    };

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

    // Exact retry is strictly idempotent:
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

    // Commit-before-bind retry recovery preserves original fencing_epoch:
    let rec_req = NodeReservation { cpu_cores: 2, ram_mb: 2_000, gpu_vram_mb: 0, wasm_slots: 1 , backend_slots: Default::default()};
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
            wasm_slots: rec_req.wasm_slots, backend_slots: Default::default()
        }),
    };
    let original_committed = client
        .propose_and_commit_lease_with_quorum(&mut coord, &grp.peer_ids, "coord-m4", &rec_prop, rec_now)
        .await
        .unwrap();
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
        require_verified_cas_locality: false, required_backend: None, min_enforcement: None, required_backend_slots: 0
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
    assert_eq!(recovered.lease.fencing_epoch, 1);
    assert_eq!(recovered.lease.canonical_digest(), original_committed.canonical_digest());
    assert_eq!(
        authorities["node-1"].get_reservation(&grp.group_id, "wl-e2e-recover").await.unwrap().unwrap().state,
        ReservationState::Bound
    );
}
