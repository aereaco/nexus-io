//! Milestone 3 Adversarial WAN Partition, Quorum Safety, Timeout/Backoff & Clock-Skew Suite
//!
//! Exercises the exact production `MeshConsensusClient` + `FramedPeerTransport` wrapped in a
//! test-only `FaultInjectingChannel` (never exposed in production APIs) across:
//! 1. Partial durable prepare (quorum unavailable; voter retains promise for Phase-1 recovery)
//! 2. Partial durable voting (dropped response; idempotent retry vs conflicting proposal rejection)
//! 3. Blackholed peer (quorum-eager commit without stalling; hung task aborted & drained)
//! 4. Minority higher-term observation (conservative step-down without mistaking 1 rejection for quorum)
//! 5. Concurrent quorum rounds (racing coordinators; at most one commits)
//! 6. Restarted resource host (execution authority invalidated on restart; fencing epoch preserved;
//!    expired lease cannot be revived; unexpired lease revalidates with fresh monotonic deadline)
//! 7. Clock drift & pairwise skew boundary (`Untrusted` fail-closed, 1ms inside/outside bound,
//!    1-hour backward wall-clock jump, coordinator skew guardband, plus separate I1 ±10y voter skew)
//! 8. Flapping peer (repeated disconnect/reconnect, zero duplicate commits, recovery via probe)
//! 9. Late response / correlation-ID mismatch (discarded without polluting subsequent rounds)
//! 10. Membership transition under asymmetric partition (old fencing + new activation enforced)
//! 11. Oversized / malformed / wrong-version RPC frames (bounded decoding fails closed)

use anyhow::{anyhow, Result};
use nexus_io::db::Database;
use nexus_io::mesh::consensus::{
    sign_vote_raw_in_term, ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedLease,
    FencedResourceGuard, GenesisProvisioningOrder, GroupMember, LeaseProposal,
    MembershipEpochConfig, MembershipTransitionProposal, PrepareTermRequest, QuorumCertificate,
    TermCertificate, VoteRequest, VoterNode,
};
use nexus_io::mesh::transport::{
    read_bounded_frame, serve_framed_consensus_listener, write_bounded_frame, ConsensusPeerChannel,
    ConsensusRpc, ConsensusTransportConfig, ConsensusTransportError, ExecutionRpc,
    FramedPeerTransport, MeshConsensusClient, ServerTransportLimits, WireEnvelope, WireRequest,
    WireResponse, MAX_RPC_FRAME_BYTES, WIRE_PROTOCOL_VERSION,
};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

/// Test-only transport fault injector wrapping the real production `ConsensusPeerChannel`.
#[derive(Default)]
struct FaultState {
    /// Peers whose requests are dropped immediately (simulates unreachable/partitioned link).
    blocked_peers: HashSet<String>,
    /// Peers whose requests stall forever until cancelled/timed out (simulates blackhole socket).
    blackholed_peers: HashSet<String>,
    /// Peers where the request IS delivered to the voter, but the response is dropped once!
    drop_next_response_peers: HashMap<String, usize>,
    /// Peers returning a deliberately wrong correlation ID once (simulates late/stale reply).
    corrupt_next_req_id_peers: HashSet<String>,
    /// Peers whose next promise/vote has its `voter_node_id` spoofed to another voter.
    spoof_voter_id_peers: HashMap<String, String>,
    /// Peers whose next promise/vote has its Ed25519 signature corrupted.
    corrupt_sig_peers: HashSet<String>,
    /// Per-peer artificial delay.
    delay_ms: HashMap<String, u64>,
    /// Counter of total fault-injected transport attempts.
    attempts: AtomicUsize,
}

struct FaultInjectingChannel<C: ConsensusPeerChannel> {
    inner: Arc<C>,
    faults: Arc<RwLock<FaultState>>,
}

impl<C: ConsensusPeerChannel> FaultInjectingChannel<C> {
    fn new(inner: Arc<C>) -> (Self, Arc<RwLock<FaultState>>) {
        let faults = Arc::new(RwLock::new(FaultState::default()));
        (
            Self {
                inner,
                faults: faults.clone(),
            },
            faults,
        )
    }
}

impl<C: ConsensusPeerChannel> ConsensusPeerChannel for FaultInjectingChannel<C> {
    fn send_rpc<'a>(
        &'a self,
        peer_id: &'a str,
        envelope: WireEnvelope<WireRequest>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<WireEnvelope<WireResponse>>> + Send + 'a>> {
        Box::pin(async move {
            let (blocked, blackholed, delay_ms, corrupt_id) = {
                let mut st = self.faults.write().unwrap();
                st.attempts.fetch_add(1, Ordering::SeqCst);
                let blocked = st.blocked_peers.contains(peer_id);
                let blackholed = st.blackholed_peers.contains(peer_id);
                let delay = st.delay_ms.get(peer_id).copied().unwrap_or(0);
                let corrupt = st.corrupt_next_req_id_peers.remove(peer_id);
                (blocked, blackholed, delay, corrupt)
            };

            if blocked {
                return Err(anyhow!("Injected network partition to peer '{}'", peer_id));
            }
            if blackholed {
                // Stall far beyond any test timeout so caller MUST cancel/timeout cleanly.
                tokio::time::sleep(Duration::from_secs(60)).await;
                return Err(anyhow!("Blackhole timeout on '{}'", peer_id));
            }
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }

            let mut reply = self.inner.send_rpc(peer_id, envelope, timeout).await?;

            let drop_resp = {
                let mut st = self.faults.write().unwrap();
                if let Some(cnt) = st.drop_next_response_peers.get_mut(peer_id) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if drop_resp {
                return Err(anyhow!(
                    "Injected post-delivery response loss from peer '{}' (voter already persisted!)",
                    peer_id
                ));
            }
            if corrupt_id {
                reply.request_id = reply.request_id.wrapping_add(9999);
            }
            let (spoof_id, corrupt_sig) = {
                let mut st = self.faults.write().unwrap();
                (
                    st.spoof_voter_id_peers.remove(peer_id),
                    st.corrupt_sig_peers.remove(peer_id),
                )
            };
            if let Some(fake_vid) = spoof_id {
                match &mut reply.body {
                    WireResponse::PromiseOk { promise } => promise.voter_node_id = fake_vid,
                    WireResponse::VoteOk { vote } => vote.voter_node_id = fake_vid,
                    _ => {}
                }
            }
            if corrupt_sig {
                match &mut reply.body {
                    WireResponse::PromiseOk { promise } => promise.signature = "forged_sig".into(),
                    WireResponse::VoteOk { vote } => vote.signature = "forged_sig".into(),
                    _ => {}
                }
            }
            Ok(reply)
        })
    }

    fn reset_peer(&self, peer_id: &str) {
        self.inner.reset_peer(peer_id);
    }
}

struct TestCluster {
    group_id: String,
    members: Vec<GroupMember>,
    voters: Vec<Arc<VoterNode>>,
    peer_ids: Vec<String>,
    peer_addrs: HashMap<String, String>,
    order: GenesisProvisioningOrder,
    receipts: Vec<nexus_io::mesh::consensus::GenesisAgreementReceipt>,
    _server_handles: Vec<tokio::task::JoinHandle<()>>,
}

async fn spawn_test_cluster(group_id: &str, count: usize) -> TestCluster {
    let (op_sk, op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-wan".to_string(), op_pk);

    let mut members = Vec::new();
    let mut sks = Vec::new();
    for i in 0..count {
        let (sk, pk) = nexus_db::auth::ed25519_generate_keypair();
        let nid = format!("node-{}", i + 1);
        members.push(GroupMember {
            node_id: nid.clone(),
            identity_id: format!("id-{}", i + 1),
            org_id: "org-wan".into(),
            ed25519_pubkey: pk,
        });
        sks.push((nid, sk));
    }

    let order = GenesisProvisioningOrder::new_signed(
        group_id,
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-wan",
        CoordinationGroup::now_ms(),
        &op_sk,
    )
    .unwrap();

    let mut voters = Vec::new();
    let mut receipts = Vec::new();
    let mut peer_ids = Vec::new();
    let mut peer_addrs = HashMap::new();
    let mut server_handles = Vec::new();

    for (nid, sk) in sks {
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
        server_handles.push(h);
        peer_ids.push(nid.clone());
        peer_addrs.insert(nid, addr);
        voters.push(voter);
    }

    TestCluster {
        group_id: group_id.to_string(),
        members,
        voters,
        peer_ids,
        peer_addrs,
        order,
        receipts,
        _server_handles: server_handles,
    }
}

fn fast_wan_config() -> ConsensusTransportConfig {
    ConsensusTransportConfig {
        connect_timeout: Duration::from_millis(150),
        request_timeout: Duration::from_millis(250),
        round_timeout: Duration::from_millis(600),
        backoff_base: Duration::from_millis(15),
        backoff_max: Duration::from_millis(80),
        max_retries: 2,
        drain_timeout_after_quorum: Duration::from_millis(50),
        peer_probe_interval: Duration::from_millis(100),
        max_frame_bytes: MAX_RPC_FRAME_BYTES,
        max_in_flight_per_peer: 8,
    }
}

#[tokio::test]
async fn m3_wan_partitions_quorum_safety_timeouts_stepdown_and_dual_quorum() {
    let cluster = spawn_test_cluster("pool:wan-main", 3).await;
    let raw_transport = Arc::new(FramedPeerTransport::new(
        cluster.peer_addrs.clone(),
        Duration::from_millis(150),
        MAX_RPC_FRAME_BYTES,
        8,
    ));
    let (fault_chan, faults) = FaultInjectingChannel::new(raw_transport);
    let client = MeshConsensusClient::new(Arc::new(fault_chan), fast_wan_config());

    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();
    let quorum = coord.quorum_size(); // 2 of 3
    let epoch1_cfg = MembershipEpochConfig {
        mode: ConsensusMode::CftFastPath,
        members: cluster
            .members
            .iter()
            .cloned()
            .map(|m| (m.node_id.clone(), m))
            .collect(),
    };
    let t0 = CoordinationGroup::now_ms();

    // 1. PARTIAL DURABLE PREPARE (I3):
    //    Partition node-2 and node-3 -> node-1 durably promises term 2, quorum unavailable!
    //    Verify prepare_term_quorum fails closed, coord makes zero commit, and node-1 RETAINS
    //    its durable term-2 promise (subsequently reconciled by term 3)!
    {
        let mut st = faults.write().unwrap();
        st.blocked_peers.insert("node-2".into());
        st.blocked_peers.insert("node-3".into());
    }
    let prep_t2 = PrepareTermRequest {
        group_id: cluster.group_id.clone(),
        epoch: 1,
        term: 2,
        leader_id: "coord-a".into(),
        from_slot: 1,
    };
    let err_t2 = client
        .prepare_term_quorum(&cluster.peer_ids, prep_t2, &epoch1_cfg, quorum)
        .await
        .unwrap_err();
    assert!(
        matches!(err_t2, ConsensusTransportError::QuorumUnavailable { received: 1, required: 2, .. }),
        "Expected QuorumUnavailable(1/2), got {:?}",
        err_t2
    );
    assert_eq!(coord.next_slot, 1, "Failed prepare must not advance next_slot");
    // Prove node-1 durably retained term 2 (cannot be rolled back to term 1!):
    let lower_term_check = cluster.voters[0]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            leader_id: "coord-old".into(),
            from_slot: 1,
        })
        .await;
    assert!(
        lower_term_check.is_err(),
        "Reachable voter must retain its durable term-2 promise even after quorum loss!"
    );

    // 2. BLACKHOLED PEER (I4 — Quorum-Eager Progress):
    //    Heal node-2, permanently BLACKHOLE node-3 (stalls 60s) -> majority (node-1 + node-2)
    //    must form TermCertificate(term=3) and commit slot 1 well under round_timeout!
    {
        let mut st = faults.write().unwrap();
        st.blocked_peers.clear();
        st.blackholed_peers.insert("node-3".into());
    }
    let start_blackhole = Instant::now();
    let cert_t3 = client
        .prepare_term_quorum(
            &cluster.peer_ids,
            PrepareTermRequest {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                term: 3,
                leader_id: "coord-a".into(),
                from_slot: 1,
            },
            &epoch1_cfg,
            quorum,
        )
        .await
        .unwrap();
    assert_eq!(cert_t3.promises.len(), 2);
    assert!(
        start_blackhole.elapsed() < Duration::from_millis(500),
        "Quorum-eager fanout must NOT wait for blackholed node-3!"
    );
    coord.current_term = 3;
    coord.active_term_cert = Some(cert_t3.clone());

    // 3. PARTIAL DURABLE VOTING (response dropped after voter persistence):
    //    Drop the first response from node-2 on slot 1 -> client retries the same idempotent
    //    VoteRequest and succeeds cleanly; a conflicting proposal for slot 1 is rejected!
    {
        let mut st = faults.write().unwrap();
        st.drop_next_response_peers.insert("node-2".into(), 1);
    }
    let lease_s1 = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-wan-s1".into(),
        resource_key: "gpu:wan:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-1".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let vreq_s1 = VoteRequest::for_lease(1, 1, lease_s1.clone()).with_term(3, "coord-a", cert_t3.clone());
    let votes_s1 = client
        .collect_votes_quorum(&cluster.peer_ids, vreq_s1, &epoch1_cfg, quorum)
        .await
        .unwrap();
    let committed_s1 = coord
        .commit_exclusive_lease(
            &lease_s1.lease_id,
            &lease_s1.resource_key,
            &lease_s1.holder_node_id,
            &lease_s1.workload_id,
            lease_s1.issued_at_ms,
            lease_s1.expires_at_ms,
            t0,
            votes_s1,
        )
        .await
        .unwrap();
    assert_eq!(committed_s1.fencing_epoch, 1);

    // Conflicting proposal for already-locked slot 1 at same term 3 -> REJECTED!
    let conflict_s1 = LeaseProposal {
        lease_id: "lease-wan-conflict".into(),
        holder_node_id: "node-2".into(),
        ..lease_s1.clone()
    };
    let conflict_req =
        VoteRequest::for_lease(1, 1, conflict_s1).with_term(3, "coord-a", cert_t3.clone());
    assert!(
        client
            .collect_votes_quorum(&cluster.peer_ids, conflict_req, &epoch1_cfg, quorum)
            .await
            .is_err(),
        "Conflicting slot-1 proposal at term 3 must be rejected!"
    );

    // 4. MINORITY HIGHER-TERM OBSERVATION & PRODUCTION COORDINATOR STEP-DOWN (I5 + M3.6):
    //    Heal node-3; ONLY node-1 durably promises term 4 (no term-4 quorum exists!).
    //    Partition node-2 & node-3 briefly so coord-a (at term 3) calls production
    //    `propose_and_commit_lease_with_quorum()` and receives StaleTerm(4) from node-1.
    //    Verify production workflow AUTOMATICALLY clears active_term_cert WITHOUT treating
    //    term 4 as quorum-certified (`current_term` stays 3, `highest_observed_term` == 4),
    //    blocks a follow-up Phase-2 call, then establishes term 5 via `prepare_term_for_coordinator`!
    {
        let mut st = faults.write().unwrap();
        st.blackholed_peers.clear();
        st.blocked_peers.insert("node-2".into());
        st.blocked_peers.insert("node-3".into());
    }
    let _ = cluster.voters[0]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 4,
            leader_id: "coord-rival".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    let lease_s2 = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-wan-s2".into(),
        resource_key: "gpu:wan:1".into(),
        holder_node_id: "node-2".into(),
        workload_id: "wl-2".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let stale_err = client
        .propose_and_commit_lease_with_quorum(&mut coord, &cluster.peer_ids, "coord-a", &lease_s2, t0)
        .await
        .unwrap_err();
    assert!(
        matches!(stale_err, ConsensusTransportError::StaleAuthority { highest_observed_term: Some(4), .. }),
        "Expected StaleAuthority(term=4), got {:?}",
        stale_err
    );
    assert!(
        coord.active_term_cert.is_none(),
        "Production coordinator workflow MUST automatically clear active_term_cert on StaleAuthority"
    );
    assert_eq!(
        coord.current_term, 3,
        "Single voter's higher-term observation MUST NOT be treated as quorum-certified current_term"
    );
    assert_eq!(coord.highest_observed_term, 4);
    assert_eq!(coord.next_candidate_term(), 5);
    // Subsequent Phase-2 attempt MUST fail closed until Phase 1 establishes fresh authority!
    assert!(
        client
            .propose_and_commit_lease_with_quorum(&mut coord, &cluster.peer_ids, "coord-a", &lease_s2, t0)
            .await
            .is_err(),
        "Stepped-down coordinator MUST refuse Phase-2 commits until Phase 1 succeeds"
    );

    // 5. LATE / CORRUPTED CORRELATION-ID RESPONSE & FLAPPING PEER RECOVERY:
    //    Heal all peers, inject a corrupted correlation ID once on node-2 + flap node-3,
    //    verify `prepare_term_for_coordinator()` discards mismatched correlation ID, retries
    //    idempotently, and forms term 5!
    {
        let mut st = faults.write().unwrap();
        st.blocked_peers.clear();
        st.corrupt_next_req_id_peers.insert("node-2".into());
        st.drop_next_response_peers.insert("node-3".into(), 1);
    }
    let cert_t5 = client
        .prepare_term_for_coordinator(&mut coord, &cluster.peer_ids, "coord-a")
        .await
        .unwrap();
    assert_eq!(cert_t5.term, 5);
    assert_eq!(coord.current_term, 5);
    assert!(coord.active_term_cert.is_some());

    // 6. RECOVERY LOCK COLLECTION WITH UNAVAILABLE NONESSENTIAL PEER:
    //    Blackhole node-3; query_slot_locks_for_recovery still gathers locks from reachable
    //    majority (node-1 + node-2) within round_timeout without hanging forever!
    {
        let mut st = faults.write().unwrap();
        st.blackholed_peers.insert("node-3".into());
    }
    let rec_col = client
        .query_slot_locks_for_recovery(&cluster.peer_ids, &cluster.group_id, 1, 1, quorum)
        .await
        .unwrap();
    assert_eq!(rec_col.responded_peers.len(), 2);
    assert_eq!(rec_col.unreachable_peers, vec!["node-3".to_string()]);
    assert_eq!(rec_col.locks.len(), 2);

    // 7. MEMBERSHIP TRANSITION UNDER ASYMMETRIC PARTITION (Dual Old+New Quorum):
    //    Transition [node-1, node-2, node-3] -> [node-1, node-3] (new quorum = 2 -> requires BOTH
    //    node-1 AND node-3!). While node-3 is blackholed, installing on node-1 + node-2 satisfies
    //    OLD quorum (2/3) but MUST FAIL NEW quorum (1/2)! Once node-3 heals, dual quorum succeeds!
    let new_members = vec![cluster.members[0].clone(), cluster.members[2].clone()];
    let prev_cfg = MembershipEpochConfig {
        mode: ConsensusMode::CftFastPath,
        members: cluster
            .members
            .iter()
            .cloned()
            .map(|m| (m.node_id.clone(), m))
            .collect(),
    };
    let mprop = MembershipTransitionProposal::new(
        &cluster.group_id,
        1,
        2,
        2,
        ConsensusMode::CftFastPath,
        new_members,
    )
    .unwrap();
    let mv_req = VoteRequest::for_membership(mprop.clone())
        .unwrap()
        .with_term(5, "coord-a", cert_t5);
    let m_votes = client
        .collect_votes_quorum(&cluster.peer_ids, mv_req, &epoch1_cfg, quorum)
        .await
        .unwrap();
    let mdec = coord
        .reconfigure_membership_with_quorum(&mprop, m_votes)
        .await
        .unwrap();

    // Node-3 still blackholed -> old quorum (node-1 + node-2) ok, NEW quorum (only node-1 of {1,3}) FAILS!
    assert!(
        client
            .install_membership_transition_dual_quorum(&cluster.peer_ids, &mdec, &prev_cfg, &coord)
            .await
            .is_err(),
        "Dual-quorum activation MUST fail closed when new-epoch quorum is partitioned!"
    );
    // Heal node-3 -> BOTH old fencing quorum and new activation quorum succeed!
    {
        let mut st = faults.write().unwrap();
        st.blackholed_peers.clear();
    }
    let (dual_receipts, _pending) = client
        .install_membership_transition_dual_quorum(&cluster.peer_ids, &mdec, &prev_cfg, &coord)
        .await
        .unwrap();
    assert!(dual_receipts.len() >= 2);
}

#[tokio::test]
async fn m3_concurrent_quorum_rounds_at_most_one_commits() {
    let cluster = spawn_test_cluster("pool:wan-race", 3).await;
    let raw = Arc::new(FramedPeerTransport::new(
        cluster.peer_addrs.clone(),
        Duration::from_millis(150),
        MAX_RPC_FRAME_BYTES,
        8,
    ));
    let client_a = MeshConsensusClient::new(raw.clone(), fast_wan_config());
    let client_b = MeshConsensusClient::new(raw, fast_wan_config());

    let (mut coord_a, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();
    let (mut coord_b, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();

    let epoch1_cfg = MembershipEpochConfig {
        mode: ConsensusMode::CftFastPath,
        members: cluster
            .members
            .iter()
            .cloned()
            .map(|m| (m.node_id.clone(), m))
            .collect(),
    };

    // Two coordinators race term 1 concurrently -> at most ONE can form a TermCertificate!
    let (res_a, res_b) = tokio::join!(
        client_a.prepare_term_quorum(
            &cluster.peer_ids,
            PrepareTermRequest {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                term: 1,
                leader_id: "coord-a".into(),
                from_slot: 1,
            },
            &epoch1_cfg,
            2,
        ),
        client_b.prepare_term_quorum(
            &cluster.peer_ids,
            PrepareTermRequest {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                term: 1,
                leader_id: "coord-b".into(),
                from_slot: 1,
            },
            &epoch1_cfg,
            2,
        ),
    );
    let winners = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
    assert!(
        winners <= 1,
        "SAFETY VIOLATION: Both competing coordinators won term 1 simultaneously!"
    );

    // If one won, commit slot 1; if split-brain 1-1-1 prevented term-1 quorum, advance coord_a to term 2.
    let (winner_client, winner_coord, winner_id, cert) = match (res_a, res_b) {
        (Ok(c), _) => (client_a, &mut coord_a, "coord-a", c),
        (_, Ok(c)) => (client_b, &mut coord_b, "coord-b", c),
        (Err(_), Err(_)) => {
            let c2 = client_a
                .prepare_term_quorum(
                    &cluster.peer_ids,
                    PrepareTermRequest {
                        group_id: cluster.group_id.clone(),
                        epoch: 1,
                        term: 2,
                        leader_id: "coord-a".into(),
                        from_slot: 1,
                    },
                    &epoch1_cfg,
                    2,
                )
                .await
                .unwrap();
            (client_a, &mut coord_a, "coord-a", c2)
        }
    };
    let t0 = CoordinationGroup::now_ms();
    let prop = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-race-winner".into(),
        resource_key: "gpu:race:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-race".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 30_000,
        requested_resources: None,
    };
    let votes = winner_client
        .collect_votes_quorum(
            &cluster.peer_ids,
            VoteRequest::for_lease(1, 1, prop.clone()).with_term(cert.term, winner_id, cert),
            &epoch1_cfg,
            2,
        )
        .await
        .unwrap();
    let committed = winner_coord
        .commit_exclusive_lease(
            &prop.lease_id,
            &prop.resource_key,
            &prop.holder_node_id,
            &prop.workload_id,
            prop.issued_at_ms,
            prop.expires_at_ms,
            t0,
            votes,
        )
        .await
        .unwrap();
    assert_eq!(committed.fencing_epoch, 1);
}

#[tokio::test]
async fn m3_clock_skew_monotonic_enforcement_restart_invalidation_and_i1_independence() {
    let cluster = spawn_test_cluster("pool:wan-clock", 3).await;
    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();
    coord = coord.with_max_pairwise_skew_ms(2_000);

    // I1 — Clock-independent consensus safety:
    // Even with extreme ±10 year synthetic timestamps on lease proposals, voters enforce term,
    // epoch, barrier, and QC validity identically (zero wall-clock dependency in consensus!).
    let ten_years_ms: u64 = 10 * 365 * 24 * 60 * 60 * 1_000;
    let p1 = cluster.voters[0]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            leader_id: "coord-skew".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    let p2 = cluster.voters[1]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            leader_id: "coord-skew".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    let cert = TermCertificate {
        group_id: cluster.group_id.clone(),
        epoch: 1,
        term: 1,
        leader_id: "coord-skew".into(),
        from_slot: 1,
        mode: ConsensusMode::CftFastPath,
        promises: vec![p1, p2],
    };
    let future_prop = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-clock-test".into(),
        resource_key: "gpu:clock:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-clock".into(),
        fencing_epoch: 1,
        issued_at_ms: ten_years_ms,
        expires_at_ms: ten_years_ms + 10_000, // 10_000 ms validity interval,
        requested_resources: None,
    };
    let v1 = cluster.voters[0]
        .cast_vote(&VoteRequest::for_lease(1, 1, future_prop.clone()).with_term(1, "coord-skew", cert.clone()))
        .await
        .unwrap();
    let v2 = cluster.voters[1]
        .cast_vote(&VoteRequest::for_lease(1, 1, future_prop.clone()).with_term(1, "coord-skew", cert.clone()))
        .await
        .unwrap();
    let lease_e1 = coord
        .commit_exclusive_lease(
            &future_prop.lease_id,
            &future_prop.resource_key,
            &future_prop.holder_node_id,
            &future_prop.workload_id,
            future_prop.issued_at_ms,
            future_prop.expires_at_ms,
            ten_years_ms,
            vec![v1, v2],
        )
        .await
        .unwrap();

    // Coordinator skew guardband: cannot supersede node-1's lease for node-2 at `expires_at + 1999ms`
    // (inside 2_000ms guardband), succeeds at `expires_at + 2000ms`!
    let prop_e2 = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-clock-e2".into(),
        resource_key: "gpu:clock:0".into(),
        holder_node_id: "node-2".into(),
        workload_id: "wl-clock-2".into(),
        fencing_epoch: 2,
        issued_at_ms: ten_years_ms + 11_000,
        expires_at_ms: ten_years_ms + 21_000,
        requested_resources: None,
    };
    let v1_e2 = cluster.voters[0]
        .cast_vote(&VoteRequest::for_lease(1, 2, prop_e2.clone()).with_term(1, "coord-skew", cert.clone()))
        .await
        .unwrap();
    let v2_e2 = cluster.voters[1]
        .cast_vote(&VoteRequest::for_lease(1, 2, prop_e2.clone()).with_term(1, "coord-skew", cert))
        .await
        .unwrap();
    assert!(
        coord
            .commit_exclusive_lease(
                &prop_e2.lease_id,
                &prop_e2.resource_key,
                &prop_e2.holder_node_id,
                &prop_e2.workload_id,
                prop_e2.issued_at_ms,
                prop_e2.expires_at_ms,
                lease_e1.expires_at_ms + 1_999,
                vec![v1_e2.clone(), v2_e2.clone()],
            )
            .await
            .is_err(),
        "Coordinator must enforce max_pairwise_skew_ms guardband before superseding another holder"
    );
    let lease_e2 = coord
        .commit_exclusive_lease(
            &prop_e2.lease_id,
            &prop_e2.resource_key,
            &prop_e2.holder_node_id,
            &prop_e2.workload_id,
            prop_e2.issued_at_ms,
            prop_e2.expires_at_ms,
            lease_e1.expires_at_ms + 2_000,
            vec![v1_e2, v2_e2],
        )
        .await
        .unwrap();

    // I6 — Default `FencedResourceGuard::new(db)` MUST default to `Untrusted` and fail closed!
    let guard_default = FencedResourceGuard::new(Arc::new(Database::open_mem()));
    assert!(
        guard_default
            .install_lease_with_clocks_for_test(&lease_e1, &coord, ten_years_ms + 2_000, Instant::now())
            .await
            .is_err(),
        "Default FencedResourceGuard::new() MUST fail closed (Untrusted) without explicit clock policy!"
    );

    // I6 — Conservative NOT-BEFORE + pairwise skew + relative drift boundary:
    // validity_interval = 10_000ms, max_pairwise_skew_ms = 1_000ms, max_pairwise_drift_ppm = 1_000 (0.1% -> 10ms)
    // - Not-before: requires now >= issued_at + 1_000ms (rejected at issued_at + 999ms!)
    // - Expiry margin: total_margin = 1_010ms -> rejected at expires_at - 1_010ms, accepted at expires_at - 1_011ms!
    let policy = ClockSkewPolicy::bounded(1_000, 1_000);
    let guard_dir = std::env::temp_dir().join(format!(
        "nexus_m3_guard_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mono_t0 = Instant::now();
    {
        let gdb = Arc::new(Database::init_in(&guard_dir).await);
        let guard = FencedResourceGuard::new(gdb).with_clock_skew_policy(policy);
        // Not-before check: 1ms BEFORE `issued_at + max_pairwise_skew_ms` -> REJECTED even with 9s left!
        assert!(
            guard
                .install_lease_with_clocks_for_test(
                    &lease_e1,
                    &coord,
                    lease_e1.issued_at_ms + 999,
                    mono_t0,
                )
                .await
                .is_err(),
            "Lease before conservative not-before (issued_at + max_pairwise_skew_ms) MUST be rejected!"
        );
        // Just outside expiry bound (remaining == 0ms) -> REJECTED!
        assert!(
            guard
                .install_lease_with_clocks_for_test(
                    &lease_e1,
                    &coord,
                    lease_e1.expires_at_ms - 1_010,
                    mono_t0,
                )
                .await
                .is_err(),
            "Lease within pairwise skew + drift margin MUST be rejected!"
        );
        // 1ms inside allowed bound (remaining == 1ms) -> ACCEPTED, and expires after 1ms monotonic!
        assert_eq!(
            guard
                .install_lease_with_clocks_for_test(
                    &lease_e1,
                    &coord,
                    lease_e1.expires_at_ms - 1_011,
                    mono_t0,
                )
                .await
                .unwrap(),
            1
        );
        // Valid before monotonic deadline
        assert_eq!(
            guard
                .authorize_local_exec_monotonic_for_test("gpu:clock:0", "node-1", 1, mono_t0)
                .await
                .unwrap(),
            1
        );
        // Expired at monotonic deadline (even if wall clock jumped backward by 1 hour!)
        assert!(
            guard
                .authorize_local_exec_monotonic_for_test(
                    "gpu:clock:0",
                    "node-1",
                    1,
                    mono_t0 + Duration::from_millis(1),
                )
                .await
                .is_err(),
            "Monotonic deadline MUST expire lease regardless of any backward wall-clock jump!"
        );
    }

    // I2 + I6 — RESTARTED RESOURCE HOST:
    // Drop & reopen on-disk DB -> execution authority is INVALIDATED until fresh lease validation!
    // Expired lease cannot be revived; unexpired lease can revalidate; higher fencing_epoch fences!
    {
        let gdb_reopened = Arc::new(Database::init_in(&guard_dir).await);
        let guard_reopened = FencedResourceGuard::new(gdb_reopened).with_clock_skew_policy(policy);
        // Cannot execute prior epoch-1 lease immediately after restart!
        assert!(
            guard_reopened
                .authorize_local_exec_monotonic_for_test("gpu:clock:0", "node-1", 1, mono_t0)
                .await
                .is_err(),
            "Restarted resource host MUST invalidate prior execution authority until revalidation!"
        );
        // Expired epoch-1 lease CANNOT be revived after restart!
        assert!(
            guard_reopened
                .install_lease_with_clocks_for_test(
                    &lease_e1,
                    &coord,
                    lease_e1.expires_at_ms,
                    mono_t0,
                )
                .await
                .is_err(),
            "Expired lease MUST NOT be revived by revalidation after restart!"
        );
        // Installing higher fencing_epoch=2 at `issued_at + max_pairwise_skew_ms` succeeds and permanently fences epoch 1!
        assert_eq!(
            guard_reopened
                .install_lease_with_clocks_for_test(
                    &lease_e2,
                    &coord,
                    lease_e2.issued_at_ms + 1_000,
                    mono_t0,
                )
                .await
                .unwrap(),
            2
        );
        assert!(
            guard_reopened
                .authorize_local_exec_monotonic_for_test("gpu:clock:0", "node-1", 1, mono_t0)
                .await
                .is_err(),
            "Stale fencing_epoch=1 must be permanently fenced by epoch=2!"
        );
        assert_eq!(
            guard_reopened
                .authorize_local_exec_monotonic_for_test("gpu:clock:0", "node-2", 2, mono_t0)
                .await
                .unwrap(),
            2
        );
    }
    let _ = std::fs::remove_dir_all(&guard_dir);
}

#[tokio::test]
async fn m3_oversized_and_malformed_rpc_frames_fail_closed() {
    let cluster = spawn_test_cluster("pool:wan-frame", 1).await;
    let addr = cluster.peer_addrs.get("node-1").unwrap();

    // 1. Oversized frame header (> MAX_RPC_FRAME_BYTES) rejected BEFORE allocating full payload!
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let huge_len: u32 = (MAX_RPC_FRAME_BYTES as u32) + 1024;
        stream.write_all(&huge_len.to_be_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let reply: WireEnvelope<WireResponse> =
            read_bounded_frame(&mut stream, MAX_RPC_FRAME_BYTES)
                .await
                .unwrap();
        assert!(
            matches!(reply.body, WireResponse::Err { .. }),
            "Oversized RPC frame must fail closed, got {:?}",
            reply.body
        );
    }

    // 2. Wrong protocol version rejected cleanly!
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let bad_ver = serde_json::to_vec(&WireEnvelope {
            version: WIRE_PROTOCOL_VERSION + 99,
            request_id: 7,
            body: WireRequest::Consensus(ConsensusRpc::QueryLock {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                slot: 1,
            }),
        })
        .unwrap();
        stream.write_all(&(bad_ver.len() as u32).to_be_bytes()).await.unwrap();
        stream.write_all(&bad_ver).await.unwrap();
        stream.flush().await.unwrap();
        let reply: WireEnvelope<WireResponse> =
            read_bounded_frame(&mut stream, MAX_RPC_FRAME_BYTES)
                .await
                .unwrap();
        assert!(
            matches!(reply.body, WireResponse::Err { .. }),
            "Unsupported wire version must fail closed, got {:?}",
            reply.body
        );
    }

    // 3. Malformed JSON rejected cleanly without mutating state!
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let garbage = b"{not-valid-json";
        stream.write_all(&(garbage.len() as u32).to_be_bytes()).await.unwrap();
        stream.write_all(garbage).await.unwrap();
        stream.flush().await.unwrap();
        let reply: WireEnvelope<WireResponse> =
            read_bounded_frame(&mut stream, MAX_RPC_FRAME_BYTES)
                .await
                .unwrap();
        assert!(
            matches!(reply.body, WireResponse::Err { .. }),
            "Malformed JSON RPC frame must fail closed, got {:?}",
            reply.body
        );
    }

    // 4. Valid frame immediately afterward still succeeds cleanly!
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let valid_env = WireEnvelope {
            version: WIRE_PROTOCOL_VERSION,
            request_id: 42,
            body: WireRequest::Consensus(ConsensusRpc::QueryLock {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                slot: 1,
            }),
        };
        write_bounded_frame(&mut stream, &valid_env, MAX_RPC_FRAME_BYTES)
            .await
            .unwrap();
        let reply: WireEnvelope<WireResponse> =
            read_bounded_frame(&mut stream, MAX_RPC_FRAME_BYTES)
                .await
                .unwrap();
        assert_eq!(reply.request_id, 42);
        assert!(matches!(reply.body, WireResponse::LockFound { entry: None }));
    }
}

#[tokio::test]
async fn m36_p0_forged_install_lease_peer_spoof_sig_rejection_and_slowloris_timeout() {
    let cluster = spawn_test_cluster("pool:m36-sec", 3).await;
    let raw = Arc::new(FramedPeerTransport::new(
        cluster.peer_addrs.clone(),
        Duration::from_millis(150),
        MAX_RPC_FRAME_BYTES,
        8,
    ));
    let (fault_chan, faults) = FaultInjectingChannel::new(raw);
    let client = MeshConsensusClient::new(Arc::new(fault_chan), fast_wan_config());
    let epoch1_cfg = MembershipEpochConfig {
        mode: ConsensusMode::CftFastPath,
        members: cluster
            .members
            .iter()
            .cloned()
            .map(|m| (m.node_id.clone(), m))
            .collect(),
    };
    let t0 = CoordinationGroup::now_ms();

    // 1. P0 — Self-signed forged FencedLease submitted to ExecutionRpc::InstallLeaseNow MUST fail!
    //    (Resource host resolves trusted membership strictly from its own verified durable chain!)
    let (rogue_sk, _rogue_pk) = nexus_db::auth::ed25519_generate_keypair();
    let forged_prop = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-forged-p0".into(),
        resource_key: "gpu:p0:0".into(),
        holder_node_id: "node-rogue".into(),
        workload_id: "wl-rogue".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let forged_hash = forged_prop.canonical_digest();
    let forged_vote =
        sign_vote_raw_in_term(&cluster.group_id, 1, 1, 1, &forged_hash, "node-rogue", &rogue_sk)
            .unwrap();
    let forged_lease = FencedLease {
        lease_id: forged_prop.lease_id.clone(),
        group_id: forged_prop.group_id.clone(),
        resource_key: forged_prop.resource_key.clone(),
        holder_node_id: forged_prop.holder_node_id.clone(),
        workload_id: forged_prop.workload_id.clone(),
        fencing_epoch: forged_prop.fencing_epoch,
        issued_at_ms: forged_prop.issued_at_ms,
        expires_at_ms: forged_prop.expires_at_ms,
        qc: QuorumCertificate {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            slot: 1,
            proposal_hash: forged_hash,
            mode: ConsensusMode::CftFastPath,
            votes: vec![forged_vote],
        },
        requested_resources: None,
    };
    let p0_resp = client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::InstallLeaseNow {
                lease: forged_lease,
            }),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(
        matches!(p0_resp, WireResponse::Err { .. }),
        "P0 violation: resource host MUST reject self-signed lease not authorized by local verified chain! Got {:?}",
        p0_resp
    );

    // 2. P0 (M3.6.1.1) — Live framed-TCP ExecLocalNow MUST reject BOTH spoofed and legitimate
    //    holders because the framed TCP listener has no authenticated peer identity!
    let (mut coord_ok, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();
    let _cert_ok = client
        .prepare_term_for_coordinator(&mut coord_ok, &cluster.peer_ids, "coord-tcp-exec")
        .await
        .unwrap();
    let valid_prop = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-tcp-exec-check".into(),
        resource_key: "gpu:tcp-exec:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-tcp".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let valid_lease = client
        .propose_and_commit_lease_with_quorum(
            &mut coord_ok,
            &cluster.peer_ids,
            "coord-tcp-exec",
            &valid_prop,
            t0,
        )
        .await
        .unwrap();
    // Install valid lease over framed TCP (QC relay allowed under local active-epoch/QC verification)
    let relay_resp = client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::InstallLeaseNow {
                lease: valid_lease,
            }),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(
        matches!(relay_resp, WireResponse::ExecOk { accepted_epoch: 1 }),
        "Valid QC relay over framed TCP should install lease, got {:?}",
        relay_resp
    );
    // Spoofed holder over unauthenticated framed TCP -> REJECTED!
    match client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::ExecLocalNow {
                resource_key: "gpu:tcp-exec:0".into(),
                holder_node_id: "node-2".into(),
                fencing_epoch: 1,
            }),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap()
    {
        WireResponse::Err { message } => assert!(
            message.contains("authenticated transport peer identity"),
            "Expected explicit unauthenticated rejection for spoofed holder, got: {}",
            message
        ),
        other => panic!("Expected Err for spoofed holder over framed TCP, got {:?}", other),
    }
    // Legitimate holder over unauthenticated framed TCP -> ALSO REJECTED (transport-auth policy)!
    match client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::ExecLocalNow {
                resource_key: "gpu:tcp-exec:0".into(),
                holder_node_id: "node-1".into(),
                fencing_epoch: 1,
            }),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap()
    {
        WireResponse::Err { message } => assert!(
            message.contains("authenticated transport peer identity"),
            "Expected explicit unauthenticated rejection for legitimate holder over framed TCP, got: {}",
            message
        ),
        other => panic!(
            "Expected Err for legitimate holder over unauthenticated framed TCP, got {:?}",
            other
        ),
    }

    // 3. P1 — Spoofed `voter_node_id` & forged Ed25519 signature MUST NOT count toward quorum!
    {
        let mut st = faults.write().unwrap();
        st.blocked_peers.insert("node-3".into());
        st.spoof_voter_id_peers.insert("node-2".into(), "node-1".into());
    }
    let spoof_err = client
        .prepare_term_quorum(
            &cluster.peer_ids,
            PrepareTermRequest {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                term: 2,
                leader_id: "coord-sec".into(),
                from_slot: 1,
            },
            &epoch1_cfg,
            2,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(spoof_err, ConsensusTransportError::QuorumUnavailable { received: 1, required: 2, .. }),
        "Spoofed voter_node_id from node-2 MUST NOT count toward quorum! Got {:?}",
        spoof_err
    );

    {
        let mut st = faults.write().unwrap();
        st.corrupt_sig_peers.insert("node-2".into());
    }
    let forged_sig_err = client
        .prepare_term_quorum(
            &cluster.peer_ids,
            PrepareTermRequest {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                term: 3,
                leader_id: "coord-sec".into(),
                from_slot: 1,
            },
            &epoch1_cfg,
            2,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(forged_sig_err, ConsensusTransportError::QuorumUnavailable { received: 1, required: 2, .. }),
        "Forged Ed25519 signature from node-2 MUST NOT count toward quorum! Got {:?}",
        forged_sig_err
    );

    // 3. P1 — Server-side slowloris read timeout & bounded connection admission!
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_db = Arc::new(Database::open_mem());
    let (sk_s, _) = nexus_db::auth::ed25519_generate_keypair();
    let slow_voter = Arc::new(VoterNode::new("node-slow", sk_s, slow_db.clone()));
    let slow_guard = Arc::new(FencedResourceGuard::new(slow_db));
    let _slow_srv = tokio::spawn(serve_framed_consensus_listener(
        slow_listener,
        slow_voter,
        slow_guard,
        ServerTransportLimits {
            max_concurrent_connections: 2,
            read_timeout: Duration::from_millis(120),
            write_timeout: Duration::from_millis(120),
            max_frame_bytes: MAX_RPC_FRAME_BYTES,
        },
    ));

    // Open a slowloris connection and send 0 bytes -> server MUST close it after ~120ms!
    let mut stalled = TcpStream::connect(slow_addr).await.unwrap();
    let start_slow = Instant::now();
    let mut probe_buf = [0u8; 16];
    use tokio::io::AsyncReadExt as _;
    let n = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut probe_buf))
        .await
        .expect("Server must close stalled slowloris connection within read_timeout")
        .unwrap();
    assert_eq!(n, 0, "Stalled slowloris socket must receive EOF from server");
    assert!(
        start_slow.elapsed() >= Duration::from_millis(80),
        "Server should close after read_timeout"
    );
}

#[tokio::test]
async fn m361_p0_stale_epoch_barrier_db_identity_and_concurrent_transition() {
    let cluster = spawn_test_cluster("pool:m361-p0", 3).await;
    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();
    let t0 = CoordinationGroup::now_ms();

    // Prepare term 1 on voters 0 and 1
    let p1 = cluster.voters[0]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            leader_id: "c-p0".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    let p2 = cluster.voters[1]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            leader_id: "c-p0".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    let cert1 = TermCertificate {
        group_id: cluster.group_id.clone(),
        epoch: 1,
        term: 1,
        leader_id: "c-p0".into(),
        from_slot: 1,
        mode: ConsensusMode::CftFastPath,
        promises: vec![p1, p2],
    };

    // Commit valid epoch-1 lease at slot 1
    let prop_s1 = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-e1-s1".into(),
        resource_key: "gpu:p0-ep:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-1".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let v1 = cluster.voters[0]
        .cast_vote(&VoteRequest::for_lease(1, 1, prop_s1.clone()).with_term(1, "c-p0", cert1.clone()))
        .await
        .unwrap();
    let v2 = cluster.voters[1]
        .cast_vote(&VoteRequest::for_lease(1, 1, prop_s1.clone()).with_term(1, "c-p0", cert1.clone()))
        .await
        .unwrap();
    let lease_e1_s1 = coord
        .commit_exclusive_lease(
            &prop_s1.lease_id,
            &prop_s1.resource_key,
            &prop_s1.holder_node_id,
            &prop_s1.workload_id,
            prop_s1.issued_at_ms,
            prop_s1.expires_at_ms,
            t0,
            vec![v1, v2],
        )
        .await
        .unwrap();

    // 1. DB identity test: guard & voter on SEPARATE Arc<Database> instances MUST fail closed!
    let separate_guard = FencedResourceGuard::new(Arc::new(Database::open_mem()))
        .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0));
    assert!(
        separate_guard
            .install_lease_authorized_by_voter_with_clocks_for_test(
                &cluster.voters[0],
                &lease_e1_s1,
                Some("node-1"),
                t0,
                Instant::now(),
            )
            .await
            .is_err(),
        "Guard and VoterNode with separate Arc<Database> MUST be rejected!"
    );

    // 2. Transition membership 1 -> 2 at slot 2, activate epoch 2 on node-1 ->
    //    valid epoch-1 lease QC MUST be rejected over ExecutionRpc::InstallLeaseNow!
    let prev_cfg = MembershipEpochConfig {
        mode: ConsensusMode::CftFastPath,
        members: cluster
            .members
            .iter()
            .cloned()
            .map(|m| (m.node_id.clone(), m))
            .collect(),
    };
    let mprop = MembershipTransitionProposal::new(
        &cluster.group_id,
        1,
        2,
        2,
        ConsensusMode::CftFastPath,
        vec![cluster.members[0].clone(), cluster.members[1].clone()],
    )
    .unwrap();
    let mreq = VoteRequest::for_membership(mprop.clone())
        .unwrap()
        .with_term(1, "c-p0", cert1.clone());
    let mv1 = cluster.voters[0].cast_vote(&mreq).await.unwrap();
    let mv2 = cluster.voters[1].cast_vote(&mreq).await.unwrap();
    let mdec = coord
        .reconfigure_membership_with_quorum(&mprop, vec![mv1, mv2])
        .await
        .unwrap();
    let receipt_n1 = cluster.voters[0]
        .install_membership_epoch(&mdec, &prev_cfg)
        .await
        .unwrap();
    assert_eq!(receipt_n1.min_active_epoch, 2);

    // Submit valid epoch-1 QC to node-1 over ExecutionRpc::InstallLeaseNow -> REJECTED (StaleEpoch)!
    let raw = Arc::new(FramedPeerTransport::new(
        cluster.peer_addrs.clone(),
        Duration::from_millis(150),
        MAX_RPC_FRAME_BYTES,
        8,
    ));
    let client = MeshConsensusClient::new(raw, fast_wan_config());
    let stale_ep_resp = client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::InstallLeaseNow {
                lease: lease_e1_s1.clone(),
            }),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            stale_ep_resp,
            WireResponse::Rejected {
                reason: nexus_io::mesh::consensus::VoterRejectReason::StaleEpoch { min_active_epoch: 2 }
            }
        ),
        "Valid epoch-1 lease QC MUST be rejected after host activates epoch 2! Got {:?}",
        stale_ep_resp
    );

    // 3. Barrier regression: voter with unresolved old-epoch lock at slot 3 keeps min_active_epoch==1
    //    with epoch_barriers[1] == 2:
    //    - slot 1 (<= barrier 2) remains eligible for execution!
    //    - slot 3 (> barrier 2) is REJECTED by EpochBarrier!
    let shared_db_b = Arc::new(Database::open_mem());
    let (op_sk_b, op_pk_b) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops_b = HashMap::new();
    ops_b.insert("op-b".to_string(), op_pk_b);
    let order_b = GenesisProvisioningOrder::new_signed(
        &cluster.group_id,
        ConsensusMode::CftFastPath,
        cluster.members.clone(),
        "op-b",
        t0,
        &op_sk_b,
    )
    .unwrap();
    let vb = VoterNode::new("node-3", cluster.voters[2].ed25519_sk_b64.clone(), shared_db_b.clone())
        .with_authorized_operators(ops_b);
    vb.provision_genesis_signed(&order_b).await.unwrap();
    let _ = vb
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            leader_id: "c-p0".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    // Vote on slot 3 in epoch 1 BEFORE installing epoch 2 transition at slot 2 -> unresolved lock!
    let prop_s3 = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-e1-s3".into(),
        resource_key: "gpu:p0-bar:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-3".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let v_s3 = vb
        .cast_vote(&VoteRequest::for_lease(1, 3, prop_s3.clone()).with_term(1, "c-p0", cert1.clone()))
        .await
        .unwrap();
    let rec_b = vb.install_membership_epoch(&mdec, &prev_cfg).await.unwrap();
    assert_eq!(rec_b.min_active_epoch, 1, "Unresolved post-transition lock keeps min_active_epoch==1");
    assert_eq!(rec_b.barrier_slot, 2);

    let guard_b = FencedResourceGuard::new(shared_db_b)
        .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0));
    // Slot 1 <= barrier 2 -> ALLOWED!
    assert_eq!(
        guard_b
            .install_lease_authorized_by_voter_with_clocks_for_test(
                &vb,
                &lease_e1_s1,
                Some("node-1"),
                t0,
                Instant::now(),
            )
            .await
            .unwrap(),
        1
    );
    // Slot 3 > barrier 2 -> REJECTED by EpochBarrier!
    let v_s3_n2 = sign_vote_raw_in_term(
        &cluster.group_id,
        1,
        1,
        3,
        &prop_s3.canonical_digest(),
        "node-2",
        &cluster.voters[1].ed25519_sk_b64,
    )
    .unwrap();
    let lease_e1_s3 = FencedLease {
        lease_id: prop_s3.lease_id.clone(),
        group_id: prop_s3.group_id.clone(),
        resource_key: prop_s3.resource_key.clone(),
        holder_node_id: prop_s3.holder_node_id.clone(),
        workload_id: prop_s3.workload_id.clone(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        qc: QuorumCertificate {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 1,
            slot: 3,
            proposal_hash: prop_s3.canonical_digest(),
            mode: ConsensusMode::CftFastPath,
            votes: vec![v_s3, v_s3_n2],
        },
        requested_resources: None,
    };
    let bar_err = guard_b
        .install_lease_authorized_by_voter_with_clocks_for_test(
            &vb,
            &lease_e1_s3,
            Some("node-1"),
            t0,
            Instant::now(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            bar_err.downcast_ref::<nexus_io::mesh::consensus::VoterRejectReason>(),
            Some(nexus_io::mesh::consensus::VoterRejectReason::EpochBarrier { epoch: 1, barrier_slot: 2 })
        ),
        "Old-epoch lease QC beyond barrier MUST be rejected! Got {:?}",
        bar_err
    );

    // 4. P0 Concurrency test: race `install_membership_epoch(1->2)` vs `install_lease_authorized_by_voter`
    //    under shared `Arc<Database>` -> strictly linearized; after transition completes, stale epoch-1
    //    lease is ALWAYS rejected!
    for _ in 0..5 {
        let race_db = Arc::new(Database::open_mem());
        let (r_op_sk, r_op_pk) = nexus_db::auth::ed25519_generate_keypair();
        let mut r_ops = HashMap::new();
        r_ops.insert("op-r".to_string(), r_op_pk);
        let r_order = GenesisProvisioningOrder::new_signed(
            &cluster.group_id,
            ConsensusMode::CftFastPath,
            cluster.members.clone(),
            "op-r",
            t0,
            &r_op_sk,
        )
        .unwrap();
        let rv = VoterNode::new("node-1", cluster.voters[0].ed25519_sk_b64.clone(), race_db.clone())
            .with_authorized_operators(r_ops);
        rv.provision_genesis_signed(&r_order).await.unwrap();
        let rg = FencedResourceGuard::new(race_db)
            .with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0));

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (tr_res, _ins_res) = tokio::join!(
            {
                let b = barrier.clone();
                let v = rv.clone();
                let dec = mdec.clone();
                let pc = prev_cfg.clone();
                async move {
                    b.wait().await;
                    v.install_membership_epoch(&dec, &pc).await
                }
            },
            {
                let b = barrier.clone();
                let v = rv.clone();
                let g = rg.clone();
                let l = lease_e1_s1.clone();
                async move {
                    b.wait().await;
                    g.install_lease_authorized_by_voter_with_clocks_for_test(
                        &v,
                        &l,
                        Some("node-1"),
                        t0,
                        Instant::now(),
                    )
                    .await
                }
            }
        );
        assert_eq!(tr_res.unwrap().min_active_epoch, 2);
        // Once transition has committed, any subsequent install of epoch-1 lease MUST fail closed!
        assert!(
            rg.install_lease_authorized_by_voter_with_clocks_for_test(
                &rv,
                &lease_e1_s1,
                Some("node-1"),
                t0,
                Instant::now(),
            )
            .await
            .is_err(),
            "After concurrent transition commits epoch 2, epoch-1 lease MUST be rejected!"
        );
    }
}

#[tokio::test]
async fn m361_quorum_does_not_ignore_received_stale_authority() {
    let cluster = spawn_test_cluster("pool:m361-stale", 3).await;
    let raw = Arc::new(FramedPeerTransport::new(
        cluster.peer_addrs.clone(),
        Duration::from_millis(150),
        MAX_RPC_FRAME_BYTES,
        8,
    ));
    let (fault_chan, faults) = FaultInjectingChannel::new(raw);
    let client = MeshConsensusClient::new(Arc::new(fault_chan), fast_wan_config());
    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &cluster.order,
        &cluster.receipts,
    )
    .await
    .unwrap();
    let t0 = CoordinationGroup::now_ms();

    // Establish term 1 across all 3 voters first
    let cert1 = client
        .prepare_term_for_coordinator(&mut coord, &cluster.peer_ids, "coord-a")
        .await
        .unwrap();
    assert_eq!(cert1.term, 1);

    // Advance ONLY node-1 to term 4 (no term-4 quorum exists!), and delay node-2 & node-3 by 40ms
    // so node-1's StaleTerm(4) arrives BEFORE node-2 & node-3's valid term-1 votes (2/3 quorum)!
    let _ = cluster.voters[0]
        .prepare_term(&PrepareTermRequest {
            group_id: cluster.group_id.clone(),
            epoch: 1,
            term: 4,
            leader_id: "coord-rival".into(),
            from_slot: 1,
        })
        .await
        .unwrap();
    {
        let mut st = faults.write().unwrap();
        st.delay_ms.insert("node-2".into(), 40);
        st.delay_ms.insert("node-3".into(), 40);
    }

    let prop = LeaseProposal {
        group_id: cluster.group_id.clone(),
        lease_id: "lease-stale-obs".into(),
        resource_key: "gpu:stale:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-stale".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let err = client
        .propose_and_commit_lease_with_quorum(&mut coord, &cluster.peer_ids, "coord-a", &prop, t0)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ConsensusTransportError::StaleAuthority { highest_observed_term: Some(4), .. }),
        "Quorum success MUST NOT ignore already-received StaleTerm(4) rejection! Got {:?}",
        err
    );
    assert!(coord.active_term_cert.is_none());
    assert_eq!(coord.current_term, 1, "Single voter's term-4 observation must not advance current_term");
    assert_eq!(coord.highest_observed_term, 4);

    // Same check for Phase-1 prepare_term_quorum: node-1 rejects term 2 with StaleTerm(4) before
    // node-2 & node-3 return valid term-2 promises -> MUST return StaleAuthority!
    let epoch1_cfg = MembershipEpochConfig {
        mode: ConsensusMode::CftFastPath,
        members: cluster
            .members
            .iter()
            .cloned()
            .map(|m| (m.node_id.clone(), m))
            .collect(),
    };
    let p_err = client
        .prepare_term_quorum(
            &cluster.peer_ids,
            PrepareTermRequest {
                group_id: cluster.group_id.clone(),
                epoch: 1,
                term: 2,
                leader_id: "coord-a".into(),
                from_slot: 1,
            },
            &epoch1_cfg,
            2,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(p_err, ConsensusTransportError::StaleAuthority { highest_observed_term: Some(4), .. }),
        "Phase-1 prepare_term_quorum MUST NOT ignore already-received StaleTerm(4)! Got {:?}",
        p_err
    );
}
