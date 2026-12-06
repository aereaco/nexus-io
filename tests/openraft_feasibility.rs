//! Workstream 0 — OpenRaft Feasibility Prototype Verification Suite.
//!
//! Covers every Go/No-Go criterion locked in Draft v3:
//! 1. Ed25519-authenticated peer transport (unauthenticated/rogue peers rejected fail-closed) +
//!    Nexus reservation, fencing-epoch, durable dispatch-intent, and stop-attestation invariants.
//! 2. Durable `redb` log & vote storage + snapshot creation + log compaction + `InstallSnapshot`
//!    onto a fresh node preserving exact committed application state and `last_applied`.
//! 3. Separate non-voting fabric `Learner` vs voting `Voter` membership transitions + leader
//!    failure recovery without split-brain.
//! 4. REAL independent OS-process `kill` (`SIGKILL` / `TerminateProcess`) + restart recovery
//!    verifying `redb` persistence across abrupt process termination.

use nexus_db::auth::ed25519_generate_keypair;
use nexus_io::mesh::openraft_proto::{
    send_signed_raft_envelope, voter_set, DispatchIntentState, NexusAppliedState, NexusRaftCommand,
    NexusRaftNode, NexusRaftResponse, OpenRaftProtoNode, RaftWireResponse, RaftWireRpc,
    SignedRaftEnvelope,
};
use openraft::raft::VoteRequest;
use openraft::{LogId, ServerState, Vote};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn wait_for_leader(nodes: &[&OpenRaftProtoNode], timeout: Duration) -> u64 {
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        for n in nodes {
            let m = n.raft.metrics().borrow().clone();
            if m.state == ServerState::Leader {
                return n.node_id;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Timed out waiting for OpenRaft leader election");
}

async fn wait_for_applied(node: &OpenRaftProtoNode, min_index: u64, timeout: Duration) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        let m = node.raft.metrics().borrow().clone();
        if m.last_applied.map(|l| l.index).unwrap_or(0) >= min_index {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!(
        "Timed out waiting for node {} to reach last_applied >= {}",
        node.node_id, min_index
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws0_authenticated_peer_transport_and_nexus_reservation_fencing_invariants() {
    let dir = std::env::temp_dir().join(format!("nexus_ws0_auth_{}", uuid::Uuid::new_v4()));
    let keys: Vec<(u64, String, String)> = (1..=3)
        .map(|id| {
            let (sk, pk) = ed25519_generate_keypair();
            (id, sk, pk)
        })
        .collect();
    let pubkeys: BTreeMap<u64, String> = keys
        .iter()
        .map(|(id, _, pk)| (*id, pk.clone()))
        .collect();

    let mut nodes = Vec::new();
    for (id, sk, _) in &keys {
        let n = OpenRaftProtoNode::start(
            *id,
            "127.0.0.1:0",
            &dir.join(format!("node-{}.redb", id)),
            sk.clone(),
            pubkeys.clone(),
            50,
        )
        .await
        .unwrap();
        nodes.push(n);
    }

    // 1. Adversarial auth check: rogue-signed Raft Vote RPC MUST be rejected fail-closed!
    let (rogue_sk, _) = ed25519_generate_keypair();
    let forged_env = SignedRaftEnvelope::sign(
        1,
        RaftWireRpc::Vote(VoteRequest::new(Vote::new(99, 1), None)),
        &rogue_sk,
    )
    .unwrap();
    let forged_resp = send_signed_raft_envelope(&nodes[1].listener_addr, &forged_env)
        .await
        .unwrap();
    assert!(
        matches!(forged_resp, RaftWireResponse::AuthRejected { .. }),
        "Forged Raft RPC MUST be rejected fail-closed, got {:?}",
        forged_resp
    );

    // Unenrolled sender ID 99 MUST also be rejected fail-closed!
    let unknown_env = SignedRaftEnvelope::sign(
        99,
        RaftWireRpc::Vote(VoteRequest::new(Vote::new(99, 99), None)),
        &rogue_sk,
    )
    .unwrap();
    let unknown_resp = send_signed_raft_envelope(&nodes[1].listener_addr, &unknown_env)
        .await
        .unwrap();
    assert!(matches!(unknown_resp, RaftWireResponse::AuthRejected { .. }));

    // 2. Initialize 3-voter cluster & wait for leader election.
    let mut members = BTreeMap::new();
    for (idx, (id, _, pk)) in keys.iter().enumerate() {
        members.insert(
            *id,
            NexusRaftNode {
                node_id_str: format!("node-{}", id),
                addr: nodes[idx].listener_addr.clone(),
                ed25519_pubkey: pk.clone(),
                iroh_endpoint_id: None,
            },
        );
    }
    println!("[ws0-1] initializing 3-voter cluster...");
    tokio::time::timeout(Duration::from_secs(10), nodes[0].raft.initialize(members))
        .await
        .expect("initialize timed out")
        .unwrap();
    println!("[ws0-1] waiting for leader...");
    let refs: Vec<&OpenRaftProtoNode> = nodes.iter().collect();
    let leader_id = wait_for_leader(&refs, Duration::from_secs(10)).await;
    println!("[ws0-1] leader elected: node {}", leader_id);
    let leader = nodes.iter().find(|n| n.node_id == leader_id).unwrap();

    // 3. Commit ScheduleAndReserveWorkload -> creates fencing epoch 1 + durable dispatch intent.
    let reserve_cmd = NexusRaftCommand::ScheduleAndReserveWorkload {
        request_id: "req-cell-1".into(),
        workload_id: "wl-1".into(),
        cell_id: "cell-1".into(),
        replica_id: "r0".into(),
        target_node_id: "node-2".into(),
        resource_key: "cell:1:r0".into(),
        cpu_cores: 2,
        ram_mb: 512,
        backend_tag: "container".into(),
    };
    let res1 = tokio::time::timeout(Duration::from_secs(10), leader.raft.client_write(reserve_cmd.clone()))
        .await
        .expect("client_write(reserve_cmd) timed out")
        .unwrap();
    println!("[ws0-1] first client_write committed at index {}", res1.log_id.index);
    let (epoch1, intent_id) = match res1.data {
        NexusRaftResponse::Reserved {
            fencing_epoch,
            intent_id,
            deduplicated,
            ..
        } => {
            assert!(!deduplicated);
            assert_eq!(fencing_epoch, 1);
            (fencing_epoch, intent_id)
        }
        other => panic!("Expected Reserved, got {:?}", other),
    };

    // 4. Idempotent retry with same request_id returns deduplicated=true, SAME fencing epoch!
    let retry = leader.raft.client_write(reserve_cmd).await.unwrap();
    assert!(matches!(
        retry.data,
        NexusRaftResponse::Reserved {
            fencing_epoch: 1,
            deduplicated: true,
            ..
        }
    ));

    // 5. Competing reservation on same active resource_key with different request_id MUST be rejected!
    let double_book = leader
        .raft
        .client_write(NexusRaftCommand::ScheduleAndReserveWorkload {
            request_id: "req-cell-1-competing".into(),
            workload_id: "wl-competing".into(),
            cell_id: "cell-1".into(),
            replica_id: "r0".into(),
            target_node_id: "node-3".into(),
            resource_key: "cell:1:r0".into(),
            cpu_cores: 2,
            ram_mb: 512,
            backend_tag: "container".into(),
        })
        .await
        .unwrap();
    assert!(matches!(double_book.data, NexusRaftResponse::Rejected { .. }));

    // 6. Advance dispatch intent Proposed -> Preparing -> Held -> Committed, reject stale epoch!
    for st in [
        DispatchIntentState::Preparing,
        DispatchIntentState::Held,
        DispatchIntentState::Committed,
    ] {
        let tr = leader
            .raft
            .client_write(NexusRaftCommand::TransitionDispatchIntent {
                intent_id: intent_id.clone(),
                expected_fencing_epoch: epoch1,
                new_state: st,
            })
            .await
            .unwrap();
        assert!(matches!(
            tr.data,
            NexusRaftResponse::IntentTransitioned { state, .. } if state == st
        ));
    }
    let stale_tr = leader
        .raft
        .client_write(NexusRaftCommand::TransitionDispatchIntent {
            intent_id: intent_id.clone(),
            expected_fencing_epoch: 99,
            new_state: DispatchIntentState::Released,
        })
        .await
        .unwrap();
    assert!(matches!(stale_tr.data, NexusRaftResponse::Rejected { .. }));

    // 7. Release requires non-empty stop attestation digest + matching epoch!
    let bad_rel = leader
        .raft
        .client_write(NexusRaftCommand::ConfirmRelease {
            workload_id: "wl-1".into(),
            resource_key: "cell:1:r0".into(),
            expected_fencing_epoch: epoch1,
            stop_attestation_digest: "".into(),
        })
        .await
        .unwrap();
    assert!(matches!(bad_rel.data, NexusRaftResponse::Rejected { .. }));

    let ok_rel = leader
        .raft
        .client_write(NexusRaftCommand::ConfirmRelease {
            workload_id: "wl-1".into(),
            resource_key: "cell:1:r0".into(),
            expected_fencing_epoch: epoch1,
            stop_attestation_digest: "blake3:stop-att-ok".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        ok_rel.data,
        NexusRaftResponse::Released { released: true, .. }
    ));

    // 8. Verify ALL 3 nodes have identical committed application state persisted in redb!
    let target_idx = ok_rel.log_id.index;
    for n in &nodes {
        wait_for_applied(n, target_idx, Duration::from_secs(5)).await;
    }
    let (la0, st0) = nodes[0].state_machine.read_applied_state().unwrap();
    for n in &nodes[1..] {
        let (la, st) = n.state_machine.read_applied_state().unwrap();
        assert_eq!(la, la0);
        assert_eq!(st, st0);
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws0_snapshot_compaction_and_install_snapshot_to_non_voting_learner() {
    let dir = std::env::temp_dir().join(format!("nexus_ws0_snap_{}", uuid::Uuid::new_v4()));
    let keys: Vec<(u64, String, String)> = (1..=4)
        .map(|id| {
            let (sk, pk) = ed25519_generate_keypair();
            (id, sk, pk)
        })
        .collect();
    let pubkeys: BTreeMap<u64, String> = keys
        .iter()
        .map(|(id, _, pk)| (*id, pk.clone()))
        .collect();

    // Start 3 initial voters with aggressive snapshot_threshold = 5 to exercise compaction!
    let mut nodes = Vec::new();
    for (id, sk, _) in &keys[0..3] {
        nodes.push(
            OpenRaftProtoNode::start(
                *id,
                "127.0.0.1:0",
                &dir.join(format!("node-{}.redb", id)),
                sk.clone(),
                pubkeys.clone(),
                5,
            )
            .await
            .unwrap(),
        );
    }

    let mut members = BTreeMap::new();
    for (idx, (id, _, pk)) in keys[0..3].iter().enumerate() {
        members.insert(
            *id,
            NexusRaftNode {
                node_id_str: format!("node-{}", id),
                addr: nodes[idx].listener_addr.clone(),
                ed25519_pubkey: pk.clone(),
                iroh_endpoint_id: None,
            },
        );
    }
    println!("[ws0-1] initializing 3-voter cluster...");
    tokio::time::timeout(Duration::from_secs(10), nodes[0].raft.initialize(members))
        .await
        .expect("initialize timed out")
        .unwrap();
    println!("[ws0-1] waiting for leader...");
    let refs: Vec<&OpenRaftProtoNode> = nodes.iter().collect();
    let leader_id = wait_for_leader(&refs, Duration::from_secs(10)).await;
    println!("[ws0-1] leader elected: node {}", leader_id);
    let leader = nodes.iter().find(|n| n.node_id == leader_id).unwrap();

    // Commit 10 reservations + 1 key revocation -> triggers snapshot + log purge!
    for i in 0..10u64 {
        let _ = leader
            .raft
            .client_write(NexusRaftCommand::ScheduleAndReserveWorkload {
                request_id: format!("snap-req-{}", i),
                workload_id: format!("wl-snap-{}", i),
                cell_id: format!("cell-snap-{}", i),
                replica_id: "r0".into(),
                target_node_id: "node-2".into(),
                resource_key: format!("cell:snap:{}:r0", i),
                cpu_cores: 1,
                ram_mb: 128,
                backend_tag: "wasm".into(),
            })
            .await
            .unwrap();
    }
    let _ = leader
        .raft
        .client_write(NexusRaftCommand::RevokeKey {
            key_id: "compromised-op-key".into(),
            reason: "rotated".into(),
        })
        .await
        .unwrap();

    // Explicitly trigger snapshot and wait for log compaction (`purged > 0`).
    leader.raft.trigger().snapshot().await.unwrap();
    let start = tokio::time::Instant::now();
    let mut compacted = false;
    while start.elapsed() < Duration::from_secs(5) {
        let m = leader.raft.metrics().borrow().clone();
        if m.snapshot.is_some() && m.purged.map(|p| p.index).unwrap_or(0) > 0 {
            compacted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(compacted, "Leader MUST snapshot and purge compacted log entries");

    // Start fresh Node 4 and join as a NON-VOTING Learner (fabric member != Raft voter!).
    // Because early log entries are purged, Leader MUST send InstallSnapshot over authenticated transport!
    let node4 = OpenRaftProtoNode::start(
        4,
        "127.0.0.1:0",
        &dir.join("node-4.redb"),
        keys[3].1.clone(),
        pubkeys.clone(),
        5,
    )
    .await
    .unwrap();
    let node4_info = NexusRaftNode {
        node_id_str: "node-4".into(),
        addr: node4.listener_addr.clone(),
        ed25519_pubkey: keys[3].2.clone(),
        iroh_endpoint_id: None,
    };
    let add_resp = leader.raft.add_learner(4, node4_info, true).await.unwrap();

    // Confirm Node 4 is a Learner (NOT in voter set `{1, 2, 3}`), AND received exact state via snapshot!
    wait_for_applied(&node4, add_resp.log_id.index, Duration::from_secs(5)).await;
    let m4 = node4.raft.metrics().borrow().clone();
    let voters: Vec<u64> = m4.membership_config.membership().voter_ids().collect();
    assert_eq!(voters, vec![1, 2, 3], "Learner node 4 must NOT hold a Raft vote");

    let (la_leader, st_leader) = leader.state_machine.read_applied_state().unwrap();
    let (la_4, st_4) = node4.state_machine.read_applied_state().unwrap();
    assert_eq!(la_4.map(|l| l.index), la_leader.map(|l| l.index));
    assert_eq!(st_4, st_leader);
    assert!(st_4.revoked_keys.contains_key("compromised-op-key"));
    assert_eq!(st_4.reservations.len(), 10);

    // Promote Node 4 to voter, then kill the leader and prove surviving quorum elects a new leader!
    leader
        .raft
        .change_membership(voter_set(&[1, 2, 3, 4]), false)
        .await
        .unwrap();

    // Shut down current leader abruptly!
    let mut survivors = Vec::new();
    for n in nodes {
        if n.node_id == leader_id {
            n.shutdown().await;
        } else {
            survivors.push(n);
        }
    }
    survivors.push(node4);

    let surv_refs: Vec<&OpenRaftProtoNode> = survivors.iter().collect();
    let new_leader_id = wait_for_leader(&surv_refs, Duration::from_secs(5)).await;
    assert_ne!(new_leader_id, leader_id);

    let new_leader = survivors.iter().find(|n| n.node_id == new_leader_id).unwrap();
    // Shrink membership cleanly to the 3 surviving voters under the new leader!
    let surv_ids: Vec<u64> = survivors.iter().map(|n| n.node_id).collect();
    new_leader
        .raft
        .change_membership(voter_set(&surv_ids), false)
        .await
        .unwrap();

    // Commit a new reservation after failover & membership shrink!
    let post_failover = new_leader
        .raft
        .client_write(NexusRaftCommand::ScheduleAndReserveWorkload {
            request_id: "post-failover-1".into(),
            workload_id: "wl-post-failover".into(),
            cell_id: "cell-post".into(),
            replica_id: "r0".into(),
            target_node_id: "node-4".into(),
            resource_key: "cell:post:r0".into(),
            cpu_cores: 2,
            ram_mb: 256,
            backend_tag: "vm".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        post_failover.data,
        NexusRaftResponse::Reserved {
            fencing_epoch: 1,
            ..
        }
    ));

    for n in survivors {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// =============================================================================
// REAL INDEPENDENT OS-PROCESS `kill` + RESTART RECOVERY TEST (`redb`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChildNodeConfig {
    node_id: u64,
    raft_addr: String,
    ctrl_addr: String,
    db_path: PathBuf,
    local_sk_b64: String,
    peer_pubkeys: BTreeMap<u64, String>,
    all_nodes: BTreeMap<u64, NexusRaftNode>,
}

#[derive(Debug, Serialize, Deserialize)]
enum CtrlCmd {
    Ping,
    InitCluster,
    Write(NexusRaftCommand),
    ReadState,
}

#[derive(Debug, Serialize, Deserialize)]
enum CtrlResp {
    Pong {
        node_id: u64,
        is_leader: bool,
        term: u64,
        last_applied: u64,
    },
    Ok,
    WriteOk {
        log_index: u64,
        response: NexusRaftResponse,
    },
    State {
        last_applied: Option<LogId<u64>>,
        state: NexusAppliedState,
    },
    Err(String),
}

async fn send_ctrl(addr: &str, cmd: &CtrlCmd) -> anyhow::Result<CtrlResp> {
    let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await??;
    let bytes = serde_json::to_vec(cmd)?;
    s.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    s.write_all(&bytes).await?;
    s.flush().await?;
    let mut lb = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut lb)).await??;
    let mut buf = vec![0u8; u32::from_be_bytes(lb) as usize];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await??;
    Ok(serde_json::from_slice(&buf)?)
}

/// Child OS process entrypoint invoked ONLY when `NEXUS_WS0_CHILD_CFG` is set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws0_child_node_worker() {
    let Ok(cfg_path) = std::env::var("NEXUS_WS0_CHILD_CFG") else {
        return; // No-op during normal `cargo test` runs!
    };
    let cfg: ChildNodeConfig =
        serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    let node = OpenRaftProtoNode::start(
        cfg.node_id,
        &cfg.raft_addr,
        &cfg.db_path,
        cfg.local_sk_b64.clone(),
        cfg.peer_pubkeys.clone(),
        20,
    )
    .await
    .unwrap();

    let ctrl_listener = TcpListener::bind(&cfg.ctrl_addr).await.unwrap();
    loop {
        let Ok((mut s, _)) = ctrl_listener.accept().await else {
            break;
        };
        let mut lb = [0u8; 4];
        if s.read_exact(&mut lb).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; u32::from_be_bytes(lb) as usize];
        if s.read_exact(&mut buf).await.is_err() {
            continue;
        }
        let resp = match serde_json::from_slice::<CtrlCmd>(&buf) {
            Err(e) => CtrlResp::Err(e.to_string()),
            Ok(CtrlCmd::Ping) => {
                let m = node.raft.metrics().borrow().clone();
                CtrlResp::Pong {
                    node_id: node.node_id,
                    is_leader: m.state == ServerState::Leader,
                    term: m.current_term,
                    last_applied: m.last_applied.map(|l| l.index).unwrap_or(0),
                }
            }
            Ok(CtrlCmd::InitCluster) => match node.raft.initialize(cfg.all_nodes.clone()).await {
                Ok(()) => CtrlResp::Ok,
                Err(e) => CtrlResp::Err(e.to_string()),
            },
            Ok(CtrlCmd::Write(cmd)) => match node.raft.client_write(cmd).await {
                Ok(r) => CtrlResp::WriteOk {
                    log_index: r.log_id.index,
                    response: r.data,
                },
                Err(e) => CtrlResp::Err(e.to_string()),
            },
            Ok(CtrlCmd::ReadState) => match node.state_machine.read_applied_state() {
                Ok((last_applied, state)) => CtrlResp::State {
                    last_applied,
                    state,
                },
                Err(e) => CtrlResp::Err(e.to_string()),
            },
        };
        if let Ok(out) = serde_json::to_vec(&resp) {
            let _ = s.write_all(&(out.len() as u32).to_be_bytes()).await;
            let _ = s.write_all(&out).await;
            let _ = s.flush().await;
        }
    }
}

fn free_local_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn spawn_child_process(cfg_path: &PathBuf) -> std::process::Child {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe)
        .args(["--exact", "ws0_child_node_worker", "--nocapture"])
        .env("NEXUS_WS0_CHILD_CFG", cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("Failed spawning real child OS process for OpenRaft node")
}

async fn wait_ctrl_ready(addr: &str) {
    for _ in 0..80 {
        if matches!(send_ctrl(addr, &CtrlCmd::Ping).await, Ok(CtrlResp::Pong { .. })) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Child OS process at {} failed to start", addr);
}

async fn find_child_leader(ctrl_addrs: &[String]) -> usize {
    for _ in 0..100 {
        for (i, addr) in ctrl_addrs.iter().enumerate() {
            if let Ok(CtrlResp::Pong { is_leader: true, .. }) = send_ctrl(addr, &CtrlCmd::Ping).await {
                return i;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("No leader elected across 3 real OS processes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws0_real_os_process_kill_and_restart_recovery_with_redb() {
    let dir = std::env::temp_dir().join(format!("nexus_ws0_proc_kill_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let keys: Vec<(u64, String, String)> = (1..=3)
        .map(|id| {
            let (sk, pk) = ed25519_generate_keypair();
            (id, sk, pk)
        })
        .collect();
    let peer_pubkeys: BTreeMap<u64, String> = keys
        .iter()
        .map(|(id, _, pk)| (*id, pk.clone()))
        .collect();

    let raft_addrs: Vec<String> = (0..3).map(|_| free_local_addr()).collect();
    let ctrl_addrs: Vec<String> = (0..3).map(|_| free_local_addr()).collect();
    let mut all_nodes = BTreeMap::new();
    for (idx, (id, _, pk)) in keys.iter().enumerate() {
        all_nodes.insert(
            *id,
            NexusRaftNode {
                node_id_str: format!("proc-node-{}", id),
                addr: raft_addrs[idx].clone(),
                ed25519_pubkey: pk.clone(),
                iroh_endpoint_id: None,
            },
        );
    }

    let mut cfg_paths = Vec::new();
    let mut children = Vec::new();
    for (idx, (id, sk, _)) in keys.iter().enumerate() {
        let cfg = ChildNodeConfig {
            node_id: *id,
            raft_addr: raft_addrs[idx].clone(),
            ctrl_addr: ctrl_addrs[idx].clone(),
            db_path: dir.join(format!("proc-node-{}.redb", id)),
            local_sk_b64: sk.clone(),
            peer_pubkeys: peer_pubkeys.clone(),
            all_nodes: all_nodes.clone(),
        };
        let p = dir.join(format!("cfg-{}.json", id));
        std::fs::write(&p, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        children.push(spawn_child_process(&p));
        cfg_paths.push(p);
    }

    for addr in &ctrl_addrs {
        wait_ctrl_ready(addr).await;
    }

    // Initialize cluster on process 0 and wait for leader election across 3 real OS processes!
    assert!(matches!(
        send_ctrl(&ctrl_addrs[0], &CtrlCmd::InitCluster).await.unwrap(),
        CtrlResp::Ok
    ));
    let leader_idx = find_child_leader(&ctrl_addrs).await;

    // Commit 3 durable reservations + 1 key revocation into on-disk redb across all 3 OS processes!
    for i in 0..3u64 {
        match send_ctrl(
            &ctrl_addrs[leader_idx],
            &CtrlCmd::Write(NexusRaftCommand::ScheduleAndReserveWorkload {
                request_id: format!("proc-req-{}", i),
                workload_id: format!("wl-proc-{}", i),
                cell_id: format!("cell-proc-{}", i),
                replica_id: "r0".into(),
                target_node_id: "proc-node-2".into(),
                resource_key: format!("cell:proc:{}:r0", i),
                cpu_cores: 2,
                ram_mb: 256,
                backend_tag: "container".into(),
            }),
        )
        .await
        .unwrap()
        {
            CtrlResp::WriteOk { .. } => {}
            other => panic!("Write failed: {:?}", other),
        }
    }
    let committed_idx = match send_ctrl(
        &ctrl_addrs[leader_idx],
        &CtrlCmd::Write(NexusRaftCommand::RevokeKey {
            key_id: "revoked-before-crash".into(),
            reason: "audit".into(),
        }),
    )
    .await
    .unwrap()
    {
        CtrlResp::WriteOk { log_index, .. } => log_index,
        other => panic!("RevokeKey failed: {:?}", other),
    };

    // Wait for all 3 OS processes to commit & apply to on-disk redb.
    for addr in &ctrl_addrs {
        for _ in 0..60 {
            if let Ok(CtrlResp::Pong { last_applied, .. }) = send_ctrl(addr, &CtrlCmd::Ping).await {
                if last_applied >= committed_idx {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // HARD KILL (SIGKILL / TerminateProcess) BOTH the active leader AND one follower!
    let follower_idx = (leader_idx + 1) % 3;
    let _ = children[leader_idx].kill();
    let _ = children[leader_idx].wait();
    let _ = children[follower_idx].kill();
    let _ = children[follower_idx].wait();

    // Wait briefly so OS releases sockets & redb file locks cleanly, then RESTART both from SAME redb files!
    tokio::time::sleep(Duration::from_millis(250)).await;
    children[leader_idx] = spawn_child_process(&cfg_paths[leader_idx]);
    children[follower_idx] = spawn_child_process(&cfg_paths[follower_idx]);
    wait_ctrl_ready(&ctrl_addrs[leader_idx]).await;
    wait_ctrl_ready(&ctrl_addrs[follower_idx]).await;

    // 1. Verify BOTH hard-killed processes recovered exact committed state & last_applied from redb!
    for idx in [leader_idx, follower_idx] {
        match send_ctrl(&ctrl_addrs[idx], &CtrlCmd::ReadState).await.unwrap() {
            CtrlResp::State {
                last_applied,
                state,
            } => {
                assert!(
                    last_applied.map(|l| l.index).unwrap_or(0) >= committed_idx,
                    "Restarted OS process {} lost last_applied: {:?} < {}",
                    idx,
                    last_applied,
                    committed_idx
                );
                assert_eq!(state.reservations.len(), 3);
                assert!(state.revoked_keys.contains_key("revoked-before-crash"));
            }
            other => panic!("Unexpected ReadState after crash recovery: {:?}", other),
        }
    }

    // 2. Verify recovered 3-process cluster elects a leader and commits a brand-new post-crash write!
    let new_leader_idx = find_child_leader(&ctrl_addrs).await;
    let post_idx = match send_ctrl(
        &ctrl_addrs[new_leader_idx],
        &CtrlCmd::Write(NexusRaftCommand::ScheduleAndReserveWorkload {
            request_id: "proc-req-post-crash".into(),
            workload_id: "wl-post-crash".into(),
            cell_id: "cell-post-crash".into(),
            replica_id: "r0".into(),
            target_node_id: "proc-node-3".into(),
            resource_key: "cell:post-crash:r0".into(),
            cpu_cores: 4,
            ram_mb: 1024,
            backend_tag: "vm".into(),
        }),
    )
    .await
    .unwrap()
    {
        CtrlResp::WriteOk {
            log_index,
            response: NexusRaftResponse::Reserved { fencing_epoch: 1, .. },
        } => log_index,
        other => panic!("Post-crash write failed: {:?}", other),
    };
    assert!(post_idx > committed_idx);

    // Confirm all 3 OS processes replicate the post-crash write!
    for addr in &ctrl_addrs {
        let mut ok = false;
        for _ in 0..60 {
            if let Ok(CtrlResp::State {
                last_applied,
                state,
            }) = send_ctrl(addr, &CtrlCmd::ReadState).await
            {
                if last_applied.map(|l| l.index).unwrap_or(0) >= post_idx
                    && state.reservations.contains_key("cell:post-crash:r0")
                {
                    ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "OS process at {} did not replicate post-crash commit", addr);
    }

    // Cleanup all 3 real child OS processes.
    for mut c in children {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
