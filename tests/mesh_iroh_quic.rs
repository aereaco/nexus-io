//! Milestone 3.6 Live Two-Endpoint Iroh/QUIC Consensus Integration Test
//!
//! Runs strictly under `--features "core,storage-p2p"` (keeping `core` free of `iroh`).
//! Mounts the real `IrohConsensusProtocol` on `CONSENSUS_ALPN` over real `iroh::Endpoint` +
//! `iroh::protocol::Router` instances, exchanges live `PrepareTerm` and `Vote` RPCs via
//! `IrohConsensusTransport` + `MeshConsensusClient`, and verifies:
//! 1. Live authenticated QUIC quorum (`PrepareTerm` + `Vote` + lease commit).
//! 2. Unregistered/unauthorized `EndpointId` is rejected at `IrohConsensusProtocol::accept()`.
//! 3. Authenticated peer whose `node_id` is NOT a member of the target group/epoch is rejected.

#![cfg(feature = "storage-p2p")]

use nexus_io::db::Database;
use nexus_io::mesh::consensus::{
    ClockSkewPolicy, ConsensusMode, CoordinationGroup, FencedResourceGuard,
    GenesisProvisioningOrder, GroupMember, LeaseProposal, PrepareTermRequest, VoterNode,
};
use nexus_io::mesh::transport::{
    mount_iroh_consensus_router, ConsensusRpc, ConsensusTransportConfig, ExecutionRpc,
    IrohConsensusProtocol, IrohConsensusTransport, MeshConsensusClient, ServerTransportLimits,
    WireRequest, WireResponse, CONSENSUS_ALPN, MAX_RPC_FRAME_BYTES,
};
use nexus_io::storage::blob_bridge::BlobBridge;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[tokio::test(flavor = "multi_thread")]
async fn m36_live_iroh_quic_consensus_rpc_and_peer_identity_binding() {
    let (sk1, pk1) = nexus_db::auth::ed25519_generate_keypair();
    let (sk2, pk2) = nexus_db::auth::ed25519_generate_keypair();
    let (op_sk, op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut ops = HashMap::new();
    ops.insert("op-quic".to_string(), op_pk);

    let members = vec![
        GroupMember {
            node_id: "node-1".into(),
            identity_id: "id-1".into(),
            org_id: "org-quic".into(),
            ed25519_pubkey: pk1,
        },
        GroupMember {
            node_id: "node-2".into(),
            identity_id: "id-2".into(),
            org_id: "org-quic".into(),
            ed25519_pubkey: pk2,
        },
    ];
    let t0 = CoordinationGroup::now_ms();
    let order = GenesisProvisioningOrder::new_signed(
        "pool:iroh-quic",
        ConsensusMode::CftFastPath,
        members.clone(),
        "op-quic",
        t0,
        &op_sk,
    )
    .unwrap();

    // Bind real Iroh QUIC endpoints: two voters (`ep1`, `ep2`), one authorized member client
    // (`ep_client` bound to `node-1`), one unauthorized unknown endpoint (`ep_rogue`), and one
    // authenticated non-member endpoint (`ep_outsider` bound to `node-outsider`).
    let ep1 = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .expect("bind iroh endpoint 1");
    let ep2 = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .expect("bind iroh endpoint 2");
    let ep_client = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .expect("bind iroh client endpoint");
    let ep_rogue = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .expect("bind iroh rogue endpoint");
    let ep_outsider = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .expect("bind iroh outsider endpoint");

    let mut peer_identities = HashMap::new();
    peer_identities.insert(ep_client.id(), "node-1".to_string());
    peer_identities.insert(ep_outsider.id(), "node-outsider".to_string());

    let db1 = Arc::new(Database::open_mem());
    let db2 = Arc::new(Database::open_mem());
    let v1 = Arc::new(VoterNode::new("node-1", sk1, db1.clone()).with_authorized_operators(ops.clone()));
    let v2 = Arc::new(VoterNode::new("node-2", sk2, db2.clone()).with_authorized_operators(ops));
    v1.provision_genesis_signed(&order).await.unwrap();
    v2.provision_genesis_signed(&order).await.unwrap();
    let r1 = v1.genesis_agreement_receipt("pool:iroh-quic").await.unwrap();
    let r2 = v2.genesis_agreement_receipt("pool:iroh-quic").await.unwrap();

    let g1 = Arc::new(
        FencedResourceGuard::new(db1).with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );
    let g2 = Arc::new(
        FencedResourceGuard::new(db2).with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );

    let proto1 = IrohConsensusProtocol::new(v1, g1, peer_identities.clone(), MAX_RPC_FRAME_BYTES);
    let proto2 = IrohConsensusProtocol::new(v2, g2, peer_identities, MAX_RPC_FRAME_BYTES);

    let router1 = mount_iroh_consensus_router(ep1.clone(), proto1);
    let router2 = mount_iroh_consensus_router(ep2.clone(), proto2);

    // Build real IrohConsensusTransport with local EndpointAddrs
    let mut peer_addrs = HashMap::new();
    peer_addrs.insert("node-1".to_string(), ep1.addr());
    peer_addrs.insert("node-2".to_string(), ep2.addr());
    let peer_ids = vec!["node-1".to_string(), "node-2".to_string()];

    let cfg = ConsensusTransportConfig {
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        round_timeout: Duration::from_secs(10),
        ..ConsensusTransportConfig::default()
    };
    let transport = Arc::new(IrohConsensusTransport::new(
        ep_client.clone(),
        peer_addrs.clone(),
        cfg.connect_timeout,
        cfg.max_frame_bytes,
        cfg.max_in_flight_per_peer,
    ));
    let client = MeshConsensusClient::new(transport, cfg.clone());

    let (mut coord, _) = CoordinationGroup::open_durable_with_verified_genesis(
        Arc::new(Database::open_mem()),
        &order,
        &[r1, r2],
    )
    .await
    .unwrap();

    // 1. Live QUIC Phase-1 + Phase-2 commit via production coordinator methods!
    let cert = client
        .prepare_term_for_coordinator(&mut coord, &peer_ids, "coord-quic")
        .await
        .expect("live QUIC prepare_term_for_coordinator must succeed");
    assert_eq!(cert.term, 1);
    assert_eq!(cert.promises.len(), 2);

    let lease_prop = LeaseProposal {
        group_id: "pool:iroh-quic".into(),
        lease_id: "lease-quic-1".into(),
        resource_key: "gpu:quic:0".into(),
        holder_node_id: "node-1".into(),
        workload_id: "wl-quic".into(),
        fencing_epoch: 1,
        issued_at_ms: t0,
        expires_at_ms: t0 + 60_000,
        requested_resources: None,
    };
    let committed = client
        .propose_and_commit_lease_with_quorum(&mut coord, &peer_ids, "coord-quic", &lease_prop, t0)
        .await
        .expect("live QUIC propose_and_commit_lease_with_quorum must succeed");
    assert_eq!(committed.fencing_epoch, 1);

    // 2. Unregistered rogue EndpointId MUST be rejected over QUIC!
    let rogue_transport = Arc::new(IrohConsensusTransport::new(
        ep_rogue.clone(),
        peer_addrs.clone(),
        Duration::from_secs(2),
        cfg.max_frame_bytes,
        4,
    ));
    let rogue_client = MeshConsensusClient::new(rogue_transport, cfg.clone());
    let rogue_res = rogue_client
        .send_single_with_retry(
            "node-1",
            WireRequest::Consensus(ConsensusRpc::QueryLock {
                group_id: "pool:iroh-quic".into(),
                epoch: 1,
                slot: 1,
            }),
            Instant::now() + Duration::from_secs(3),
        )
        .await;
    assert!(
        rogue_res.is_err(),
        "Unregistered Iroh EndpointId MUST be rejected at QUIC accept!"
    );

    // 3. Authenticated but NON-MEMBER peer (`node-outsider`) MUST be rejected on Consensus RPCs!
    let outsider_transport = Arc::new(IrohConsensusTransport::new(
        ep_outsider.clone(),
        peer_addrs,
        Duration::from_secs(2),
        cfg.max_frame_bytes,
        4,
    ));
    let outsider_client = MeshConsensusClient::new(outsider_transport, cfg);
    let outsider_resp = outsider_client
        .send_single_with_retry(
            "node-1",
            WireRequest::Consensus(ConsensusRpc::PrepareTerm(PrepareTermRequest {
                group_id: "pool:iroh-quic".into(),
                epoch: 1,
                term: 9,
                leader_id: "outsider".into(),
                from_slot: 1,
            })),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert!(
        matches!(outsider_resp, WireResponse::Err { .. }),
        "Authenticated non-member peer MUST be rejected on Consensus RPCs, got {:?}",
        outsider_resp
    );

    // 4. P1 — Execution RPC caller identity binding over live QUIC:
    //    - Authenticated non-member (`node-outsider`) cannot install lease!
    //    - Authenticated `node-1` installs its lease -> ACCEPTED!
    //    - Authenticated `node-1` calling ExecLocalNow with spoofed holder `"node-2"` -> REJECTED!
    //    - Authenticated `node-1` calling ExecLocalNow with holder `"node-1"` -> ACCEPTED!
    let outsider_install = outsider_client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::InstallLeaseNow {
                lease: committed.clone(),
            }),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert!(
        matches!(outsider_install, WireResponse::Err { .. }),
        "Non-member non-holder peer MUST be rejected on InstallLeaseNow, got {:?}",
        outsider_install
    );

    let ok_install = client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::InstallLeaseNow {
                lease: committed.clone(),
            }),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert!(
        matches!(ok_install, WireResponse::ExecOk { accepted_epoch: 1 }),
        "Authorized holder/member InstallLeaseNow over QUIC must succeed, got {:?}",
        ok_install
    );

    let spoofed_exec = client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::ExecLocalNow {
                resource_key: "gpu:quic:0".into(),
                holder_node_id: "node-2".into(),
                fencing_epoch: 1,
            }),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert!(
        matches!(spoofed_exec, WireResponse::Err { .. }),
        "Authenticated node-1 MUST NOT execute as spoofed holder node-2, got {:?}",
        spoofed_exec
    );

    let ok_exec = client
        .send_single_with_retry(
            "node-1",
            WireRequest::Execution(ExecutionRpc::ExecLocalNow {
                resource_key: "gpu:quic:0".into(),
                holder_node_id: "node-1".into(),
                fencing_epoch: 1,
            }),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert!(
        matches!(ok_exec, WireResponse::ExecOk { accepted_epoch: 1 }),
        "Authenticated holder ExecLocalNow over QUIC must succeed, got {:?}",
        ok_exec
    );

    // 5. P1 — Live QUIC slowloris read timeout & concurrent-connection saturation test!
    let ep_limited = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .expect("bind limited iroh endpoint");
    let lim_db = Arc::new(Database::open_mem());
    let (sk_lim, _) = nexus_db::auth::ed25519_generate_keypair();
    let v_lim = Arc::new(VoterNode::new("node-lim", sk_lim, lim_db.clone()));
    let g_lim = Arc::new(
        FencedResourceGuard::new(lim_db).with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );
    let mut lim_peers = HashMap::new();
    lim_peers.insert(ep_client.id(), "node-1".to_string());
    let lim_proto = IrohConsensusProtocol::with_limits(
        v_lim,
        g_lim,
        lim_peers,
        ServerTransportLimits {
            max_concurrent_connections: 1,
            read_timeout: Duration::from_millis(180),
            write_timeout: Duration::from_millis(180),
            max_frame_bytes: MAX_RPC_FRAME_BYTES,
        },
    );
    let lim_router = mount_iroh_consensus_router(ep_limited.clone(), lim_proto);

    // Hold the single concurrent connection slot with a stalled slowloris bi-stream (sends 0 bytes)
    let stalled_conn = ep_client
        .connect(ep_limited.addr(), CONSENSUS_ALPN)
        .await
        .expect("connect stalled QUIC peer");
    let (_stalled_send, mut stalled_recv) = stalled_conn.open_bi().await.unwrap();
    // Give the server a moment to accept & occupy its 1 connection permit
    tokio::time::sleep(Duration::from_millis(40)).await;

    // While stalled connection holds the 1 permit, a second concurrent QUIC connection MUST be rejected!
    let mut lim_map = HashMap::new();
    lim_map.insert("node-lim".to_string(), ep_limited.addr());
    let lim_transport = Arc::new(IrohConsensusTransport::new(
        ep_client.clone(),
        lim_map,
        Duration::from_millis(500),
        MAX_RPC_FRAME_BYTES,
        4,
    ));
    let lim_client = MeshConsensusClient::new(
        lim_transport,
        ConsensusTransportConfig {
            connect_timeout: Duration::from_millis(500),
            request_timeout: Duration::from_millis(400),
            round_timeout: Duration::from_millis(500),
            max_retries: 0,
            ..ConsensusTransportConfig::default()
        },
    );
    let sat_res = lim_client
        .send_single_with_retry(
            "node-lim",
            WireRequest::Consensus(ConsensusRpc::QueryLock {
                group_id: "pool:iroh-quic".into(),
                epoch: 1,
                slot: 1,
            }),
            Instant::now() + Duration::from_millis(100),
        )
        .await;
    assert!(
        sat_res.is_err(),
        "Second concurrent QUIC connection MUST be rejected when max_concurrent_connections=1 is saturated!"
    );

    // Wait for server-side read_timeout (~180ms) to close the stalled stream cleanly
    let mut drain_buf = [0u8; 8];
    let _ = tokio::time::timeout(Duration::from_secs(2), stalled_recv.read(&mut drain_buf)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Subsequent healthy QUIC RPC succeeds cleanly!
    let healthy_after = lim_client
        .send_single_with_retry(
            "node-lim",
            WireRequest::Consensus(ConsensusRpc::QueryLock {
                group_id: "pool:iroh-quic".into(),
                epoch: 1,
                slot: 1,
            }),
            Instant::now() + Duration::from_secs(2),
        )
        .await;
    assert!(
        matches!(healthy_after, Ok(WireResponse::Err { .. })),
        "After stalled QUIC stream times out, server must accept healthy QUIC RPCs again, got {:?}",
        healthy_after
    );

    // 6. P1 — Initialization-order-safe shared `BlobBridge` router test:
    //    (a) Initialize BlobBridge WITHOUT consensus first -> CONSENSUS_ALPN fails closed!
    //    (b) Mount consensus via `BlobBridge::new_in_with_consensus()` -> live QUIC RPC succeeds
    //        over the EXACT shared BlobBridge endpoint/router!
    //    (c) Second mount attempt fails explicitly (no silent discard)!
    let blob_dir = std::env::temp_dir().join(format!(
        "nexus_m361_blob_quic_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let blob_db = Arc::new(Database::open_mem());
    let bridge_pre = BlobBridge::new_in(blob_db.clone(), &blob_dir)
        .await
        .expect("init BlobBridge without consensus first");
    let shared_ep_addr = bridge_pre.iroh_endpoint().addr();

    let mut bb_map = HashMap::new();
    bb_map.insert("node-bb".to_string(), shared_ep_addr);
    let bb_transport = Arc::new(IrohConsensusTransport::new(
        ep_client.clone(),
        bb_map,
        Duration::from_secs(2),
        MAX_RPC_FRAME_BYTES,
        4,
    ));
    let bb_client = MeshConsensusClient::new(
        bb_transport,
        ConsensusTransportConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            round_timeout: Duration::from_secs(3),
            max_retries: 0,
            ..ConsensusTransportConfig::default()
        },
    );
    // Unmounted consensus slot on shared BlobBridge router MUST fail closed!
    assert!(
        bb_client
            .send_single_with_retry(
                "node-bb",
                WireRequest::Consensus(ConsensusRpc::QueryLock {
                    group_id: "pool:iroh-quic".into(),
                    epoch: 1,
                    slot: 1,
                }),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .is_err(),
        "Unmounted CONSENSUS_ALPN slot on BlobBridge router MUST fail closed!"
    );

    // Now mount consensus onto the ALREADY-INITIALIZED shared BlobBridge router!
    let (sk_bb, pk_bb) = nexus_db::auth::ed25519_generate_keypair();
    let (bb_op_sk, bb_op_pk) = nexus_db::auth::ed25519_generate_keypair();
    let mut bb_ops = HashMap::new();
    bb_ops.insert("op-bb".to_string(), bb_op_pk);
    let bb_members = vec![
        GroupMember {
            node_id: "node-1".into(),
            identity_id: "id-1".into(),
            org_id: "org-bb".into(),
            ed25519_pubkey: members[0].ed25519_pubkey.clone(),
        },
        GroupMember {
            node_id: "node-bb".into(),
            identity_id: "id-bb".into(),
            org_id: "org-bb".into(),
            ed25519_pubkey: pk_bb,
        },
    ];
    let bb_order = GenesisProvisioningOrder::new_signed(
        "pool:bb-shared",
        ConsensusMode::CftFastPath,
        bb_members,
        "op-bb",
        t0,
        &bb_op_sk,
    )
    .unwrap();
    let bb_vdb = Arc::new(Database::open_mem());
    let v_bb = Arc::new(VoterNode::new("node-bb", sk_bb, bb_vdb.clone()).with_authorized_operators(bb_ops));
    v_bb.provision_genesis_signed(&bb_order).await.unwrap();
    let g_bb = Arc::new(
        FencedResourceGuard::new(bb_vdb).with_clock_skew_policy(ClockSkewPolicy::bounded(0, 0)),
    );
    let mut bb_peers = HashMap::new();
    bb_peers.insert(ep_client.id(), "node-1".to_string());
    let bb_proto = IrohConsensusProtocol::new(v_bb, g_bb, bb_peers, MAX_RPC_FRAME_BYTES);
    let _bridge_mounted =
        BlobBridge::new_in_with_consensus(blob_db.clone(), &blob_dir, bb_proto.clone())
            .await
            .expect("Mounting consensus onto already-initialized BlobBridge must succeed!");

    // Duplicate mount MUST fail explicitly (never silently discard)!
    assert!(
        BlobBridge::new_in_with_consensus(blob_db, &blob_dir, bb_proto)
            .await
            .is_err(),
        "Duplicate consensus mount on BlobBridge router MUST fail explicitly!"
    );

    // Live QUIC consensus RPC over the shared BlobBridge router MUST now succeed!
    let bb_resp = bb_client
        .send_single_with_retry(
            "node-bb",
            WireRequest::Consensus(ConsensusRpc::PrepareTerm(PrepareTermRequest {
                group_id: "pool:bb-shared".into(),
                epoch: 1,
                term: 1,
                leader_id: "coord-bb".into(),
                from_slot: 1,
            })),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert!(
        matches!(bb_resp, WireResponse::PromiseOk { .. }),
        "Live QUIC PrepareTerm over shared BlobBridge router must succeed, got {:?}",
        bb_resp
    );

    let _ = lim_router.shutdown().await;
    let _ = router1.shutdown().await;
    let _ = router2.shutdown().await;
    ep_client.close().await;
    ep_rogue.close().await;
    ep_outsider.close().await;
    let _ = std::fs::remove_dir_all(&blob_dir);
}
