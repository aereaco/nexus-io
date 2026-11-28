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
    mount_iroh_consensus_router, ConsensusRpc, ConsensusTransportConfig, IrohConsensusProtocol,
    IrohConsensusTransport, MeshConsensusClient, WireRequest, WireResponse, MAX_RPC_FRAME_BYTES,
};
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

    let _ = router1.shutdown().await;
    let _ = router2.shutdown().await;
    ep_client.close().await;
    ep_rogue.close().await;
    ep_outsider.close().await;
}
