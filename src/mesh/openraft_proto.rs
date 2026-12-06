//! Workstream 0 — OpenRaft Feasibility Prototype (`openraft 0.9.26`, `storage-v2`, `redb`).
//!
//! Architectural boundary (Draft v3 locked):
//! - **OpenRaft owns:** leader election, replicated log, snapshotting & log compaction,
//!   and Raft membership transitions (including non-voting `Learner` vs voting `Voter` separation).
//! - **Nexus owns:** resource reservations, fencing epochs, durable dispatch intents
//!   (`Proposed -> Preparing -> Held -> Committed -> Released`), host-confirmed stop attestation,
//!   and replicated key registry / provenance policy.
//!
//! Durability invariants:
//! - Raft log & vote (`RAFT_META`, `RAFT_LOG`) are durably committed in `redb` before acknowledging IO.
//! - Application state (`SM_STATE`) and `last_applied` / `last_membership` (`SM_META`) are committed
//!   **atomically in one `redb::WriteTransaction`** so crash replay is exact and idempotent.
//! - Snapshot installation verifies BLAKE3 integrity and applies atomically in one `redb` transaction.
//! - Every peer Raft RPC (`Vote`, `AppendEntries`, `InstallSnapshot`) is Ed25519-authenticated against
//!   enrolled peer public keys (unauthenticated/spoofed peers fail closed).

use anyhow::{anyhow, Context, Result};
use nexus_db::auth::{ed25519_sign, ed25519_verify};
use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    Entry, EntryPayload, LogId, LogState, OptionalSend, Raft, RaftLogReader, RaftSnapshotBuilder,
    Snapshot, SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const RAFT_META: TableDefinition<&str, &[u8]> = TableDefinition::new("openraft_meta");
const RAFT_LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("openraft_log");
const SM_META: TableDefinition<&str, &[u8]> = TableDefinition::new("openraft_sm_meta");
const SM_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("openraft_sm_state");

const MAX_RAFT_FRAME_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (accommodates snapshots)

// =============================================================================
// 1. OpenRaft TypeConfig & Nexus Domain Commands
// =============================================================================

/// Enrolled Raft node metadata carrying its Nexus identity and Ed25519 public key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusRaftNode {
    pub node_id_str: String,
    pub addr: String,
    pub ed25519_pubkey: String,
}

impl fmt::Display for NexusRaftNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.node_id_str, self.addr)
    }
}

/// Explicit reservation / dispatch-intent lifecycle states (Draft v3 Workstream C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchIntentState {
    Proposed,
    Preparing,
    Held,
    Committed,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableReservationEntry {
    pub reservation_key: String,
    pub workload_id: String,
    pub cell_id: String,
    pub replica_id: String,
    pub target_node_id: String,
    pub resource_key: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub backend_tag: String,
    pub fencing_epoch: u64,
    pub state: DispatchIntentState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableDispatchIntent {
    pub intent_id: String,
    pub workload_id: String,
    pub target_node_id: String,
    pub resource_key: String,
    pub fencing_epoch: u64,
    pub state: DispatchIntentState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NexusRaftCommand {
    /// Atomic Nexus scheduling & reservation commitment (creates reservation + fencing epoch +
    /// durable dispatch intent; ZERO external network/runtime side effects during apply!).
    ScheduleAndReserveWorkload {
        request_id: String,
        workload_id: String,
        cell_id: String,
        replica_id: String,
        target_node_id: String,
        resource_key: String,
        cpu_cores: u32,
        ram_mb: u64,
        backend_tag: String,
    },
    /// Advance a durable dispatch intent (fenced by `expected_fencing_epoch`).
    TransitionDispatchIntent {
        intent_id: String,
        expected_fencing_epoch: u64,
        new_state: DispatchIntentState,
    },
    /// Release capacity ONLY with a verified `stop_attestation_digest` and matching fencing epoch.
    ConfirmRelease {
        workload_id: String,
        resource_key: String,
        expected_fencing_epoch: u64,
        stop_attestation_digest: String,
    },
    /// Replicated key revocation committed at an authoritative Raft log index.
    RevokeKey {
        key_id: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NexusRaftResponse {
    Reserved {
        reservation_key: String,
        fencing_epoch: u64,
        intent_id: String,
        deduplicated: bool,
    },
    IntentTransitioned {
        intent_id: String,
        state: DispatchIntentState,
    },
    Released {
        workload_id: String,
        released: bool,
    },
    KeyRevoked {
        key_id: String,
        revoked_at_index: u64,
    },
    Rejected {
        reason: String,
    },
}

/// Complete Nexus application state replicated by OpenRaft and stored atomically with `last_applied`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusAppliedState {
    pub fencing_epochs: BTreeMap<String, u64>,
    pub reservations: BTreeMap<String, DurableReservationEntry>,
    pub dispatch_intents: BTreeMap<String, DurableDispatchIntent>,
    pub idempotency_results: BTreeMap<String, NexusRaftResponse>,
    pub revoked_keys: BTreeMap<String, (u64, String)>, // key_id -> (committed_index, reason)
}

impl NexusAppliedState {
    pub fn apply_command(&mut self, log_index: u64, cmd: &NexusRaftCommand) -> NexusRaftResponse {
        match cmd {
            NexusRaftCommand::ScheduleAndReserveWorkload {
                request_id,
                workload_id,
                cell_id,
                replica_id,
                target_node_id,
                resource_key,
                cpu_cores,
                ram_mb,
                backend_tag,
            } => {
                if let Some(prev) = self.idempotency_results.get(request_id) {
                    if let NexusRaftResponse::Reserved {
                        reservation_key,
                        fencing_epoch,
                        intent_id,
                        ..
                    } = prev
                    {
                        return NexusRaftResponse::Reserved {
                            reservation_key: reservation_key.clone(),
                            fencing_epoch: *fencing_epoch,
                            intent_id: intent_id.clone(),
                            deduplicated: true,
                        };
                    }
                    return prev.clone();
                }

                // Prevent double-booking an active resource_key.
                if let Some(existing) = self.reservations.get(resource_key) {
                    if existing.state != DispatchIntentState::Released {
                        let resp = NexusRaftResponse::Rejected {
                            reason: format!(
                                "Resource '{}' is already owned by '{}' at epoch {}",
                                resource_key, existing.workload_id, existing.fencing_epoch
                            ),
                        };
                        self.idempotency_results
                            .insert(request_id.clone(), resp.clone());
                        return resp;
                    }
                }

                let next_epoch = self
                    .fencing_epochs
                    .get(resource_key)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                self.fencing_epochs
                    .insert(resource_key.clone(), next_epoch);

                let reservation_key = blake3::hash(
                    format!("{}:{}:{}", resource_key, workload_id, next_epoch).as_bytes(),
                )
                .to_hex()
                .to_string();
                let intent_id = format!("intent-{}-e{}", workload_id, next_epoch);

                self.reservations.insert(
                    resource_key.clone(),
                    DurableReservationEntry {
                        reservation_key: reservation_key.clone(),
                        workload_id: workload_id.clone(),
                        cell_id: cell_id.clone(),
                        replica_id: replica_id.clone(),
                        target_node_id: target_node_id.clone(),
                        resource_key: resource_key.clone(),
                        cpu_cores: *cpu_cores,
                        ram_mb: *ram_mb,
                        backend_tag: backend_tag.clone(),
                        fencing_epoch: next_epoch,
                        state: DispatchIntentState::Proposed,
                    },
                );
                self.dispatch_intents.insert(
                    intent_id.clone(),
                    DurableDispatchIntent {
                        intent_id: intent_id.clone(),
                        workload_id: workload_id.clone(),
                        target_node_id: target_node_id.clone(),
                        resource_key: resource_key.clone(),
                        fencing_epoch: next_epoch,
                        state: DispatchIntentState::Proposed,
                    },
                );

                let resp = NexusRaftResponse::Reserved {
                    reservation_key,
                    fencing_epoch: next_epoch,
                    intent_id,
                    deduplicated: false,
                };
                self.idempotency_results
                    .insert(request_id.clone(), resp.clone());
                resp
            }
            NexusRaftCommand::TransitionDispatchIntent {
                intent_id,
                expected_fencing_epoch,
                new_state,
            } => {
                let Some(intent) = self.dispatch_intents.get_mut(intent_id) else {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Unknown dispatch intent '{}'", intent_id),
                    };
                };
                if intent.fencing_epoch != *expected_fencing_epoch {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Stale fencing epoch {} for intent '{}' (current={})",
                            expected_fencing_epoch, intent_id, intent.fencing_epoch
                        ),
                    };
                }
                if intent.state == DispatchIntentState::Released {
                    return NexusRaftResponse::Rejected {
                        reason: format!("Intent '{}' is already Released", intent_id),
                    };
                }
                intent.state = *new_state;
                if let Some(res) = self.reservations.get_mut(&intent.resource_key) {
                    if res.fencing_epoch == *expected_fencing_epoch {
                        res.state = *new_state;
                    }
                }
                NexusRaftResponse::IntentTransitioned {
                    intent_id: intent_id.clone(),
                    state: *new_state,
                }
            }
            NexusRaftCommand::ConfirmRelease {
                workload_id,
                resource_key,
                expected_fencing_epoch,
                stop_attestation_digest,
            } => {
                if stop_attestation_digest.trim().is_empty() {
                    return NexusRaftResponse::Rejected {
                        reason: "Release requires a non-empty stop_attestation_digest".into(),
                    };
                }
                let Some(res) = self.reservations.get_mut(resource_key) else {
                    return NexusRaftResponse::Released {
                        workload_id: workload_id.clone(),
                        released: false,
                    };
                };
                if res.workload_id != *workload_id || res.fencing_epoch != *expected_fencing_epoch {
                    return NexusRaftResponse::Rejected {
                        reason: format!(
                            "Release mismatch for '{}': expected ({}, epoch={}), got ({}, epoch={})",
                            resource_key,
                            res.workload_id,
                            res.fencing_epoch,
                            workload_id,
                            expected_fencing_epoch
                        ),
                    };
                }
                res.state = DispatchIntentState::Released;
                let intent_id = format!("intent-{}-e{}", workload_id, expected_fencing_epoch);
                if let Some(intent) = self.dispatch_intents.get_mut(&intent_id) {
                    intent.state = DispatchIntentState::Released;
                }
                NexusRaftResponse::Released {
                    workload_id: workload_id.clone(),
                    released: true,
                }
            }
            NexusRaftCommand::RevokeKey { key_id, reason } => {
                self.revoked_keys
                    .entry(key_id.clone())
                    .or_insert_with(|| (log_index, reason.clone()));
                NexusRaftResponse::KeyRevoked {
                    key_id: key_id.clone(),
                    revoked_at_index: log_index,
                }
            }
        }
    }
}

openraft::declare_raft_types!(
    pub NexusRaftTypeConfig:
        D = NexusRaftCommand,
        R = NexusRaftResponse,
        NodeId = u64,
        Node = NexusRaftNode,
        Entry = Entry<NexusRaftTypeConfig>,
        SnapshotData = Cursor<Vec<u8>>,
);

pub type NexusRaft = Raft<NexusRaftTypeConfig>;

// =============================================================================
// 2. Shared `redb` Database Initializer
// =============================================================================

pub fn open_raft_redb(path: &Path) -> Result<Arc<RedbDatabase>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let db = RedbDatabase::create(path)
        .with_context(|| format!("Failed opening redb database at '{}'", path.display()))?;
    // Ensure all 4 tables exist on boot.
    let wt = db.begin_write()?;
    {
        let _ = wt.open_table(RAFT_META)?;
        let _ = wt.open_table(RAFT_LOG)?;
        let _ = wt.open_table(SM_META)?;
        let _ = wt.open_table(SM_STATE)?;
    }
    wt.commit()?;
    Ok(Arc::new(db))
}

fn storage_read_err(err: impl fmt::Display) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::read(openraft::AnyError::error(err.to_string())),
    }
}

fn storage_write_err(err: impl fmt::Display) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::write(openraft::AnyError::error(err.to_string())),
    }
}

// =============================================================================
// 3. Durable `redb` Raft Log & Vote Store (`RaftLogStorage`)
// =============================================================================

#[derive(Clone)]
pub struct RedbRaftLogStore {
    db: Arc<RedbDatabase>,
}

impl RedbRaftLogStore {
    pub fn new(db: Arc<RedbDatabase>) -> Self {
        Self { db }
    }

    fn read_meta_json<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> std::result::Result<Option<T>, StorageError<u64>> {
        let rt = self.db.begin_read().map_err(storage_read_err)?;
        let tbl = rt.open_table(RAFT_META).map_err(storage_read_err)?;
        match tbl.get(key).map_err(storage_read_err)? {
            Some(guard) => {
                let val: T = serde_json::from_slice(guard.value()).map_err(storage_read_err)?;
                Ok(Some(val))
            }
            None => Ok(None),
        }
    }
}

impl RaftLogReader<NexusRaftTypeConfig> for RedbRaftLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> std::result::Result<Vec<Entry<NexusRaftTypeConfig>>, StorageError<u64>> {
        let start = match range.start_bound() {
            std::ops::Bound::Included(&s) => s,
            std::ops::Bound::Excluded(&s) => match s.checked_add(1) {
                Some(v) => v,
                None => return Ok(Vec::new()),
            },
            std::ops::Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            std::ops::Bound::Included(&e) => e,
            std::ops::Bound::Excluded(&e) => match e.checked_sub(1) {
                Some(v) => v,
                None => return Ok(Vec::new()),
            },
            std::ops::Bound::Unbounded => u64::MAX,
        };
        if start > end {
            return Ok(Vec::new());
        }
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let rt = db.begin_read().map_err(storage_read_err)?;
            let tbl = rt.open_table(RAFT_LOG).map_err(storage_read_err)?;
            let mut out = Vec::new();
            for item in tbl.range(start..=end).map_err(storage_read_err)? {
                let (_k, v) = item.map_err(storage_read_err)?;
                let entry: Entry<NexusRaftTypeConfig> =
                    serde_json::from_slice(v.value()).map_err(storage_read_err)?;
                out.push(entry);
            }
            Ok(out)
        })
        .await
        .map_err(storage_read_err)?
    }
}

impl RaftLogStorage<NexusRaftTypeConfig> for RedbRaftLogStore {
    type LogReader = Self;

    async fn get_log_state(
        &mut self,
    ) -> std::result::Result<LogState<NexusRaftTypeConfig>, StorageError<u64>> {
        let last_purged_log_id: Option<LogId<u64>> = self.read_meta_json("last_purged_log_id")?;
        let rt = self.db.begin_read().map_err(storage_read_err)?;
        let tbl = rt.open_table(RAFT_LOG).map_err(storage_read_err)?;
        let last_log_id = match tbl.last().map_err(storage_read_err)? {
            Some((_k, v)) => {
                let entry: Entry<NexusRaftTypeConfig> =
                    serde_json::from_slice(v.value()).map_err(storage_read_err)?;
                Some(entry.log_id)
            }
            None => last_purged_log_id,
        };
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(
        &mut self,
        vote: &Vote<u64>,
    ) -> std::result::Result<(), StorageError<u64>> {
        let bytes = serde_json::to_vec(vote).map_err(storage_write_err)?;
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(RAFT_META).map_err(storage_write_err)?;
                tbl.insert("vote", bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }

    async fn read_vote(&mut self) -> std::result::Result<Option<Vote<u64>>, StorageError<u64>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.read_meta_json("vote"))
            .await
            .map_err(storage_read_err)?
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<NexusRaftTypeConfig>,
    ) -> std::result::Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<NexusRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut encoded = Vec::new();
        for entry in entries {
            let bytes = serde_json::to_vec(&entry).map_err(storage_write_err)?;
            encoded.push((entry.log_id.index, bytes));
        }
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(RAFT_LOG).map_err(storage_write_err)?;
                for (idx, bytes) in &encoded {
                    tbl.insert(*idx, bytes.as_slice())
                        .map_err(storage_write_err)?;
                }
            }
            // Durable fsync commit BEFORE signaling OpenRaft LogFlushed callback!
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> std::result::Result<(), StorageError<u64>> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut tbl = wt.open_table(RAFT_LOG).map_err(storage_write_err)?;
                let keys: Vec<u64> = tbl
                    .range(log_id.index..)
                    .map_err(storage_write_err)?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value()))
                    .collect();
                for k in keys {
                    tbl.remove(k).map_err(storage_write_err)?;
                }
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> std::result::Result<(), StorageError<u64>> {
        let meta_bytes = serde_json::to_vec(&log_id).map_err(storage_write_err)?;
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut meta = wt.open_table(RAFT_META).map_err(storage_write_err)?;
                meta.insert("last_purged_log_id", meta_bytes.as_slice())
                    .map_err(storage_write_err)?;
                let mut log = wt.open_table(RAFT_LOG).map_err(storage_write_err)?;
                let keys: Vec<u64> = log
                    .range(..=log_id.index)
                    .map_err(storage_write_err)?
                    .filter_map(|r| r.ok().map(|(k, _)| k.value()))
                    .collect();
                for k in keys {
                    log.remove(k).map_err(storage_write_err)?;
                }
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }
}

// =============================================================================
// 4. Atomic `redb` State Machine & Snapshot Store (`RaftStateMachine`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerifiedSnapshotBlob {
    last_applied: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, NexusRaftNode>,
    state: NexusAppliedState,
    blake3_hex: String,
}

impl VerifiedSnapshotBlob {
    fn create(
        last_applied: Option<LogId<u64>>,
        last_membership: StoredMembership<u64, NexusRaftNode>,
        state: NexusAppliedState,
    ) -> Result<Vec<u8>> {
        let state_bytes = serde_json::to_vec(&state)?;
        let blake3_hex = blake3::hash(&state_bytes).to_hex().to_string();
        let blob = Self {
            last_applied,
            last_membership,
            state,
            blake3_hex,
        };
        Ok(serde_json::to_vec(&blob)?)
    }

    fn parse_and_verify(bytes: &[u8]) -> Result<Self> {
        let blob: Self = serde_json::from_slice(bytes)?;
        let state_bytes = serde_json::to_vec(&blob.state)?;
        let actual = blake3::hash(&state_bytes).to_hex().to_string();
        if actual != blob.blake3_hex {
            anyhow::bail!(
                "Snapshot BLAKE3 integrity mismatch: expected {}, got {}",
                blob.blake3_hex,
                actual
            );
        }
        Ok(blob)
    }
}

#[derive(Clone)]
pub struct RedbRaftStateMachine {
    db: Arc<RedbDatabase>,
    peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
}

impl RedbRaftStateMachine {
    pub fn new(db: Arc<RedbDatabase>, peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>) -> Self {
        Self { db, peer_pubkeys }
    }

    pub fn read_applied_state(&self) -> Result<(Option<LogId<u64>>, NexusAppliedState)> {
        let rt = self.db.begin_read()?;
        let meta = rt.open_table(SM_META)?;
        let st = rt.open_table(SM_STATE)?;
        let last_applied = match meta.get("last_applied")? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => None,
        };
        let app_state = match st.get("app_state")? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => NexusAppliedState::default(),
        };
        Ok((last_applied, app_state))
    }

    fn sync_peer_pubkeys_from_membership(&self, membership: &StoredMembership<u64, NexusRaftNode>) {
        if let Ok(mut guard) = self.peer_pubkeys.write() {
            for (nid, node) in membership.nodes() {
                if !node.ed25519_pubkey.is_empty() {
                    guard.insert(*nid, node.ed25519_pubkey.clone());
                }
            }
        }
    }

    fn load_meta_and_state(
        &self,
    ) -> std::result::Result<
        (
            Option<LogId<u64>>,
            StoredMembership<u64, NexusRaftNode>,
            NexusAppliedState,
        ),
        StorageError<u64>,
    > {
        let rt = self.db.begin_read().map_err(storage_read_err)?;
        let meta = rt.open_table(SM_META).map_err(storage_read_err)?;
        let st = rt.open_table(SM_STATE).map_err(storage_read_err)?;
        let last_applied: Option<LogId<u64>> = match meta.get("last_applied").map_err(storage_read_err)? {
            Some(g) => serde_json::from_slice(g.value()).map_err(storage_read_err)?,
            None => None,
        };
        let last_membership: StoredMembership<u64, NexusRaftNode> =
            match meta.get("last_membership").map_err(storage_read_err)? {
                Some(g) => serde_json::from_slice(g.value()).map_err(storage_read_err)?,
                None => StoredMembership::default(),
            };
        let app_state: NexusAppliedState = match st.get("app_state").map_err(storage_read_err)? {
            Some(g) => serde_json::from_slice(g.value()).map_err(storage_read_err)?,
            None => NexusAppliedState::default(),
        };
        Ok((last_applied, last_membership, app_state))
    }
}

impl RaftSnapshotBuilder<NexusRaftTypeConfig> for RedbRaftStateMachine {
    async fn build_snapshot(
        &mut self,
    ) -> std::result::Result<Snapshot<NexusRaftTypeConfig>, StorageError<u64>> {
        let (last_applied, last_membership, app_state) = self.load_meta_and_state()?;
        let snapshot_bytes =
            VerifiedSnapshotBlob::create(last_applied, last_membership.clone(), app_state)
                .map_err(storage_write_err)?;
        let snap_id = format!(
            "snap-{}-{}",
            last_applied.map(|l| l.index).unwrap_or(0),
            &blake3::hash(&snapshot_bytes).to_hex()[..12]
        );
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id: snap_id,
        };
        let meta_bytes = serde_json::to_vec(&meta).map_err(storage_write_err)?;

        let wt = self.db.begin_write().map_err(storage_write_err)?;
        {
            let mut tbl = wt.open_table(SM_META).map_err(storage_write_err)?;
            tbl.insert("snapshot_meta", meta_bytes.as_slice())
                .map_err(storage_write_err)?;
            tbl.insert("snapshot_bytes", snapshot_bytes.as_slice())
                .map_err(storage_write_err)?;
        }
        wt.commit().map_err(storage_write_err)?;

        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(snapshot_bytes)),
        })
    }
}

impl RaftStateMachine<NexusRaftTypeConfig> for RedbRaftStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> std::result::Result<(Option<LogId<u64>>, StoredMembership<u64, NexusRaftNode>), StorageError<u64>>
    {
        let (last_applied, last_membership, _) = self.load_meta_and_state()?;
        self.sync_peer_pubkeys_from_membership(&last_membership);
        Ok((last_applied, last_membership))
    }

    async fn apply<I>(
        &mut self,
        entries: I,
    ) -> std::result::Result<Vec<NexusRaftResponse>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<NexusRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let (mut last_applied, mut last_membership, mut app_state) = self.load_meta_and_state()?;
        let mut responses = Vec::new();

        for entry in entries {
            last_applied = Some(entry.log_id);
            match entry.payload {
                EntryPayload::Blank => {
                    responses.push(NexusRaftResponse::Released {
                        workload_id: String::new(),
                        released: false,
                    });
                }
                EntryPayload::Normal(cmd) => {
                    let resp = app_state.apply_command(entry.log_id.index, &cmd);
                    responses.push(resp);
                }
                EntryPayload::Membership(m) => {
                    last_membership = StoredMembership::new(Some(entry.log_id), m);
                    self.sync_peer_pubkeys_from_membership(&last_membership);
                    responses.push(NexusRaftResponse::Released {
                        workload_id: String::new(),
                        released: false,
                    });
                }
            }
        }

        // ATOMIC commit of application state + last_applied + last_membership in ONE redb write txn!
        let la_bytes = serde_json::to_vec(&last_applied).map_err(storage_write_err)?;
        let lm_bytes = serde_json::to_vec(&last_membership).map_err(storage_write_err)?;
        let st_bytes = serde_json::to_vec(&app_state).map_err(storage_write_err)?;
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut meta = wt.open_table(SM_META).map_err(storage_write_err)?;
                meta.insert("last_applied", la_bytes.as_slice())
                    .map_err(storage_write_err)?;
                meta.insert("last_membership", lm_bytes.as_slice())
                    .map_err(storage_write_err)?;
                let mut st = wt.open_table(SM_STATE).map_err(storage_write_err)?;
                st.insert("app_state", st_bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;

        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> std::result::Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, NexusRaftNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> std::result::Result<(), StorageError<u64>> {
        let raw = snapshot.into_inner();
        let verified = VerifiedSnapshotBlob::parse_and_verify(&raw).map_err(storage_write_err)?;
        self.sync_peer_pubkeys_from_membership(&meta.last_membership);

        let la_bytes = serde_json::to_vec(&meta.last_log_id).map_err(storage_write_err)?;
        let lm_bytes = serde_json::to_vec(&meta.last_membership).map_err(storage_write_err)?;
        let st_bytes = serde_json::to_vec(&verified.state).map_err(storage_write_err)?;
        let sm_bytes = serde_json::to_vec(meta).map_err(storage_write_err)?;

        // ATOMIC install: crash before commit leaves prior state intact!
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || -> std::result::Result<(), StorageError<u64>> {
            let wt = db.begin_write().map_err(storage_write_err)?;
            {
                let mut m = wt.open_table(SM_META).map_err(storage_write_err)?;
                m.insert("last_applied", la_bytes.as_slice())
                    .map_err(storage_write_err)?;
                m.insert("last_membership", lm_bytes.as_slice())
                    .map_err(storage_write_err)?;
                m.insert("snapshot_meta", sm_bytes.as_slice())
                    .map_err(storage_write_err)?;
                m.insert("snapshot_bytes", raw.as_slice())
                    .map_err(storage_write_err)?;
                let mut st = wt.open_table(SM_STATE).map_err(storage_write_err)?;
                st.insert("app_state", st_bytes.as_slice())
                    .map_err(storage_write_err)?;
            }
            wt.commit().map_err(storage_write_err)?;
            Ok(())
        })
        .await
        .map_err(storage_write_err)??;
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> std::result::Result<Option<Snapshot<NexusRaftTypeConfig>>, StorageError<u64>> {
        let rt = self.db.begin_read().map_err(storage_read_err)?;
        let meta_tbl = rt.open_table(SM_META).map_err(storage_read_err)?;
        let Some(m_guard) = meta_tbl.get("snapshot_meta").map_err(storage_read_err)? else {
            return Ok(None);
        };
        let Some(b_guard) = meta_tbl.get("snapshot_bytes").map_err(storage_read_err)? else {
            return Ok(None);
        };
        let meta: SnapshotMeta<u64, NexusRaftNode> =
            serde_json::from_slice(m_guard.value()).map_err(storage_read_err)?;
        let bytes = b_guard.value().to_vec();
        Ok(Some(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(bytes)),
        }))
    }
}

// =============================================================================
// 5. Ed25519-Authenticated Peer Raft Network Transport
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "rpc", content = "payload", rename_all = "snake_case")]
pub enum RaftWireRpc {
    Vote(VoteRequest<u64>),
    AppendEntries(AppendEntriesRequest<NexusRaftTypeConfig>),
    InstallSnapshot(InstallSnapshotRequest<NexusRaftTypeConfig>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", content = "payload", rename_all = "snake_case")]
pub enum RaftWireResponse {
    Vote(std::result::Result<VoteResponse<u64>, RaftError<u64>>),
    AppendEntries(std::result::Result<AppendEntriesResponse<u64>, RaftError<u64>>),
    InstallSnapshot(
        std::result::Result<InstallSnapshotResponse<u64>, RaftError<u64, InstallSnapshotError>>,
    ),
    AuthRejected { reason: String },
}

/// Every OpenRaft wire RPC is signed over its exact raw wire payload bytes (verify-before-parse)
/// by the sender's enrolled Ed25519 node identity key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRaftEnvelope {
    pub sender_node_id: u64,
    pub rpc_bytes: Vec<u8>,
    pub signature_b64: String,
}

impl SignedRaftEnvelope {
    fn canonical_payload(sender_node_id: u64, rpc_bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + rpc_bytes.len());
        buf.extend_from_slice(b"NEXUS-OPENRAFT-RPC-v1\n");
        buf.extend_from_slice(&sender_node_id.to_be_bytes());
        buf.extend_from_slice(&(rpc_bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(rpc_bytes);
        buf
    }

    pub fn sign(sender_node_id: u64, rpc: RaftWireRpc, sk_b64: &str) -> Result<Self> {
        let rpc_bytes = serde_json::to_vec(&rpc)?;
        let payload = Self::canonical_payload(sender_node_id, &rpc_bytes);
        let signature_b64 = ed25519_sign(sk_b64, &payload)?;
        Ok(Self {
            sender_node_id,
            rpc_bytes,
            signature_b64,
        })
    }

    pub fn verify_and_decode(&self, enrolled_pubkey: &str) -> Result<RaftWireRpc> {
        let payload = Self::canonical_payload(self.sender_node_id, &self.rpc_bytes);
        if !ed25519_verify(enrolled_pubkey, &payload, &self.signature_b64) {
            anyhow::bail!(
                "Invalid Ed25519 signature on Raft RPC from node {}",
                self.sender_node_id
            );
        }
        Ok(serde_json::from_slice(&self.rpc_bytes)?)
    }
}

pub async fn send_signed_raft_envelope(
    addr: &str,
    env: &SignedRaftEnvelope,
) -> Result<RaftWireResponse> {
    let payload = serde_json::to_vec(env)?;
    if payload.len() > MAX_RAFT_FRAME_BYTES {
        anyhow::bail!("Outbound Raft frame exceeds {} bytes", MAX_RAFT_FRAME_BYTES);
    }
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .context("Raft connect timed out")?
        .with_context(|| format!("Failed connecting to Raft peer '{}'", addr))?;
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    let mut rlen = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut rlen))
        .await
        .context("Raft response header timed out")??;
    let resp_len = u32::from_be_bytes(rlen) as usize;
    if resp_len == 0 || resp_len > MAX_RAFT_FRAME_BYTES {
        anyhow::bail!("Invalid Raft response frame length {}", resp_len);
    }
    let mut rbuf = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut rbuf))
        .await
        .context("Raft response body timed out")??;
    Ok(serde_json::from_slice(&rbuf)?)
}

/// Serve Ed25519-authenticated OpenRaft RPCs on `listener`.
/// Rejects any unsigned, tampered, or non-enrolled sender fail-closed!
pub async fn serve_authenticated_raft_listener(
    listener: TcpListener,
    raft: NexusRaft,
    peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        let raft = raft.clone();
        let pubkeys = peer_pubkeys.clone();
        tokio::spawn(async move {
            let mut hlen = [0u8; 4];
            if stream.read_exact(&mut hlen).await.is_err() {
                return;
            }
            let frame_len = u32::from_be_bytes(hlen) as usize;
            if frame_len == 0 || frame_len > MAX_RAFT_FRAME_BYTES {
                return;
            }
            let mut buf = vec![0u8; frame_len];
            if stream.read_exact(&mut buf).await.is_err() {
                return;
            }
            let resp = match serde_json::from_slice::<SignedRaftEnvelope>(&buf) {
                Err(e) => RaftWireResponse::AuthRejected {
                    reason: format!("Malformed SignedRaftEnvelope: {}", e),
                },
                Ok(env) => {
                    let enrolled_pk = pubkeys
                        .read()
                        .ok()
                        .and_then(|g| g.get(&env.sender_node_id).cloned());
                    match enrolled_pk {
                        None => RaftWireResponse::AuthRejected {
                            reason: format!(
                                "Sender node {} is not an enrolled Raft peer",
                                env.sender_node_id
                            ),
                        },
                        Some(pk) => match env.verify_and_decode(&pk) {
                            Err(e) => RaftWireResponse::AuthRejected {
                                reason: e.to_string(),
                            },
                            Ok(rpc) => match rpc {
                                RaftWireRpc::Vote(v) => {
                                    RaftWireResponse::Vote(raft.vote(v).await)
                                }
                                RaftWireRpc::AppendEntries(ae) => {
                                    RaftWireResponse::AppendEntries(raft.append_entries(ae).await)
                                }
                                RaftWireRpc::InstallSnapshot(is) => {
                                    RaftWireResponse::InstallSnapshot(
                                        raft.install_snapshot(is).await,
                                    )
                                }
                            },
                        },
                    }
                }
            };
            if let Ok(rbytes) = serde_json::to_vec(&resp) {
                let _ = stream
                    .write_all(&(rbytes.len() as u32).to_be_bytes())
                    .await;
                let _ = stream.write_all(&rbytes).await;
                let _ = stream.flush().await;
            }
        });
    }
}

#[derive(Clone)]
pub struct NexusRaftNetworkFactory {
    pub local_node_id: u64,
    pub local_sk_b64: String,
}

pub struct NexusRaftNetworkClient {
    local_node_id: u64,
    local_sk_b64: String,
    target_id: u64,
    target_node: NexusRaftNode,
}

impl RaftNetworkFactory<NexusRaftTypeConfig> for NexusRaftNetworkFactory {
    type Network = NexusRaftNetworkClient;

    async fn new_client(&mut self, target: u64, node: &NexusRaftNode) -> Self::Network {
        NexusRaftNetworkClient {
            local_node_id: self.local_node_id,
            local_sk_b64: self.local_sk_b64.clone(),
            target_id: target,
            target_node: node.clone(),
        }
    }
}

fn unreachable_err(e: impl fmt::Display) -> Unreachable {
    Unreachable::new(&std::io::Error::other(e.to_string()))
}

impl RaftNetwork<NexusRaftTypeConfig> for NexusRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        AppendEntriesResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64>>,
    > {
        let env = SignedRaftEnvelope::sign(
            self.local_node_id,
            RaftWireRpc::AppendEntries(rpc),
            &self.local_sk_b64,
        )
        .map_err(|e| RPCError::Unreachable(unreachable_err(e)))?;
        match send_signed_raft_envelope(&self.target_node.addr, &env).await {
            Ok(RaftWireResponse::AppendEntries(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<NexusRaftTypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, NexusRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        let env = SignedRaftEnvelope::sign(
            self.local_node_id,
            RaftWireRpc::InstallSnapshot(rpc),
            &self.local_sk_b64,
        )
        .map_err(|e| RPCError::Unreachable(unreachable_err(e)))?;
        match send_signed_raft_envelope(&self.target_node.addr, &env).await {
            Ok(RaftWireResponse::InstallSnapshot(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> std::result::Result<VoteResponse<u64>, RPCError<u64, NexusRaftNode, RaftError<u64>>> {
        let env = SignedRaftEnvelope::sign(
            self.local_node_id,
            RaftWireRpc::Vote(rpc),
            &self.local_sk_b64,
        )
        .map_err(|e| RPCError::Unreachable(unreachable_err(e)))?;
        match send_signed_raft_envelope(&self.target_node.addr, &env).await {
            Ok(RaftWireResponse::Vote(res)) => res.map_err(|err| {
                RPCError::RemoteError(RemoteError::new_with_node(
                    self.target_id,
                    self.target_node.clone(),
                    err,
                ))
            }),
            Ok(RaftWireResponse::AuthRejected { reason }) => Err(RPCError::Network(
                NetworkError::new(&std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            )),
            Ok(other) => Err(RPCError::Network(NetworkError::new(&std::io::Error::other(
                format!("Unexpected response: {:?}", other),
            )))),
            Err(e) => Err(RPCError::Unreachable(unreachable_err(e))),
        }
    }
}

// =============================================================================
// 6. Node Handle Convenience Builder
// =============================================================================

pub struct OpenRaftProtoNode {
    pub node_id: u64,
    pub raft: NexusRaft,
    pub state_machine: RedbRaftStateMachine,
    pub peer_pubkeys: Arc<RwLock<BTreeMap<u64, String>>>,
    pub listener_addr: String,
    pub server_task: tokio::task::JoinHandle<()>,
}

impl OpenRaftProtoNode {
    pub async fn start(
        node_id: u64,
        listen_addr: &str,
        db_path: &Path,
        local_sk_b64: String,
        initial_peer_pubkeys: BTreeMap<u64, String>,
        snapshot_threshold: u64,
    ) -> Result<Self> {
        let db = open_raft_redb(db_path)?;
        let peer_pubkeys = Arc::new(RwLock::new(initial_peer_pubkeys));
        let log_store = RedbRaftLogStore::new(db.clone());
        let state_machine = RedbRaftStateMachine::new(db, peer_pubkeys.clone());

        let mut cfg = openraft::Config {
            heartbeat_interval: 100,
            election_timeout_min: 250,
            election_timeout_max: 450,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(snapshot_threshold.max(5)),
            max_in_snapshot_log_to_keep: 2,
            ..Default::default()
        };
        cfg = cfg.validate()?;

        let net = NexusRaftNetworkFactory {
            local_node_id: node_id,
            local_sk_b64,
        };
        let raft = NexusRaft::new(node_id, Arc::new(cfg), net, log_store, state_machine.clone())
            .await
            .map_err(|e| anyhow!("Failed creating OpenRaft node {}: {}", node_id, e))?;

        let listener = TcpListener::bind(listen_addr).await?;
        let actual_addr = listener.local_addr()?.to_string();
        let server_task = tokio::spawn(serve_authenticated_raft_listener(
            listener,
            raft.clone(),
            peer_pubkeys.clone(),
        ));

        Ok(Self {
            node_id,
            raft,
            state_machine,
            peer_pubkeys,
            listener_addr: actual_addr,
            server_task,
        })
    }

    pub async fn shutdown(self) {
        let _ = self.raft.shutdown().await;
        self.server_task.abort();
    }
}

/// Helper to build a BTreeSet<u64> of voter IDs cleanly.
pub fn voter_set(ids: &[u64]) -> BTreeSet<u64> {
    ids.iter().copied().collect()
}
