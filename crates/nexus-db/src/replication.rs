//! Native Durable Write-Ahead Log (WAL) & Zero-Copy Binary Replication for `nexus-db`.
//!
//! Architectural responsibilities:
//! - **OpenRaft** supplies authoritative cluster leadership, monotonic `term`, membership, and
//!   fencing (ZERO OpenRaft log round trips per database write!).
//! - **`NexusDb`** owns its own persistent ACID WAL (`nexus_wal` + `nexus_wal_meta` inside the
//!   same `redb` database as `nexus_kv`), commits data + WAL frame in ONE atomic `redb` transaction,
//!   and replicates compact raw binary `WalFrame` buffers directly to peers with ZERO JSON/base64!

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

use crate::live::LiveAction;
use crate::storage::BatchOp;
use crate::NexusDb;

const WAL_FRAME_MAGIC: &[u8; 8] = b"NXDBWAL1";

/// Compact binary live-query event carried inside a `WalFrame` so followers fire `LIVE SELECT`
/// subscribers immediately on atomic WAL apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalLiveEvent {
    pub ns: String,
    pub db: String,
    pub table: String,
    pub action: LiveAction,
    /// Native `nexus_db::codec` encoded record payload (never JSON/base64).
    pub result_bytes: Vec<u8>,
}

/// Deterministic, term-fenced binary WAL frame representing ONE atomic `NexusDb` transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalFrame {
    pub term: u64,
    pub lsn: u64,
    pub ops: Vec<BatchOp>,
    pub live_events: Vec<WalLiveEvent>,
}

/// Outcome of applying a binary `WalFrame` on a follower replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalApplyStatus {
    Applied { term: u64, lsn: u64 },
    AlreadyApplied { local_lsn: u64 },
    Gap { expected_lsn: u64, received_lsn: u64 },
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > buf.len() {
        anyhow::bail!("Truncated binary WAL frame length");
    }
    let len = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + len > buf.len() {
        anyhow::bail!("Truncated binary WAL frame payload");
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn read_str<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str> {
    let b = read_bytes(buf, pos)?;
    std::str::from_utf8(b).map_err(|e| anyhow!("Invalid UTF-8 in WAL frame: {}", e))
}

impl WalFrame {
    /// Encode directly into compact little-endian binary framing (ZERO JSON, ZERO base64).
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut cap = 32usize;
        for op in &self.ops {
            cap += 9;
            match op {
                BatchOp::Put(k, v) => cap += k.len() + v.len(),
                BatchOp::Delete(k) => cap += k.len(),
            }
        }
        for ev in &self.live_events {
            cap += 17 + ev.ns.len() + ev.db.len() + ev.table.len() + ev.result_bytes.len();
        }
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(WAL_FRAME_MAGIC);
        out.extend_from_slice(&self.term.to_le_bytes());
        out.extend_from_slice(&self.lsn.to_le_bytes());
        out.extend_from_slice(&(self.ops.len() as u32).to_le_bytes());
        for op in &self.ops {
            match op {
                BatchOp::Put(k, v) => {
                    out.push(1u8);
                    push_bytes(&mut out, k);
                    push_bytes(&mut out, v);
                }
                BatchOp::Delete(k) => {
                    out.push(2u8);
                    push_bytes(&mut out, k);
                }
            }
        }
        out.extend_from_slice(&(self.live_events.len() as u32).to_le_bytes());
        for ev in &self.live_events {
            let tag = match ev.action {
                LiveAction::Create => 1u8,
                LiveAction::Update => 2u8,
                LiveAction::Delete => 3u8,
            };
            out.push(tag);
            push_bytes(&mut out, ev.ns.as_bytes());
            push_bytes(&mut out, ev.db.as_bytes());
            push_bytes(&mut out, ev.table.as_bytes());
            push_bytes(&mut out, &ev.result_bytes);
        }
        out
    }

    /// Decode a compact binary `WalFrame` from a borrowed slice.
    pub fn decode_binary(buf: &[u8]) -> Result<Self> {
        if buf.len() < 28 || &buf[..8] != WAL_FRAME_MAGIC {
            anyhow::bail!("Invalid Nexus-DB binary WAL frame header");
        }
        let term = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let lsn = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let op_count = u32::from_le_bytes(buf[24..28].try_into().unwrap()) as usize;
        let mut pos = 28usize;

        let mut ops = Vec::with_capacity(op_count.min(65_536));
        for _ in 0..op_count {
            if pos >= buf.len() {
                anyhow::bail!("Truncated WAL op tag");
            }
            let tag = buf[pos];
            pos += 1;
            match tag {
                1 => {
                    let k = read_bytes(buf, &mut pos)?.to_vec();
                    let v = read_bytes(buf, &mut pos)?.to_vec();
                    ops.push(BatchOp::Put(k, v));
                }
                2 => {
                    let k = read_bytes(buf, &mut pos)?.to_vec();
                    ops.push(BatchOp::Delete(k));
                }
                other => anyhow::bail!("Unknown WAL op tag {}", other),
            }
        }

        if pos + 4 > buf.len() {
            anyhow::bail!("Truncated WAL live_events count");
        }
        let ev_count = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let mut live_events = Vec::with_capacity(ev_count.min(4096));
        for _ in 0..ev_count {
            if pos >= buf.len() {
                anyhow::bail!("Truncated WAL live event tag");
            }
            let action = match buf[pos] {
                1 => LiveAction::Create,
                2 => LiveAction::Update,
                3 => LiveAction::Delete,
                other => anyhow::bail!("Unknown WAL live action tag {}", other),
            };
            pos += 1;
            let ns = read_str(buf, &mut pos)?.to_string();
            let db = read_str(buf, &mut pos)?.to_string();
            let table = read_str(buf, &mut pos)?.to_string();
            let result_bytes = read_bytes(buf, &mut pos)?.to_vec();
            live_events.push(WalLiveEvent {
                ns,
                db,
                table,
                action,
                result_bytes,
            });
        }

        Ok(Self {
            term,
            lsn,
            ops,
            live_events,
        })
    }
}

/// Encode multiple raw binary WAL frames into one batched binary stream (`NXDBWLB1`).
pub fn encode_wal_batch(frames: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let total: usize = 12 + frames.iter().map(|(_, f)| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"NXDBWLB1");
    out.extend_from_slice(&(frames.len() as u32).to_le_bytes());
    for (_, f) in frames {
        push_bytes(&mut out, f);
    }
    out
}

/// Borrowed zero-copy iterator/parser returning slices for each binary WAL frame in a batch!
pub fn decode_wal_batch_borrowed(buf: &[u8]) -> Result<Vec<&[u8]>> {
    if buf.len() < 12 || &buf[..8] != b"NXDBWLB1" {
        anyhow::bail!("Invalid Nexus-DB WAL batch header");
    }
    let count = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut slices = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        slices.push(read_bytes(buf, &mut pos)?);
    }
    Ok(slices)
}

// =============================================================================
// Legacy In-Process SurrealQL ReplicationLog (kept intact for existing crate tests)
// =============================================================================

/// A single replicated WAL mutation entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalEntry {
    pub term: u64,
    pub index: u64,
    pub ns: String,
    pub db: String,
    pub surql: String,
}

/// Thread-safe Raft-style append-only replication log.
#[derive(Clone, Default)]
pub struct ReplicationLog {
    inner: Arc<RwLock<ReplicationState>>,
}

#[derive(Default)]
struct ReplicationState {
    current_term: u64,
    commit_index: u64,
    entries: Vec<WalEntry>,
}

impl ReplicationLog {
    pub fn new(initial_term: u64) -> Self {
        Self {
            inner: Arc::new(RwLock::new(ReplicationState {
                current_term: initial_term.max(1),
                commit_index: 0,
                entries: Vec::new(),
            })),
        }
    }

    /// Leader executes `surql` locally on `db` and atomically appends a `(term, index)` WAL entry.
    pub fn replicate_write(
        &self,
        db: &NexusDb,
        ns: &str,
        database: &str,
        surql: &str,
    ) -> Result<WalEntry> {
        let _ = db.query_scoped(ns, database, surql, vec![])?;
        let mut st = self.inner.write().unwrap();
        let next_index = st.entries.len() as u64 + 1;
        let entry = WalEntry {
            term: st.current_term,
            index: next_index,
            ns: ns.to_string(),
            db: database.to_string(),
            surql: surql.to_string(),
        };
        st.entries.push(entry.clone());
        st.commit_index = next_index;
        Ok(entry)
    }

    /// Return all committed WAL entries strictly after `after_index` for follower catch-up.
    pub fn entries_since(&self, after_index: u64) -> Vec<WalEntry> {
        let st = self.inner.read().unwrap();
        st.entries
            .iter()
            .filter(|e| e.index > after_index)
            .cloned()
            .collect()
    }

    pub fn commit_index(&self) -> u64 {
        self.inner.read().unwrap().commit_index
    }

    pub fn current_term(&self) -> u64 {
        self.inner.read().unwrap().current_term
    }

    /// Advance term (e.g., on leader election).
    pub fn advance_term(&self, new_term: u64) {
        let mut st = self.inner.write().unwrap();
        if new_term > st.current_term {
            st.current_term = new_term;
        }
    }

    /// Follower applies a contiguous batch of leader WAL entries to its local `NexusDb`.
    pub fn apply_to_follower(&self, follower_db: &NexusDb, entries: &[WalEntry]) -> Result<u64> {
        let mut st = self.inner.write().unwrap();
        for entry in entries {
            let expected = st.entries.len() as u64 + 1;
            if entry.index < expected {
                continue; // Idempotent replay skip
            }
            if entry.index > expected {
                return Err(anyhow!(
                    "WAL gap detected: expected index {}, got {} (request snapshot sync)",
                    expected,
                    entry.index
                ));
            }
            if entry.term > st.current_term {
                st.current_term = entry.term;
            }
            let _ = follower_db.query_scoped(&entry.ns, &entry.db, &entry.surql, vec![])?;
            st.entries.push(entry.clone());
            st.commit_index = entry.index;
        }
        Ok(st.commit_index)
    }
}
