use anyhow::Result;
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::RwLock;

const KV_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("nexus_kv");
const WAL_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("nexus_wal");
const WAL_META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("nexus_wal_meta");

/// Keyspace prefixes matching the ordered B-tree layout in the `nexus-db` architecture.
pub const PREFIX_TABLE_META: u8 = 0x01;
pub const PREFIX_RECORD: u8 = 0x02;
pub const PREFIX_EDGE_OUT: u8 = 0x03;
pub const PREFIX_EDGE_IN: u8 = 0x04;
pub const PREFIX_INDEX: u8 = 0x05;
pub const PREFIX_FTS: u8 = 0x06;
pub const PREFIX_VEC: u8 = 0x07;
pub const PREFIX_CELL_KV: u8 = 0x08;
pub const PREFIX_FIELD_META: u8 = 0x09;
pub const PREFIX_INDEX_META: u8 = 0x0A;
pub const PREFIX_EVENT_META: u8 = 0x0B;
pub const PREFIX_FUNCTION_META: u8 = 0x0C;
pub const PREFIX_CHANGEFEED: u8 = 0x0D;
pub const PREFIX_VERSION: u8 = 0x0E;
pub const PREFIX_BUCKET_META: u8 = 0x0F;
pub const PREFIX_FILE_BLOB: u8 = 0x10;
pub const PREFIX_USER_META: u8 = 0x11;
pub const PREFIX_ACCESS_META: u8 = 0x12;
pub const PREFIX_ANALYZER_META: u8 = 0x13;
pub const PREFIX_PARAM_META: u8 = 0x14;
pub const PREFIX_SEQUENCE_META: u8 = 0x15;
pub const PREFIX_API_META: u8 = 0x16;
pub const PREFIX_MODULE_META: u8 = 0x17;
pub const PREFIX_BEARER_GRANT: u8 = 0x18;
pub const PREFIX_VEC_GRAPH: u8 = 0x19;

/// Build a `\x00`-delimited ordered binary key for prefix scans.
pub fn encode_key(prefix: u8, parts: &[&str]) -> Vec<u8> {
    let cap: usize = 1 + parts.iter().map(|p| p.len() + 1).sum::<usize>();
    let mut buf = Vec::with_capacity(cap);
    buf.push(prefix);
    for p in parts {
        buf.extend_from_slice(p.as_bytes());
        buf.push(0x00);
    }
    buf
}

/// Synchronous ordered KV storage backend (implemented by `MemStorage`, `RedbStorage`, and `StagingOverlay`).
pub trait StorageBackend: Send + Sync {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&self, key: &[u8]) -> Result<bool>;
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;
    fn apply_batch(&self, ops: Vec<BatchOp>) -> Result<()>;

    /// Zero-copy borrowed read helper: runs `f` directly against a borrowed `&[u8]` slice
    /// (on `RedbStorage`, directly against `redb`'s memory-mapped guard without allocating a `Vec<u8>`).
    fn get_borrowed(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool> {
        match self.get(key)? {
            Some(v) => {
                f(&v);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Atomically apply `ops` to `nexus_kv` AND persist the binary WAL frame at `(term, lsn)`
    /// in a single ACID transaction (one WAL, zero double-writes!).
    fn commit_wal_frame(&self, term: u64, lsn: u64, frame_bytes: &[u8], ops: &[BatchOp]) -> Result<()>;

    /// Return current durable WAL `(term, lsn)` head.
    fn wal_head(&self) -> Result<(u64, u64)>;

    /// Read all persisted binary WAL frames with `lsn > after_lsn` in ascending LSN order.
    fn read_wal_since(&self, after_lsn: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>>;

    /// Return the lowest retained WAL LSN currently stored on disk/memory, if any.
    fn wal_oldest_lsn(&self) -> Result<Option<u64>>;

    /// Prune retained WAL frames with `lsn <= up_to_lsn` (preserving `wal_head` metadata).
    fn prune_wal_through(&self, up_to_lsn: u64) -> Result<usize>;

    /// Export a compact binary snapshot of `(term, lsn, all nexus_kv entries)`.
    fn export_binary_snapshot(&self) -> Result<Vec<u8>>;

    /// Atomically replace `nexus_kv` and reset WAL head `(term, lsn)` from a verified binary snapshot.
    fn install_binary_snapshot(&self, snapshot_bytes: &[u8]) -> Result<(u64, u64)>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// Encode `(term, lsn, entries)` into a compact zero-overhead binary snapshot (no JSON/base64).
fn encode_binary_snapshot(term: u64, lsn: u64, entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut cap = 24usize;
    for (k, v) in entries {
        cap += 8 + k.len() + v.len();
    }
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(b"NXDBSNAP");
    out.extend_from_slice(&term.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (k, v) in entries {
        out.extend_from_slice(&(k.len() as u32).to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// Borrowed zero-copy parser over a binary snapshot buffer yielding `(term, lsn, Vec<(&[u8], &[u8])>)`.
fn decode_binary_snapshot_borrowed(
    bytes: &[u8],
) -> Result<(u64, u64, Vec<(&[u8], &[u8])>)> {
    if bytes.len() < 32 || &bytes[..8] != b"NXDBSNAP" {
        anyhow::bail!("Invalid Nexus-DB binary snapshot header");
    }
    let term = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let lsn = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let count = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) as usize;
    let mut pos = 32usize;
    let mut entries = Vec::with_capacity(count.min(65_536));
    for _ in 0..count {
        if pos + 4 > bytes.len() {
            anyhow::bail!("Truncated Nexus-DB snapshot key length");
        }
        let klen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + klen + 4 > bytes.len() {
            anyhow::bail!("Truncated Nexus-DB snapshot key/val header");
        }
        let k = &bytes[pos..pos + klen];
        pos += klen;
        let vlen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + vlen > bytes.len() {
            anyhow::bail!("Truncated Nexus-DB snapshot value payload");
        }
        let v = &bytes[pos..pos + vlen];
        pos += vlen;
        entries.push((k, v));
    }
    Ok((term, lsn, entries))
}

/// Borrowed transactional staging overlay capturing exact deterministic `BatchOp` writesets
/// without mutating the underlying `StorageBackend` until atomic WAL+data commit!
pub struct StagingOverlay<'a> {
    base: &'a dyn StorageBackend,
    writes: RwLock<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
}

impl<'a> StagingOverlay<'a> {
    pub fn new(base: &'a dyn StorageBackend) -> Self {
        Self {
            base,
            writes: RwLock::new(BTreeMap::new()),
        }
    }

    /// Consume the staging overlay and yield its exact canonical `Vec<BatchOp>`.
    pub fn into_batch_ops(self) -> Vec<BatchOp> {
        let map = self.writes.into_inner().unwrap_or_else(|e| e.into_inner());
        map.into_iter()
            .map(|(k, v_opt)| match v_opt {
                Some(v) => BatchOp::Put(k, v),
                None => BatchOp::Delete(k),
            })
            .collect()
    }
}

impl StorageBackend for StagingOverlay<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.writes.read().unwrap().get(key) {
            return Ok(entry.clone());
        }
        self.base.get(key)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.writes
            .write()
            .unwrap()
            .insert(key.to_vec(), Some(value.to_vec()));
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<bool> {
        let existed = self.get(key)?.is_some();
        self.writes.write().unwrap().insert(key.to_vec(), None);
        Ok(existed)
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> =
            self.base.scan_prefix(prefix)?.into_iter().collect();
        let guard = self.writes.read().unwrap();
        for (k, v_opt) in guard.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) {
                break;
            }
            match v_opt {
                Some(v) => {
                    merged.insert(k.clone(), v.clone());
                }
                None => {
                    merged.remove(k);
                }
            }
        }
        Ok(merged.into_iter().collect())
    }

    fn apply_batch(&self, ops: Vec<BatchOp>) -> Result<()> {
        let mut guard = self.writes.write().unwrap();
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    guard.insert(k, Some(v));
                }
                BatchOp::Delete(k) => {
                    guard.insert(k, None);
                }
            }
        }
        Ok(())
    }

    fn commit_wal_frame(&self, _t: u64, _l: u64, _f: &[u8], _o: &[BatchOp]) -> Result<()> {
        anyhow::bail!("commit_wal_frame not supported on ephemeral StagingOverlay")
    }

    fn wal_head(&self) -> Result<(u64, u64)> {
        self.base.wal_head()
    }

    fn read_wal_since(&self, after_lsn: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        self.base.read_wal_since(after_lsn, limit)
    }

    fn wal_oldest_lsn(&self) -> Result<Option<u64>> {
        self.base.wal_oldest_lsn()
    }

    fn prune_wal_through(&self, _up_to_lsn: u64) -> Result<usize> {
        anyhow::bail!("prune_wal_through not supported on ephemeral StagingOverlay")
    }

    fn export_binary_snapshot(&self) -> Result<Vec<u8>> {
        self.base.export_binary_snapshot()
    }

    fn install_binary_snapshot(&self, _snapshot_bytes: &[u8]) -> Result<(u64, u64)> {
        anyhow::bail!("install_binary_snapshot not supported on ephemeral StagingOverlay")
    }
}

/// In-memory ordered `BTreeMap` backend (instant startup for tests and ephemeral elastic cells).
pub struct MemStorage {
    map: RwLock<BTreeMap<Vec<u8>, Vec<u8>>>,
    wal: RwLock<(u64, u64, BTreeMap<u64, Vec<u8>>)>,
}

impl MemStorage {
    pub fn new() -> Self {
        Self {
            map: RwLock::new(BTreeMap::new()),
            wal: RwLock::new((0, 0, BTreeMap::new())),
        }
    }
}

impl Default for MemStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageBackend for MemStorage {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let guard = self.map.read().unwrap();
        Ok(guard.get(key).cloned())
    }

    fn get_borrowed(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool> {
        let guard = self.map.read().unwrap();
        if let Some(v) = guard.get(key) {
            f(v);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let mut guard = self.map.write().unwrap();
        guard.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<bool> {
        let mut guard = self.map.write().unwrap();
        Ok(guard.remove(key).is_some())
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let guard = self.map.read().unwrap();
        let mut out = Vec::new();
        for (k, v) in guard.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) {
                break;
            }
            out.push((k.clone(), v.clone()));
        }
        Ok(out)
    }

    fn apply_batch(&self, ops: Vec<BatchOp>) -> Result<()> {
        let mut guard = self.map.write().unwrap();
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    guard.insert(k, v);
                }
                BatchOp::Delete(k) => {
                    guard.remove(&k);
                }
            }
        }
        Ok(())
    }

    fn commit_wal_frame(&self, term: u64, lsn: u64, frame_bytes: &[u8], ops: &[BatchOp]) -> Result<()> {
        let mut map = self.map.write().unwrap();
        let mut wal = self.wal.write().unwrap();
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    map.insert(k.clone(), v.clone());
                }
                BatchOp::Delete(k) => {
                    map.remove(k);
                }
            }
        }
        wal.0 = wal.0.max(term);
        wal.1 = wal.1.max(lsn);
        wal.2.insert(lsn, frame_bytes.to_vec());
        Ok(())
    }

    fn wal_head(&self) -> Result<(u64, u64)> {
        let wal = self.wal.read().unwrap();
        Ok((wal.0, wal.1))
    }

    fn read_wal_since(&self, after_lsn: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        let wal = self.wal.read().unwrap();
        Ok(wal
            .2
            .range((after_lsn.saturating_add(1))..)
            .take(limit.max(1))
            .map(|(k, v)| (*k, v.clone()))
            .collect())
    }

    fn wal_oldest_lsn(&self) -> Result<Option<u64>> {
        let wal = self.wal.read().unwrap();
        Ok(wal.2.keys().next().copied())
    }

    fn prune_wal_through(&self, up_to_lsn: u64) -> Result<usize> {
        let mut wal = self.wal.write().unwrap();
        let keys: Vec<u64> = wal.2.range(..=up_to_lsn).map(|(k, _)| *k).collect();
        let n = keys.len();
        for k in keys {
            wal.2.remove(&k);
        }
        Ok(n)
    }

    fn export_binary_snapshot(&self) -> Result<Vec<u8>> {
        let map = self.map.read().unwrap();
        let wal = self.wal.read().unwrap();
        let entries: Vec<(Vec<u8>, Vec<u8>)> =
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        Ok(encode_binary_snapshot(wal.0, wal.1, &entries))
    }

    fn install_binary_snapshot(&self, snapshot_bytes: &[u8]) -> Result<(u64, u64)> {
        let (term, lsn, entries) = decode_binary_snapshot_borrowed(snapshot_bytes)?;
        let mut map = self.map.write().unwrap();
        let mut wal = self.wal.write().unwrap();
        map.clear();
        for (k, v) in entries {
            map.insert(k.to_vec(), v.to_vec());
        }
        wal.0 = term;
        wal.1 = lsn;
        wal.2.clear();
        Ok((term, lsn))
    }
}

/// Pure-Rust ACID MVCC B-tree disk backend powered by `redb` with unified atomic WAL (`nexus_wal`).
pub struct RedbStorage {
    db: RedbDatabase,
}

impl RedbStorage {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = RedbDatabase::create(path)?;
        // Ensure KV, WAL, and WAL metadata tables exist on first open
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(KV_TABLE)?;
            let _ = write_txn.open_table(WAL_TABLE)?;
            let _ = write_txn.open_table(WAL_META_TABLE)?;
        }
        write_txn.commit()?;
        Ok(Self { db })
    }
}

impl StorageBackend for RedbStorage {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(KV_TABLE)?;
        Ok(table.get(key)?.map(|v| v.value().to_vec()))
    }

    fn get_borrowed(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(KV_TABLE)?;
        if let Some(guard) = table.get(key)? {
            f(guard.value());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(KV_TABLE)?;
            table.insert(key, value)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<bool> {
        let write_txn = self.db.begin_write()?;
        let existed = {
            let mut table = write_txn.open_table(KV_TABLE)?;
            let res = table.remove(key)?.is_some();
            res
        };
        write_txn.commit()?;
        Ok(existed)
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(KV_TABLE)?;
        let mut out = Vec::new();
        for item in table.range(prefix..)? {
            let (k, v) = item?;
            let kb = k.value();
            if !kb.starts_with(prefix) {
                break;
            }
            out.push((kb.to_vec(), v.value().to_vec()));
        }
        Ok(out)
    }

    fn apply_batch(&self, ops: Vec<BatchOp>) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(KV_TABLE)?;
            for op in ops {
                match op {
                    BatchOp::Put(k, v) => {
                        table.insert(k.as_slice(), v.as_slice())?;
                    }
                    BatchOp::Delete(k) => {
                        let _ = table.remove(k.as_slice())?;
                    }
                }
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    fn commit_wal_frame(&self, term: u64, lsn: u64, frame_bytes: &[u8], ops: &[BatchOp]) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut kv_tbl = write_txn.open_table(KV_TABLE)?;
            for op in ops {
                match op {
                    BatchOp::Put(k, v) => {
                        kv_tbl.insert(k.as_slice(), v.as_slice())?;
                    }
                    BatchOp::Delete(k) => {
                        let _ = kv_tbl.remove(k.as_slice())?;
                    }
                }
            }
            let mut wal_tbl = write_txn.open_table(WAL_TABLE)?;
            wal_tbl.insert(lsn, frame_bytes)?;
            let mut meta_tbl = write_txn.open_table(WAL_META_TABLE)?;
            let cur_term = meta_tbl.get("term")?.map(|g| g.value()).unwrap_or(0);
            let cur_lsn = meta_tbl.get("lsn")?.map(|g| g.value()).unwrap_or(0);
            meta_tbl.insert("term", cur_term.max(term))?;
            meta_tbl.insert("lsn", cur_lsn.max(lsn))?;
        }
        write_txn.commit()?;
        Ok(())
    }

    fn wal_head(&self) -> Result<(u64, u64)> {
        let read_txn = self.db.begin_read()?;
        let meta_tbl = read_txn.open_table(WAL_META_TABLE)?;
        let term = meta_tbl.get("term")?.map(|g| g.value()).unwrap_or(0);
        let lsn = meta_tbl.get("lsn")?.map(|g| g.value()).unwrap_or(0);
        Ok((term, lsn))
    }

    fn read_wal_since(&self, after_lsn: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        let read_txn = self.db.begin_read()?;
        let wal_tbl = read_txn.open_table(WAL_TABLE)?;
        let start = after_lsn.saturating_add(1);
        let mut out = Vec::new();
        for item in wal_tbl.range(start..)? {
            let (k, v) = item?;
            out.push((k.value(), v.value().to_vec()));
            if out.len() >= limit.max(1) {
                break;
            }
        }
        Ok(out)
    }

    fn wal_oldest_lsn(&self) -> Result<Option<u64>> {
        let read_txn = self.db.begin_read()?;
        let wal_tbl = read_txn.open_table(WAL_TABLE)?;
        let oldest = wal_tbl.first()?.map(|(k, _)| k.value());
        Ok(oldest)
    }

    fn prune_wal_through(&self, up_to_lsn: u64) -> Result<usize> {
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut wal_tbl = write_txn.open_table(WAL_TABLE)?;
            let mut to_del = Vec::new();
            for item in wal_tbl.range(..=up_to_lsn)? {
                let (k, _) = item?;
                to_del.push(k.value());
            }
            for k in &to_del {
                let _ = wal_tbl.remove(*k)?;
            }
            to_del.len()
        };
        write_txn.commit()?;
        Ok(removed)
    }

    fn export_binary_snapshot(&self) -> Result<Vec<u8>> {
        let read_txn = self.db.begin_read()?;
        let meta_tbl = read_txn.open_table(WAL_META_TABLE)?;
        let term = meta_tbl.get("term")?.map(|g| g.value()).unwrap_or(0);
        let lsn = meta_tbl.get("lsn")?.map(|g| g.value()).unwrap_or(0);
        let kv_tbl = read_txn.open_table(KV_TABLE)?;
        let mut entries = Vec::new();
        for item in kv_tbl.iter()? {
            let (k, v) = item?;
            entries.push((k.value().to_vec(), v.value().to_vec()));
        }
        Ok(encode_binary_snapshot(term, lsn, &entries))
    }

    fn install_binary_snapshot(&self, snapshot_bytes: &[u8]) -> Result<(u64, u64)> {
        let (term, lsn, entries) = decode_binary_snapshot_borrowed(snapshot_bytes)?;
        let write_txn = self.db.begin_write()?;
        {
            // Clear existing KV & stale WAL, then install exact borrowed snapshot slices atomically
            let _ = write_txn.delete_table(KV_TABLE);
            let _ = write_txn.delete_table(WAL_TABLE);
            let mut kv_tbl = write_txn.open_table(KV_TABLE)?;
            for (k, v) in entries {
                kv_tbl.insert(k, v)?;
            }
            let _ = write_txn.open_table(WAL_TABLE)?;
            let mut meta_tbl = write_txn.open_table(WAL_META_TABLE)?;
            meta_tbl.insert("term", term)?;
            meta_tbl.insert("lsn", lsn)?;
        }
        write_txn.commit()?;
        Ok((term, lsn))
    }
}
