use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::observability::global_metrics;
use crate::storage::BlobBridge;

const OWNERSHIP_LEDGER_KEY: &str = "ownership.json";
const RECONCILIATION_STATE_KEY: &str = "reconciliation.json";
const MAX_CAS_RETRIES: usize = 8;

/// Durable boot/restart reconciliation flag persisted in `BlobBridge`.
/// Normal runtime operation uses deterministic 3-state ownership `Drop` (zero GC).
/// On startup, if `gc_pending == false`, reconciliation is an instant O(1) no-op.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconciliationState {
    pub gc_pending: bool,
    pub gc_running: bool,
    pub gc_completed_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Summary returned by `CasStore::scrub_and_repair_bucket`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubRepairReport {
    pub scanned: usize,
    pub verified: usize,
    pub corrupted: usize,
    pub repaired: usize,
    pub unrecoverable: Vec<String>,
}

/// Summary returned by `CasStore::reconcile_on_boot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconciliationReport {
    pub skipped: bool,
    pub tx_replayed: usize,
    pub expired_claims_recovered: usize,
    pub orphans_reclaimed: usize,
    pub completed_generation: u64,
}

/// Recoverable ownership transaction record persisted before publishing a manifest transition.
/// Self-describing (`target_manifest_key`, `target_version`) so `reconcile_on_boot` can
/// deterministically roll forward or roll back even if power failed before `gc_pending` was set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnershipTx {
    pub tx_id: String,
    pub owner_id: String,
    pub target_manifest_key: String,
    pub target_version: u64,
    pub acquired_cids: Vec<String>,
    pub prev_cids: Vec<String>,
    pub created_at_ms: u64,
}

/// Default crash-recovery TTL for stale `DeleteClaim`s (30 seconds).
pub const DEFAULT_DELETE_CLAIM_TTL_MS: u64 = 30_000;
/// Default distributed execution lease duration (30 seconds, renewable via heartbeat).
pub const DEFAULT_EXECUTION_LEASE_TTL_MS: u64 = 30_000;

/// Typed fail-fast error returned when an operation attempts to acquire ownership of a CID
/// that is currently in the durable `Deleting` state (after CAS 1 claim, before CAS 2 finalize).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobDeletingConflict {
    pub cid: String,
    pub claim_generation: u64,
}

impl std::fmt::Display for BlobDeletingConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BlobDeletingConflict: CID '{}' is currently under durable deletion claim (gen={})",
            self.cid, self.claim_generation
        )
    }
}

impl std::error::Error for BlobDeletingConflict {}

/// Durable deletion claim preventing any new owner acquisition while physical deletion is in flight.
/// Survives process crashes so another node can idempotently finish deletion once expired.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteClaim {
    pub generation: u64,
    pub holder: String,
    pub claimed_at_ms: u64,
}

/// 3-State Durable Rust-Inspired Ownership Ledger:
/// 1. `Live` (`owners[cid]` non-empty): borrowed; cannot be deleted.
/// 2. `Tombstoned` (`pending_delete[cid] = gen`): zero owners; revivable by `acquire_owner`.
/// 3. `Deleting` (`deleting[cid] = DeleteClaim`): hard barrier; `acquire_owner` fails fast with
///    `BlobDeletingConflict`, physical deletion runs under this claim, and CAS 2 finalizes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlobOwnershipTable {
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub owners: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub pending_delete: BTreeMap<String, u64>,
    #[serde(default)]
    pub deleting: BTreeMap<String, DeleteClaim>,
}

/// Distributed single-writer execution lease with a strictly monotonic `fencing_token`.
/// Stored atomically via CAS in `BlobBridge` so stale holders that pause past `expires_at_ms`
/// are rejected by the commit path even if they resume later.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionLease {
    pub holder: String,
    pub fencing_token: u64,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Shared atomic storage primitive built on `BlobBridge`:
/// - **Versioned CAS Manifest Commits:** Atomic compare-and-swap via `put_object_cas`.
/// - **Verified Content-Addressed Blobs:** BLAKE3 verification on every read.
/// - **3-State Race-Free Ownership (`Live` -> `Tombstoned` -> `Deleting`):** Fail-fast
///   `BlobDeletingConflict` barrier and crash-recoverable deletion claims.
/// - **Fenced Distributed Execution Leases:** Renewable CAS leases with monotonic fencing tokens.
#[derive(Clone)]
pub struct CasStore {
    blobs: Arc<BlobBridge>,
}

impl CasStore {
    pub fn new(blobs: Arc<BlobBridge>) -> Self {
        Self { blobs }
    }

    pub fn blobs(&self) -> &Arc<BlobBridge> {
        &self.blobs
    }

    /// Read a JSON manifest and its current CAS ETag (if present).
    pub async fn read_manifest<T: DeserializeOwned>(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Option<(T, String)>> {
        global_metrics().inc_blob_read();
        let Some(meta) = self.blobs.head_object(bucket, key).await? else {
            return Ok(None);
        };
        let Some(bytes) = self.blobs.get_object(bucket, key).await? else {
            return Ok(None);
        };
        let val: T = serde_json::from_slice(&bytes)
            .with_context(|| format!("Corrupted JSON manifest '{}/{}'", bucket, key))?;
        Ok(Some((val, meta.etag)))
    }

    /// Atomically commit a JSON manifest using Compare-And-Swap (`expected_etag`).
    pub async fn commit_manifest_cas<T: Serialize>(
        &self,
        bucket: &str,
        key: &str,
        value: &T,
        expected_etag: Option<&str>,
    ) -> Result<String> {
        let _ = self.blobs.create_bucket(bucket).await;
        let bytes = Bytes::from(serde_json::to_vec(value)?);
        let if_none_match = expected_etag.is_none();
        match self
            .blobs
            .put_object_cas(bucket, key, bytes, expected_etag, if_none_match)
            .await
        {
            Ok(new_etag) => {
                global_metrics().inc_blob_write();
                Ok(new_etag)
            }
            Err(e) => {
                if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                    .is_some()
                {
                    global_metrics().inc_cas_conflict();
                }
                Err(e)
            }
        }
    }

    /// Store an immutable content-addressed blob under `<prefix><blake3_cid>` and return its CID.
    /// Note: writing bytes alone does NOT grant ownership; callers must still acquire ownership
    /// through the durable ledger protocol (`acquire_owner` / `transfer_manifest_ownership`).
    pub async fn put_verified_blob(
        &self,
        bucket: &str,
        prefix: &str,
        bytes: Bytes,
    ) -> Result<String> {
        let _ = self.blobs.create_bucket(bucket).await;
        let cid = blake3::hash(&bytes).to_hex().to_string();
        // Check if CID is actively under a durable Deleting claim; fail fast rather than racing
        if let Some((table, _)) = self
            .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
            .await?
        {
            if let Some(claim) = table.deleting.get(&cid) {
                return Err(anyhow::Error::new(BlobDeletingConflict {
                    cid,
                    claim_generation: claim.generation,
                }));
            }
        }
        let key = format!("{}{}", prefix, cid);
        self.blobs.put_object(bucket, &key, bytes).await?;
        global_metrics().inc_blob_write();
        Ok(cid)
    }

    /// Read a content-addressed blob under `<prefix><cid>` and verify its BLAKE3 content hash.
    pub async fn get_verified_blob(
        &self,
        bucket: &str,
        prefix: &str,
        expected_cid: &str,
    ) -> Result<Bytes> {
        global_metrics().inc_blob_read();
        let key = format!("{}{}", prefix, expected_cid);
        let data = self
            .blobs
            .get_object(bucket, &key)
            .await?
            .ok_or_else(|| anyhow!("Missing content-addressed blob '{}/{}'", bucket, key))?;
        let actual_cid = blake3::hash(&data).to_hex().to_string();
        if actual_cid != expected_cid {
            global_metrics().inc_corrupt_read();
            anyhow::bail!(
                "Blob integrity failure for '{}/{}': expected BLAKE3 {}, got {}",
                bucket,
                key,
                expected_cid,
                actual_cid
            );
        }
        Ok(data)
    }

    /// Mark durable `gc_pending = true` in `BlobBridge` when an interrupted transaction or
    /// uncertain storage state requires boot/restart reconciliation.
    pub async fn mark_reconciliation_pending(&self, bucket: &str, reason: &str) -> Result<()> {
        for _ in 0..MAX_CAS_RETRIES {
            let (mut state, etag) = match self
                .read_manifest::<ReconciliationState>(bucket, RECONCILIATION_STATE_KEY)
                .await?
            {
                Some((s, e)) => (s, Some(e)),
                None => (ReconciliationState::default(), None),
            };
            state.gc_pending = true;
            state.reason = Some(reason.to_string());
            match self
                .commit_manifest_cas(bucket, RECONCILIATION_STATE_KEY, &state, etag.as_deref())
                .await
            {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!("CAS contention marking reconciliation pending in '{}'", bucket)
    }

    /// Read current durable `ReconciliationState` for `bucket`.
    pub async fn read_reconciliation_state(&self, bucket: &str) -> Result<ReconciliationState> {
        Ok(self
            .read_manifest::<ReconciliationState>(bucket, RECONCILIATION_STATE_KEY)
            .await?
            .map(|(s, _)| s)
            .unwrap_or_default())
    }

    /// Boot/restart/maintenance reconciliation pass:
    /// 1. Checks BOTH `gc_pending`/`gc_running` AND any incomplete `tx/*.json` ownership journal records.
    ///    If clean and `!force`, returns immediately (`skipped: true`, O(1) no-op, zero scanning!).
    /// 2. Replays every incomplete `OwnershipTx`:
    ///    - If target manifest committed (`version >= tx.target_version`), finishes releasing `tx.prev_cids`.
    ///    - If target manifest did NOT commit (`version < tx.target_version`), rolls back `tx.acquired_cids`.
    ///    - Deletes `tx/<tx_id>.json` ONLY after the ownership transition succeeds durably.
    /// 3. Recovers expired `DeleteClaim`s and performs optional orphan reconciliation.
    /// 4. Clears `gc_pending = false` + increments `gc_completed_generation` ONLY on full success.
    pub async fn reconcile_on_boot(
        &self,
        bucket: &str,
        prefix: &str,
        referenced_cids: &HashSet<String>,
        claim_ttl_ms: u64,
        force: bool,
    ) -> Result<ReconciliationReport> {
        let (mut state, _etag) = match self
            .read_manifest::<ReconciliationState>(bucket, RECONCILIATION_STATE_KEY)
            .await?
        {
            Some((s, e)) => (s, Some(e)),
            None => (ReconciliationState::default(), None),
        };

        let pending_tx_objs = self
            .blobs
            .list_objects(bucket, Some("tx/"))
            .await
            .unwrap_or_default();

        if !state.gc_pending && !state.gc_running && pending_tx_objs.is_empty() && !force {
            return Ok(ReconciliationReport {
                skipped: true,
                tx_replayed: 0,
                expired_claims_recovered: 0,
                orphans_reclaimed: 0,
                completed_generation: state.gc_completed_generation,
            });
        }

        let need_orphan_scan = state.gc_pending || state.gc_running || force;
        // Multi-node safe CAS transition to `gc_running = true` (retries on concurrent peer updates)
        let mut running_etag = String::new();
        let mut marked_running = false;
        for _ in 0..MAX_CAS_RETRIES {
            let (mut s, cur_etag) = match self
                .read_manifest::<ReconciliationState>(bucket, RECONCILIATION_STATE_KEY)
                .await?
            {
                Some((st, e)) => (st, Some(e)),
                None => (ReconciliationState::default(), None),
            };
            s.gc_pending = true;
            s.gc_running = true;
            match self
                .commit_manifest_cas(bucket, RECONCILIATION_STATE_KEY, &s, cur_etag.as_deref())
                .await
            {
                Ok(new_etag) => {
                    state = s;
                    running_etag = new_etag;
                    marked_running = true;
                    break;
                }
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        if !marked_running {
            anyhow::bail!("CAS contention entering boot reconciliation in '{}'", bucket);
        }

        // Step 1: Replay incomplete OwnershipTx journal records.
        // Invariant: `target_manifest_key` has a strictly monotonic per-record `version` guarded by
        // single-writer fenced CAS leases, so any `current_version >= tx.target_version` necessarily
        // supersedes `tx.prev_cids`. Replay is idempotent and NEVER deletes `tx/<tx_id>.json`
        // before the ownership transition succeeds durably.
        let mut tx_replayed = 0usize;
        for obj in pending_tx_objs {
            if !obj.key.ends_with(".json") {
                continue;
            }
            let Some(tx_bytes) = self.blobs.get_object(bucket, &obj.key).await? else {
                continue;
            };
            let tx: OwnershipTx = serde_json::from_slice(&tx_bytes)
                .with_context(|| format!("Corrupted OwnershipTx '{}/{}'", bucket, obj.key))?;

            if tx.target_manifest_key.trim().is_empty() || tx.owner_id.trim().is_empty() {
                anyhow::bail!(
                    "Invalid OwnershipTx '{}/{}': missing target_manifest_key or owner_id (journal preserved)",
                    bucket,
                    obj.key
                );
            }

            // Validate transaction identity: confirm the target manifest key belongs to `tx.owner_id`
            if let Some(cell_path) = tx.owner_id.strip_prefix("wasmdb:") {
                let expected_key = format!("cells/{}/manifest.json", cell_path);
                if tx.target_manifest_key != expected_key {
                    anyhow::bail!(
                        "OwnershipTx '{}' identity mismatch: owner '{}' expects manifest '{}', got '{}' (journal preserved)",
                        tx.tx_id,
                        tx.owner_id,
                        expected_key,
                        tx.target_manifest_key
                    );
                }
            }

            let current_version = match self
                .blobs
                .get_object(bucket, &tx.target_manifest_key)
                .await?
            {
                Some(m_bytes) => {
                    let v: serde_json::Value = serde_json::from_slice(&m_bytes).with_context(
                        || {
                            format!(
                                "Corrupted target manifest '{}/{}' during OwnershipTx '{}' replay (journal preserved)",
                                bucket, tx.target_manifest_key, tx.tx_id
                            )
                        },
                    )?;
                    // If the manifest embeds an explicit `owner_id`, verify it matches `tx.owner_id`
                    if let Some(m_owner) = v
                        .get("owner_id")
                        .or_else(|| v.get("manifest").and_then(|m| m.get("owner_id")))
                        .and_then(|s| s.as_str())
                    {
                        if m_owner != tx.owner_id {
                            anyhow::bail!(
                                "OwnershipTx '{}' manifest owner mismatch: expected '{}', found '{}' (journal preserved)",
                                tx.tx_id,
                                tx.owner_id,
                                m_owner
                            );
                        }
                    }
                    v.get("manifest")
                        .and_then(|m| m.get("version"))
                        .or_else(|| v.get("version"))
                        .and_then(|n| n.as_u64())
                        .unwrap_or(0)
                }
                None => 0,
            };

            if current_version >= tx.target_version {
                // Target manifest committed -> roll forward by idempotently releasing superseded prev_cids
                self.release_owners_batch(bucket, prefix, &tx.owner_id, &tx.prev_cids)
                    .await?;
            } else {
                // Target manifest did NOT commit -> roll back by idempotently releasing acquired_cids
                self.release_owners_batch(bucket, prefix, &tx.owner_id, &tx.acquired_cids)
                    .await?;
            }
            self.finalize_ownership_tx(bucket, &tx.tx_id).await?;
            tx_replayed += 1;
        }

        // Step 2: Recover expired DeleteClaims
        let expired_claims_recovered = self
            .recover_expired_delete_claims(bucket, prefix, claim_ttl_ms)
            .await?;

        // Step 3: Optional orphan reconciliation (only when flagged or forced)
        let orphans_reclaimed = if need_orphan_scan {
            self.gc_unreferenced_blobs(bucket, prefix, referenced_cids)
                .await?
        } else {
            0
        };

        // Multi-node safe CAS completion (retries if a concurrent peer also finished reconciliation)
        let mut completed_gen = state.gc_completed_generation;
        for _ in 0..MAX_CAS_RETRIES {
            let (mut s, cur_etag) = match self
                .read_manifest::<ReconciliationState>(bucket, RECONCILIATION_STATE_KEY)
                .await?
            {
                Some((st, e)) => (st, Some(e)),
                None => (ReconciliationState::default(), Some(running_etag.clone())),
            };
            s.gc_pending = false;
            s.gc_running = false;
            s.gc_completed_generation += 1;
            s.reason = None;
            match self
                .commit_manifest_cas(bucket, RECONCILIATION_STATE_KEY, &s, cur_etag.as_deref())
                .await
            {
                Ok(_) => {
                    completed_gen = s.gc_completed_generation;
                    break;
                }
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        Ok(ReconciliationReport {
            skipped: false,
            tx_replayed,
            expired_claims_recovered,
            orphans_reclaimed,
            completed_generation: completed_gen,
        })
    }

    /// Atomically acquire ownership of a batch of new CIDs in ONE CAS commit BEFORE publishing
    /// a manifest (invariant: a committed manifest never references an unowned/reclaimable blob).
    /// Fails fast with `BlobDeletingConflict` if any CID is under a `Deleting` claim.
    pub async fn acquire_owners_batch(
        &self,
        bucket: &str,
        owner_id: &str,
        cids: &[String],
    ) -> Result<()> {
        if cids.is_empty() {
            return Ok(());
        }
        for _ in 0..MAX_CAS_RETRIES {
            let (mut table, etag) = match self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            {
                Some((t, e)) => (t, Some(e)),
                None => (BlobOwnershipTable::default(), None),
            };
            for cid in cids {
                if let Some(claim) = table.deleting.get(cid) {
                    return Err(anyhow::Error::new(BlobDeletingConflict {
                        cid: cid.clone(),
                        claim_generation: claim.generation,
                    }));
                }
            }
            for cid in cids {
                table.generation += 1;
                table.pending_delete.remove(cid);
                table
                    .owners
                    .entry(cid.clone())
                    .or_default()
                    .insert(owner_id.to_string());
            }
            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, etag.as_deref())
                .await
            {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!("CAS contention acquiring batch ownership for '{}'", owner_id)
    }

    /// Atomically release ownership of a batch of superseded CIDs in ONE CAS commit AFTER
    /// publishing a manifest, then deterministically reclaim any newly tombstoned CIDs via 3-state Drop.
    pub async fn release_owners_batch(
        &self,
        bucket: &str,
        prefix: &str,
        owner_id: &str,
        cids: &[String],
    ) -> Result<usize> {
        if cids.is_empty() {
            return Ok(0);
        }
        let mut tombstones: Vec<(String, u64)> = Vec::new();
        let mut committed = false;
        for _ in 0..MAX_CAS_RETRIES {
            let Some((mut table, etag)) = self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            else {
                return Ok(0);
            };
            tombstones.clear();
            for cid in cids {
                if let Some(set) = table.owners.get_mut(cid) {
                    set.remove(owner_id);
                    if set.is_empty() {
                        table.owners.remove(cid);
                        table.generation += 1;
                        let g = table.generation;
                        table.pending_delete.insert(cid.clone(), g);
                        tombstones.push((cid.clone(), g));
                    }
                }
            }
            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, Some(&etag))
                .await
            {
                Ok(_) => {
                    committed = true;
                    break;
                }
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        if !committed {
            anyhow::bail!("CAS contention releasing batch ownership for '{}'", owner_id);
        }
        let mut dropped = 0usize;
        for (cid, gen_token) in tombstones {
            if self.reclaim_tombstone(bucket, prefix, &cid, gen_token).await? {
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    /// Persist a recoverable `OwnershipTx` record before committing a manifest transition.
    pub async fn begin_ownership_tx(&self, bucket: &str, tx: &OwnershipTx) -> Result<String> {
        let key = format!("tx/{}.json", tx.tx_id);
        self.commit_manifest_cas(bucket, &key, tx, None).await
    }

    /// Finalize (remove) a completed `OwnershipTx` record after old CIDs are released.
    pub async fn finalize_ownership_tx(&self, bucket: &str, tx_id: &str) -> Result<()> {
        let key = format!("tx/{}.json", tx_id);
        self.blobs.delete_object(bucket, &key).await?;
        Ok(())
    }

    /// Safe startup/maintenance reconciliation for crash-leftover blobs:
    /// NEVER deletes any CID that is present in `owners`, `pending_delete`, `deleting` in the
    /// durable ownership ledger, OR referenced by any active write-ahead `tx/*.json` journal
    /// (protecting in-flight writers across concurrent nodes!).
    pub async fn gc_unreferenced_blobs(
        &self,
        bucket: &str,
        prefix: &str,
        referenced_cids: &HashSet<String>,
    ) -> Result<usize> {
        let ledger = self
            .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
            .await?
            .map(|(t, _)| t)
            .unwrap_or_default();

        // Protect every CID referenced by any active write-ahead OwnershipTx journal
        let mut tx_protected: HashSet<String> = HashSet::new();
        for tx_obj in self.blobs.list_objects(bucket, Some("tx/")).await? {
            if !tx_obj.key.ends_with(".json") {
                continue;
            }
            if let Some(bytes) = self.blobs.get_object(bucket, &tx_obj.key).await? {
                if let Ok(tx) = serde_json::from_slice::<OwnershipTx>(&bytes) {
                    tx_protected.extend(tx.acquired_cids);
                    tx_protected.extend(tx.prev_cids);
                }
            }
        }

        let objects = self.blobs.list_objects(bucket, Some(prefix)).await?;
        let mut deleted = 0usize;
        for obj in objects {
            if let Some(cid) = obj.key.strip_prefix(prefix) {
                let protected = referenced_cids.contains(cid)
                    || tx_protected.contains(cid)
                    || ledger.owners.contains_key(cid)
                    || ledger.pending_delete.contains_key(cid)
                    || ledger.deleting.contains_key(cid);
                if !protected {
                    if self.blobs.delete_object(bucket, &obj.key).await.is_ok() {
                        deleted += 1;
                    }
                }
            }
        }
        Ok(deleted)
    }

    /// Acquire a named owner borrow on `cid` in the durable ownership ledger.
    /// Fails fast with `BlobDeletingConflict` if `cid` is currently under a durable `Deleting` claim.
    pub async fn acquire_owner(&self, bucket: &str, cid: &str, owner_id: &str) -> Result<()> {
        for _ in 0..MAX_CAS_RETRIES {
            let (mut table, etag) = match self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            {
                Some((t, e)) => (t, Some(e)),
                None => (BlobOwnershipTable::default(), None),
            };
            if let Some(claim) = table.deleting.get(cid) {
                return Err(anyhow::Error::new(BlobDeletingConflict {
                    cid: cid.to_string(),
                    claim_generation: claim.generation,
                }));
            }
            table.generation += 1;
            table.pending_delete.remove(cid);
            table
                .owners
                .entry(cid.to_string())
                .or_default()
                .insert(owner_id.to_string());
            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, etag.as_deref())
                .await
            {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!(
            "CAS contention acquiring ownership of '{}' for '{}'",
            cid,
            owner_id
        )
    }

    /// Step 1 of 3-state reclamation: release `owner_id`'s borrow via CAS.
    /// If `cid` reaches zero owners, transitions `Live` -> `Tombstoned` (`pending_delete[cid] = gen`).
    pub async fn mark_release_tombstone(
        &self,
        bucket: &str,
        cid: &str,
        owner_id: &str,
    ) -> Result<Option<u64>> {
        for _ in 0..MAX_CAS_RETRIES {
            let (mut table, etag) = match self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            {
                Some((t, e)) => (t, Some(e)),
                None => return Ok(None),
            };
            let mut tombstone_gen = None;
            if let Some(set) = table.owners.get_mut(cid) {
                set.remove(owner_id);
                if set.is_empty() {
                    table.owners.remove(cid);
                    table.generation += 1;
                    let g = table.generation;
                    table.pending_delete.insert(cid.to_string(), g);
                    tombstone_gen = Some(g);
                }
            }
            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, etag.as_deref())
                .await
            {
                Ok(_) => return Ok(tombstone_gen),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!(
            "CAS contention releasing ownership of '{}' for '{}'",
            cid,
            owner_id
        )
    }

    /// CAS 1 of reclamation: atomically transition `Tombstoned` -> `Deleting` (`DeleteClaim`).
    /// Once this succeeds, NO operation can acquire ownership of `cid` until physical deletion
    /// completes and CAS 2 (`finalize_delete_claim`) removes the claim.
    pub async fn claim_tombstone_for_delete(
        &self,
        bucket: &str,
        cid: &str,
        expected_gen: u64,
        holder: &str,
    ) -> Result<Option<DeleteClaim>> {
        for _ in 0..MAX_CAS_RETRIES {
            let Some((mut table, etag)) = self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            else {
                return Ok(None);
            };
            let eligible = table.pending_delete.get(cid) == Some(&expected_gen)
                && !table.owners.contains_key(cid)
                && !table.deleting.contains_key(cid);
            if !eligible {
                return Ok(None);
            }
            table.pending_delete.remove(cid);
            table.generation += 1;
            let claim = DeleteClaim {
                generation: table.generation,
                holder: holder.to_string(),
                claimed_at_ms: now_ms(),
            };
            table.deleting.insert(cid.to_string(), claim.clone());
            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, Some(&etag))
                .await
            {
                Ok(_) => return Ok(Some(claim)),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!(
            "CAS contention claiming tombstone '{}' (gen={}) for deletion",
            cid,
            expected_gen
        )
    }

    /// CAS 2 of reclamation: physically delete `<prefix><cid>` under the durable `DeleteClaim`,
    /// then atomically finalize (remove) `deleting[cid]` ONLY AFTER physical deletion succeeds.
    /// If physical deletion fails, `deleting[cid]` is RETAINED for crash recovery.
    pub async fn execute_and_finalize_delete_claim(
        &self,
        bucket: &str,
        prefix: &str,
        cid: &str,
        claim_gen: u64,
    ) -> Result<bool> {
        // Physical delete happens strictly under the durable DeleteClaim
        self.blobs
            .delete_object(bucket, &format!("{}{}", prefix, cid))
            .await
            .with_context(|| {
                format!(
                    "Physical delete failed for '{}/{}{}' (retaining DeleteClaim gen={} for recovery)",
                    bucket, prefix, cid, claim_gen
                )
            })?;

        for _ in 0..MAX_CAS_RETRIES {
            let Some((mut table, etag)) = self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            else {
                return Ok(false);
            };
            let matches = table
                .deleting
                .get(cid)
                .map(|c| c.generation == claim_gen)
                .unwrap_or(false);
            if !matches {
                return Ok(false);
            }
            table.deleting.remove(cid);
            table.generation += 1;
            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, Some(&etag))
                .await
            {
                Ok(_) => return Ok(true),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!(
            "CAS contention finalizing DeleteClaim '{}' (gen={})",
            cid,
            claim_gen
        )
    }

    /// Complete race-free reclamation of a tombstoned CID (`Tombstoned` -> `Deleting` -> delete -> finalize).
    pub async fn reclaim_tombstone(
        &self,
        bucket: &str,
        prefix: &str,
        cid: &str,
        expected_gen: u64,
    ) -> Result<bool> {
        let holder = self.blobs.node_id().to_string();
        let Some(claim) = self
            .claim_tombstone_for_delete(bucket, cid, expected_gen, &holder)
            .await?
        else {
            return Ok(false);
        };
        self.execute_and_finalize_delete_claim(bucket, prefix, cid, claim.generation)
            .await
    }

    /// Crash-recovery sweep for expired `DeleteClaim`s (default `ttl_ms = 30_000`):
    /// idempotently finishes physical deletion and finalizes any claim older than `ttl_ms`.
    pub async fn recover_expired_delete_claims(
        &self,
        bucket: &str,
        prefix: &str,
        ttl_ms: u64,
    ) -> Result<usize> {
        let Some((table, _)) = self
            .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
            .await?
        else {
            return Ok(0);
        };
        let now = now_ms();
        let expired: Vec<(String, u64)> = table
            .deleting
            .into_iter()
            .filter(|(_, c)| now.saturating_sub(c.claimed_at_ms) >= ttl_ms)
            .map(|(cid, c)| (cid, c.generation))
            .collect();
        let mut recovered = 0usize;
        for (cid, claim_gen) in expired {
            if self
                .execute_and_finalize_delete_claim(bucket, prefix, &cid, claim_gen)
                .await?
            {
                recovered += 1;
            }
        }
        Ok(recovered)
    }

    /// Release `owner_id`'s borrow on `cid` and deterministically reclaim via the 3-state protocol.
    pub async fn release_owner(
        &self,
        bucket: &str,
        prefix: &str,
        cid: &str,
        owner_id: &str,
    ) -> Result<bool> {
        match self.mark_release_tombstone(bucket, cid, owner_id).await? {
            Some(gen_token) => self.reclaim_tombstone(bucket, prefix, cid, gen_token).await,
            None => Ok(false),
        }
    }

    /// Single-CAS atomic ownership transfer for `owner_id` from `prev_cids` to `next_cids`.
    /// Fails fast with `BlobDeletingConflict` if any CID in `next_cids` is currently `Deleting`.
    pub async fn transfer_manifest_ownership(
        &self,
        bucket: &str,
        prefix: &str,
        owner_id: &str,
        prev_cids: &HashSet<String>,
        next_cids: &HashSet<String>,
    ) -> Result<usize> {
        let to_acquire: Vec<String> = next_cids.difference(prev_cids).cloned().collect();
        let to_release: Vec<String> = prev_cids.difference(next_cids).cloned().collect();
        if to_acquire.is_empty() && to_release.is_empty() {
            return Ok(0);
        }

        let mut tombstones: Vec<(String, u64)> = Vec::new();
        let mut committed = false;

        for _ in 0..MAX_CAS_RETRIES {
            let (mut table, etag) = match self
                .read_manifest::<BlobOwnershipTable>(bucket, OWNERSHIP_LEDGER_KEY)
                .await?
            {
                Some((t, e)) => (t, Some(e)),
                None => (BlobOwnershipTable::default(), None),
            };
            for cid in &to_acquire {
                if let Some(claim) = table.deleting.get(cid) {
                    return Err(anyhow::Error::new(BlobDeletingConflict {
                        cid: cid.clone(),
                        claim_generation: claim.generation,
                    }));
                }
            }
            tombstones.clear();

            for cid in &to_acquire {
                table.generation += 1;
                table.pending_delete.remove(cid);
                table
                    .owners
                    .entry(cid.clone())
                    .or_default()
                    .insert(owner_id.to_string());
            }
            for cid in &to_release {
                if let Some(set) = table.owners.get_mut(cid) {
                    set.remove(owner_id);
                    if set.is_empty() {
                        table.owners.remove(cid);
                        table.generation += 1;
                        let g = table.generation;
                        table.pending_delete.insert(cid.clone(), g);
                        tombstones.push((cid.clone(), g));
                    }
                }
            }

            match self
                .commit_manifest_cas(bucket, OWNERSHIP_LEDGER_KEY, &table, etag.as_deref())
                .await
            {
                Ok(_) => {
                    committed = true;
                    break;
                }
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        if !committed {
            anyhow::bail!(
                "CAS contention during atomic ownership transfer for '{}'",
                owner_id
            );
        }

        let mut dropped = 0usize;
        for (cid, gen_token) in tombstones {
            if self.reclaim_tombstone(bucket, prefix, &cid, gen_token).await? {
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    // -------------------------------------------------------------------------
    // Distributed Fenced Execution Leases (Atomic CAS + Renewal + Fencing Token)
    // -------------------------------------------------------------------------

    /// Atomically acquire a distributed single-writer execution lease via CAS, returning a
    /// strictly monotonic `fencing_token`. Succeeds if no lease exists or the prior lease expired.
    pub async fn acquire_execution_lease(
        &self,
        bucket: &str,
        lease_key: &str,
        holder: &str,
        ttl_ms: u64,
    ) -> Result<ExecutionLease> {
        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (prev_token, expected_etag) = match self
                .read_manifest::<ExecutionLease>(bucket, lease_key)
                .await?
            {
                Some((existing, etag)) => {
                    if existing.expires_at_ms > now && existing.holder != holder {
                        anyhow::bail!(
                            "Execution lease '{}' held by '{}' (fencing_token={}) until {}",
                            lease_key,
                            existing.holder,
                            existing.fencing_token,
                            existing.expires_at_ms
                        );
                    }
                    (existing.fencing_token, Some(etag))
                }
                None => (0, None),
            };

            let next = ExecutionLease {
                holder: holder.to_string(),
                fencing_token: prev_token + 1,
                acquired_at_ms: now,
                expires_at_ms: now.saturating_add(ttl_ms),
            };
            match self
                .commit_manifest_cas(bucket, lease_key, &next, expected_etag.as_deref())
                .await
            {
                Ok(_) => return Ok(next),
                Err(e)
                    if e.downcast_ref::<crate::storage::blob_bridge::CasConflictError>()
                        .is_some() =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        anyhow::bail!("CAS contention acquiring execution lease '{}'", lease_key)
    }

    /// Renew an active execution lease via CAS ONLY IF `holder` and `fencing_token` still match.
    pub async fn renew_execution_lease(
        &self,
        bucket: &str,
        lease_key: &str,
        holder: &str,
        fencing_token: u64,
        ttl_ms: u64,
    ) -> Result<ExecutionLease> {
        let Some((mut existing, etag)) = self
            .read_manifest::<ExecutionLease>(bucket, lease_key)
            .await?
        else {
            anyhow::bail!("Execution lease '{}' no longer exists", lease_key);
        };
        if existing.holder != holder || existing.fencing_token != fencing_token {
            anyhow::bail!(
                "Execution lease '{}' fenced out (expected holder='{}' token={}, found holder='{}' token={})",
                lease_key,
                holder,
                fencing_token,
                existing.holder,
                existing.fencing_token
            );
        }
        existing.expires_at_ms = now_ms().saturating_add(ttl_ms);
        self.commit_manifest_cas(bucket, lease_key, &existing, Some(&etag))
            .await?;
        Ok(existing)
    }

    /// Release an active execution lease via CAS by expiring it immediately while preserving
    /// `fencing_token`. Distinguishes an already-replaced lease (`Ok(false)`) from a real storage/CAS
    /// failure (`Err(...)`) instead of silently hiding errors.
    pub async fn release_execution_lease(
        &self,
        bucket: &str,
        lease_key: &str,
        holder: &str,
        fencing_token: u64,
    ) -> Result<bool> {
        let Some((mut existing, etag)) = self
            .read_manifest::<ExecutionLease>(bucket, lease_key)
            .await?
        else {
            return Ok(false);
        };
        if existing.holder != holder || existing.fencing_token != fencing_token {
            // Lease was already superseded by a newer fencing token; do not overwrite it
            return Ok(false);
        }
        existing.expires_at_ms = 0;
        self.commit_manifest_cas(bucket, lease_key, &existing, Some(&etag))
            .await?;
        Ok(true)
    }

    /// Anti-entropy BLAKE3 scrub & automated peer repair for every content-addressed blob under
    /// `prefix` (e.g. `"blobs/"`).
    ///
    /// For every stored object `<prefix><cid>`:
    /// 1. Reads local bytes and verifies `blake3::hash(&bytes) == cid`.
    /// 2. If corrupted or unreadable, invokes `peer_fetcher(cid)` to retrieve replacement bytes
    ///    from a healthy mesh peer, re-verifies BLAKE3 fail-closed, and atomically repairs the
    ///    corrupted local object in place.
    /// 3. Never accepts unverified peer bytes — tampered peer responses are rejected and recorded
    ///    in `report.unrecoverable`.
    pub async fn scrub_and_repair_bucket<F, Fut>(
        &self,
        bucket: &str,
        prefix: &str,
        mut peer_fetcher: F,
    ) -> Result<ScrubRepairReport>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Bytes>>>,
    {
        let mut report = ScrubRepairReport::default();
        let keys = self.blobs.list_objects(bucket, Some(prefix)).await?;
        for obj in keys {
            let Some(cid) = obj.key.strip_prefix(prefix) else {
                continue;
            };
            if cid.len() != 64 || !cid.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            report.scanned += 1;
            match self.get_verified_blob(bucket, prefix, cid).await {
                Ok(_) => {
                    report.verified += 1;
                }
                Err(_) => {
                    report.corrupted += 1;
                    match peer_fetcher(cid.to_string()).await {
                        Ok(Some(peer_bytes)) => {
                            let peer_hash = blake3::hash(&peer_bytes).to_hex().to_string();
                            if peer_hash == cid {
                                self.blobs.put_object(bucket, &obj.key, peer_bytes).await?;
                                report.repaired += 1;
                            } else {
                                report.unrecoverable.push(cid.to_string());
                            }
                        }
                        _ => {
                            report.unrecoverable.push(cid.to_string());
                        }
                    }
                }
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    #[tokio::test(flavor = "multi_thread")]
    async fn cas_scrub_detects_bitrot_rejects_bad_peer_and_repairs_from_healthy_peer() {
        let db_a = Arc::new(Database::open_mem());
        let blobs_a = Arc::new(BlobBridge::new(db_a).await.unwrap());
        let cas_a = CasStore::new(blobs_a.clone());

        let db_b = Arc::new(Database::open_mem());
        let blobs_b = Arc::new(BlobBridge::new(db_b).await.unwrap());
        let cas_b = CasStore::new(blobs_b.clone());

        let payload_ok = Bytes::from_static(b"nexus-healthy-blob-1");
        let payload_rot = Bytes::from_static(b"nexus-corrupted-then-repaired-blob-2");

        let cid_ok = cas_a.put_verified_blob("scrub", "blobs/", payload_ok.clone()).await.unwrap();
        let cid_rot = cas_a.put_verified_blob("scrub", "blobs/", payload_rot.clone()).await.unwrap();
        let cid_b = cas_b.put_verified_blob("scrub", "blobs/", payload_rot.clone()).await.unwrap();
        assert_eq!(cid_rot, cid_b);

        // Inject silent bit-rot into node A's local copy of `cid_rot`
        blobs_a
            .put_object("scrub", &format!("blobs/{}", cid_rot), Bytes::from_static(b"BITROT!"))
            .await
            .unwrap();
        assert!(cas_a.get_verified_blob("scrub", "blobs/", &cid_rot).await.is_err());

        // 1. Tampered peer bytes MUST be rejected fail-closed!
        let bad_report = cas_a
            .scrub_and_repair_bucket("scrub", "blobs/", |_cid| async {
                Ok(Some(Bytes::from_static(b"FORGED-PEER-DATA")))
            })
            .await
            .unwrap();
        assert_eq!(bad_report.scanned, 2);
        assert_eq!(bad_report.verified, 1);
        assert_eq!(bad_report.corrupted, 1);
        assert_eq!(bad_report.repaired, 0);
        assert_eq!(bad_report.unrecoverable, vec![cid_rot.clone()]);

        // 2. Healthy peer B supplies verified bytes -> node A heals automatically!
        let cas_b_clone = cas_b.clone();
        let heal_report = cas_a
            .scrub_and_repair_bucket("scrub", "blobs/", move |cid| {
                let peer = cas_b_clone.clone();
                async move { peer.get_verified_blob("scrub", "blobs/", &cid).await.map(Some) }
            })
            .await
            .unwrap();
        assert_eq!(heal_report.scanned, 2);
        assert_eq!(heal_report.verified, 1);
        assert_eq!(heal_report.corrupted, 1);
        assert_eq!(heal_report.repaired, 1);
        assert!(heal_report.unrecoverable.is_empty());

        // Verified read now succeeds with original exact bytes!
        let healed = cas_a.get_verified_blob("scrub", "blobs/", &cid_rot).await.unwrap();
        assert_eq!(healed, payload_rot);
        let intact = cas_a.get_verified_blob("scrub", "blobs/", &cid_ok).await.unwrap();
        assert_eq!(intact, payload_ok);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cas_store_enforces_3_state_deleting_barrier_recovery_and_fenced_leases() {
        let db = Arc::new(Database::open_mem());
        let blobs = Arc::new(BlobBridge::new(db).await.unwrap());
        let cas = CasStore::new(blobs.clone());

        // 1. Atomic CAS manifest commit + conflict detection
        let etag1 = cas
            .commit_manifest_cas("cas-test", "m.json", &serde_json::json!({"v": 1}), None)
            .await
            .unwrap();
        assert!(cas
            .commit_manifest_cas("cas-test", "m.json", &serde_json::json!({"v": 99}), None)
            .await
            .is_err());
        let etag2 = cas
            .commit_manifest_cas("cas-test", "m.json", &serde_json::json!({"v": 2}), Some(&etag1))
            .await
            .unwrap();
        assert_ne!(etag1, etag2);

        // 2. Verified blob read detects silent corruption
        let live_cid = cas
            .put_verified_blob("cas-test", "blobs/", Bytes::from_static(b"hello-world"))
            .await
            .unwrap();
        blobs
            .put_object("cas-test", &format!("blobs/{}", live_cid), Bytes::from_static(b"CORRUPTED"))
            .await
            .unwrap();
        assert!(cas.get_verified_blob("cas-test", "blobs/", &live_cid).await.is_err());

        // 3. 3-State Deleting Barrier Test:
        //    Owner A releases -> Tombstoned -> CAS 1 moves to Deleting ->
        //    Owner B tries acquire_owner AFTER CAS 1 -> MUST fail fast with BlobDeletingConflict!
        let cid = cas
            .put_verified_blob("own-test", "blobs/", Bytes::from_static(b"critical-payload"))
            .await
            .unwrap();
        cas.acquire_owner("own-test", &cid, "cell:a").await.unwrap();
        let tomb_gen = cas
            .mark_release_tombstone("own-test", &cid, "cell:a")
            .await
            .unwrap()
            .unwrap();
        let claim = cas
            .claim_tombstone_for_delete("own-test", &cid, tomb_gen, "node-1")
            .await
            .unwrap()
            .expect("CAS 1 claim should succeed");

        let conflict = cas
            .acquire_owner("own-test", &cid, "cell:b")
            .await
            .unwrap_err();
        let typed = conflict
            .downcast_ref::<BlobDeletingConflict>()
            .expect("must fail fast with typed BlobDeletingConflict");
        assert_eq!(typed.cid, cid);
        assert_eq!(typed.claim_generation, claim.generation);

        // 4. Crash-recovery of abandoned DeleteClaim (ttl_ms = 0 simulates expired claim)
        let recovered = cas
            .recover_expired_delete_claims("own-test", "blobs/", 0)
            .await
            .unwrap();
        assert_eq!(recovered, 1);
        assert!(cas.get_verified_blob("own-test", "blobs/", &cid).await.is_err());

        // 5. Distributed Fenced Execution Lease: expiry + monotonic token + stale renewal rejection
        let lease_a = cas
            .acquire_execution_lease("lease-test", "db.lease.json", "node-a", 1)
            .await
            .unwrap();
        assert_eq!(lease_a.fencing_token, 1);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let lease_b = cas
            .acquire_execution_lease("lease-test", "db.lease.json", "node-b", 30_000)
            .await
            .unwrap();
        assert_eq!(lease_b.fencing_token, 2);

        // Node A's stale renewal MUST be fenced out
        assert!(cas
            .renew_execution_lease("lease-test", "db.lease.json", "node-a", lease_a.fencing_token, 30_000)
            .await
            .is_err());
        // Node B's active renewal succeeds
        assert!(cas
            .renew_execution_lease("lease-test", "db.lease.json", "node-b", lease_b.fencing_token, 30_000)
            .await
            .is_ok());
        assert!(cas
            .release_execution_lease("lease-test", "db.lease.json", "node-b", lease_b.fencing_token)
            .await
            .unwrap());

        // 6. Boot Reconciliation Flag: O(1) skip when clean; full recovery + clear when gc_pending=true
        let clean_rep = cas
            .reconcile_on_boot("rec-test", "blobs/", &HashSet::new(), 0, false)
            .await
            .unwrap();
        assert!(clean_rep.skipped);

        let orphan = cas
            .put_verified_blob("rec-test", "blobs/", Bytes::from_static(b"unowned-crash-blob"))
            .await
            .unwrap();
        cas.mark_reconciliation_pending("rec-test", "simulated crash")
            .await
            .unwrap();
        let dirty_rep = cas
            .reconcile_on_boot("rec-test", "blobs/", &HashSet::new(), 0, false)
            .await
            .unwrap();
        assert!(!dirty_rep.skipped);
        assert_eq!(dirty_rep.orphans_reclaimed, 1);
        assert_eq!(dirty_rep.completed_generation, 1);
        assert!(cas.get_verified_blob("rec-test", "blobs/", &orphan).await.is_err());

        // Next boot skips reconciliation automatically
        let next_boot = cas
            .reconcile_on_boot("rec-test", "blobs/", &HashSet::new(), 0, false)
            .await
            .unwrap();
        assert!(next_boot.skipped);

        // 7. OwnershipTx Journal Replay (simulating fresh-process reconstruction at both crash boundaries):
        //    (a) Crash BEFORE manifest commit -> rolls back acquired_cids and drops uncommitted blob
        let old_cid = cas
            .put_verified_blob("tx-rec", "blobs/", Bytes::from_static(b"v1-data"))
            .await
            .unwrap();
        let new_cid_aborted = cas
            .put_verified_blob("tx-rec", "blobs/", Bytes::from_static(b"v2-aborted"))
            .await
            .unwrap();
        cas.acquire_owners_batch("tx-rec", "wasmdb:a/c", &[old_cid.clone()])
            .await
            .unwrap();
        cas.commit_manifest_cas(
            "tx-rec",
            "cells/a/c/manifest.json",
            &serde_json::json!({"manifest": {"version": 1}}),
            None,
        )
        .await
        .unwrap();
        // Simulate crash after acquiring v2 + writing OwnershipTx, BEFORE committing manifest v2
        cas.acquire_owners_batch("tx-rec", "wasmdb:a/c", &[new_cid_aborted.clone()])
            .await
            .unwrap();
        cas.begin_ownership_tx(
            "tx-rec",
            &OwnershipTx {
                tx_id: "tx-abort".into(),
                owner_id: "wasmdb:a/c".into(),
                target_manifest_key: "cells/a/c/manifest.json".into(),
                target_version: 2,
                acquired_cids: vec![new_cid_aborted.clone()],
                prev_cids: vec![old_cid.clone()],
                created_at_ms: now_ms(),
            },
        )
        .await
        .unwrap();

        // Reconstruct a fresh CasStore as if a new process started after crash
        let fresh_cas_1 = CasStore::new(blobs.clone());
        let rep_abort = fresh_cas_1
            .reconcile_on_boot("tx-rec", "blobs/", &HashSet::new(), 0, false)
            .await
            .unwrap();
        assert!(!rep_abort.skipped);
        assert_eq!(rep_abort.tx_replayed, 1);
        assert!(fresh_cas_1.get_verified_blob("tx-rec", "blobs/", &old_cid).await.is_ok());
        assert!(fresh_cas_1.get_verified_blob("tx-rec", "blobs/", &new_cid_aborted).await.is_err());
        // Verify ownership ledger has old_cid owned and zero abandoned ownership for new_cid_aborted
        let (ledger_after_abort, _) = fresh_cas_1
            .read_manifest::<BlobOwnershipTable>("tx-rec", OWNERSHIP_LEDGER_KEY)
            .await
            .unwrap()
            .unwrap();
        assert!(ledger_after_abort.owners.get(&old_cid).map(|s| s.contains("wasmdb:a/c")).unwrap_or(false));
        assert!(!ledger_after_abort.owners.contains_key(&new_cid_aborted));
        assert!(blobs.list_objects("tx-rec", Some("tx/")).await.unwrap().is_empty());
        // Idempotent re-run is a safe no-op
        let rerun_1 = fresh_cas_1
            .reconcile_on_boot("tx-rec", "blobs/", &HashSet::new(), 0, false)
            .await
            .unwrap();
        assert!(rerun_1.skipped);

        //    (b) Crash AFTER manifest commit -> rolls forward, releasing superseded old_cid
        let new_cid_ok = fresh_cas_1
            .put_verified_blob("tx-rec", "blobs/", Bytes::from_static(b"v2-committed"))
            .await
            .unwrap();
        fresh_cas_1
            .acquire_owners_batch("tx-rec", "wasmdb:a/c", &[new_cid_ok.clone()])
            .await
            .unwrap();
        fresh_cas_1
            .begin_ownership_tx(
                "tx-rec",
                &OwnershipTx {
                    tx_id: "tx-commit".into(),
                    owner_id: "wasmdb:a/c".into(),
                    target_manifest_key: "cells/a/c/manifest.json".into(),
                    target_version: 2,
                    acquired_cids: vec![new_cid_ok.clone()],
                    prev_cids: vec![old_cid.clone()],
                    created_at_ms: now_ms(),
                },
            )
            .await
            .unwrap();
        // Manifest v2 commits, then process crashes BEFORE releasing old_cid
        let (_, m_etag) = fresh_cas_1
            .read_manifest::<serde_json::Value>("tx-rec", "cells/a/c/manifest.json")
            .await
            .unwrap()
            .unwrap();
        fresh_cas_1
            .commit_manifest_cas(
                "tx-rec",
                "cells/a/c/manifest.json",
                &serde_json::json!({"manifest": {"version": 2}}),
                Some(&m_etag),
            )
            .await
            .unwrap();

        let fresh_cas_2 = CasStore::new(blobs.clone());
        let rep_commit = fresh_cas_2
            .reconcile_on_boot("tx-rec", "blobs/", &HashSet::new(), 0, false)
            .await
            .unwrap();
        assert_eq!(rep_commit.tx_replayed, 1);
        assert!(fresh_cas_2.get_verified_blob("tx-rec", "blobs/", &new_cid_ok).await.is_ok());
        assert!(fresh_cas_2.get_verified_blob("tx-rec", "blobs/", &old_cid).await.is_err());
        let (ledger_after_commit, _) = fresh_cas_2
            .read_manifest::<BlobOwnershipTable>("tx-rec", OWNERSHIP_LEDGER_KEY)
            .await
            .unwrap()
            .unwrap();
        assert!(ledger_after_commit.owners.get(&new_cid_ok).map(|s| s.contains("wasmdb:a/c")).unwrap_or(false));
        assert!(!ledger_after_commit.owners.contains_key(&old_cid));
        assert!(blobs.list_objects("tx-rec", Some("tx/")).await.unwrap().is_empty());

        //    (c) Identity mismatch failure preserves journal (never deletes evidence on failure)
        fresh_cas_2
            .begin_ownership_tx(
                "tx-rec",
                &OwnershipTx {
                    tx_id: "tx-bad-id".into(),
                    owner_id: "wasmdb:a/c".into(),
                    target_manifest_key: "cells/other/cell/manifest.json".into(),
                    target_version: 2,
                    acquired_cids: vec![],
                    prev_cids: vec![],
                    created_at_ms: now_ms(),
                },
            )
            .await
            .unwrap();
        assert!(fresh_cas_2
            .reconcile_on_boot("tx-rec", "blobs/", &HashSet::new(), 0, false)
            .await
            .is_err());
        assert!(blobs
            .get_object("tx-rec", "tx/tx-bad-id.json")
            .await
            .unwrap()
            .is_some());
    }
}
