use anyhow::Result;
use bytes::Bytes;
#[cfg(feature = "storage-s3")]
use futures::StreamExt;
#[cfg(feature = "storage-p2p")]
use iroh::protocol::Router;
#[cfg(feature = "storage-p2p")]
use iroh::Endpoint;
#[cfg(feature = "storage-p2p")]
use iroh_blobs::store::fs::FsStore;
#[cfg(feature = "storage-p2p")]
use iroh_blobs::{BlobsProtocol, Hash as BlobHash};
use once_cell::sync::Lazy;
#[cfg(feature = "storage-s3")]
use s3s::dto::{
    Bucket as S3Bucket, CreateBucketInput, CreateBucketOutput, DeleteObjectInput,
    DeleteObjectOutput, ETag, GetObjectInput, GetObjectOutput, HeadObjectInput, HeadObjectOutput,
    ListBucketsInput, ListBucketsOutput, ListObjectsV2Input, ListObjectsV2Output,
    Object as S3Object, PutObjectInput, PutObjectOutput, StreamingBlob,
};
#[cfg(feature = "storage-s3")]
use s3s::{s3_error, S3Request, S3Response, S3Result, S3};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use super::storage_config::create_dev_config;
use crate::db::Database;

/// Delegating protocol slot registered ONCE for `CONSENSUS_ALPN` on the shared `iroh::protocol::Router`.
/// Fails closed when unmounted, and allows initialization-order-independent atomic mounting without
/// mutating an already-spawned router.
#[cfg(feature = "storage-p2p")]
#[derive(Clone, Debug, Default)]
struct SharedConsensusSlot(
    Arc<std::sync::RwLock<Option<crate::mesh::transport::IrohConsensusProtocol>>>,
);

#[cfg(feature = "storage-p2p")]
impl SharedConsensusSlot {
    fn mount_once(&self, proto: crate::mesh::transport::IrohConsensusProtocol) -> Result<()> {
        let mut guard = self
            .0
            .write()
            .map_err(|_| anyhow::anyhow!("BlobBridge consensus slot lock poisoned"))?;
        if guard.is_some() {
            anyhow::bail!(
                "Consensus protocol is already mounted on BlobBridge router; refusing duplicate mount"
            );
        }
        *guard = Some(proto);
        Ok(())
    }
}

#[cfg(feature = "storage-p2p")]
impl iroh::protocol::ProtocolHandler for SharedConsensusSlot {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let proto = self.0.read().ok().and_then(|g| g.clone());
        let Some(proto) = proto else {
            return Err(iroh::protocol::AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Consensus protocol is not mounted on BlobBridge router",
            )));
        };
        proto.accept(connection).await
    }
}

/// Lightweight cached summary of local `BlobBridge` storage counts so OpenMetrics scrapes
/// never perform an expensive `sys::object` table scan per request.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct CachedLocalStorageCounts {
    pub bucket_count: u64,
    pub object_count: u64,
    pub total_bytes: u64,
    pub tombstone_count: u64,
    pub registered_storage_nodes: u64,
}

/// Global singleton blob store (`iroh-blobs` P2P router when `p2p-storage` is enabled,
/// or lightweight local BLAKE3 CAS directory in `profile-core`).
struct BlobNode {
    #[cfg(feature = "storage-p2p")]
    store: Arc<FsStore>,
    #[cfg(feature = "storage-p2p")]
    endpoint: Endpoint,
    #[cfg(feature = "storage-p2p")]
    _router: Router,
    #[cfg(feature = "storage-p2p")]
    consensus_slot: SharedConsensusSlot,
    #[cfg(not(feature = "storage-p2p"))]
    local_dir: std::path::PathBuf,
    node_id: String,
    /// Serializes conditional CAS metadata mutations (`If-Match` / `If-None-Match` / `DELETE`)
    /// so concurrent callers cannot race between precondition evaluation and `sys::object` commit.
    cas_write_lock: tokio::sync::Mutex<()>,
    /// Short-TTL cached local storage counts (invalidated immediately on write/delete/bucket create).
    cached_stats: std::sync::Mutex<Option<(std::time::Instant, CachedLocalStorageCounts)>>,
}

#[cfg(feature = "storage-p2p")]
static BLOB_NODE: Lazy<Arc<RwLock<Option<Arc<BlobNode>>>>> =
    Lazy::new(|| Arc::new(RwLock::new(None)));

/// Initialize or get the global blob store in `data_dir`, optionally mounting the Nexus consensus
/// protocol (`CONSENSUS_ALPN`) onto the SAME shared `iroh::protocol::Router` and `iroh::Endpoint`.
#[cfg(feature = "storage-p2p")]
async fn init_blob_node_with_consensus(
    data_dir: &std::path::Path,
    #[cfg(feature = "storage-p2p")] consensus_proto: Option<
        crate::mesh::transport::IrohConsensusProtocol,
    >,
) -> Result<Arc<BlobNode>> {
    let mut node_lock = BLOB_NODE.write().await;

    if node_lock.is_none() {
        let vpn_ip = crate::storage::wireguard::WireGuardInterface::get_vpn_ip();
        let bind_addr = vpn_ip.clone().map(|ip| format!("{}:3900", ip));
        let mut config = create_dev_config(bind_addr);
        let blob_path = data_dir.join("nexus-blobs");
        config.data_dir = blob_path.to_string_lossy().to_string();

        if let Some(ip) = &vpn_ip {
            println!("🔒 Secure Mesh Detected: Binding storage to {}", ip);
        } else {
            println!("⚠️  Secure Mesh NOT Detected: Localhost storage mode");
        }

        #[cfg(feature = "storage-p2p")]
        let node = {
            let store = Arc::new(
                FsStore::load(&config.data_dir)
                    .await
                    .map_err(|e| anyhow::anyhow!("Failed to initialize iroh-blobs FsStore: {}", e))?,
            );

            let endpoint = Endpoint::bind(iroh::endpoint::presets::N0)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to bind iroh Endpoint: {}", e))?;
            let node_id = endpoint.id().to_string();

            let blobs_proto = BlobsProtocol::new(&store, None);
            let consensus_slot = SharedConsensusSlot::default();
            let router = Router::builder(endpoint.clone())
                .accept(iroh_blobs::ALPN, blobs_proto)
                .accept(crate::mesh::transport::CONSENSUS_ALPN, consensus_slot.clone())
                .spawn();

            println!("✅ iroh-blobs FsStore + P2P Endpoint {} ready at {}", node_id, config.data_dir);
            Arc::new(BlobNode {
                store,
                endpoint,
                _router: router,
                consensus_slot,
                node_id,
                cas_write_lock: tokio::sync::Mutex::new(()),
                cached_stats: std::sync::Mutex::new(None),
            })
        };

        #[cfg(not(feature = "storage-p2p"))]
        let node = {
            tokio::fs::create_dir_all(&blob_path).await?;
            let node_id = format!("local-{}", blake3::hash(config.data_dir.as_bytes()).to_hex());
            println!("✅ Local BLAKE3 CAS BlobStore ({}) ready at {}", &node_id[..16], config.data_dir);
            Arc::new(BlobNode {
                local_dir: blob_path,
                node_id,
                cas_write_lock: tokio::sync::Mutex::new(()),
                cached_stats: std::sync::Mutex::new(None),
            })
        };

        *node_lock = Some(node);
    }

    let node = node_lock.as_ref().unwrap().clone();
    #[cfg(feature = "storage-p2p")]
    if let Some(cproto) = consensus_proto {
        node.consensus_slot.mount_once(cproto)?;
    }

    Ok(node)
}

/// Initialize or get the global blob store in `data_dir`.
#[cfg(feature = "storage-p2p")]
async fn init_blob_node(data_dir: &std::path::Path) -> Result<Arc<BlobNode>> {
    #[cfg(feature = "storage-p2p")]
    {
        init_blob_node_with_consensus(data_dir, None).await
    }
    #[cfg(not(feature = "storage-p2p"))]
    {
        init_blob_node_with_consensus(data_dir).await
    }
}

/// Deterministic Rendezvous (HRW) Hashing over active peer `NodeId`s using `blake3`.
/// Every node computes the exact same top-`n` replica targets for `(bucket, key)` without consensus.
pub fn select_hrw_replicas(object_key: &str, peers: &[String], n: usize) -> Vec<String> {
    let mut scored: Vec<([u8; 32], &String)> = peers
        .iter()
        .map(|peer| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(object_key.as_bytes());
            hasher.update(b":");
            hasher.update(peer.as_bytes());
            (*hasher.finalize().as_bytes(), peer)
        })
        .collect();

    scored.sort_by(|a, b| b.0.cmp(&a.0));
    scored.into_iter().take(n).map(|(_, p)| p.clone()).collect()
}

/// Object metadata stored in NexusDb (`sys::object`).
///
/// **ETag contract:** `etag` is the authoritative lowercase hexadecimal **BLAKE3** content digest
/// of the object's raw bytes (not an AWS MD5 or multipart ETag). The exact same value is returned
/// across `PUT`, `GET`, `HEAD`, and `ListObjectsV2`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ObjectMeta {
    pub bucket: String,
    pub key: String,
    pub etag: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// Paginated `ListObjectsV2` result returned by `BlobBridge::list_objects_page`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ListObjectsPage {
    pub bucket: String,
    pub prefix: Option<String>,
    pub objects: Vec<ObjectMeta>,
    pub max_keys: usize,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
}

/// Structured snapshot of local node CAS storage state (distinct from cluster-wide replication).
#[derive(Debug, Clone, serde::Serialize)]
pub struct LocalStorageStatusSnapshot {
    pub local_node_id: String,
    pub backend: String,
    pub local_buckets: u64,
    pub local_objects: u64,
    pub local_total_bytes: u64,
    pub local_tombstones: u64,
    pub registered_storage_nodes: u64,
    pub blob_reads: u64,
    pub blob_writes: u64,
    pub cas_conflicts: u64,
    pub corrupt_reads: u64,
}

/// Error returned when a Compare-And-Swap (`If-Match` / `If-None-Match`) precondition fails.
#[derive(Debug)]
pub struct CasConflictError(pub String);

impl std::fmt::Display for CasConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CAS precondition failed: {}", self.0)
    }
}

impl std::error::Error for CasConflictError {}

/// Error returned when retrieved CAS bytes fail BLAKE3 content-integrity verification.
#[derive(Debug)]
pub struct BlobIntegrityError(pub String);

impl std::fmt::Display for BlobIntegrityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Blob integrity verification failed: {}", self.0)
    }
}

impl std::error::Error for BlobIntegrityError {}

/// Cross-platform Object & Blob Bridge (`s3s` + `iroh` + `iroh-blobs` + SurrealDB metadata).
#[derive(Clone)]
pub struct BlobBridge {
    node: Arc<BlobNode>,
    db: Arc<Database>,
}

impl BlobBridge {
    /// Expose the shared Iroh/QUIC `Endpoint` so `IrohConsensusProtocol` / `IrohConsensusTransport`
    /// reuse the existing peer identity, QUIC streams, and NAT traversal without a parallel stack.
    #[cfg(feature = "storage-p2p")]
    pub fn iroh_endpoint(&self) -> Endpoint {
        self.node.endpoint.clone()
    }

    pub async fn new(db: Arc<Database>) -> Result<Self> {
        let dir = std::env::var("NEXUS_DATA_DIR").unwrap_or_else(|_| ".nexus".to_string());
        Self::new_in(db, dir).await
    }

    /// Initialize `BlobBridge` mounting BOTH `iroh-blobs` AND `IrohConsensusProtocol` (`CONSENSUS_ALPN`)
    /// onto the single shared `iroh::protocol::Router` and `iroh::Endpoint` (safe regardless of
    /// whether `BlobBridge::new()` / `new_in()` was called earlier; fails explicitly on duplicate mount).
    #[cfg(feature = "storage-p2p")]
    pub async fn new_in_with_consensus(
        db: Arc<Database>,
        data_dir: impl AsRef<std::path::Path>,
        consensus_proto: crate::mesh::transport::IrohConsensusProtocol,
    ) -> Result<Self> {
        let node = init_blob_node_with_consensus(data_dir.as_ref(), Some(consensus_proto)).await?;
        db.client.use_ns("nexus").use_db("system").await?;
        let _ = db
            .client
            .query(
                "DEFINE TABLE IF NOT EXISTS `sys::bucket` SCHEMALESS;
                 DEFINE TABLE IF NOT EXISTS `sys::object` SCHEMALESS;
                 DEFINE TABLE IF NOT EXISTS `sys::node` SCHEMALESS;
                 UPSERT type::record('sys::node', $id) SET pubkey = $id, status = 'active', updated_at = time::now();",
            )
            .bind(("id", node.node_id.clone()))
            .await;
        let bridge = Self { node, db };
        bridge.spawn_repair_loop();
        Ok(bridge)
    }

    /// Initialize `BlobBridge` inside an explicit writable `data_dir` (isolated per node/data_dir!).
    pub async fn new_in(db: Arc<Database>, data_dir: impl AsRef<std::path::Path>) -> Result<Self> {
        #[cfg(not(feature = "storage-p2p"))]
        let node = {
            let blob_path = data_dir.as_ref().join("nexus-blobs");
            tokio::fs::create_dir_all(&blob_path).await?;
            let path_str = blob_path.to_string_lossy().to_string();
            let node_id = format!("local-{}", blake3::hash(path_str.as_bytes()).to_hex());
            Arc::new(BlobNode {
                local_dir: blob_path,
                node_id,
                cas_write_lock: tokio::sync::Mutex::new(()),
                cached_stats: std::sync::Mutex::new(None),
            })
        };
        #[cfg(feature = "storage-p2p")]
        let node = init_blob_node(data_dir.as_ref()).await?;

        // Ensure storage metadata tables exist in `pinned` `nexus::system` and register this node in `sys::node`.
        db.client.use_ns("nexus").use_db("system").await?;
        let _ = db
            .client
            .query(
                "DEFINE TABLE IF NOT EXISTS `sys::bucket` SCHEMALESS;
                 DEFINE TABLE IF NOT EXISTS `sys::object` SCHEMALESS;
                 DEFINE TABLE IF NOT EXISTS `sys::node` SCHEMALESS;
                 UPSERT type::record('sys::node', $id) SET pubkey = $id, status = 'active', updated_at = time::now();",
            )
            .bind(("id", node.node_id.clone()))
            .await;

        let bridge = Self { node, db };
        bridge.spawn_repair_loop();
        Ok(bridge)
    }

    pub fn node_id(&self) -> &str {
        &self.node.node_id
    }

    pub fn db(&self) -> &Arc<Database> {
        &self.db
    }

    pub fn backend_kind(&self) -> &'static str {
        #[cfg(feature = "storage-p2p")]
        {
            "iroh-blobs+blake3-cas"
        }
        #[cfg(not(feature = "storage-p2p"))]
        {
            "local-blake3-cas"
        }
    }

    /// Return the on-disk path of a local BLAKE3 CAS blob file when using `local-blake3-cas`.
    pub fn local_blob_path(&self, blake3_hex: &str) -> Option<std::path::PathBuf> {
        #[cfg(not(feature = "storage-p2p"))]
        {
            Some(self.node.local_dir.join(blake3_hex))
        }
        #[cfg(feature = "storage-p2p")]
        {
            let _ = blake3_hex;
            None
        }
    }

    fn invalidate_cached_stats(&self) {
        if let Ok(mut g) = self.node.cached_stats.lock() {
            *g = None;
        }
    }

    /// Fast O(1) cached local storage counts (refreshed lazily at most once every 5 seconds or
    /// invalidated immediately on local bucket/object mutation). Suitable for OpenMetrics scrapes.
    pub async fn cached_storage_counts(&self) -> CachedLocalStorageCounts {
        const TTL: std::time::Duration = std::time::Duration::from_secs(5);
        if let Ok(g) = self.node.cached_stats.lock() {
            if let Some((at, counts)) = *g {
                if at.elapsed() < TTL {
                    return counts;
                }
            }
        }
        let fresh = self.compute_local_storage_counts().await.unwrap_or_default();
        if let Ok(mut g) = self.node.cached_stats.lock() {
            *g = Some((std::time::Instant::now(), fresh));
        }
        fresh
    }

    async fn compute_local_storage_counts(&self) -> Result<CachedLocalStorageCounts> {
        let client = self.system_db().await?;
        let mut b_resp = client.query("SELECT name FROM `sys::bucket`").await?;
        let b_rows: Vec<HashMap<String, serde_json::Value>> = b_resp.take(0).unwrap_or_default();

        let mut o_resp = client
            .query("SELECT size, deleted FROM `sys::object`")
            .await?;
        let o_rows: Vec<HashMap<String, serde_json::Value>> = o_resp.take(0).unwrap_or_default();

        let mut n_resp = client
            .query("SELECT pubkey FROM `sys::node` WHERE status = 'active'")
            .await?;
        let n_rows: Vec<HashMap<String, serde_json::Value>> = n_resp.take(0).unwrap_or_default();

        let mut object_count = 0u64;
        let mut total_bytes = 0u64;
        let mut tombstone_count = 0u64;
        for row in o_rows {
            if row.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false) {
                tombstone_count += 1;
            } else {
                object_count += 1;
                total_bytes = total_bytes
                    .saturating_add(row.get("size").and_then(|v| v.as_u64()).unwrap_or(0));
            }
        }

        Ok(CachedLocalStorageCounts {
            bucket_count: b_rows.len() as u64,
            object_count,
            total_bytes,
            tombstone_count,
            registered_storage_nodes: n_rows.len() as u64,
        })
    }

    /// Return a live, uncached structured snapshot of this node's local CAS storage state.
    pub async fn storage_status(&self) -> Result<LocalStorageStatusSnapshot> {
        let counts = self.compute_local_storage_counts().await?;
        if let Ok(mut g) = self.node.cached_stats.lock() {
            *g = Some((std::time::Instant::now(), counts));
        }
        let snap = crate::observability::global_metrics().snapshot();
        Ok(LocalStorageStatusSnapshot {
            local_node_id: self.node.node_id.clone(),
            backend: self.backend_kind().to_string(),
            local_buckets: counts.bucket_count,
            local_objects: counts.object_count,
            local_total_bytes: counts.total_bytes,
            local_tombstones: counts.tombstone_count,
            registered_storage_nodes: counts.registered_storage_nodes,
            blob_reads: snap.blob_reads,
            blob_writes: snap.blob_writes,
            cas_conflicts: snap.blob_cas_conflicts,
            corrupt_reads: snap.blob_corrupt_reads,
        })
    }

    /// Always pin `BlobBridge` metadata operations to the `pinned` `nexus::system` scope
    /// so concurrent `elastic` cell `(ns, db)` switches never leak into storage metadata.
    async fn system_db(&self) -> Result<&crate::db::DbClient> {
        self.db.client.use_ns("nexus").use_db("system").await?;
        Ok(&self.db.client)
    }

    /// Background anti-entropy scrub loop: verifies local HRW-assigned blobs and pulls missing replicas via `iroh-blobs`.
    /// Holds a `Weak<Database>` so shutting down a node/daemon never leaks open `redb` database locks!
    pub fn spawn_repair_loop(&self) {
        #[cfg(feature = "storage-p2p")]
        {
            let node = self.node.clone();
            let weak_db = Arc::downgrade(&self.db);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    interval.tick().await;
                    let Some(db) = weak_db.upgrade() else {
                        break;
                    };
                    let bridge = BlobBridge {
                        node: node.clone(),
                        db,
                    };
                    if let Err(e) = bridge.repair_once(3).await {
                        eprintln!("⚠️  Blob anti-entropy repair tick warning: {}", e);
                    }
                }
            });
        }
    }

    /// Run one pass of HRW anti-entropy verification/repair.
    #[cfg(feature = "storage-p2p")]
    pub async fn repair_once(&self, replication_factor: usize) -> Result<usize> {
        let client = self.system_db().await?;
        let mut peer_resp = client
            .query("SELECT pubkey FROM `sys::node` WHERE status = 'active'")
            .await?;
        let peer_rows: Vec<HashMap<String, serde_json::Value>> = peer_resp.take(0)?;
        let peers: Vec<String> = peer_rows
            .into_iter()
            .filter_map(|r| r.get("pubkey").and_then(|v| v.as_str()).map(String::from))
            .collect();

        if peers.is_empty() {
            return Ok(0);
        }

        let mut obj_resp = client
            .query("SELECT bucket, key, blake3 FROM `sys::object` WHERE deleted != true")
            .await?;
        let objects: Vec<HashMap<String, serde_json::Value>> = obj_resp.take(0)?;

        let mut repaired = 0usize;
        for row in objects {
            let (Some(bucket), Some(key), Some(hash_str)) = (
                row.get("bucket").and_then(|v| v.as_str()),
                row.get("key").and_then(|v| v.as_str()),
                row.get("blake3").and_then(|v| v.as_str()),
            ) else {
                continue;
            };

            let obj_id = format!("{}/{}", bucket, key);
            let targets = select_hrw_replicas(&obj_id, &peers, replication_factor);
            if !targets.iter().any(|p| p == &self.node.node_id) {
                continue;
            }

            let Ok(hash) = hash_str.parse::<BlobHash>() else {
                continue;
            };
            if self.node.store.blobs().has(hash).await.unwrap_or(false) {
                continue;
            }

            for peer in targets.iter().filter(|p| *p != &self.node.node_id) {
                let Ok(peer_id) = peer.parse::<iroh::EndpointId>() else {
                    continue;
                };
                if let Ok(conn) = self.node.endpoint.connect(peer_id, iroh_blobs::ALPN).await {
                    if self.node.store.remote().fetch(conn, hash).await.is_ok() {
                        repaired += 1;
                        break;
                    }
                }
            }
        }

        Ok(repaired)
    }

    #[cfg(not(feature = "storage-p2p"))]
    pub async fn repair_once(&self, _replication_factor: usize) -> Result<usize> {
        Ok(0)
    }

    /// Create a bucket in SurrealDB metadata (`sys::bucket`).
    pub async fn create_bucket(&self, name: &str) -> Result<()> {
        let client = self.system_db().await?;
        let query = "UPSERT type::record('sys::bucket', $id) SET name = $name, created_at = time::now()";
        let response = client
            .query(query)
            .bind(("id", name.to_string()))
            .bind(("name", name.to_string()))
            .await?;

        response.check()?;
        self.invalidate_cached_stats();
        println!("✅ Bucket '{}' created (s3s + iroh-blobs)", name);
        Ok(())
    }

    /// Record a mesh peer in SurrealDB (`sys::node`) for HRW placement and `iroh-blobs` sync.
    pub async fn connect_peer(&self, pubkey: &str, endpoint: &str) -> Result<()> {
        let client = self.system_db().await?;
        let query = "UPSERT type::record('sys::node', $id) SET pubkey = $pubkey, endpoint = $endpoint, status = 'active', updated_at = time::now()";
        let response = client
            .query(query)
            .bind(("id", pubkey.to_string()))
            .bind(("pubkey", pubkey.to_string()))
            .bind(("endpoint", endpoint.to_string()))
            .await?;
        response.check()?;
        println!("✅ Registered storage mesh peer {} -> {}", pubkey, endpoint);
        Ok(())
    }

    /// List all buckets from SurrealDB.
    pub async fn list_buckets(&self) -> Result<Vec<String>> {
        let client = self.system_db().await?;
        let mut response = client.query("SELECT name FROM `sys::bucket`").await?;
        let rows: Vec<HashMap<String, serde_json::Value>> = response.take(0)?;

        let names: Vec<String> = rows
            .into_iter()
            .filter_map(|row| row.get("name").and_then(|v| v.as_str()).map(String::from))
            .collect();

        Ok(names)
    }

    /// Put object without CAS preconditions.
    pub async fn put_object(&self, bucket: &str, key: &str, value: Bytes) -> Result<()> {
        let _ = self.put_object_cas(bucket, key, value, None, false).await?;
        Ok(())
    }

    /// Put object with optional S3 Compare-And-Swap (`If-Match` / `If-None-Match: "*"`) semantics.
    /// Returns the authoritative lowercase hexadecimal **BLAKE3** ETag string.
    pub async fn put_object_cas(
        &self,
        bucket: &str,
        key: &str,
        value: Bytes,
        if_match: Option<&str>,
        if_none_match: bool,
    ) -> Result<String> {
        self.put_object_cas_with_content_type(bucket, key, value, None, if_match, if_none_match)
            .await
    }

    /// Atomically evaluate optional CAS preconditions (`If-Match` / `If-None-Match: "*"`), persist
    /// the BLAKE3 content-addressed blob, and commit `sys::object` metadata (including `content_type`)
    /// under `cas_write_lock` so concurrent conditional writers cannot race.
    pub async fn put_object_cas_with_content_type(
        &self,
        bucket: &str,
        key: &str,
        value: Bytes,
        content_type: Option<&str>,
        if_match: Option<&str>,
        if_none_match: bool,
    ) -> Result<String> {
        // Compute BLAKE3 digest & persist immutable CAS bytes before acquiring the metadata CAS lock
        // (immutable content-addressed blob writes are idempotent and lock-free!).
        let len = value.len() as u64;
        #[cfg(feature = "storage-p2p")]
        let hash_hex = {
            let outcome = self.node.store.blobs().add_bytes(value).await?;
            outcome.hash.to_hex().to_string()
        };
        #[cfg(not(feature = "storage-p2p"))]
        let hash_hex = {
            let hex = blake3::hash(&value).to_hex().to_string();
            let path = self.node.local_dir.join(&hex);
            if !path.exists() {
                tokio::fs::write(&path, &value).await?;
            }
            hex
        };

        // Hold `cas_write_lock` across precondition check AND `sys::object` commit for atomic CAS!
        let _cas_guard = self.node.cas_write_lock.lock().await;
        if if_match.is_some() || if_none_match {
            let existing = self.head_object(bucket, key).await?;
            match (existing, if_match, if_none_match) {
                (Some(_), _, true) => {
                    crate::observability::global_metrics().inc_cas_conflict();
                    return Err(
                        CasConflictError("Object already exists (If-None-Match: *)".into()).into(),
                    );
                }
                (None, Some(expected), _) => {
                    crate::observability::global_metrics().inc_cas_conflict();
                    return Err(CasConflictError(format!(
                        "Object missing; expected ETag {}",
                        expected
                    ))
                    .into());
                }
                (Some(meta), Some(expected), _) => {
                    let clean = expected.trim().trim_matches('"');
                    if meta.etag != clean {
                        crate::observability::global_metrics().inc_cas_conflict();
                        return Err(CasConflictError(format!(
                            "ETag mismatch: expected {}, got {}",
                            clean, meta.etag
                        ))
                        .into());
                    }
                }
                _ => {}
            }
        }

        let obj_id = format!("{}/{}", bucket, key);
        let ct = content_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("application/octet-stream")
            .to_string();
        let client = self.system_db().await?;
        let query = "UPSERT type::record('sys::object', $id) SET bucket = $bucket, key = $key, blake3 = $hash, etag = $hash, size = $size, content_type = $ct, deleted = false, updated_at = time::now()";
        let response = client
            .query(query)
            .bind(("id", obj_id))
            .bind(("bucket", bucket.to_string()))
            .bind(("key", key.to_string()))
            .bind(("hash", hash_hex.clone()))
            .bind(("size", len))
            .bind(("ct", ct))
            .await?;
        response.check()?;

        crate::observability::global_metrics().inc_blob_write();
        self.invalidate_cached_stats();
        Ok(hash_hex)
    }

    /// Head object - retrieve metadata (`ETag`, `size`, `content_type`) without reading bytes.
    pub async fn head_object(&self, bucket: &str, key: &str) -> Result<Option<ObjectMeta>> {
        let obj_id = format!("{}/{}", bucket, key);
        let client = self.system_db().await?;
        let mut response = client
            .query("SELECT blake3, size, content_type, deleted FROM type::record('sys::object', $id)")
            .bind(("id", obj_id))
            .await?;

        let rows: Vec<HashMap<String, serde_json::Value>> = response.take(0)?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };

        if row.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Ok(None);
        }

        let Some(etag) = row.get("blake3").and_then(|v| v.as_str()).map(String::from) else {
            return Ok(None);
        };
        let size = row.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let content_type = row
            .get("content_type")
            .and_then(|v| v.as_str())
            .map(String::from);

        Ok(Some(ObjectMeta {
            bucket: bucket.to_string(),
            key: key.to_string(),
            etag,
            size,
            content_type,
        }))
    }

    /// List non-deleted objects in a bucket matching an optional prefix (deterministically sorted by key).
    pub async fn list_objects(&self, bucket: &str, prefix: Option<&str>) -> Result<Vec<ObjectMeta>> {
        let client = self.system_db().await?;
        let mut response = client
            .query("SELECT key, blake3, size, content_type FROM `sys::object` WHERE bucket = $bucket AND deleted != true")
            .bind(("bucket", bucket.to_string()))
            .await?;
        let rows: Vec<HashMap<String, serde_json::Value>> = response.take(0)?;

        let mut out: Vec<ObjectMeta> = rows
            .into_iter()
            .filter_map(|row| {
                let key = row.get("key")?.as_str()?.to_string();
                if let Some(pfx) = prefix {
                    if !key.starts_with(pfx) {
                        return None;
                    }
                }
                let etag = row.get("blake3")?.as_str()?.to_string();
                let size = row.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                let content_type = row
                    .get("content_type")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                Some(ObjectMeta {
                    bucket: bucket.to_string(),
                    key,
                    etag,
                    size,
                    content_type,
                })
            })
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// Paginated `ListObjectsV2` query over non-deleted objects in `bucket`.
    /// Keys are returned in deterministic lexicographical order; `continuation_token` is the
    /// exclusive lower-bound key from the previous page (`key > token`).
    pub async fn list_objects_page(
        &self,
        bucket: &str,
        prefix: Option<&str>,
        max_keys: usize,
        continuation_token: Option<&str>,
    ) -> Result<ListObjectsPage> {
        let bounded_max = max_keys.clamp(1, 1000);
        let all = self.list_objects(bucket, prefix).await?;
        let filtered: Vec<ObjectMeta> = match continuation_token.filter(|t| !t.is_empty()) {
            Some(tok) => all.into_iter().filter(|m| m.key.as_str() > tok).collect(),
            None => all,
        };
        let is_truncated = filtered.len() > bounded_max;
        let page: Vec<ObjectMeta> = filtered.into_iter().take(bounded_max).collect();
        let next_continuation_token = if is_truncated {
            page.last().map(|m| m.key.clone())
        } else {
            None
        };
        Ok(ListObjectsPage {
            bucket: bucket.to_string(),
            prefix: prefix.map(String::from),
            objects: page,
            max_keys: bounded_max,
            is_truncated,
            next_continuation_token,
        })
    }

    /// Get object AND metadata in one lookup with mandatory **BLAKE3 integrity verification**.
    /// Preserves zero-copy `Bytes` ownership and fails closed with `BlobIntegrityError` (and
    /// increments `blob_corrupt_reads`) if on-disk bytes do not match the authoritative digest.
    pub async fn get_object_verified_with_meta(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Option<(Bytes, ObjectMeta)>> {
        let Some(meta) = self.head_object(bucket, key).await? else {
            return Ok(None);
        };
        crate::observability::global_metrics().inc_blob_read();

        #[cfg(feature = "storage-p2p")]
        let data: Bytes = {
            let hash: BlobHash = meta
                .etag
                .parse()
                .map_err(|e| BlobIntegrityError(format!("Invalid BLAKE3 hash '{}': {:?}", meta.etag, e)))?;
            self.node.store.blobs().get_bytes(hash).await?
        };

        #[cfg(not(feature = "storage-p2p"))]
        let data: Bytes = {
            let path = self.node.local_dir.join(&meta.etag);
            let raw = tokio::fs::read(&path).await.map_err(|e| {
                crate::observability::global_metrics().inc_corrupt_read();
                BlobIntegrityError(format!(
                    "CAS blob missing or unreadable for '{}/{}' (expected {}): {}",
                    bucket, key, meta.etag, e
                ))
            })?;
            Bytes::from(raw)
        };

        let actual_hex = blake3::hash(&data).to_hex().to_string();
        if actual_hex != meta.etag {
            crate::observability::global_metrics().inc_corrupt_read();
            return Err(BlobIntegrityError(format!(
                "BLAKE3 digest mismatch for '{}/{}': expected {}, computed {}",
                bucket, key, meta.etag, actual_hex
            ))
            .into());
        }

        Ok(Some((data, meta)))
    }

    /// Get object - verified zero-copy read (`bytes::Bytes`) from `iroh-blobs` or local BLAKE3 CAS.
    pub async fn get_object(&self, bucket: &str, key: &str) -> Result<Option<Bytes>> {
        Ok(self
            .get_object_verified_with_meta(bucket, key)
            .await?
            .map(|(data, _)| data))
    }

    /// Delete object under `cas_write_lock` — durably marks tombstone (`deleted = true`) in
    /// `nexus::system` and returns `true` if a live object was tombstoned.
    pub async fn delete_object_checked(&self, bucket: &str, key: &str) -> Result<bool> {
        let _cas_guard = self.node.cas_write_lock.lock().await;
        let existed = self.head_object(bucket, key).await?.is_some();
        if !existed {
            return Ok(false);
        }
        let obj_id = format!("{}/{}", bucket, key);
        let client = self.system_db().await?;
        let response = client
            .query("UPDATE type::record('sys::object', $id) SET deleted = true, updated_at = time::now()")
            .bind(("id", obj_id))
            .await?;
        response.check()?;
        self.invalidate_cached_stats();
        Ok(true)
    }

    /// Delete object - mark durable tombstone in `nexus::system` metadata.
    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<()> {
        let _ = self.delete_object_checked(bucket, key).await?;
        Ok(())
    }
}

#[cfg(feature = "storage-s3")]
#[salvo::prelude::async_trait]
impl S3 for BlobBridge {
    async fn create_bucket(
        &self,
        req: S3Request<CreateBucketInput>,
    ) -> S3Result<S3Response<CreateBucketOutput>> {
        self.create_bucket(&req.input.bucket)
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?;
        Ok(S3Response::new(CreateBucketOutput::default()))
    }

    async fn list_buckets(
        &self,
        _req: S3Request<ListBucketsInput>,
    ) -> S3Result<S3Response<ListBucketsOutput>> {
        let names = self
            .list_buckets()
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?;
        let buckets = names
            .into_iter()
            .map(|name| S3Bucket {
                name: Some(name),
                ..Default::default()
            })
            .collect();
        Ok(S3Response::new(ListBucketsOutput {
            buckets: Some(buckets),
            ..Default::default()
        }))
    }

    async fn put_object(
        &self,
        req: S3Request<PutObjectInput>,
    ) -> S3Result<S3Response<PutObjectOutput>> {
        let PutObjectInput {
            bucket,
            key,
            body,
            if_match,
            if_none_match,
            ..
        } = req.input;

        let mut buf = Vec::new();
        if let Some(mut stream) = body {
            while let Some(chunk) = stream.next().await {
                let bytes = chunk.map_err(|e| s3_error!(InternalError, "{}", e))?;
                buf.extend_from_slice(&bytes);
            }
        }

        let if_match_str = match &if_match {
            Some(s3s::dto::ETagCondition::ETag(ETag::Strong(s) | ETag::Weak(s))) => Some(s.clone()),
            _ => None,
        };
        let if_none_match_any = matches!(if_none_match, Some(s3s::dto::ETagCondition::Any));

        let etag = self
            .put_object_cas(
                &bucket,
                &key,
                Bytes::from(buf),
                if_match_str.as_deref(),
                if_none_match_any,
            )
            .await
            .map_err(|e| {
                if e.downcast_ref::<CasConflictError>().is_some() {
                    s3_error!(PreconditionFailed, "{}", e)
                } else {
                    s3_error!(InternalError, "{}", e)
                }
            })?;

        Ok(S3Response::new(PutObjectOutput {
            e_tag: Some(ETag::Strong(etag)),
            ..Default::default()
        }))
    }

    async fn get_object(
        &self,
        req: S3Request<GetObjectInput>,
    ) -> S3Result<S3Response<GetObjectOutput>> {
        let meta = self
            .head_object(&req.input.bucket, &req.input.key)
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?
            .ok_or_else(|| s3_error!(NoSuchKey, "Object not found"))?;

        let data = self
            .get_object(&req.input.bucket, &req.input.key)
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?
            .ok_or_else(|| s3_error!(NoSuchKey, "Object not found"))?;

        Ok(S3Response::new(GetObjectOutput {
            body: Some(StreamingBlob::from_bytes(data)),
            content_length: Some(meta.size as i64),
            e_tag: Some(ETag::Strong(meta.etag)),
            ..Default::default()
        }))
    }

    async fn head_object(
        &self,
        req: S3Request<HeadObjectInput>,
    ) -> S3Result<S3Response<HeadObjectOutput>> {
        let meta = self
            .head_object(&req.input.bucket, &req.input.key)
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?
            .ok_or_else(|| s3_error!(NoSuchKey, "Object not found"))?;

        Ok(S3Response::new(HeadObjectOutput {
            content_length: Some(meta.size as i64),
            e_tag: Some(ETag::Strong(meta.etag)),
            ..Default::default()
        }))
    }

    async fn delete_object(
        &self,
        req: S3Request<DeleteObjectInput>,
    ) -> S3Result<S3Response<DeleteObjectOutput>> {
        self.delete_object(&req.input.bucket, &req.input.key)
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?;
        Ok(S3Response::new(DeleteObjectOutput::default()))
    }

    async fn list_objects_v2(
        &self,
        req: S3Request<ListObjectsV2Input>,
    ) -> S3Result<S3Response<ListObjectsV2Output>> {
        let items = self
            .list_objects(&req.input.bucket, req.input.prefix.as_deref())
            .await
            .map_err(|e| s3_error!(InternalError, "{}", e))?;
        let count = items.len() as i32;
        let contents = items
            .into_iter()
            .map(|m| S3Object {
                key: Some(m.key),
                size: Some(m.size as i64),
                e_tag: Some(ETag::Strong(m.etag)),
                ..Default::default()
            })
            .collect();
        Ok(S3Response::new(ListObjectsV2Output {
            name: Some(req.input.bucket),
            prefix: req.input.prefix,
            key_count: Some(count),
            contents: Some(contents),
            ..Default::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hrw_placement_is_deterministic_and_bounded() {
        let peers = vec![
            "node-a".to_string(),
            "node-b".to_string(),
            "node-c".to_string(),
            "node-d".to_string(),
        ];
        let first = select_hrw_replicas("bucket/cell-1", &peers, 3);
        let second = select_hrw_replicas("bucket/cell-1", &peers, 3);
        assert_eq!(first, second);
        assert_eq!(first.len(), 3);
    }

    #[test]
    fn blob_bridge_crud_and_cas() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_stack_size(16 * 1024 * 1024)
                    .build()
                    .unwrap();
                rt.block_on(Box::pin(async {
        let db = Arc::new(Database::open_mem());
        let bridge = BlobBridge::new(db).await.unwrap();

        bridge.create_bucket("cells").await.unwrap();
        assert!(bridge.list_buckets().await.unwrap().contains(&"cells".to_string()));

        // If-None-Match: * succeeds on first write, conflicts on second
        let etag = bridge
            .put_object_cas("cells", "doc-1", Bytes::from_static(b"v1"), None, true)
            .await
            .unwrap();
        assert!(bridge
            .put_object_cas("cells", "doc-1", Bytes::from_static(b"v2"), None, true)
            .await
            .is_err());

        // Wrong If-Match fails; matching If-Match succeeds
        assert!(bridge
            .put_object_cas("cells", "doc-1", Bytes::from_static(b"v2"), Some("bad-etag"), false)
            .await
            .is_err());
        let etag2 = bridge
            .put_object_cas("cells", "doc-1", Bytes::from_static(b"v2"), Some(&etag), false)
            .await
            .unwrap();
        assert_ne!(etag, etag2);

        let fetched = bridge.get_object("cells", "doc-1").await.unwrap().unwrap();
        assert_eq!(fetched.as_ref(), b"v2");

        let listed = bridge.list_objects("cells", Some("doc-")).await.unwrap();
        assert_eq!(listed.len(), 1);

        bridge.delete_object("cells", "doc-1").await.unwrap();
        assert!(bridge.get_object("cells", "doc-1").await.unwrap().is_none());
                }));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn blob_bridge_atomic_concurrent_cas_pagination_and_integrity() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_stack_size(16 * 1024 * 1024)
                    .build()
                    .unwrap();
                rt.block_on(Box::pin(async {
                    let dir = std::env::temp_dir().join(format!(
                        "nexus-bb-1b-{}",
                        uuid::Uuid::new_v4().simple()
                    ));
                    std::fs::create_dir_all(&dir).unwrap();
                    let db = Arc::new(Database::open_mem());
                    let bridge = Arc::new(BlobBridge::new_in(db, &dir).await.unwrap());
                    bridge.create_bucket("assets").await.unwrap();

                    // 1. Concurrent If-None-Match: * race -> strictly ONE winner!
                    let mut handles = Vec::new();
                    for i in 0..8usize {
                        let b = bridge.clone();
                        handles.push(tokio::spawn(async move {
                            b.put_object_cas_with_content_type(
                                "assets",
                                "singleton.txt",
                                Bytes::from(format!("writer-{}", i)),
                                Some("text/plain"),
                                None,
                                true,
                            )
                            .await
                        }));
                    }
                    let mut winners = 0usize;
                    let mut conflicts = 0usize;
                    for h in handles {
                        match h.await.unwrap() {
                            Ok(_) => winners += 1,
                            Err(e) if e.downcast_ref::<CasConflictError>().is_some() => conflicts += 1,
                            Err(e) => panic!("Unexpected CAS error: {}", e),
                        }
                    }
                    assert_eq!(winners, 1, "Exactly one concurrent If-None-Match:* writer must succeed");
                    assert_eq!(conflicts, 7, "All 7 losing concurrent writers must get CasConflictError");

                    // 2. Content-type persistence + verified read
                    let (bytes, meta) = bridge
                        .get_object_verified_with_meta("assets", "singleton.txt")
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(meta.content_type.as_deref(), Some("text/plain"));
                    assert_eq!(blake3::hash(&bytes).to_hex().to_string(), meta.etag);

                    // 3. ListObjectsV2 pagination across 5 objects with max_keys=2
                    for k in ["p/a", "p/b", "p/c", "p/d", "p/e"] {
                        bridge
                            .put_object("assets", k, Bytes::from(k.as_bytes().to_vec()))
                            .await
                            .unwrap();
                    }
                    let p1 = bridge.list_objects_page("assets", Some("p/"), 2, None).await.unwrap();
                    assert_eq!(p1.objects.len(), 2);
                    assert_eq!(p1.objects[0].key, "p/a");
                    assert_eq!(p1.objects[1].key, "p/b");
                    assert!(p1.is_truncated);
                    let p2 = bridge
                        .list_objects_page("assets", Some("p/"), 2, p1.next_continuation_token.as_deref())
                        .await
                        .unwrap();
                    assert_eq!(p2.objects.len(), 2);
                    assert_eq!(p2.objects[0].key, "p/c");
                    assert_eq!(p2.objects[1].key, "p/d");
                    assert!(p2.is_truncated);
                    let p3 = bridge
                        .list_objects_page("assets", Some("p/"), 2, p2.next_continuation_token.as_deref())
                        .await
                        .unwrap();
                    assert_eq!(p3.objects.len(), 1);
                    assert_eq!(p3.objects[0].key, "p/e");
                    assert!(!p3.is_truncated);
                    assert!(p3.next_continuation_token.is_none());

                    // 4. On-disk corruption MUST fail closed with BlobIntegrityError (never return corrupt bytes!)
                    if let Some(blob_path) = bridge.local_blob_path(&meta.etag) {
                        std::fs::write(&blob_path, b"corrupted-disk-bytes!").unwrap();
                        let err = bridge
                            .get_object_verified_with_meta("assets", "singleton.txt")
                            .await
                            .unwrap_err();
                        assert!(
                            err.downcast_ref::<BlobIntegrityError>().is_some(),
                            "Expected BlobIntegrityError on corrupt CAS blob, got: {}",
                            err
                        );
                    }

                    // 5. Storage status reflects live buckets, objects, and tombstones
                    assert!(bridge.delete_object_checked("assets", "p/e").await.unwrap());
                    assert!(!bridge.delete_object_checked("assets", "p/e").await.unwrap());
                    let st = bridge.storage_status().await.unwrap();
                    assert!(st.local_buckets >= 1);
                    assert_eq!(st.local_objects, 5); // singleton + p/a..p/d
                    assert_eq!(st.local_tombstones, 1);

                    let _ = std::fs::remove_dir_all(&dir);
                }));
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
