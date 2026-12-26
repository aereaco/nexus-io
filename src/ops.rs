//! Workstream 7 — Operations Tooling:
//! 1. Post-Quantum Signed Binary Backup Export & Fail-Closed Restore (`NXBKUP01`):
//!    Packages a consistent `NexusDb` binary snapshot (`NXDBSNAP`) plus raw `CasStore` blobs into
//!    one BLAKE3-verified archive signed with PQ-agile signatures (`CompositeMlDsa65Ed25519` /
//!    `MlDsa65` / `MlDsa87` / `Ed25519`). Restore fails closed on ANY signature or byte tamper
//!    before modifying the target database or CAS directory.
//! 2. OS Service Unit Generation (`nexus service install`):
//!    Produces production-grade `systemd` (Linux), `launchd` (macOS), and Windows Service
//!    (`sc.exe` / PowerShell) configurations.

use anyhow::{anyhow, Context, Result};
use bytes::BufMut;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::security::crypto::{sign_message, verify_message, SignatureAlgorithm};
use crate::security::now_ms;

pub const BACKUP_ARCHIVE_MAGIC: &[u8; 8] = b"NXBKUP01";
pub const BACKUP_FORMAT_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCasEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupArchiveManifest {
    pub version: u16,
    pub created_at_ms: u64,
    pub wal_term: u64,
    pub wal_lsn: u64,
    pub nexus_db_snapshot_bytes: u64,
    pub cas_entries: Vec<BackupCasEntry>,
    pub payload_blake3_hex: String,
    pub signer_key_id: String,
    pub sig_alg: SignatureAlgorithm,
    pub signature_b64: String,
}

fn canonical_backup_signing_bytes(
    version: u16,
    created_at_ms: u64,
    wal_term: u64,
    wal_lsn: u64,
    nexus_db_snapshot_bytes: u64,
    cas_file_count: usize,
    payload_blake3_hex: &str,
    signer_key_id: &str,
) -> Vec<u8> {
    format!(
        "NEXUS-BACKUP-v{}|{}|{}|{}|{}|{}|{}|{}",
        version,
        created_at_ms,
        wal_term,
        wal_lsn,
        nexus_db_snapshot_bytes,
        cas_file_count,
        payload_blake3_hex,
        signer_key_id
    )
    .into_bytes()
}

fn collect_cas_files_recursive_with_prefix(
    root: &Path,
    cur: &Path,
    prefix: &str,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<()> {
    if !cur.exists() {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(cur)?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_cas_files_recursive_with_prefix(root, &p, prefix, out)?;
        } else if p.is_file() {
            let rel_inner = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let rel = if prefix.is_empty() {
                rel_inner
            } else {
                format!("{}/{}", prefix.trim_end_matches('/'), rel_inner)
            };
            let data = std::fs::read(&p)?;
            out.push((rel, data));
        }
    }
    Ok(())
}

fn validate_safe_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.contains("..")
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains(':')
        || rel.contains('\0')
    {
        anyhow::bail!("Unsafe CAS relative path '{}' in backup archive", rel);
    }
    Ok(())
}

fn write_signed_backup_files(
    nexus_db: &nexus_db::NexusDb,
    cas_files: Vec<(String, Vec<u8>)>,
    out_file: &Path,
    signer_key_id: &str,
    sig_alg: SignatureAlgorithm,
    signer_sk_b64: &str,
) -> Result<BackupArchiveManifest> {
    let (wal_term, wal_lsn) = nexus_db.wal_head()?;
    let db_snap = nexus_db.export_binary_snapshot()?;

    // Build deterministic binary payload:
    // [db_snap_len: u64 BE][db_snap_bytes][cas_count: u32 BE]
    // for each cas file: [rel_len: u16 BE][rel_utf8][data_len: u64 BE][data_bytes]
    let mut payload = Vec::with_capacity(16 + db_snap.len());
    payload.put_u64(db_snap.len() as u64);
    payload.put_slice(&db_snap);
    payload.put_u32(cas_files.len() as u32);

    let mut cas_entries = Vec::with_capacity(cas_files.len());
    for (rel, data) in &cas_files {
        validate_safe_rel_path(rel)?;
        let rel_b = rel.as_bytes();
        if rel_b.len() > u16::MAX as usize {
            anyhow::bail!("CAS relative path too long: {}", rel);
        }
        payload.put_u16(rel_b.len() as u16);
        payload.put_slice(rel_b);
        payload.put_u64(data.len() as u64);
        payload.put_slice(data);
        cas_entries.push(BackupCasEntry {
            rel_path: rel.clone(),
            size_bytes: data.len() as u64,
            blake3_hex: blake3::hash(data).to_hex().to_string(),
        });
    }

    let payload_blake3_hex = blake3::hash(&payload).to_hex().to_string();
    let created_at_ms = now_ms();
    let signing_bytes = canonical_backup_signing_bytes(
        BACKUP_FORMAT_VERSION,
        created_at_ms,
        wal_term,
        wal_lsn,
        db_snap.len() as u64,
        cas_entries.len(),
        &payload_blake3_hex,
        signer_key_id,
    );
    let signature_b64 = sign_message(sig_alg, signer_sk_b64, &signing_bytes)?;

    let manifest = BackupArchiveManifest {
        version: BACKUP_FORMAT_VERSION,
        created_at_ms,
        wal_term,
        wal_lsn,
        nexus_db_snapshot_bytes: db_snap.len() as u64,
        cas_entries,
        payload_blake3_hex,
        signer_key_id: signer_key_id.to_string(),
        sig_alg,
        signature_b64,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut archive = Vec::with_capacity(12 + manifest_bytes.len() + payload.len());
    archive.put_slice(BACKUP_ARCHIVE_MAGIC);
    archive.put_u32(manifest_bytes.len() as u32);
    archive.put_slice(&manifest_bytes);
    archive.put_slice(&payload);
    std::fs::write(out_file, &archive)
        .with_context(|| format!("Failed writing backup archive '{}'", out_file.display()))?;

    Ok(manifest)
}

/// Export a PQ-signed, BLAKE3-verified `NXBKUP01` archive containing `NexusDb`'s `NXDBSNAP`
/// snapshot + every raw file in `cas_dir`.
pub fn export_signed_backup(
    nexus_db: &nexus_db::NexusDb,
    cas_dir: &Path,
    out_file: &Path,
    signer_key_id: &str,
    sig_alg: SignatureAlgorithm,
    signer_sk_b64: &str,
) -> Result<BackupArchiveManifest> {
    let mut cas_files = Vec::new();
    collect_cas_files_recursive_with_prefix(cas_dir, cas_dir, "", &mut cas_files)?;
    write_signed_backup_files(
        nexus_db,
        cas_files,
        out_file,
        signer_key_id,
        sig_alg,
        signer_sk_b64,
    )
}

/// Export a PQ-signed, BLAKE3-verified `NXBKUP01` archive from a Nexus-IO node `data_dir`.
/// Archives both the authoritative `<data_dir>/nexus-blobs` CAS layout and any legacy
/// `<data_dir>/cas` directory without dropping blobs from either location.
pub fn export_signed_backup_data_dir(
    nexus_db: &nexus_db::NexusDb,
    data_dir: &Path,
    out_file: &Path,
    signer_key_id: &str,
    sig_alg: SignatureAlgorithm,
    signer_sk_b64: &str,
) -> Result<BackupArchiveManifest> {
    let mut cas_files = Vec::new();
    let blobs_dir = data_dir.join("nexus-blobs");
    if blobs_dir.exists() {
        collect_cas_files_recursive_with_prefix(&blobs_dir, &blobs_dir, "nexus-blobs", &mut cas_files)?;
    }
    let legacy_cas_dir = data_dir.join("cas");
    if legacy_cas_dir.exists() {
        collect_cas_files_recursive_with_prefix(&legacy_cas_dir, &legacy_cas_dir, "cas", &mut cas_files)?;
    }
    write_signed_backup_files(
        nexus_db,
        cas_files,
        out_file,
        signer_key_id,
        sig_alg,
        signer_sk_b64,
    )
}

fn parse_and_verify_backup_archive(
    raw: &[u8],
    trusted_sig_alg: SignatureAlgorithm,
    trusted_pubkey_b64: &str,
) -> Result<(BackupArchiveManifest, Vec<u8>, Vec<(String, Vec<u8>)>)> {
    if raw.len() < 12 || &raw[0..8] != BACKUP_ARCHIVE_MAGIC {
        anyhow::bail!("Invalid backup archive magic (expected NXBKUP01)");
    }
    let manifest_len = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    if raw.len() < 12 + manifest_len {
        anyhow::bail!("Truncated backup archive manifest");
    }
    let manifest: BackupArchiveManifest = serde_json::from_slice(&raw[12..12 + manifest_len])
        .context("Failed parsing backup archive manifest JSON")?;
    if manifest.version != BACKUP_FORMAT_VERSION {
        anyhow::bail!("Unsupported backup archive version {}", manifest.version);
    }
    if manifest.sig_alg != trusted_sig_alg {
        anyhow::bail!(
            "Backup signature algorithm mismatch: archive uses {}, expected {}",
            manifest.sig_alg.as_str(),
            trusted_sig_alg.as_str()
        );
    }

    let payload = &raw[12 + manifest_len..];
    let actual_payload_hash = blake3::hash(payload).to_hex().to_string();
    if actual_payload_hash != manifest.payload_blake3_hex {
        anyhow::bail!(
            "Backup archive payload integrity check failed: expected BLAKE3 {}, got {}",
            manifest.payload_blake3_hex,
            actual_payload_hash
        );
    }

    let signing_bytes = canonical_backup_signing_bytes(
        manifest.version,
        manifest.created_at_ms,
        manifest.wal_term,
        manifest.wal_lsn,
        manifest.nexus_db_snapshot_bytes,
        manifest.cas_entries.len(),
        &manifest.payload_blake3_hex,
        &manifest.signer_key_id,
    );
    verify_message(
        manifest.sig_alg,
        trusted_pubkey_b64,
        &signing_bytes,
        &manifest.signature_b64,
    )
    .map_err(|e| anyhow!("Backup archive signature verification failed: {}", e))?;

    // Parse and verify EVERY CAS entry strictly before touching target DB or disk!
    if payload.len() < 12 {
        anyhow::bail!("Truncated backup archive payload header");
    }
    let db_len = u64::from_be_bytes(payload[0..8].try_into().unwrap()) as usize;
    if db_len as u64 != manifest.nexus_db_snapshot_bytes {
        anyhow::bail!(
            "Backup archive DB snapshot length mismatch: payload={}, manifest={}",
            db_len,
            manifest.nexus_db_snapshot_bytes
        );
    }
    if payload.len() < 8 + db_len + 4 {
        anyhow::bail!("Truncated NexusDb snapshot inside backup archive");
    }
    let db_snap = payload[8..8 + db_len].to_vec();
    let mut pos = 8 + db_len;
    let cas_count = u32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if cas_count != manifest.cas_entries.len() {
        anyhow::bail!(
            "Backup archive CAS entry count mismatch: payload={}, manifest={}",
            cas_count,
            manifest.cas_entries.len()
        );
    }

    let mut cas_restores: Vec<(String, Vec<u8>)> = Vec::with_capacity(cas_count);
    for (idx, expected) in manifest.cas_entries.iter().enumerate() {
        if pos + 2 > payload.len() {
            anyhow::bail!("Truncated CAS path length in backup archive at entry {}", idx);
        }
        let rel_len = u16::from_be_bytes(payload[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + rel_len + 8 > payload.len() {
            anyhow::bail!("Truncated CAS entry header in backup archive at entry {}", idx);
        }
        let rel = std::str::from_utf8(&payload[pos..pos + rel_len])
            .map_err(|_| anyhow!("Non-UTF8 CAS path in backup archive"))?
            .to_string();
        validate_safe_rel_path(&rel)?;
        if rel != expected.rel_path {
            anyhow::bail!(
                "Backup archive CAS entry {} path mismatch: payload='{}', manifest='{}'",
                idx,
                rel,
                expected.rel_path
            );
        }
        pos += rel_len;
        let data_len = u64::from_be_bytes(payload[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        if data_len as u64 != expected.size_bytes {
            anyhow::bail!(
                "Backup archive CAS entry '{}' size mismatch: payload={}, manifest={}",
                rel,
                data_len,
                expected.size_bytes
            );
        }
        if pos + data_len > payload.len() {
            anyhow::bail!("Truncated CAS blob payload in backup archive for '{}'", rel);
        }
        let data = &payload[pos..pos + data_len];
        pos += data_len;
        let actual_entry_hash = blake3::hash(data).to_hex().to_string();
        if actual_entry_hash != expected.blake3_hex {
            anyhow::bail!(
                "Backup archive CAS entry '{}' BLAKE3 mismatch: expected {}, got {}",
                rel,
                expected.blake3_hex,
                actual_entry_hash
            );
        }
        cas_restores.push((rel, data.to_vec()));
    }
    if pos != payload.len() {
        anyhow::bail!(
            "Backup archive has {} unexpected trailing payload bytes",
            payload.len() - pos
        );
    }

    Ok((manifest, db_snap, cas_restores))
}

/// Fail-closed restore of a PQ-signed `NXBKUP01` backup archive into `target_nexus_db` + `target_cas_dir`.
/// Verifies signature, payload BLAKE3, AND every individual CAS entry digest BEFORE mutating disk!
pub fn restore_signed_backup(
    archive_file: &Path,
    target_nexus_db: &nexus_db::NexusDb,
    target_cas_dir: &Path,
    trusted_sig_alg: SignatureAlgorithm,
    trusted_pubkey_b64: &str,
) -> Result<BackupArchiveManifest> {
    let raw = std::fs::read(archive_file)
        .with_context(|| format!("Failed reading backup archive '{}'", archive_file.display()))?;
    let (manifest, db_snap, cas_restores) =
        parse_and_verify_backup_archive(&raw, trusted_sig_alg, trusted_pubkey_b64)?;

    target_nexus_db.install_binary_snapshot(&db_snap)?;
    std::fs::create_dir_all(target_cas_dir)?;
    for (rel, data) in cas_restores {
        let dst = target_cas_dir.join(&rel);
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&dst, data)?;
    }

    Ok(manifest)
}

/// Fail-closed restore of a PQ-signed `NXBKUP01` backup archive into a Nexus-IO node `target_data_dir`.
/// Restores `nexus-blobs/...` into `<target_data_dir>/nexus-blobs/...`, preserves `cas/...`
/// under `<target_data_dir>/cas/...`, and maps legacy unprefixed CAS entries into
/// `<target_data_dir>/nexus-blobs/...` so no blobs are dropped.
pub fn restore_signed_backup_data_dir(
    archive_file: &Path,
    target_nexus_db: &nexus_db::NexusDb,
    target_data_dir: &Path,
    trusted_sig_alg: SignatureAlgorithm,
    trusted_pubkey_b64: &str,
) -> Result<BackupArchiveManifest> {
    let raw = std::fs::read(archive_file)
        .with_context(|| format!("Failed reading backup archive '{}'", archive_file.display()))?;
    let (manifest, db_snap, cas_restores) =
        parse_and_verify_backup_archive(&raw, trusted_sig_alg, trusted_pubkey_b64)?;

    target_nexus_db.install_binary_snapshot(&db_snap)?;
    std::fs::create_dir_all(target_data_dir)?;
    for (rel, data) in cas_restores {
        let dst = if rel.starts_with("nexus-blobs/") || rel.starts_with("cas/") {
            target_data_dir.join(&rel)
        } else {
            target_data_dir.join("nexus-blobs").join(&rel)
        };
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&dst, data)?;
    }

    Ok(manifest)
}

// =============================================================================
// 2. Cross-Platform Service Unit Generation (`nexus service install`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInstallArtifact {
    pub platform: String,
    pub suggested_path: PathBuf,
    pub content: String,
}

pub fn generate_service_unit(
    platform: &str,
    binary_path: &Path,
    node_id: &str,
    cluster_file: &Path,
    data_dir: &Path,
    tls_cert: &Path,
    tls_key: &Path,
) -> Result<ServiceInstallArtifact> {
    let bin = binary_path.display();
    let cf = cluster_file.display();
    let dd = data_dir.display();
    let cert = tls_cert.display();
    let key = tls_key.display();

    match platform.trim().to_ascii_lowercase().as_str() {
        "linux" | "systemd" => Ok(ServiceInstallArtifact {
            platform: "systemd".to_string(),
            suggested_path: PathBuf::from(format!("/etc/systemd/system/nexus-io-{}.service", node_id)),
            content: format!(
                "[Unit]\nDescription=Nexus-IO Sovereign Node Daemon ({node_id})\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={bin} node start --node-id {node_id} --cluster {cf} --data-dir {dd} --tls-cert {cert} --tls-key {key} --overlay-wg\nRestart=on-failure\nRestartSec=3\nLimitNOFILE=65536\nDelegate=yes\n\n[Install]\nWantedBy=multi-user.target\n"
            ),
        }),
        "macos" | "darwin" | "launchd" => Ok(ServiceInstallArtifact {
            platform: "launchd".to_string(),
            suggested_path: PathBuf::from(format!(
                "/Library/LaunchDaemons/io.aerea.nexus.{}.plist",
                node_id
            )),
            content: format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>io.aerea.nexus.{node_id}</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>{bin}</string><string>node</string><string>start</string>\n    <string>--node-id</string><string>{node_id}</string>\n    <string>--cluster</string><string>{cf}</string>\n    <string>--data-dir</string><string>{dd}</string>\n    <string>--tls-cert</string><string>{cert}</string>\n    <string>--tls-key</string><string>{key}</string>\n  </array>\n  <key>KeepAlive</key><true/>\n  <key>RunAtLoad</key><true/>\n</dict>\n</plist>\n"
            ),
        }),
        "windows" | "win32" => Ok(ServiceInstallArtifact {
            platform: "windows-service".to_string(),
            suggested_path: PathBuf::from(format!("install-nexus-io-{}.ps1", node_id)),
            content: format!(
                "New-Service -Name \"NexusIO-{node_id}\" -BinaryPathName '\"{bin}\" node start --node-id {node_id} --cluster \"{cf}\" --data-dir \"{dd}\" --tls-cert \"{cert}\" --tls-key \"{key}\"' -DisplayName \"Nexus-IO Sovereign Node ({node_id})\" -StartupType Automatic\nStart-Service -Name \"NexusIO-{node_id}\"\n"
            ),
        }),
        other => anyhow::bail!(
            "Unsupported service platform '{}': expected systemd, launchd, or windows",
            other
        ),
    }
}
