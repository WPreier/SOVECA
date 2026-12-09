// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Persistent local ACID vulnerability cache backed by pure-Rust `redb`,
//! plus integrity-verified gzipped snapshot export/import for air-gapped transfers.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use soveca_core::{ArtifactDigests, SovecaError, SovecaResult};

use crate::{FeedSource, InMemoryVulnStore, VulnQuery, VulnerabilityAdvisory, VulnerabilityStore};

/// Primary table: key = `"{purl_prefix}\0{id}"`, value = JSON-encoded [`VulnerabilityAdvisory`].
const ADVISORIES_TABLE: TableDefinition<'static, &str, &str> = TableDefinition::new("advisories");
/// Secondary index: key = uppercase advisory/alias ID, value = JSON list of primary keys.
const ALIAS_INDEX_TABLE: TableDefinition<'static, &str, &str> = TableDefinition::new("alias_index");
/// Store metadata table (schema version, sync timestamps).
const META_TABLE: TableDefinition<'static, &str, &str> = TableDefinition::new("meta");

/// Maximum decompressed snapshot archive size (128 MiB) to defend against decompression bombs.
const MAX_SNAPSHOT_BYTES: u64 = 128 * 1024 * 1024;
const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Summary statistics of the local vulnerability cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnDbStats {
    /// Total cached advisory records.
    pub total_advisories: usize,
    /// Number of advisories flagged as actively exploited (CISA KEV / ENISA EUVD).
    pub actively_exploited_count: usize,
    /// Advisory counts grouped by [`FeedSource`] name.
    pub by_source: BTreeMap<String, usize>,
    /// Last synchronization timestamp in RFC 3339 UTC, if recorded.
    pub last_sync_utc: Option<String>,
}

/// Integrity-verified portable snapshot archive for air-gapped `export` / `import`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnSnapshotArchive {
    /// Archive schema version.
    pub schema_version: u32,
    /// Snapshot creation timestamp (RFC 3339 UTC).
    pub created_at_utc: String,
    /// Exporting tool identifier.
    pub generator: String,
    /// Number of advisories contained in `advisories`.
    pub advisory_count: usize,
    /// Lowercase hex SHA-256 digest of canonical JSON of `advisories`.
    pub payload_sha256: String,
    /// Lowercase hex SHA-512 digest of canonical JSON of `advisories`.
    pub payload_sha512: String,
    /// Deterministically sorted advisory records.
    pub advisories: Vec<VulnerabilityAdvisory>,
}

/// Result summary emitted by [`LocalVulnDb::export_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotExportReport {
    pub path: String,
    pub advisory_count: usize,
    pub payload_sha256: String,
    pub payload_sha512: String,
    pub archive_sha256: String,
    pub created_at_utc: String,
}

/// Result summary emitted by [`LocalVulnDb::import_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotImportReport {
    pub imported_count: usize,
    pub payload_sha256: String,
    pub payload_sha512: String,
    pub snapshot_created_at_utc: String,
}

/// Persistent ACID local vulnerability cache backed by `redb`.
pub struct LocalVulnDb {
    db: Database,
    path: PathBuf,
}

impl std::fmt::Debug for LocalVulnDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVulnDb")
            .field("path", &self.path)
            .finish()
    }
}

fn map_redb_err<E: std::fmt::Display>(err: E) -> SovecaError {
    SovecaError::InvalidInput(format!("local vulnerability database error: {err}"))
}

fn primary_key(purl_prefix: &str, id: &str) -> String {
    let norm_prefix = InMemoryVulnStore::purl_prefix(purl_prefix).to_ascii_lowercase();
    let norm_id = id.trim().to_ascii_uppercase();
    format!("{norm_prefix}\0{norm_id}")
}

fn source_label(source: FeedSource) -> &'static str {
    match source {
        FeedSource::Osv => "osv",
        FeedSource::EnisaEuvd => "enisa_euvd",
        FeedSource::CirclGcve => "circl_gcve",
        FeedSource::CisaKev => "cisa_kev",
        FeedSource::FirstEpss => "first_epss",
        FeedSource::Ghsa => "ghsa",
        FeedSource::FriendsOfPhp => "friends_of_php",
    }
}

impl LocalVulnDb {
    /// Resolves the default local database path (`SOVECA_VULNDB_PATH` or `.soveca/vulndb.redb`).
    #[must_use]
    pub fn default_path() -> PathBuf {
        if let Ok(env_path) = std::env::var("SOVECA_VULNDB_PATH") {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        PathBuf::from(".soveca").join("vulndb.redb")
    }

    /// Opens or creates the persistent local vulnerability database at `path`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if directory creation or database initialization fails.
    pub fn open(path: &Path) -> SovecaResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(path).map_err(map_redb_err)?;
        {
            let write_txn = db.begin_write().map_err(map_redb_err)?;
            {
                let _ = write_txn
                    .open_table(ADVISORIES_TABLE)
                    .map_err(map_redb_err)?;
                let _ = write_txn
                    .open_table(ALIAS_INDEX_TABLE)
                    .map_err(map_redb_err)?;
                let mut meta = write_txn.open_table(META_TABLE).map_err(map_redb_err)?;
                if meta.get("schema_version").map_err(map_redb_err)?.is_none() {
                    meta.insert("schema_version", "1").map_err(map_redb_err)?;
                }
            }
            write_txn.commit().map_err(map_redb_err)?;
        }
        Ok(Self {
            db,
            path: path.to_path_buf(),
        })
    }

    /// Returns the filesystem path of this database.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Records the latest synchronization timestamp (RFC 3339 UTC) in database metadata.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if the write transaction fails.
    pub fn set_last_sync_utc(&mut self, timestamp_utc: &str) -> SovecaResult<()> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            let mut meta = write_txn.open_table(META_TABLE).map_err(map_redb_err)?;
            meta.insert("last_sync_utc", timestamp_utc)
                .map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    /// Atomically inserts or updates a batch of advisories in a single ACID transaction.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if serialization or transaction commit fails.
    pub fn upsert_batch(&mut self, advisories: &[VulnerabilityAdvisory]) -> SovecaResult<usize> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        let mut count = 0usize;
        {
            let mut table = write_txn
                .open_table(ADVISORIES_TABLE)
                .map_err(map_redb_err)?;
            let mut alias_tbl = write_txn
                .open_table(ALIAS_INDEX_TABLE)
                .map_err(map_redb_err)?;

            for adv in advisories {
                let mut normalized = adv.clone();
                normalized.purl_prefix =
                    InMemoryVulnStore::purl_prefix(&adv.purl_prefix).to_ascii_lowercase();
                let pk = primary_key(&normalized.purl_prefix, &normalized.id);
                let json = serde_json::to_string(&normalized)?;
                table
                    .insert(pk.as_str(), json.as_str())
                    .map_err(map_redb_err)?;

                // Index primary ID + all aliases for KEV/EPSS enrichment.
                let mut id_keys = vec![normalized.id.trim().to_ascii_uppercase()];
                for alias in &normalized.aliases {
                    let up = alias.trim().to_ascii_uppercase();
                    if !up.is_empty() && !id_keys.contains(&up) {
                        id_keys.push(up);
                    }
                }
                for alias_key in id_keys {
                    let existing_list: Vec<String> =
                        match alias_tbl.get(alias_key.as_str()).map_err(map_redb_err)? {
                            Some(guard) => serde_json::from_str(guard.value()).unwrap_or_default(),
                            None => Vec::new(),
                        };
                    if !existing_list.contains(&pk) {
                        let mut updated = existing_list;
                        updated.push(pk.clone());
                        updated.sort();
                        let encoded = serde_json::to_string(&updated)?;
                        alias_tbl
                            .insert(alias_key.as_str(), encoded.as_str())
                            .map_err(map_redb_err)?;
                    }
                }
                count += 1;
            }
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(count)
    }

    /// Marks all cached advisories matching any CVE/alias in `exploited_ids` as actively exploited
    /// (e.g., from CISA KEV or ENISA EUVD exploited lists).
    ///
    /// # Errors
    /// Returns [`SovecaError`] if database access fails.
    pub fn enrich_kev(&mut self, exploited_ids: &[String]) -> SovecaResult<usize> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        let mut updated = 0usize;
        {
            let mut table = write_txn
                .open_table(ADVISORIES_TABLE)
                .map_err(map_redb_err)?;
            let alias_tbl = write_txn
                .open_table(ALIAS_INDEX_TABLE)
                .map_err(map_redb_err)?;

            for raw_id in exploited_ids {
                let key = raw_id.trim().to_ascii_uppercase();
                let pks: Vec<String> = match alias_tbl.get(key.as_str()).map_err(map_redb_err)? {
                    Some(g) => serde_json::from_str(g.value()).unwrap_or_default(),
                    None => continue,
                };
                for pk in pks {
                    let current = match table.get(pk.as_str()).map_err(map_redb_err)? {
                        Some(g) => Some(serde_json::from_str::<VulnerabilityAdvisory>(g.value())?),
                        None => None,
                    };
                    if let Some(mut adv) = current {
                        if !adv.actively_exploited {
                            adv.actively_exploited = true;
                            let encoded = serde_json::to_string(&adv)?;
                            table
                                .insert(pk.as_str(), encoded.as_str())
                                .map_err(map_redb_err)?;
                            updated += 1;
                        }
                    }
                }
            }
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(updated)
    }

    /// Enriches cached advisories matching CVE IDs with FIRST EPSS 30-day exploitation scores.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if database access fails.
    pub fn enrich_epss(&mut self, epss_scores: &[(String, f64)]) -> SovecaResult<usize> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        let mut updated = 0usize;
        {
            let mut table = write_txn
                .open_table(ADVISORIES_TABLE)
                .map_err(map_redb_err)?;
            let alias_tbl = write_txn
                .open_table(ALIAS_INDEX_TABLE)
                .map_err(map_redb_err)?;

            for (raw_id, score) in epss_scores {
                let clamped = score.clamp(0.0, 1.0);
                let key = raw_id.trim().to_ascii_uppercase();
                let pks: Vec<String> = match alias_tbl.get(key.as_str()).map_err(map_redb_err)? {
                    Some(g) => serde_json::from_str(g.value()).unwrap_or_default(),
                    None => continue,
                };
                for pk in pks {
                    let current = match table.get(pk.as_str()).map_err(map_redb_err)? {
                        Some(g) => Some(serde_json::from_str::<VulnerabilityAdvisory>(g.value())?),
                        None => None,
                    };
                    if let Some(mut adv) = current {
                        adv.epss_score = Some(clamped);
                        let encoded = serde_json::to_string(&adv)?;
                        table
                            .insert(pk.as_str(), encoded.as_str())
                            .map_err(map_redb_err)?;
                        updated += 1;
                    }
                }
            }
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(updated)
    }

    /// Returns all cached advisories sorted deterministically by `(purl_prefix, id)`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if reading or deserialization fails.
    pub fn list_all(&self) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let table = read_txn
            .open_table(ADVISORIES_TABLE)
            .map_err(map_redb_err)?;
        let mut result = Vec::new();
        for entry in table.iter().map_err(map_redb_err)? {
            let (_, val) = entry.map_err(map_redb_err)?;
            let adv: VulnerabilityAdvisory = serde_json::from_str(val.value())?;
            result.push(adv);
        }
        result.sort_by(|a, b| a.purl_prefix.cmp(&b.purl_prefix).then(a.id.cmp(&b.id)));
        Ok(result)
    }

    /// Computes summary statistics of the local cache.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if database access fails.
    pub fn stats(&self) -> SovecaResult<VulnDbStats> {
        let all = self.list_all()?;
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut actively_exploited_count = 0usize;
        for adv in &all {
            if adv.actively_exploited {
                actively_exploited_count += 1;
            }
            *by_source
                .entry(source_label(adv.source).to_owned())
                .or_insert(0) += 1;
        }
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(map_redb_err)?;
        let last_sync_utc = meta
            .get("last_sync_utc")
            .map_err(map_redb_err)?
            .map(|g| g.value().to_owned());

        Ok(VulnDbStats {
            total_advisories: all.len(),
            actively_exploited_count,
            by_source,
            last_sync_utc,
        })
    }

    /// Exports the entire local cache to a deterministic, integrity-verified gzipped JSON snapshot
    /// for air-gapped distribution (`soveca db export --out snapshot.json.gz`).
    ///
    /// # Errors
    /// Returns [`SovecaError`] if serialization, compression, or file writing fails.
    pub fn export_snapshot(
        &self,
        out_path: &Path,
        created_at_utc: &str,
    ) -> SovecaResult<SnapshotExportReport> {
        let advisories = self.list_all()?;
        let canonical_payload = serde_json::to_vec(&advisories)?;
        let digests = ArtifactDigests::from_bytes(&canonical_payload);

        let archive = VulnSnapshotArchive {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            created_at_utc: created_at_utc.to_owned(),
            generator: format!("soveca-vulndb/{}", env!("CARGO_PKG_VERSION")),
            advisory_count: advisories.len(),
            payload_sha256: digests.sha256.clone(),
            payload_sha512: digests.sha512.clone(),
            advisories,
        };

        let raw_json = serde_json::to_vec_pretty(&archive)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw_json)?;
        let compressed = encoder.finish()?;
        let archive_digest = ArtifactDigests::from_bytes(&compressed);

        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(out_path, &compressed)?;

        Ok(SnapshotExportReport {
            path: out_path.display().to_string(),
            advisory_count: archive.advisory_count,
            payload_sha256: digests.sha256,
            payload_sha512: digests.sha512,
            archive_sha256: archive_digest.sha256,
            created_at_utc: created_at_utc.to_owned(),
        })
    }

    /// Imports an offline vulnerability snapshot archive (`.json.gz` or plain `.json`),
    /// enforcing decompression-bomb size limits and verifying BOTH SHA-256 and SHA-512 payload digests.
    ///
    /// # Errors
    /// Returns [`SovecaError::CryptoVerification`] (Exit Code `3`) if embedded digests do not match.
    pub fn import_snapshot(&mut self, archive_path: &Path) -> SovecaResult<SnapshotImportReport> {
        let bytes = std::fs::read(archive_path)?;
        let json_bytes = if bytes.starts_with(&[0x1f, 0x8b]) {
            let decoder = GzDecoder::new(bytes.as_slice());
            let mut limited = decoder.take(MAX_SNAPSHOT_BYTES + 1);
            let mut out = Vec::new();
            limited.read_to_end(&mut out)?;
            if (out.len() as u64) > MAX_SNAPSHOT_BYTES {
                return Err(SovecaError::InvalidInput(format!(
                    "vulnerability snapshot exceeds maximum decompressed size ({MAX_SNAPSHOT_BYTES} bytes)"
                )));
            }
            out
        } else {
            if (bytes.len() as u64) > MAX_SNAPSHOT_BYTES {
                return Err(SovecaError::InvalidInput(format!(
                    "vulnerability snapshot exceeds maximum size ({MAX_SNAPSHOT_BYTES} bytes)"
                )));
            }
            bytes
        };

        let archive: VulnSnapshotArchive = serde_json::from_slice(&json_bytes)?;
        if archive.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(SovecaError::InvalidInput(format!(
                "unsupported vulnerability snapshot schema version {}",
                archive.schema_version
            )));
        }

        let canonical_payload = serde_json::to_vec(&archive.advisories)?;
        let computed = ArtifactDigests::from_bytes(&canonical_payload);
        if computed.sha256 != archive.payload_sha256.trim().to_ascii_lowercase()
            || computed.sha512 != archive.payload_sha512.trim().to_ascii_lowercase()
        {
            return Err(SovecaError::CryptoVerification(
                "vulnerability snapshot payload SHA-256/SHA-512 digest verification failed"
                    .to_owned(),
            ));
        }

        let imported_count = self.upsert_batch(&archive.advisories)?;
        self.set_last_sync_utc(&archive.created_at_utc)?;

        Ok(SnapshotImportReport {
            imported_count,
            payload_sha256: computed.sha256,
            payload_sha512: computed.sha512,
            snapshot_created_at_utc: archive.created_at_utc,
        })
    }
}

impl VulnerabilityStore for LocalVulnDb {
    fn upsert(&mut self, advisory: VulnerabilityAdvisory) -> SovecaResult<()> {
        let _ = self.upsert_batch(&[advisory])?;
        Ok(())
    }

    fn query_by_purl(&self, query: &VulnQuery) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
        let prefix = InMemoryVulnStore::purl_prefix(&query.purl).to_ascii_lowercase();
        let range_start = format!("{prefix}\0");
        let range_end = format!("{prefix}\x01");

        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let table = read_txn
            .open_table(ADVISORIES_TABLE)
            .map_err(map_redb_err)?;
        let mut hits = Vec::new();
        for entry in table
            .range(range_start.as_str()..range_end.as_str())
            .map_err(map_redb_err)?
        {
            let (_, val) = entry.map_err(map_redb_err)?;
            let adv: VulnerabilityAdvisory = serde_json::from_str(val.value())?;
            hits.push(adv);
        }
        hits.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(hits)
    }
}
