// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Local-first federated vulnerability intelligence store (`redb`), feed parsers
//! (OSV, ENISA EUVD, CIRCL GCVE, CISA KEV, FIRST EPSS, GHSA, FriendsOfPHP),
//! air-gapped snapshot export/import, and deterministic SBOM version-range matching.

pub mod feeds;
pub mod matcher;
pub mod store;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use soveca_core::SovecaResult;

pub use feeds::{
    build_purl_prefix, ecosystem_to_purl_type, parse_circl_gcve_json, parse_cisa_kev_catalog,
    parse_enisa_euvd_json, parse_first_epss_json, parse_friends_of_php_yaml, parse_ghsa_json,
    parse_osv_json, sync_default_feeds, CisaKevParsed, FeedSyncOutcome, SyncReport,
};
pub use matcher::{is_version_affected, match_bom_against_store, MatchedVulnerability};
pub use store::{
    LocalVulnDb, SnapshotExportReport, SnapshotImportReport, VulnDbStats, VulnSnapshotArchive,
};

/// Supported upstream public vulnerability intelligence feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedSource {
    /// Open Source Vulnerabilities (`osv.dev`).
    Osv,
    /// ENISA European Vulnerability Database (`euvdservices.enisa.europa.eu`).
    EnisaEuvd,
    /// CIRCL Global CVE Allocation / Sightings (`db.gcve.eu`).
    CirclGcve,
    /// CISA Known Exploited Vulnerabilities catalog.
    CisaKev,
    /// FIRST Exploit Prediction Scoring System.
    FirstEpss,
    /// GitHub Advisory Database.
    Ghsa,
    /// FriendsOfPHP security-advisories database.
    FriendsOfPhp,
}

/// Normalized vulnerability advisory entry cached locally.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnerabilityAdvisory {
    /// Primary identifier (e.g., `CVE-2026-12345` or `EUVD-2026-0001`).
    pub id: String,
    /// Cross-referenced aliases (`GHSA-...`, `OSV-...`).
    pub aliases: Vec<String>,
    /// Originating feed source.
    pub source: FeedSource,
    /// Versionless PURL prefix (e.g., `pkg:composer/symfony/http-foundation`).
    pub purl_prefix: String,
    /// Human-readable affected range expression.
    pub affected_range: String,
    /// Earliest patched version if known.
    pub fixed_version: Option<String>,
    /// Optional CVSS base score (`0.0`–`10.0`).
    pub cvss_score: Option<f64>,
    /// Optional 30-day EPSS exploitation probability (`0.0`–`1.0`).
    pub epss_score: Option<f64>,
    /// Confirmed active exploitation in CISA KEV or ENISA EUVD.
    pub actively_exploited: bool,
    /// Summary description.
    pub summary: String,
}

/// Query against the local vulnerability cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnQuery {
    /// Full or versionless component PURL.
    pub purl: String,
}

/// Local vulnerability database store interface (implemented by [`LocalVulnDb`] & [`InMemoryVulnStore`]).
pub trait VulnerabilityStore {
    /// Inserts or replaces an advisory indexed by versionless PURL prefix.
    ///
    /// # Errors
    /// Returns [`soveca_core::SovecaError`] if storage fails.
    fn upsert(&mut self, advisory: VulnerabilityAdvisory) -> SovecaResult<()>;

    /// Looks up candidate advisories matching `query`.
    ///
    /// # Errors
    /// Returns [`soveca_core::SovecaError`] if lookup fails.
    fn query_by_purl(&self, query: &VulnQuery) -> SovecaResult<Vec<VulnerabilityAdvisory>>;
}

impl VulnerabilityAdvisory {
    /// Checks using SemVer whether `installed_version` is strictly older than `fixed_version`.
    #[must_use]
    pub fn is_version_before_fix(&self, installed_version: &str) -> Option<bool> {
        let fixed_str = self.fixed_version.as_deref()?;
        let installed = semver::Version::parse(installed_version.trim_start_matches('v')).ok()?;
        let fixed = semver::Version::parse(fixed_str.trim_start_matches('v')).ok()?;
        Some(installed < fixed)
    }
}

/// Deterministic in-memory vulnerability store for tests and isolated evaluation.
#[derive(Debug, Default)]
pub struct InMemoryVulnStore {
    by_prefix: HashMap<String, Vec<VulnerabilityAdvisory>>,
}

impl InMemoryVulnStore {
    /// Strips optional `@version` and qualifiers from a PURL to obtain its lookup key.
    #[must_use]
    pub fn purl_prefix(purl: &str) -> String {
        let without_qual = purl.split('?').next().unwrap_or(purl);
        let without_frag = without_qual.split('#').next().unwrap_or(without_qual);
        without_frag
            .split('@')
            .next()
            .unwrap_or(without_frag)
            .to_owned()
    }
}

impl VulnerabilityStore for InMemoryVulnStore {
    fn upsert(&mut self, advisory: VulnerabilityAdvisory) -> SovecaResult<()> {
        let key = Self::purl_prefix(&advisory.purl_prefix).to_ascii_lowercase();
        let bucket = self.by_prefix.entry(key).or_default();
        if let Some(existing) = bucket.iter_mut().find(|a| a.id == advisory.id) {
            *existing = advisory;
        } else {
            bucket.push(advisory);
        }
        Ok(())
    }

    fn query_by_purl(&self, query: &VulnQuery) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
        let key = Self::purl_prefix(&query.purl).to_ascii_lowercase();
        Ok(self.by_prefix.get(&key).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    #[test]
    fn matches_advisory_by_versionless_purl() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = InMemoryVulnStore::default();
        store.upsert(VulnerabilityAdvisory {
            id: "EUVD-2026-42001".to_owned(),
            aliases: vec!["CVE-2026-9999".to_owned()],
            source: FeedSource::EnisaEuvd,
            purl_prefix: "pkg:composer/vendor/example".to_owned(),
            affected_range: ">=1.0.0, <1.4.2".to_owned(),
            fixed_version: Some("1.4.2".to_owned()),
            cvss_score: Some(8.6),
            epss_score: Some(0.45),
            actively_exploited: true,
            summary: "Example RCE in template parser".to_owned(),
        })?;

        let hits = store.query_by_purl(&VulnQuery {
            purl: "pkg:composer/vendor/example@1.2.0".to_owned(),
        })?;
        assert_eq!(hits.len(), 1);
        assert!(hits[0].actively_exploited);
        Ok(())
    }

    #[test]
    fn persistent_redb_store_enriches_and_roundtrips_snapshot(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let db1_path = tmp.path().join("db1.redb");
        let snapshot_path = tmp.path().join("snapshot.json.gz");

        let mut db1 = LocalVulnDb::open(&db1_path)?;
        let osv_sample = br#"{
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2026-10101"],
            "summary": "Template injection in twig/twig",
            "affected": [{
                "package": { "ecosystem": "Packagist", "name": "twig/twig" },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{ "introduced": "3.0.0" }, { "fixed": "3.14.2" }]
                }]
            }]
        }"#;
        let parsed = parse_osv_json(osv_sample)?;
        assert_eq!(parsed.len(), 1);
        db1.upsert_batch(&parsed)?;

        // Enrich via KEV + EPSS using CVE alias
        assert_eq!(db1.enrich_kev(&["CVE-2026-10101".to_owned()])?, 1);
        assert_eq!(db1.enrich_epss(&[("CVE-2026-10101".to_owned(), 0.78)])?, 1);

        let hits = db1.query_by_purl(&VulnQuery {
            purl: "pkg:composer/twig/twig@3.14.0".to_owned(),
        })?;
        assert_eq!(hits.len(), 1);
        assert!(hits[0].actively_exploited);
        assert_eq!(hits[0].epss_score, Some(0.78));
        assert!(is_version_affected(
            "3.14.0",
            &hits[0].affected_range,
            hits[0].fixed_version.as_deref()
        ));
        assert!(!is_version_affected(
            "3.14.2",
            &hits[0].affected_range,
            hits[0].fixed_version.as_deref()
        ));

        let export = db1.export_snapshot(&snapshot_path, "2026-12-09T12:00:00Z")?;
        assert_eq!(export.advisory_count, 1);

        // Air-gapped import into a fresh database
        let db2_path = tmp.path().join("db2.redb");
        let mut db2 = LocalVulnDb::open(&db2_path)?;
        let import = db2.import_snapshot(&snapshot_path)?;
        assert_eq!(import.imported_count, 1);
        let stats = db2.stats()?;
        assert_eq!(stats.total_advisories, 1);
        assert_eq!(stats.actively_exploited_count, 1);

        // Tampered snapshot must fail with ExitCode::CryptoVerificationError (3)
        let tampered_path = tmp.path().join("tampered.json");
        std::fs::write(
            &tampered_path,
            r#"{
                "schema_version": 1,
                "created_at_utc": "2026-12-09T12:00:00Z",
                "generator": "test",
                "advisory_count": 0,
                "payload_sha256": "0000",
                "payload_sha512": "0000",
                "advisories": []
            }"#,
        )?;
        let err = db2.import_snapshot(&tampered_path);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.exit_code(), ExitCode::CryptoVerificationError);
        }

        Ok(())
    }

    #[test]
    fn parses_all_federated_feed_formats() -> Result<(), Box<dyn std::error::Error>> {
        let euvd = parse_enisa_euvd_json(
            br#"{"items":[{"id":"EUVD-2026-0001","aliases":"CVE-2026-7777","baseScore":9.1,"epss":42.5,"exploited":true,"description":"RCE","purl":"pkg:composer/vendor/pkg"}]}"#,
        )?;
        assert_eq!(euvd.len(), 1);
        assert!(euvd[0].actively_exploited);
        assert_eq!(euvd[0].epss_score, Some(0.425));

        let gcve = parse_circl_gcve_json(
            br#"{"id":"GCVE-1-2026-0001","aliases":["CVE-2026-8888"],"purl":"pkg:npm/lodash","affected_range":"<4.17.21","fixed_version":"4.17.21","summary":"Prototype pollution"}"#,
        )?;
        assert_eq!(gcve.len(), 1);
        assert_eq!(gcve[0].source, FeedSource::CirclGcve);

        let kev = parse_cisa_kev_catalog(
            br#"{"vulnerabilities":[{"cveID":"CVE-2026-9001","vendorProject":"Acme","product":"Web","shortDescription":"Actively exploited"}]}"#,
        )?;
        assert_eq!(kev.cve_ids, vec!["CVE-2026-9001"]);
        assert!(kev.advisories[0].actively_exploited);

        let epss = parse_first_epss_json(br#"{"data":[{"cve":"CVE-2026-9001","epss":"0.91"}]}"#)?;
        assert_eq!(epss, vec![("CVE-2026-9001".to_owned(), 0.91)]);

        let ghsa = parse_ghsa_json(
            br#"{"ghsa_id":"GHSA-1111-2222-3333","cve_id":"CVE-2026-4444","summary":"XSS","vulnerabilities":[{"package":{"ecosystem":"npm","name":"@scope/pkg"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"2.0.0"}]}"#,
        )?;
        assert_eq!(ghsa.len(), 1);
        assert_eq!(ghsa[0].purl_prefix, "pkg:npm/%40scope/pkg");

        let fophp = parse_friends_of_php_yaml(
            b"title: Remote Code Execution\ncve: CVE-2026-3333\nreference: composer://symfony/http-kernel\nbranches:\n  6.4.x:\n    versions: ['>=6.4.0', '<6.4.15']\n",
        )?;
        assert!(fophp.is_some());
        if let Some(a) = fophp {
            assert_eq!(a.purl_prefix, "pkg:composer/symfony/http-kernel");
            assert_eq!(a.fixed_version.as_deref(), Some("6.4.15"));
        }

        Ok(())
    }
}
