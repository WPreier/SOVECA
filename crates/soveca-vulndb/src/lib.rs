// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Federated vulnerability database traits and local store abstractions.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use soveca_core::SovecaResult;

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

/// Local vulnerability database store interface (backed by `rusqlite` in Phase 2).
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
        without_qual
            .split('@')
            .next()
            .unwrap_or(without_qual)
            .to_owned()
    }
}

impl VulnerabilityStore for InMemoryVulnStore {
    fn upsert(&mut self, advisory: VulnerabilityAdvisory) -> SovecaResult<()> {
        let key = Self::purl_prefix(&advisory.purl_prefix);
        let bucket = self.by_prefix.entry(key).or_default();
        if let Some(existing) = bucket.iter_mut().find(|a| a.id == advisory.id) {
            *existing = advisory;
        } else {
            bucket.push(advisory);
        }
        Ok(())
    }

    fn query_by_purl(&self, query: &VulnQuery) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
        let key = Self::purl_prefix(&query.purl);
        Ok(self.by_prefix.get(&key).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
