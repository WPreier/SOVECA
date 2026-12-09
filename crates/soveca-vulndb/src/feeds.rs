// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Federated vulnerability feed parsers and async HTTPS sync adapters for:
//! - OSV.dev (`osv.dev`)
//! - ENISA EUVD (`euvdservices.enisa.europa.eu`)
//! - CIRCL GCVE (`db.gcve.eu`)
//! - CISA KEV (`cisa.gov`)
//! - FIRST EPSS (`api.first.org`)
//! - GitHub Advisory Database (GHSA)
//! - FriendsOfPHP (`security-advisories`)

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use soveca_core::{SovecaError, SovecaResult};

use crate::{FeedSource, LocalVulnDb, VulnerabilityAdvisory};

/// Summary of a single feed synchronization step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSyncOutcome {
    pub feed: String,
    pub status: String,
    pub records_ingested: usize,
    pub detail: Option<String>,
}

/// Aggregated report returned by [`sync_default_feeds`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub synced_at_utc: String,
    pub total_ingested: usize,
    pub kev_enriched: usize,
    pub epss_enriched: usize,
    pub feeds: Vec<FeedSyncOutcome>,
}

/// Maps ecosystem names used by OSV / GHSA to canonical PURL types.
#[must_use]
pub fn ecosystem_to_purl_type(ecosystem: &str) -> &'static str {
    match ecosystem.trim().to_ascii_lowercase().as_str() {
        "packagist" | "composer" | "php" => "composer",
        "npm" | "javascript" | "node" => "npm",
        "pypi" | "python" => "pypi",
        "crates.io" | "cargo" | "rust" => "cargo",
        "go" | "golang" => "golang",
        "maven" => "maven",
        "nuget" => "nuget",
        "rubygems" => "gem",
        _ => "generic",
    }
}

/// Builds a versionless PURL prefix from ecosystem and package name.
#[must_use]
pub fn build_purl_prefix(ecosystem: &str, package_name: &str) -> String {
    let ptype = ecosystem_to_purl_type(ecosystem);
    let trimmed = package_name.trim();
    match ptype {
        "npm" if trimmed.starts_with('@') => {
            if let Some((scope, name)) = trimmed.split_once('/') {
                format!(
                    "pkg:npm/%40{}/{}",
                    scope.trim_start_matches('@').to_ascii_lowercase(),
                    name.to_ascii_lowercase()
                )
            } else {
                format!("pkg:npm/{}", trimmed.to_ascii_lowercase())
            }
        }
        "pypi" => {
            let mut norm = String::new();
            let mut prev_dash = false;
            for ch in trimmed.chars() {
                if ch == '-' || ch == '_' || ch == '.' {
                    if !prev_dash {
                        norm.push('-');
                        prev_dash = true;
                    }
                } else {
                    norm.push(ch.to_ascii_lowercase());
                    prev_dash = false;
                }
            }
            format!("pkg:pypi/{}", norm.trim_matches('-'))
        }
        _ => format!("pkg:{ptype}/{}", trimmed.to_ascii_lowercase()),
    }
}

/// Parses a single OSV JSON advisory (or an object containing `"vulns": [...]`) into
/// normalized [`VulnerabilityAdvisory`] records.
///
/// # Errors
/// Returns [`SovecaError::Json`] if JSON is malformed.
pub fn parse_osv_json(bytes: &[u8]) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
    let val: Value = serde_json::from_slice(bytes)?;
    let items: Vec<&Value> = if let Some(arr) = val.get("vulns").and_then(Value::as_array) {
        arr.iter().collect()
    } else if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else {
        vec![&val]
    };

    let mut out = Vec::new();
    for item in items {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let aliases: Vec<String> = item
            .get("aliases")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let summary = item
            .get("summary")
            .and_then(Value::as_str)
            .or_else(|| item.get("details").and_then(Value::as_str))
            .unwrap_or("OSV security advisory")
            .lines()
            .next()
            .unwrap_or("OSV security advisory")
            .to_owned();
        let cvss_score = extract_cvss_score(item);

        if let Some(affected_list) = item.get("affected").and_then(Value::as_array) {
            for aff in affected_list {
                let purl_prefix = aff
                    .get("package")
                    .and_then(|p| {
                        p.get("purl")
                            .and_then(Value::as_str)
                            .map(|s| s.to_ascii_lowercase())
                            .or_else(|| {
                                let eco = p.get("ecosystem").and_then(Value::as_str)?;
                                let name = p.get("name").and_then(Value::as_str)?;
                                Some(build_purl_prefix(eco, name))
                            })
                    })
                    .unwrap_or_default();
                if purl_prefix.is_empty() {
                    continue;
                }

                let (affected_range, fixed_version) = extract_osv_ranges(aff);
                out.push(VulnerabilityAdvisory {
                    id: id.to_owned(),
                    aliases: aliases.clone(),
                    source: FeedSource::Osv,
                    purl_prefix,
                    affected_range,
                    fixed_version,
                    cvss_score,
                    epss_score: None,
                    actively_exploited: false,
                    summary: summary.clone(),
                });
            }
        }
    }
    Ok(out)
}

fn extract_osv_ranges(aff: &Value) -> (String, Option<String>) {
    let mut parts = Vec::new();
    let mut fixed = None;
    if let Some(ranges) = aff.get("ranges").and_then(Value::as_array) {
        for range in ranges {
            if let Some(events) = range.get("events").and_then(Value::as_array) {
                let mut introduced: Option<&str> = None;
                let mut fix: Option<&str> = None;
                let mut last_affected: Option<&str> = None;
                for ev in events {
                    if let Some(v) = ev.get("introduced").and_then(Value::as_str) {
                        introduced = Some(v);
                    }
                    if let Some(v) = ev.get("fixed").and_then(Value::as_str) {
                        fix = Some(v);
                        if fixed.is_none() {
                            fixed = Some(v.to_owned());
                        }
                    }
                    if let Some(v) = ev.get("last_affected").and_then(Value::as_str) {
                        last_affected = Some(v);
                    }
                }
                match (introduced, fix, last_affected) {
                    (Some(i), Some(f), _) if i != "0" => parts.push(format!(">={i}, <{f}")),
                    (_, Some(f), _) => parts.push(format!("<{f}")),
                    (Some(i), None, Some(l)) if i != "0" => parts.push(format!(">={i}, <={l}")),
                    (_, None, Some(l)) => parts.push(format!("<={l}")),
                    (Some(i), None, None) if i != "0" => parts.push(format!(">={i}")),
                    _ => {}
                }
            }
        }
    }
    if parts.is_empty() {
        ("*".to_owned(), fixed)
    } else {
        (parts.join(" || "), fixed)
    }
}

fn extract_cvss_score(item: &Value) -> Option<f64> {
    if let Some(score) = item.get("baseScore").and_then(Value::as_f64) {
        return Some(score);
    }
    if let Some(score) = item
        .pointer("/cvss/score")
        .and_then(Value::as_f64)
        .or_else(|| {
            item.pointer("/database_specific/cvss_score")
                .and_then(Value::as_f64)
        })
    {
        return Some(score);
    }
    if let Some(sevs) = item.get("severity").and_then(Value::as_array) {
        for s in sevs {
            if let Some(num) = s.get("score").and_then(Value::as_f64) {
                return Some(num);
            }
        }
    }
    None
}

/// Parses ENISA EUVD JSON responses (array or `{"items": [...]}`).
///
/// # Errors
/// Returns [`SovecaError::Json`] if JSON is invalid.
pub fn parse_enisa_euvd_json(bytes: &[u8]) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
    let val: Value = serde_json::from_slice(bytes)?;
    let items: Vec<&Value> = if let Some(arr) = val.get("items").and_then(Value::as_array) {
        arr.iter().collect()
    } else if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else {
        vec![&val]
    };

    let mut out = Vec::new();
    for item in items {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let aliases: Vec<String> = match item.get("aliases") {
            Some(Value::String(s)) => s
                .split([',', '\n', ' '])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        let summary = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("ENISA EUVD advisory")
            .lines()
            .next()
            .unwrap_or("ENISA EUVD advisory")
            .to_owned();
        let cvss_score = item.get("baseScore").and_then(Value::as_f64);
        let epss_score =
            item.get("epss")
                .and_then(Value::as_f64)
                .map(|e| if e > 1.0 { e / 100.0 } else { e });
        let actively_exploited = item
            .get("exploited")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || item.get("kev").and_then(Value::as_bool).unwrap_or(false);

        let mut purls = Vec::new();
        if let Some(p) = item.get("purl").and_then(Value::as_str) {
            purls.push((p.to_ascii_lowercase(), "*".to_owned(), None));
        }
        if let Some(prods) = item.get("enisaIdProduct").and_then(Value::as_array) {
            for prod in prods {
                let name = prod
                    .pointer("/product/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let ver = prod
                    .get("product_version")
                    .and_then(Value::as_str)
                    .unwrap_or("*")
                    .trim();
                if !name.is_empty() && name != "n/a" {
                    let purl = format!(
                        "pkg:generic/{}",
                        name.to_ascii_lowercase().replace(' ', "-")
                    );
                    purls.push((purl, ver.to_owned(), None));
                }
            }
        }
        if purls.is_empty() {
            purls.push((
                format!("pkg:generic/{}", id.to_ascii_lowercase()),
                "*".to_owned(),
                None,
            ));
        }

        for (purl_prefix, affected_range, fixed_version) in purls {
            out.push(VulnerabilityAdvisory {
                id: id.to_owned(),
                aliases: aliases.clone(),
                source: FeedSource::EnisaEuvd,
                purl_prefix,
                affected_range,
                fixed_version,
                cvss_score,
                epss_score,
                actively_exploited,
                summary: summary.clone(),
            });
        }
    }
    Ok(out)
}

/// Parses CIRCL GCVE / Vulnerability-Lookup JSON payloads.
///
/// # Errors
/// Returns [`SovecaError::Json`] if JSON is malformed.
pub fn parse_circl_gcve_json(bytes: &[u8]) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
    let val: Value = serde_json::from_slice(bytes)?;
    let items: Vec<&Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else if let Some(arr) = val.get("results").and_then(Value::as_array) {
        arr.iter().collect()
    } else {
        vec![&val]
    };

    let mut out = Vec::new();
    for item in items {
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| item.pointer("/cveMetadata/cveId").and_then(Value::as_str))
        else {
            continue;
        };
        let purl_prefix = item
            .get("purl")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| format!("pkg:generic/{}", id.to_ascii_lowercase()));
        let affected_range = item
            .get("affected_range")
            .and_then(Value::as_str)
            .unwrap_or("*")
            .to_owned();
        let fixed_version = item
            .get("fixed_version")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let summary = item
            .get("summary")
            .and_then(Value::as_str)
            .or_else(|| {
                item.pointer("/containers/cna/descriptions/0/value")
                    .and_then(Value::as_str)
            })
            .unwrap_or("CIRCL GCVE advisory")
            .to_owned();
        let aliases: Vec<String> = item
            .get("aliases")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        out.push(VulnerabilityAdvisory {
            id: id.to_owned(),
            aliases,
            source: FeedSource::CirclGcve,
            purl_prefix,
            affected_range,
            fixed_version,
            cvss_score: extract_cvss_score(item),
            epss_score: None,
            actively_exploited: item
                .get("actively_exploited")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            summary,
        });
    }
    Ok(out)
}

/// Parsed CISA KEV catalog output: both CVE IDs (for enriching existing advisories)
/// and standalone generic KEV advisories.
#[derive(Debug, Default)]
pub struct CisaKevParsed {
    pub cve_ids: Vec<String>,
    pub advisories: Vec<VulnerabilityAdvisory>,
}

/// Parses the official CISA Known Exploited Vulnerabilities (KEV) JSON catalog.
///
/// # Errors
/// Returns [`SovecaError::Json`] if JSON is malformed.
pub fn parse_cisa_kev_catalog(bytes: &[u8]) -> SovecaResult<CisaKevParsed> {
    let val: Value = serde_json::from_slice(bytes)?;
    let mut parsed = CisaKevParsed::default();
    if let Some(vulns) = val.get("vulnerabilities").and_then(Value::as_array) {
        for v in vulns {
            let Some(cve) = v.get("cveID").and_then(Value::as_str) else {
                continue;
            };
            parsed.cve_ids.push(cve.to_owned());
            let vendor = v
                .get("vendorProject")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .trim()
                .to_ascii_lowercase()
                .replace(' ', "-");
            let product = v
                .get("product")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .trim()
                .to_ascii_lowercase()
                .replace(' ', "-");
            let summary = v
                .get("shortDescription")
                .and_then(Value::as_str)
                .or_else(|| v.get("vulnerabilityName").and_then(Value::as_str))
                .unwrap_or("CISA Known Exploited Vulnerability")
                .to_owned();
            parsed.advisories.push(VulnerabilityAdvisory {
                id: cve.to_owned(),
                aliases: vec![],
                source: FeedSource::CisaKev,
                purl_prefix: format!("pkg:generic/{vendor}/{product}"),
                affected_range: "*".to_owned(),
                fixed_version: None,
                cvss_score: None,
                epss_score: None,
                actively_exploited: true,
                summary,
            });
        }
    }
    Ok(parsed)
}

/// Parses FIRST EPSS JSON responses (`{"data": [{"cve": "CVE-...", "epss": "0.97"}]}`).
///
/// # Errors
/// Returns [`SovecaError::Json`] if JSON is malformed.
pub fn parse_first_epss_json(bytes: &[u8]) -> SovecaResult<Vec<(String, f64)>> {
    let val: Value = serde_json::from_slice(bytes)?;
    let mut scores = Vec::new();
    if let Some(data) = val.get("data").and_then(Value::as_array) {
        for entry in data {
            let Some(cve) = entry.get("cve").and_then(Value::as_str) else {
                continue;
            };
            let score = entry
                .get("epss")
                .and_then(|v| {
                    v.as_f64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
                })
                .unwrap_or(0.0);
            scores.push((cve.to_owned(), score.clamp(0.0, 1.0)));
        }
    }
    Ok(scores)
}

/// Parses GitHub Security Advisory (GHSA) JSON (single object or array).
///
/// # Errors
/// Returns [`SovecaError::Json`] if JSON is malformed.
pub fn parse_ghsa_json(bytes: &[u8]) -> SovecaResult<Vec<VulnerabilityAdvisory>> {
    let val: Value = serde_json::from_slice(bytes)?;
    let items: Vec<&Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else {
        vec![&val]
    };

    let mut out = Vec::new();
    for item in items {
        let Some(ghsa_id) = item.get("ghsa_id").and_then(Value::as_str) else {
            continue;
        };
        let cve_id = item.get("cve_id").and_then(Value::as_str);
        let (id, aliases) = match cve_id {
            Some(cve) if !cve.is_empty() => (cve.to_owned(), vec![ghsa_id.to_owned()]),
            _ => (ghsa_id.to_owned(), vec![]),
        };
        let summary = item
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("GitHub Security Advisory")
            .to_owned();
        let cvss_score = extract_cvss_score(item);

        if let Some(vulns) = item.get("vulnerabilities").and_then(Value::as_array) {
            for v in vulns {
                let Some(eco) = v.pointer("/package/ecosystem").and_then(Value::as_str) else {
                    continue;
                };
                let Some(name) = v.pointer("/package/name").and_then(Value::as_str) else {
                    continue;
                };
                let affected_range = v
                    .get("vulnerable_version_range")
                    .and_then(Value::as_str)
                    .unwrap_or("*")
                    .to_owned();
                let fixed_version = v
                    .get("first_patched_version")
                    .and_then(|fp| {
                        fp.as_str()
                            .or_else(|| fp.get("identifier").and_then(Value::as_str))
                    })
                    .map(ToOwned::to_owned);
                out.push(VulnerabilityAdvisory {
                    id: id.clone(),
                    aliases: aliases.clone(),
                    source: FeedSource::Ghsa,
                    purl_prefix: build_purl_prefix(eco, name),
                    affected_range,
                    fixed_version,
                    cvss_score,
                    epss_score: None,
                    actively_exploited: false,
                    summary: summary.clone(),
                });
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct FriendsOfPhpAdvisory {
    title: Option<String>,
    cve: Option<String>,
    reference: Option<String>,
    #[serde(default)]
    branches: BTreeMap<String, FriendsOfPhpBranch>,
}

#[derive(Debug, Deserialize)]
struct FriendsOfPhpBranch {
    #[serde(default)]
    versions: Vec<String>,
}

/// Parses a `FriendsOfPHP/security-advisories` YAML file into a normalized [`VulnerabilityAdvisory`].
///
/// # Errors
/// Returns [`SovecaError::Yaml`] if YAML is malformed.
pub fn parse_friends_of_php_yaml(bytes: &[u8]) -> SovecaResult<Option<VulnerabilityAdvisory>> {
    let parsed: FriendsOfPhpAdvisory = serde_yaml_ng::from_slice(bytes)?;
    let Some(reference) = parsed.reference.as_deref() else {
        return Ok(None);
    };
    let Some(pkg) = reference.strip_prefix("composer://") else {
        return Ok(None);
    };
    let id = parsed
        .cve
        .filter(|c| !c.trim().is_empty())
        .unwrap_or_else(|| format!("FOPHP-{}", pkg.replace('/', "-").to_ascii_uppercase()));

    let mut ranges = Vec::new();
    let mut fixed = None;
    for branch in parsed.branches.values() {
        if !branch.versions.is_empty() {
            ranges.push(branch.versions.join(", "));
            for v in &branch.versions {
                if let Some(f) = v.trim().strip_prefix('<') {
                    if !f.starts_with('=') && fixed.is_none() {
                        fixed = Some(f.trim().to_owned());
                    }
                }
            }
        }
    }

    Ok(Some(VulnerabilityAdvisory {
        id,
        aliases: vec![],
        source: FeedSource::FriendsOfPhp,
        purl_prefix: format!("pkg:composer/{}", pkg.trim().to_ascii_lowercase()),
        affected_range: if ranges.is_empty() {
            "*".to_owned()
        } else {
            ranges.join(" || ")
        },
        fixed_version: fixed,
        cvss_score: None,
        epss_score: None,
        actively_exploited: false,
        summary: parsed
            .title
            .unwrap_or_else(|| format!("FriendsOfPHP security advisory for {pkg}")),
    }))
}

/// Synchronizes the local persistent vulnerability database from live public feeds
/// (CISA KEV, ENISA EUVD exploited list, FIRST EPSS, and optional OSV queries for `purls`).
///
/// Designed for local-first operation: individual network failures are captured per feed in
/// [`SyncReport`] without corrupting the local database.
///
/// # Errors
/// Returns [`SovecaError`] if the HTTP client cannot be constructed or local DB writes fail.
pub async fn sync_default_feeds(
    db: &mut LocalVulnDb,
    osv_purls: &[String],
) -> SovecaResult<SyncReport> {
    let client = reqwest::Client::builder()
        .user_agent(format!("soveca/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| SovecaError::InvalidInput(format!("failed to initialize HTTP client: {e}")))?;

    let mut outcomes = Vec::new();
    let mut total_ingested = 0usize;
    let mut kev_enriched = 0usize;
    let mut epss_enriched = 0usize;
    let mut discovered_cves: Vec<String> = Vec::new();

    // 1. OSV.dev targeted package queries (if PURLs were supplied, e.g. from an SBOM).
    if !osv_purls.is_empty() {
        let mut osv_advs = Vec::new();
        let mut osv_err: Option<String> = None;
        for chunk in osv_purls.chunks(100) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|p| serde_json::json!({ "package": { "purl": p } }))
                .collect();
            let body = serde_json::json!({ "queries": queries });
            match client
                .post("https://api.osv.dev/v1/querybatch")
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(val) = resp.json::<Value>().await {
                        if let Some(results) = val.get("results").and_then(Value::as_array) {
                            for (idx, res) in results.iter().enumerate() {
                                let purl = chunk.get(idx).cloned().unwrap_or_default();
                                if let Some(vulns) = res.get("vulns").and_then(Value::as_array) {
                                    for v in vulns {
                                        if let Some(id) = v.get("id").and_then(Value::as_str) {
                                            if let Ok(detail_resp) = client
                                                .get(format!("https://api.osv.dev/v1/vulns/{id}"))
                                                .send()
                                                .await
                                            {
                                                if let Ok(bytes) = detail_resp.bytes().await {
                                                    if let Ok(mut parsed) = parse_osv_json(&bytes) {
                                                        for a in &parsed {
                                                            if a.id.starts_with("CVE-") {
                                                                discovered_cves.push(a.id.clone());
                                                            }
                                                            for al in &a.aliases {
                                                                if al.starts_with("CVE-") {
                                                                    discovered_cves
                                                                        .push(al.clone());
                                                                }
                                                            }
                                                        }
                                                        osv_advs.append(&mut parsed);
                                                    }
                                                }
                                            } else {
                                                osv_advs.push(VulnerabilityAdvisory {
                                                    id: id.to_owned(),
                                                    aliases: vec![],
                                                    source: FeedSource::Osv,
                                                    purl_prefix: purl.clone(),
                                                    affected_range: "*".to_owned(),
                                                    fixed_version: None,
                                                    cvss_score: None,
                                                    epss_score: None,
                                                    actively_exploited: false,
                                                    summary: "OSV batch match".to_owned(),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(resp) => osv_err = Some(format!("HTTP {}", resp.status())),
                Err(e) => osv_err = Some(e.to_string()),
            }
        }
        let n = db.upsert_batch(&osv_advs)?;
        total_ingested += n;
        outcomes.push(FeedSyncOutcome {
            feed: "osv".to_owned(),
            status: if osv_err.is_none() { "ok" } else { "partial" }.to_owned(),
            records_ingested: n,
            detail: osv_err,
        });
    }

    // 2. CISA KEV catalog (both ingests catalog entries and enriches existing advisories).
    match client
        .get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(bytes) => match parse_cisa_kev_catalog(&bytes) {
                Ok(kev) => {
                    let n = db.upsert_batch(&kev.advisories)?;
                    kev_enriched += db.enrich_kev(&kev.cve_ids)?;
                    total_ingested += n;
                    outcomes.push(FeedSyncOutcome {
                        feed: "cisa_kev".to_owned(),
                        status: "ok".to_owned(),
                        records_ingested: n,
                        detail: None,
                    });
                }
                Err(e) => outcomes.push(FeedSyncOutcome {
                    feed: "cisa_kev".to_owned(),
                    status: "error".to_owned(),
                    records_ingested: 0,
                    detail: Some(e.to_string()),
                }),
            },
            Err(e) => outcomes.push(FeedSyncOutcome {
                feed: "cisa_kev".to_owned(),
                status: "error".to_owned(),
                records_ingested: 0,
                detail: Some(e.to_string()),
            }),
        },
        Ok(resp) => outcomes.push(FeedSyncOutcome {
            feed: "cisa_kev".to_owned(),
            status: "error".to_owned(),
            records_ingested: 0,
            detail: Some(format!("HTTP {}", resp.status())),
        }),
        Err(e) => outcomes.push(FeedSyncOutcome {
            feed: "cisa_kev".to_owned(),
            status: "offline_or_unreachable".to_owned(),
            records_ingested: 0,
            detail: Some(e.to_string()),
        }),
    }

    // 3. ENISA EUVD exploited vulnerabilities feed.
    match client
        .get("https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(bytes) => match parse_enisa_euvd_json(&bytes) {
                Ok(advs) => {
                    let n = db.upsert_batch(&advs)?;
                    total_ingested += n;
                    outcomes.push(FeedSyncOutcome {
                        feed: "enisa_euvd".to_owned(),
                        status: "ok".to_owned(),
                        records_ingested: n,
                        detail: None,
                    });
                }
                Err(e) => outcomes.push(FeedSyncOutcome {
                    feed: "enisa_euvd".to_owned(),
                    status: "error".to_owned(),
                    records_ingested: 0,
                    detail: Some(e.to_string()),
                }),
            },
            Err(e) => outcomes.push(FeedSyncOutcome {
                feed: "enisa_euvd".to_owned(),
                status: "error".to_owned(),
                records_ingested: 0,
                detail: Some(e.to_string()),
            }),
        },
        Ok(resp) => outcomes.push(FeedSyncOutcome {
            feed: "enisa_euvd".to_owned(),
            status: "error".to_owned(),
            records_ingested: 0,
            detail: Some(format!("HTTP {}", resp.status())),
        }),
        Err(e) => outcomes.push(FeedSyncOutcome {
            feed: "enisa_euvd".to_owned(),
            status: "offline_or_unreachable".to_owned(),
            records_ingested: 0,
            detail: Some(e.to_string()),
        }),
    }

    // 4. FIRST EPSS enrichment for any discovered CVEs.
    discovered_cves.sort();
    discovered_cves.dedup();
    if !discovered_cves.is_empty() {
        let query_param = discovered_cves
            .iter()
            .take(100)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        match client
            .get(format!(
                "https://api.first.org/data/v1/epss?cve={query_param}"
            ))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(bytes) = resp.bytes().await {
                    if let Ok(scores) = parse_first_epss_json(&bytes) {
                        epss_enriched = db.enrich_epss(&scores)?;
                        outcomes.push(FeedSyncOutcome {
                            feed: "first_epss".to_owned(),
                            status: "ok".to_owned(),
                            records_ingested: epss_enriched,
                            detail: None,
                        });
                    }
                }
            }
            Ok(resp) => outcomes.push(FeedSyncOutcome {
                feed: "first_epss".to_owned(),
                status: "error".to_owned(),
                records_ingested: 0,
                detail: Some(format!("HTTP {}", resp.status())),
            }),
            Err(e) => outcomes.push(FeedSyncOutcome {
                feed: "first_epss".to_owned(),
                status: "offline_or_unreachable".to_owned(),
                records_ingested: 0,
                detail: Some(e.to_string()),
            }),
        }
    }

    let synced_at_utc = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    db.set_last_sync_utc(&synced_at_utc)?;

    Ok(SyncReport {
        synced_at_utc,
        total_ingested,
        kev_enriched,
        epss_enriched,
        feeds: outcomes,
    })
}
