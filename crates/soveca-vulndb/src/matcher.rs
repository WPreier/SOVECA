// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Deterministic version-range matching and SBOM-to-VulnDB correlation.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use soveca_core::{BomComponent, InternalBom, SovecaResult};

use crate::{VulnQuery, VulnerabilityAdvisory, VulnerabilityStore};

/// A matched pair associating a scanned SBOM component with an applicable vulnerability advisory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchedVulnerability {
    pub component: BomComponent,
    pub advisory: VulnerabilityAdvisory,
}

/// Parses a flexible version string (supporting `v1.2.3`, `1.2`, `6.9.4-rc1`, `1.2.3.4`)
/// into a comparable numeric tuple + optional prerelease tag.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlexVersion {
    nums: Vec<u64>,
    prerelease: Option<String>,
}

impl FlexVersion {
    fn parse(raw: &str) -> Option<Self> {
        let cleaned = raw
            .trim()
            .trim_start_matches('v')
            .trim_start_matches('V')
            .split('+')
            .next()?
            .trim();
        if cleaned.is_empty() {
            return None;
        }
        let (core, pre) = match cleaned.split_once('-') {
            Some((c, p)) => (c, Some(p.to_ascii_lowercase())),
            None => (cleaned, None),
        };
        let mut nums = Vec::new();
        for seg in core.split('.') {
            if seg.is_empty() {
                return None;
            }
            let digits: String = seg.chars().take_while(char::is_ascii_digit).collect();
            if digits.is_empty() {
                return None;
            }
            nums.push(digits.parse::<u64>().ok()?);
        }
        if nums.is_empty() {
            return None;
        }
        Some(Self {
            nums,
            prerelease: pre,
        })
    }
}

impl Ord for FlexVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let max_len = self.nums.len().max(other.nums.len());
        for i in 0..max_len {
            let a = self.nums.get(i).copied().unwrap_or(0);
            let b = other.nums.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        match (&self.prerelease, &other.prerelease) {
            (None, None) => Ordering::Equal,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(a), Some(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for FlexVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn eval_single_comparator(installed: &FlexVersion, token: &str) -> Option<bool> {
    let t = token.trim();
    if t.is_empty() || t == "*" {
        return Some(true);
    }
    if let Some(rest) = t.strip_prefix(">=") {
        return Some(installed >= &FlexVersion::parse(rest)?);
    }
    if let Some(rest) = t.strip_prefix("<=") {
        return Some(installed <= &FlexVersion::parse(rest)?);
    }
    if let Some(rest) = t.strip_prefix("==") {
        return Some(installed == &FlexVersion::parse(rest)?);
    }
    if let Some(rest) = t.strip_prefix("!=") {
        return Some(installed != &FlexVersion::parse(rest)?);
    }
    if let Some(rest) = t.strip_prefix('>') {
        return Some(installed > &FlexVersion::parse(rest)?);
    }
    if let Some(rest) = t.strip_prefix('<') {
        return Some(installed < &FlexVersion::parse(rest)?);
    }
    if let Some(rest) = t.strip_prefix('=') {
        return Some(installed == &FlexVersion::parse(rest)?);
    }
    Some(installed == &FlexVersion::parse(t)?)
}

/// Evaluates whether `installed_version` falls inside `affected_range` (supports `||` OR branches
/// and `,` / space-separated AND comparators such as `>=1.0.0, <1.4.2 || >=2.0.0, <2.1.0`).
///
/// Conservative CRA default: if `affected_range` is `*` or unparseable, falls back to
/// `installed < fixed_version` when `fixed_version` is known, or `true` if unknown.
#[must_use]
pub fn is_version_affected(
    installed_version: &str,
    affected_range: &str,
    fixed_version: Option<&str>,
) -> bool {
    let Some(installed) = FlexVersion::parse(installed_version) else {
        return true;
    };

    let range_trimmed = affected_range.trim();
    if range_trimmed.is_empty() || range_trimmed == "*" {
        if let Some(fix) = fixed_version.and_then(FlexVersion::parse) {
            return installed < fix;
        }
        return true;
    }

    let mut any_branch_parsed = false;
    for branch in range_trimmed.split("||") {
        let comparators: Vec<&str> = branch
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if comparators.is_empty() {
            continue;
        }
        let mut branch_parsed = true;
        let mut branch_holds = true;
        for cmp in comparators {
            match eval_single_comparator(&installed, cmp) {
                Some(holds) => {
                    if !holds {
                        branch_holds = false;
                    }
                }
                None => {
                    branch_parsed = false;
                    break;
                }
            }
        }
        if branch_parsed {
            any_branch_parsed = true;
            if branch_holds {
                return true;
            }
        }
    }

    if any_branch_parsed {
        return false;
    }

    if let Some(fix) = fixed_version.and_then(FlexVersion::parse) {
        return installed < fix;
    }
    true
}

/// Correlates every component in `bom` against `store`, returning all applicable
/// [`MatchedVulnerability`] findings sorted deterministically by `(component.purl, advisory.id)`.
///
/// # Errors
/// Returns [`soveca_core::SovecaError`] if store queries fail.
pub fn match_bom_against_store(
    bom: &InternalBom,
    store: &dyn VulnerabilityStore,
) -> SovecaResult<Vec<MatchedVulnerability>> {
    let mut matches = Vec::new();
    for comp in &bom.components {
        let candidates = store.query_by_purl(&VulnQuery {
            purl: comp.purl.clone(),
        })?;
        for adv in candidates {
            if is_version_affected(
                &comp.version,
                &adv.affected_range,
                adv.fixed_version.as_deref(),
            ) {
                matches.push(MatchedVulnerability {
                    component: comp.clone(),
                    advisory: adv,
                });
            }
        }
    }
    matches.sort_by(|a, b| {
        a.component
            .purl
            .cmp(&b.component.purl)
            .then(a.advisory.id.cmp(&b.advisory.id))
    });
    Ok(matches)
}
