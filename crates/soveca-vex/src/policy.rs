// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Stage 4 audited VEX policy overlay (`.soveca/vex-policy.yaml`) with mandatory expiration enforcement.

use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soveca_core::{SovecaError, SovecaResult, VexJustification, VexStatus};

/// Declarative VEX policy file (`.soveca/vex-policy.yaml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexPolicyFile {
    /// Policy schema version (currently `1`).
    #[serde(default = "default_policy_version")]
    pub version: u32,
    /// Ordered list of audited manual vulnerability overrides.
    #[serde(default)]
    pub overrides: Vec<VexPolicyOverride>,
}

const fn default_policy_version() -> u32 {
    1
}

/// Single audited VEX override entry with mandatory RFC 3339 expiration timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexPolicyOverride {
    /// Vulnerability identifier (CVE, EUVD, GHSA, etc.).
    pub vulnerability_id: String,
    /// Optional versionless PURL prefix scope (matches all products if omitted).
    #[serde(default)]
    pub purl_prefix: Option<String>,
    /// Target VEX status (`not_affected`, `fixed`, `affected`, `under_investigation`).
    pub status: VexStatus,
    /// Mandatory justification whenever `status == VexStatus::NotAffected`.
    #[serde(default)]
    pub justification: Option<VexJustification>,
    /// Human-readable audit rationale.
    pub impact_statement: String,
    /// Named reviewer / approver responsible for this override.
    pub reviewer: String,
    /// Mandatory RFC 3339 UTC expiration date after which this override is automatically ignored.
    pub expires_at_utc: String,
}

impl VexPolicyFile {
    /// Loads and validates a `.soveca/vex-policy.yaml` file from disk.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if the file cannot be read, YAML is invalid, or an override
    /// violates mandatory CRA audit constraints (missing `reviewer`, invalid `expires_at_utc`,
    /// or `not_affected` without a `justification`).
    pub fn from_yaml_file(path: &Path) -> SovecaResult<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&content)
    }

    /// Parses and validates a `.soveca/vex-policy.yaml` string.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if parsing or schema validation fails.
    pub fn from_yaml_str(content: &str) -> SovecaResult<Self> {
        let parsed: Self = serde_yaml_ng::from_str(content)?;
        for ov in &parsed.overrides {
            if ov.vulnerability_id.trim().is_empty() {
                return Err(SovecaError::InvalidInput(
                    "vex-policy override missing vulnerability_id".to_owned(),
                ));
            }
            if ov.reviewer.trim().is_empty() {
                return Err(SovecaError::InvalidInput(format!(
                    "vex-policy override for '{}' missing mandatory reviewer",
                    ov.vulnerability_id
                )));
            }
            if ov.impact_statement.trim().is_empty() {
                return Err(SovecaError::InvalidInput(format!(
                    "vex-policy override for '{}' missing mandatory impact_statement",
                    ov.vulnerability_id
                )));
            }
            if ov.status == VexStatus::NotAffected && ov.justification.is_none() {
                return Err(SovecaError::InvalidInput(format!(
                    "vex-policy override for '{}' sets not_affected without mandatory justification",
                    ov.vulnerability_id
                )));
            }
            DateTime::parse_from_rfc3339(&ov.expires_at_utc).map_err(|_| {
                SovecaError::InvalidInput(format!(
                    "vex-policy override for '{}' has invalid RFC 3339 expires_at_utc '{}'",
                    ov.vulnerability_id, ov.expires_at_utc
                ))
            })?;
        }
        Ok(parsed)
    }

    /// Finds the first **non-expired** policy override matching `(vulnerability_id, aliases, purl)`
    /// relative to `now_utc`.
    #[must_use]
    pub fn find_active_override(
        &self,
        vulnerability_id: &str,
        aliases: &[String],
        purl: &str,
        now_utc: &str,
    ) -> Option<&VexPolicyOverride> {
        let now = DateTime::parse_from_rfc3339(now_utc)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))?;
        let purl_lower = purl.to_ascii_lowercase();

        for ov in &self.overrides {
            let id_matches = ov.vulnerability_id.eq_ignore_ascii_case(vulnerability_id)
                || aliases
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&ov.vulnerability_id));
            if !id_matches {
                continue;
            }
            if let Some(prefix) = ov.purl_prefix.as_deref() {
                if !purl_lower.starts_with(&prefix.to_ascii_lowercase()) {
                    continue;
                }
            }
            let Ok(exp) = DateTime::parse_from_rfc3339(&ov.expires_at_utc) else {
                continue;
            };
            if exp.with_timezone(&Utc) > now {
                return Some(ov);
            }
        }
        None
    }
}
