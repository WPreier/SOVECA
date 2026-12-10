// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Parsing and defaults for `soveca.yaml`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::SovecaResult;
use crate::model::{CraCategory, ManufacturerInfo};

/// Root configuration loaded from `soveca.yaml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SovecaConfig {
    /// Configuration schema version (`"1"`).
    pub schema_version: String,
    /// Target product metadata and CRA manufacturer profile.
    pub product: ProductConfig,
    /// Regulatory corpus freshness & precedence settings.
    #[serde(default)]
    pub regulatory: RegulatoryConfig,
    /// SBOM generation & validation settings.
    #[serde(default)]
    pub sbom: SbomConfig,
    /// VEX evaluation & CI policy gates.
    #[serde(default)]
    pub vex: VexConfig,
    /// Sigstore / local attestation settings.
    #[serde(default)]
    pub attestation: AttestationConfig,
}

impl SovecaConfig {
    /// Loads and validates a YAML configuration file from disk.
    ///
    /// # Errors
    /// Returns [`crate::error::SovecaError::Io`] or [`crate::error::SovecaError::Yaml`]
    /// if the file cannot be read or parsed.
    pub fn from_yaml_file(path: &Path) -> SovecaResult<Self> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = serde_yaml_ng::from_str(&raw)?;
        Ok(cfg)
    }
}

impl Default for SovecaConfig {
    fn default() -> Self {
        Self {
            schema_version: "1".to_owned(),
            product: ProductConfig::default(),
            regulatory: RegulatoryConfig::default(),
            sbom: SbomConfig::default(),
            vex: VexConfig::default(),
            attestation: AttestationConfig::default(),
        }
    }
}

/// Product identification section inside `soveca.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductConfig {
    /// Product name.
    pub name: String,
    /// Product release version.
    pub version: String,
    /// SPDX license identifier (`Apache-2.0`).
    pub license: String,
    /// CRA product category.
    #[serde(default)]
    pub cra_category: CraCategory,
    /// Support period in months (minimum 60 months default per CRA Art. 13(8)).
    pub support_period_months: u32,
    /// Expected End-of-Life date (`YYYY-MM-DD`).
    pub eol_date: String,
    /// Product authors.
    #[serde(default)]
    pub authors: Vec<String>,
    /// Legal manufacturer details.
    #[serde(default)]
    pub manufacturer: ManufacturerInfo,
}

impl Default for ProductConfig {
    fn default() -> Self {
        Self {
            name: "soveca-managed-stack".to_owned(),
            version: "0.1.0".to_owned(),
            license: "Apache-2.0".to_owned(),
            cra_category: CraCategory::Standard,
            support_period_months: 60,
            eol_date: "2031-12-31".to_owned(),
            authors: vec![
                "Wolfgang Preier <preier@ppc.at>".to_owned(),
                "Antigravity (Co-Author)".to_owned(),
            ],
            manufacturer: ManufacturerInfo::default_manufacturer(),
        }
    }
}

/// Runtime regulatory synchronization and precedence rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegulatoryConfig {
    /// Enable automatic bundle sync checks.
    pub auto_sync: bool,
    /// Maximum allowed age of the regulatory bundle in days.
    pub max_age_days: u32,
    /// Abort CI with Exit Code 4 if regulatory bundle exceeds `max_age_days`.
    pub strict_freshness: bool,
    /// 4-tier Lex-Superior hierarchy expression.
    pub precedence_hierarchy: String,
    /// Redact developer host paths and PII per GDPR Art. 5.
    pub redact_pii: bool,
}

impl Default for RegulatoryConfig {
    fn default() -> Self {
        Self {
            auto_sync: true,
            max_age_days: 30,
            strict_freshness: false,
            precedence_hierarchy: "eu_reg > eu_dir_national > harmonized_eu > bsi_tr_03183"
                .to_owned(),
            redact_pii: true,
        }
    }
}

/// SBOM output & BSI validation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomConfig {
    /// Enabled SBOM output formats.
    pub formats: Vec<String>,
    /// Enforce BSI TR-03183-2 strict compliance (no embedded vulnerabilities, SHA-512 present).
    pub bsi_tr_03183_strict: bool,
    /// Include development/test dependencies in output SBOM.
    pub include_dev_dependencies: bool,
    /// Enabled ecosystem/CMS adapters.
    pub adapters: Vec<String>,
}

impl Default for SbomConfig {
    fn default() -> Self {
        Self {
            formats: vec![
                "cyclonedx-1.7-json".to_owned(),
                "spdx-3.0.1-json".to_owned(),
            ],
            bsi_tr_03183_strict: true,
            include_dev_dependencies: false,
            adapters: vec!["auto".to_owned(), "composer".to_owned(), "npm".to_owned()],
        }
    }
}

/// Reachability analysis settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityConfig {
    /// Whether AST/Call-Graph reachability is active.
    pub enabled: bool,
    /// Enabled parser languages (`php`, `javascript`, `typescript`, `python`).
    pub languages: Vec<String>,
    /// Conservatively treat dynamic dispatch as `under_investigation`.
    pub conservative_dynamic_dispatch: bool,
}

impl Default for ReachabilityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            languages: vec![
                "php".to_owned(),
                "javascript".to_owned(),
                "typescript".to_owned(),
                "python".to_owned(),
            ],
            conservative_dynamic_dispatch: true,
        }
    }
}

/// CI/CD policy failure thresholds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FailOnConfig {
    /// Fail immediately on active exploitation in CISA KEV or ENISA EUVD.
    pub exploited_kev_or_euvd: bool,
    /// Minimum CVSS score triggering policy gate failure.
    pub min_cvss_score: f64,
    /// Maximum tolerated EPSS percentile (`0.0`–`1.0`).
    pub max_epss_percentile: f64,
}

impl Default for FailOnConfig {
    fn default() -> Self {
        Self {
            exploited_kev_or_euvd: true,
            min_cvss_score: 7.0,
            max_epss_percentile: 0.70,
        }
    }
}

/// VEX section inside `soveca.yaml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VexConfig {
    /// Target VEX export formats (`openvex`, `cyclonedx-vex`, `csaf-2.0`).
    pub formats: Vec<String>,
    /// Static reachability options.
    #[serde(default)]
    pub reachability: ReachabilityConfig,
    /// Local human policy overlay path.
    pub policy_file: String,
    /// Policy gate criteria.
    #[serde(default)]
    pub fail_on: FailOnConfig,
}

impl Default for VexConfig {
    fn default() -> Self {
        Self {
            formats: vec![
                "openvex".to_owned(),
                "cyclonedx-vex".to_owned(),
                "csaf-2.0".to_owned(),
            ],
            reachability: ReachabilityConfig::default(),
            policy_file: ".soveca/vex-policy.yaml".to_owned(),
            fail_on: FailOnConfig::default(),
        }
    }
}

/// Optional EU-hosted post-quantum & eIDAS transparency anchor settings (`enabled: false` default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PpcSealsConfig {
    /// Strict opt-in toggle (`false` preserves 100% local-first / zero-cloud behavior).
    pub enabled: bool,
    /// Service endpoint (customizable for any compatible `ppc-sealservice` instance).
    pub base_url: String,
    /// Environment variable holding the SD-01 client identifier.
    pub client_id_env: String,
    /// Environment variable holding the HMAC-SHA256 tenant secret.
    pub hmac_secret_env: String,
    /// Path to locally pinned public key JSON for offline verification.
    pub pinned_pubkey_file: String,
    /// Artifact classes submitted in batch anchor runs.
    pub anchor_artifacts: Vec<String>,
    /// Enforce 32-byte CSPRNG salt for Article 14 awareness logs (`SHA-256(salt || digest)`).
    pub salt_awareness_entries: bool,
}

impl Default for PpcSealsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://seals.ppc.at".to_owned(),
            client_id_env: "SOVECA_PPC_SEALS_CLIENT".to_owned(),
            hmac_secret_env: "SOVECA_PPC_SEALS_SECRET".to_owned(),
            pinned_pubkey_file: ".soveca/seals-dienst-pubkey.json".to_owned(),
            anchor_artifacts: vec![
                "sbom".to_owned(),
                "vex".to_owned(),
                "sigstore-bundle".to_owned(),
                "cra-dossier".to_owned(),
                "awareness-log".to_owned(),
            ],
            salt_awareness_entries: true,
        }
    }
}

/// Attestation mode configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttestationConfig {
    /// `"local-key"` or `"keyless-oidc"`.
    pub mode: String,
    /// Environment variable holding PEM private key in `local-key` mode.
    pub private_key_env: String,
    /// Optional transparency anchor extension (`enabled: false` default).
    pub ppc_seals: PpcSealsConfig,
}

impl Default for AttestationConfig {
    fn default() -> Self {
        Self {
            mode: "local-key".to_owned(),
            private_key_env: "SOVECA_SIGNING_KEY_PEM".to_owned(),
            ppc_seals: PpcSealsConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_example_soveca_yaml() -> Result<(), Box<dyn std::error::Error>> {
        let example = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map(|r| r.join("examples/soveca.yaml"))
            .ok_or("workspace root not found")?;

        let cfg = SovecaConfig::from_yaml_file(&example)?;
        assert_eq!(cfg.product.manufacturer.name, "Wolfgang Preier");
        assert_eq!(cfg.product.manufacturer.email, "preier@ppc.at");
        assert_eq!(cfg.product.support_period_months, 60);
        assert!(cfg.sbom.bsi_tr_03183_strict);
        Ok(())
    }
}
