// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Public EU CRA / BSI TR-03183-3 `.well-known` compliance publishers:
//! `/.well-known/security.txt`, `/.well-known/cle.json` (ECMA-428 Common Lifecycle Enumeration),
//! and `/.well-known/csaf/` (`provider-metadata.json`, `index.txt`, `changes.csv`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use soveca_core::{SovecaConfig, SovecaResult};

use crate::{render_csaf_provider_metadata, render_security_txt, EmbargoGate};

/// Summary of files generated under `<webroot>/.well-known/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedWebArtifacts {
    /// Target webroot path.
    pub webroot: String,
    /// Relative paths created beneath `<webroot>/.well-known/`.
    pub files: Vec<String>,
    /// Number of CSAF advisories indexed under `.well-known/csaf/`.
    pub indexed_advisory_count: usize,
}

/// Renders an ECMA-428 Common Lifecycle Enumeration document (`/.well-known/cle.json`).
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if JSON serialization fails.
pub fn render_ecma428_cle(cfg: &SovecaConfig, released_at_utc: &str) -> SovecaResult<String> {
    let eol_iso = format!("{}T23:59:59Z", cfg.product.eol_date.trim());
    let base = cfg.product.manufacturer.website.trim_end_matches('/');
    let purl = format!(
        "pkg:generic/{}/{}@{}",
        cfg.product
            .manufacturer
            .name
            .to_lowercase()
            .replace(' ', "-"),
        cfg.product.name.to_lowercase().replace(' ', "-"),
        cfg.product.version
    );

    let doc = serde_json::json!({
        "cleVersion": "1.0.0",
        "publisher": {
            "name": cfg.product.manufacturer.name,
            "website": cfg.product.manufacturer.website,
            "email": cfg.product.manufacturer.email,
        },
        "definitions": [
            {
                "id": "released",
                "description": "General availability release with active EU CRA security support."
            },
            {
                "id": "endOfSecuritySupport",
                "description": "Committed end of EU CRA security update & vulnerability handling period."
            }
        ],
        "products": [
            {
                "name": cfg.product.name,
                "version": cfg.product.version,
                "license": cfg.product.license,
                "purl": purl,
                "supportPeriodMonths": cfg.product.support_period_months,
                "freeSecurityUpdates": true,
                "advisoriesUrl": format!("{base}/.well-known/csaf/provider-metadata.json"),
                "events": [
                    {
                        "type": "released",
                        "effective": released_at_utc
                    },
                    {
                        "type": "endOfSecuritySupport",
                        "effective": eol_iso
                    }
                ]
            }
        ]
    });

    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Generates all `.well-known` compliance artifacts after passing the DelVO (EU) 2026/881 embargo gate.
///
/// Produces:
/// - `.well-known/security.txt` (RFC 9116 + `CSAF:` reference)
/// - `.well-known/cle.json` (ECMA-428 product lifecycle document)
/// - `.well-known/csaf/provider-metadata.json` (OASIS CSAF 2.0 / BSI TR-03183-3)
/// - `.well-known/csaf/index.txt` & `.well-known/csaf/changes.csv` (+ optional `white/*.json` advisories)
///
/// # Errors
/// Returns [`soveca_core::SovecaError::PolicyViolation`] (Exit Code `1`) when blocked by [`EmbargoGate`],
/// or [`soveca_core::SovecaError::Io`] on filesystem failures.
#[allow(clippy::too_many_arguments)]
pub fn publish_well_known_bundle(
    out_webroot: &Path,
    cfg: &SovecaConfig,
    now_utc: &str,
    expires_utc: &str,
    csaf_advisories: &[PathBuf],
    actively_exploited: bool,
    patch_available: bool,
    embargo_cleared: bool,
) -> SovecaResult<PublishedWebArtifacts> {
    EmbargoGate::check_public_release(actively_exploited, patch_available, embargo_cleared)?;

    let well_known = out_webroot.join(".well-known");
    let csaf_dir = well_known.join("csaf");
    let csaf_white = csaf_dir.join("white");
    std::fs::create_dir_all(&csaf_white)?;

    let sec_txt = render_security_txt(&cfg.product.manufacturer, expires_utc);
    let cle_json = render_ecma428_cle(cfg, now_utc)?;
    let csaf_meta = render_csaf_provider_metadata(&cfg.product.manufacturer, now_utc)?;

    std::fs::write(well_known.join("security.txt"), sec_txt)?;
    std::fs::write(well_known.join("cle.json"), cle_json)?;
    std::fs::write(csaf_dir.join("provider-metadata.json"), csaf_meta)?;

    let mut files = vec![
        ".well-known/security.txt".to_owned(),
        ".well-known/cle.json".to_owned(),
        ".well-known/csaf/provider-metadata.json".to_owned(),
    ];

    let mut advisory_names = Vec::new();
    for adv_path in csaf_advisories {
        if let Some(fname) = adv_path.file_name().and_then(|s| s.to_str()) {
            let content = std::fs::read(adv_path)?;
            std::fs::write(csaf_white.join(fname), content)?;
            advisory_names.push(format!("white/{fname}"));
            files.push(format!(".well-known/csaf/white/{fname}"));
        }
    }
    advisory_names.sort();

    let mut index_txt = String::new();
    let mut changes_csv = String::from("\"path\",\"timestamp\"\n");
    for rel in &advisory_names {
        index_txt.push_str(rel);
        index_txt.push('\n');
        changes_csv.push_str(&format!("\"{rel}\",\"{now_utc}\"\n"));
    }

    std::fs::write(csaf_dir.join("index.txt"), index_txt)?;
    std::fs::write(csaf_dir.join("changes.csv"), changes_csv)?;
    files.push(".well-known/csaf/index.txt".to_owned());
    files.push(".well-known/csaf/changes.csv".to_owned());

    Ok(PublishedWebArtifacts {
        webroot: out_webroot.display().to_string(),
        files,
        indexed_advisory_count: advisory_names.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    #[test]
    fn publishes_cle_security_txt_and_csaf_index() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cfg = SovecaConfig::default();
        let adv = tmp.path().join("soveca-advisory-2026-01.json");
        std::fs::write(&adv, r#"{"document":{"title":"demo"}}"#)?;

        let published = publish_well_known_bundle(
            tmp.path(),
            &cfg,
            "2026-12-09T12:00:00Z",
            "2027-12-31T23:59:59Z",
            &[adv],
            false,
            true,
            true,
        )?;
        assert_eq!(published.indexed_advisory_count, 1);
        assert!(tmp.path().join(".well-known/cle.json").is_file());
        assert!(tmp.path().join(".well-known/security.txt").is_file());
        assert!(tmp.path().join(".well-known/csaf/index.txt").is_file());
        assert!(tmp.path().join(".well-known/csaf/changes.csv").is_file());

        let cle = std::fs::read_to_string(tmp.path().join(".well-known/cle.json"))?;
        assert!(cle.contains("\"cleVersion\": \"1.0.0\""));
        assert!(cle.contains("2031-12-31T23:59:59Z"));
        Ok(())
    }

    #[test]
    fn embargo_gate_blocks_well_known_publish_when_unpatched(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cfg = SovecaConfig::default();
        let res = publish_well_known_bundle(
            tmp.path(),
            &cfg,
            "2026-12-09T12:00:00Z",
            "2027-12-31T23:59:59Z",
            &[],
            true,
            false,
            false,
        );
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.exit_code(), ExitCode::PolicyViolation);
        }
        assert!(!tmp.path().join(".well-known/cle.json").exists());
        Ok(())
    }
}
