// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! EU CRA Article 14 persistent hash-chained awareness journal, 32-byte CSPRNG embargo salts,
//! and ENISA Single Reporting Platform (SRP) 24h / 72h / 14d submission package drafter.

use std::path::Path;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use soveca_core::{ArtifactDigests, ReportLanguage, SovecaConfig, SovecaError, SovecaResult};

use crate::{compute_article14_deadlines, Article14Deadlines, AwarenessLogEntry};

/// Output record produced when appending to an on-disk Article 14 JSONL awareness journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalAppendReport {
    /// Appended hash-chained awareness entry.
    pub entry: AwarenessLogEntry,
    /// Zero-based line index inside the journal file.
    pub entry_index: usize,
    /// Optional 32-byte CSPRNG salt (hex-encoded, stays strictly local to manufacturer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_hex: Option<String>,
    /// Salted SHA-256 (`SHA-256(salt || entry_sha256)`) suitable for zero-leakage PQC timestamp anchoring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salted_anchor_sha256: Option<String>,
}

/// Manages persistent hash-chained Article 14 awareness logs (`.soveca/article14-journal.jsonl`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AwarenessJournal;

impl AwarenessJournal {
    /// Reads all existing entries from `journal_path` (returns empty vector if file does not exist).
    ///
    /// # Errors
    /// Returns [`SovecaError::Io`] or [`SovecaError::Json`] if an existing line is malformed.
    pub fn load_entries(journal_path: &Path) -> SovecaResult<Vec<AwarenessLogEntry>> {
        if !journal_path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(journal_path)?;
        let mut entries = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: AwarenessLogEntry = serde_json::from_str(trimmed).map_err(|e| {
                SovecaError::CryptoVerification(format!(
                    "corrupt article 14 journal entry at line {}: {e}",
                    idx + 1
                ))
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Appends a newly chained entry to `journal_path`, optionally creating a local 32-byte CSPRNG
    /// salt + salted SHA-256 digest for DelVO (EU) 2026/881 embargo-safe timestamp anchoring.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if existing entries fail chain verification or file I/O fails.
    pub fn append_entry(
        journal_path: &Path,
        vulnerability_id: &str,
        awareness_utc: &str,
        actively_exploited: bool,
        generate_salt: bool,
    ) -> SovecaResult<JournalAppendReport> {
        let mut entries = Self::load_entries(journal_path)?;
        if !entries.is_empty() {
            Self::verify_entries(&entries)?;
        }

        let prev = entries.last().map(|e| e.entry_sha256.as_str());
        let entry =
            AwarenessLogEntry::create(vulnerability_id, awareness_utc, actively_exploited, prev)?;
        let entry_index = entries.len();
        entries.push(entry.clone());

        if let Some(parent) = journal_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut serialized = String::new();
        for item in &entries {
            serialized.push_str(&serde_json::to_string(item)?);
            serialized.push('\n');
        }
        std::fs::write(journal_path, serialized)?;

        let (salt_hex, salted_anchor_sha256) = if generate_salt {
            let mut salt = [0u8; 32];
            OsRng.fill_bytes(&mut salt);
            let entry_digest_bytes = hex::decode(&entry.entry_sha256).map_err(|e| {
                SovecaError::CryptoVerification(format!("invalid entry sha256 hex: {e}"))
            })?;
            let mut preimage = Vec::with_capacity(salt.len() + entry_digest_bytes.len());
            preimage.extend_from_slice(&salt);
            preimage.extend_from_slice(&entry_digest_bytes);
            let salted_hex = ArtifactDigests::from_bytes(&preimage).sha256;
            (Some(hex::encode(salt)), Some(salted_hex))
        } else {
            (None, None)
        };

        Ok(JournalAppendReport {
            entry,
            entry_index,
            salt_hex,
            salted_anchor_sha256,
        })
    }

    /// Verifies the cryptographic hash chain of all entries inside `journal_path`.
    ///
    /// # Errors
    /// Always returns [`SovecaError::CryptoVerification`] (Exit Code `3`) if any entry hash
    /// or `prev_entry_sha256` link was altered.
    pub fn verify_journal(journal_path: &Path) -> SovecaResult<usize> {
        let entries = Self::load_entries(journal_path)?;
        Self::verify_entries(&entries)?;
        Ok(entries.len())
    }

    fn verify_entries(entries: &[AwarenessLogEntry]) -> SovecaResult<()> {
        let mut expected_prev = "GENESIS".to_owned();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.prev_entry_sha256 != expected_prev {
                return Err(SovecaError::CryptoVerification(format!(
                    "article 14 journal chain broken at index {}: expected prev '{}', found '{}'",
                    idx, expected_prev, entry.prev_entry_sha256
                )));
            }
            if !entry.verify_integrity() {
                return Err(SovecaError::CryptoVerification(format!(
                    "article 14 journal integrity check failed at index {} ({})",
                    idx, entry.vulnerability_id
                )));
            }
            expected_prev.clone_from(&entry.entry_sha256);
        }
        Ok(())
    }
}

/// Target EU CRA Article 14(2) / ENISA Single Reporting Platform (SRP) phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SrpReportStage {
    /// Phase 1: Early warning within 24 hours of awareness.
    EarlyWarning24h,
    /// Phase 2: Vulnerability / incident notification within 72 hours of awareness.
    Notification72h,
    /// Phase 3: Final report within 14 days (for exploited vulnerabilities) or 1 month (incidents).
    FinalReport14d,
    /// Complete bundle covering all three statutory stages.
    All,
}

/// Structured ENISA SRP v1 submission draft & accompanying CSAF 2.0 JSON payload (`AP 3.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnisaSrpPackage {
    /// Package schema marker (`soveca-enisa-srp/1`).
    pub schema_version: String,
    /// Selected reporting stage(s).
    pub stage: SrpReportStage,
    /// Language of narrative fields (`de` or `en`).
    pub language: ReportLanguage,
    /// Vulnerability identifier.
    pub vulnerability_id: String,
    /// Awareness timestamp (RFC 3339 UTC).
    pub awareness_utc: String,
    /// Statutory 24h / 72h / 14d deadlines.
    pub deadlines: Article14Deadlines,
    /// Reporting coordinator CSIRT country code (e.g., `AT` for CERT.at / NIS-Behörde).
    pub csirt_country: String,
    /// Whether public disclosure must stay embargoed per DelVO (EU) 2026/881.
    pub public_embargo_active: bool,
    /// Official ENISA portal endpoint URL.
    pub portal_url: String,
    /// Narrative summary for Stage 1 (24h Early Warning).
    pub early_warning_24h: Option<String>,
    /// Narrative summary for Stage 2 (72h Vulnerability Notification).
    pub notification_72h: Option<String>,
    /// Narrative summary for Stage 3 (14d Final Report).
    pub final_report_14d: Option<String>,
    /// Machine-readable OASIS CSAF 2.0 notification JSON document.
    pub csaf_payload: serde_json::Value,
}

impl EnisaSrpPackage {
    /// Renders the ENISA SRP package as human-readable Markdown ready for portal copy/submission.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let is_de = self.language == ReportLanguage::De;
        let mut out = String::new();
        out.push_str(&format!(
            "# ENISA SRP (EU CRA Art. 14) — {}\n\n",
            self.vulnerability_id
        ));
        out.push_str(&format!(
            "- **Portal:** `{}`\n- **CSIRT:** `{}`\n- **Awareness (UTC):** `{}`\n- **24h Early Warning:** `{}`\n- **72h Notification:** `{}`\n- **14d Final Report:** `{}`\n- **DelVO (EU) 2026/881 Embargo Active:** `{}`\n\n",
            self.portal_url,
            self.csirt_country,
            self.awareness_utc,
            self.deadlines.early_warning_24h_utc,
            self.deadlines.notification_72h_utc,
            self.deadlines.final_report_14d_utc,
            self.public_embargo_active
        ));

        if let Some(s1) = &self.early_warning_24h {
            out.push_str(if is_de {
                "## Phase 1: Frühwarnung (binnen 24 Stunden)\n"
            } else {
                "## Stage 1: Early Warning (within 24 hours)\n"
            });
            out.push_str(s1);
            out.push_str("\n\n");
        }
        if let Some(s2) = &self.notification_72h {
            out.push_str(if is_de {
                "## Phase 2: Schwachstellen-/Vorfallsmeldung (binnen 72 Stunden)\n"
            } else {
                "## Stage 2: Vulnerability Notification (within 72 hours)\n"
            });
            out.push_str(s2);
            out.push_str("\n\n");
        }
        if let Some(s3) = &self.final_report_14d {
            out.push_str(if is_de {
                "## Phase 3: Abschlussbericht (binnen 14 Tagen)\n"
            } else {
                "## Stage 3: Final Report (within 14 days)\n"
            });
            out.push_str(s3);
            out.push_str("\n\n");
        }
        out
    }
}

/// Builds a complete ENISA Single Reporting Platform (SRP) draft package for CRA Art. 14.
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if `awareness_utc` is not valid RFC 3339.
#[allow(clippy::too_many_arguments)]
pub fn draft_enisa_srp_package(
    cfg: &SovecaConfig,
    vulnerability_id: &str,
    awareness_utc: &str,
    actively_exploited: bool,
    stage: SrpReportStage,
    csirt_country: &str,
    patch_available: bool,
    patch_version: Option<&str>,
    mitigation_summary: Option<&str>,
    lang: ReportLanguage,
) -> SovecaResult<EnisaSrpPackage> {
    let deadlines = compute_article14_deadlines(awareness_utc)?;
    let embargo_active = actively_exploited && !patch_available;
    let is_de = lang == ReportLanguage::De;
    let patch_text = patch_version.unwrap_or("in development");
    let mitigation_text = mitigation_summary.unwrap_or(if is_de {
        "Temporäre Einschränkung verwundbarer Endpunkte; Patch-Rollout in Vorbereitung."
    } else {
        "Temporary restriction of vulnerable endpoints; security patch rollout in progress."
    });

    let want_s1 = matches!(stage, SrpReportStage::EarlyWarning24h | SrpReportStage::All);
    let want_s2 = matches!(stage, SrpReportStage::Notification72h | SrpReportStage::All);
    let want_s3 = matches!(stage, SrpReportStage::FinalReport14d | SrpReportStage::All);

    let early_warning_24h = if want_s1 {
        Some(if is_de {
            format!(
                "Hersteller {} ({}) meldet Kenntnisnahme von {} am {}. Produkt: {} v{}. Aktive Ausnutzung bestätigt: {}. Koordinator-CSIRT: {}. Öffentliche Bekanntgabe gemäß DelVO (EU) 2026/881 gesperrt: {}.",
                cfg.product.manufacturer.name,
                cfg.product.manufacturer.email,
                vulnerability_id,
                awareness_utc,
                cfg.product.name,
                cfg.product.version,
                actively_exploited,
                csirt_country,
                embargo_active
            )
        } else {
            format!(
                "Manufacturer {} ({}) notifies awareness of {} at {}. Product: {} v{}. Active exploitation confirmed: {}. Coordinator CSIRT: {}. Public disclosure withheld under DelVO (EU) 2026/881: {}.",
                cfg.product.manufacturer.name,
                cfg.product.manufacturer.email,
                vulnerability_id,
                awareness_utc,
                cfg.product.name,
                cfg.product.version,
                actively_exploited,
                csirt_country,
                embargo_active
            )
        })
    } else {
        None
    };

    let notification_72h = if want_s2 {
        Some(if is_de {
            format!(
                "Schweregrad & Gegenmaßnahmen für {}: Patch verfügbar={}, Zielversion='{}'. Sofortmaßnahmen: {}. Benutzerinformation erfolgt unmittelbar nach Patch-Verifikation.",
                vulnerability_id, patch_available, patch_text, mitigation_text
            )
        } else {
            format!(
                "Severity assessment & mitigations for {}: patch_available={}, target_version='{}'. Mitigations: {}. Customer advisory staged pending patch verification.",
                vulnerability_id, patch_available, patch_text, mitigation_text
            )
        })
    } else {
        None
    };

    let final_report_14d = if want_s3 {
        Some(if is_de {
            format!(
                "Abschlussdokumentation zu {}: Ursachenanalyse abgeschlossen, korrigierendes Sicherheitsupdate ('{}') bereitgestellt, SBOM/VEX-Bundles aktualisiert und unter {} archiviert.",
                vulnerability_id, patch_text, cfg.product.manufacturer.csaf_base_url
            )
        } else {
            format!(
                "Final root-cause report for {}: corrective security update ('{}') deployed, signed SBOM/VEX bundles updated and archived via {}.",
                vulnerability_id, patch_text, cfg.product.manufacturer.csaf_base_url
            )
        })
    } else {
        None
    };

    let tracking_status = if patch_available { "final" } else { "interim" };
    let csaf_payload = serde_json::json!({
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "title": format!("ENISA SRP Notification — {} ({})", vulnerability_id, cfg.product.name),
            "distribution": {
                "tlp": {
                    "label": if embargo_active { "AMBER+STRICT" } else { "CLEAR" }
                }
            },
            "publisher": {
                "category": "vendor",
                "name": cfg.product.manufacturer.name,
                "namespace": cfg.product.manufacturer.website,
                "contact_details": format!(
                    "{} | {}",
                    cfg.product.manufacturer.email,
                    cfg.product.manufacturer.phone
                )
            },
            "tracking": {
                "id": format!("SOVECA-ART14-{}", vulnerability_id),
                "status": tracking_status,
                "version": if patch_available { "2" } else { "1" },
                "initial_release_date": awareness_utc,
                "current_release_date": awareness_utc
            }
        },
        "vulnerabilities": [
            {
                "cve": vulnerability_id,
                "notes": [
                    {
                        "category": "summary",
                        "text": format!("CRA Art. 14 SRP draft (CSIRT: {csirt_country}, embargo_active: {embargo_active})")
                    }
                ],
                "remediations": [
                    {
                        "category": if patch_available { "vendor_fix" } else { "mitigation" },
                        "details": mitigation_text
                    }
                ]
            }
        ]
    });

    Ok(EnisaSrpPackage {
        schema_version: "soveca-enisa-srp/1".to_owned(),
        stage,
        language: lang,
        vulnerability_id: vulnerability_id.to_owned(),
        awareness_utc: awareness_utc.to_owned(),
        deadlines,
        csirt_country: csirt_country.to_owned(),
        public_embargo_active: embargo_active,
        portal_url: "https://portal.cra-srp.enisa.europa.eu".to_owned(),
        early_warning_24h,
        notification_72h,
        final_report_14d,
        csaf_payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    #[test]
    fn journal_chains_salts_and_detects_tampering() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let journal = tmp.path().join("article14-journal.jsonl");

        let r1 = AwarenessJournal::append_entry(
            &journal,
            "CVE-2026-9001",
            "2026-12-09T10:00:00Z",
            true,
            true,
        )?;
        assert_eq!(r1.entry_index, 0);
        assert_eq!(r1.entry.prev_entry_sha256, "GENESIS");
        assert!(r1.salt_hex.as_ref().is_some_and(|s| s.len() == 64));
        assert!(r1
            .salted_anchor_sha256
            .as_ref()
            .is_some_and(|s| s.len() == 64));

        let r2 = AwarenessJournal::append_entry(
            &journal,
            "CVE-2026-9002",
            "2026-12-09T11:00:00Z",
            false,
            false,
        )?;
        assert_eq!(r2.entry.prev_entry_sha256, r1.entry.entry_sha256);

        let count = AwarenessJournal::verify_journal(&journal)?;
        assert_eq!(count, 2);

        // Tamper the awareness timestamp of line 1
        let raw = std::fs::read_to_string(&journal)?;
        let tampered = raw.replace("2026-12-09T10:00:00Z", "2026-12-08T10:00:00Z");
        std::fs::write(&journal, tampered)?;

        let err = AwarenessJournal::verify_journal(&journal);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.exit_code(), ExitCode::CryptoVerificationError);
        }
        Ok(())
    }

    #[test]
    fn generates_enisa_srp_package_with_amber_strict_under_embargo(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SovecaConfig::default();
        let pkg = draft_enisa_srp_package(
            &cfg,
            "CVE-2026-44444",
            "2026-12-09T08:00:00Z",
            true,
            SrpReportStage::All,
            "AT",
            false,
            None,
            None,
            ReportLanguage::De,
        )?;
        assert!(pkg.public_embargo_active);
        assert_eq!(
            pkg.csaf_payload
                .pointer("/document/distribution/tlp/label")
                .and_then(|v| v.as_str()),
            Some("AMBER+STRICT")
        );
        assert!(pkg.render_markdown().contains("Frühwarnung"));
        Ok(())
    }
}
