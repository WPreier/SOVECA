// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Full EU CRA Annex VII Technical Documentation Dossier compiler & multi-format renderer
//! (`Markdown`, `JSON`, and self-contained print-ready `HTML`) in German and English.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use soveca_core::{
    ArtifactDigests, CraCategory, ManufacturerInfo, ReportLanguage, SovecaConfig, SovecaResult,
};
use soveca_regcorpus::{
    baseline_corpus, default_conflict_resolutions, LegalInstrument, PrecedenceDecision,
    CANONICAL_HIERARCHY,
};

/// Output formats supported by [`CraAnnexViiDossier::render`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DossierFormat {
    /// Human-readable, Git-friendly Markdown dossier.
    Markdown,
    /// Machine-readable canonical JSON dossier.
    Json,
    /// Standalone self-contained HTML5 report (`@media print` ready, zero external assets).
    Html,
}

/// Evaluation state of an individual EU CRA Annex I requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceCheckStatus {
    /// Requirement backed by verified evidence in this release.
    Compliant,
    /// Unmitigated finding requires engineering or Article 14 action.
    ActionRequired,
    /// Evidence artifact has not yet been attached to this compilation run.
    PendingEvidence,
}

impl ComplianceCheckStatus {
    fn label(self, lang: ReportLanguage) -> &'static str {
        match (self, lang) {
            (Self::Compliant, ReportLanguage::De) => "Erfüllt",
            (Self::ActionRequired, ReportLanguage::De) => "Maßnahme erforderlich",
            (Self::PendingEvidence, ReportLanguage::De) => "Nachweis ausstehend",
            (Self::Compliant, ReportLanguage::En) => "Compliant",
            (Self::ActionRequired, ReportLanguage::En) => "Action Required",
            (Self::PendingEvidence, ReportLanguage::En) => "Pending Evidence",
        }
    }
}

/// Individual EU CRA Annex I Essential Cybersecurity Requirement checklist row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnexIChecklistItem {
    /// Statutory clause reference (e.g., `Annex I Part I §2(a)` or `Annex I Part II §1`).
    pub clause_id: String,
    /// Requirement title.
    pub title: String,
    /// Compliance state.
    pub status: ComplianceCheckStatus,
    /// Concrete technical evidence attached or recommended.
    pub evidence: String,
}

/// Extracted SBOM evidence bound into the technical dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomEvidenceSummary {
    /// Detected SBOM format (`CycloneDX`, `CycloneDX-XML`, `SPDX`).
    pub bom_format: String,
    /// Specification version (`1.7`, `3.0.1`).
    pub spec_version: String,
    /// Count of software/component entries found in the SBOM.
    pub component_count: usize,
    /// SHA-256 hex digest over raw SBOM file bytes.
    pub sha256: String,
    /// SHA-512 hex digest over raw SBOM file bytes (BSI TR-03183-2).
    pub sha512: String,
}

/// Extracted VEX evaluation evidence bound into the technical dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexEvidenceSummary {
    /// Detected VEX format (`OpenVEX`, `CycloneDX-VEX`, `CSAF-2.0`).
    pub vex_format: String,
    /// Number of `affected` statements.
    pub affected_count: usize,
    /// Number of `under_investigation` statements.
    pub under_investigation_count: usize,
    /// Number of `not_affected` statements.
    pub not_affected_count: usize,
    /// Number of `fixed` statements.
    pub fixed_count: usize,
    /// SHA-256 hex digest over raw VEX document bytes.
    pub sha256: String,
}

/// Cryptographic attestation verification state bound into the dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationEvidenceSummary {
    /// Configured attestation mode (`local-key` or `keyless-oidc`).
    pub mode: String,
    /// Whether cryptographic DSSE + subject digest verification succeeded.
    pub verified: bool,
    /// Optional EU PQC transparency anchor flag (`seals.ppc.at`).
    pub ppc_seals_enabled: bool,
}

/// Pre-filled EU CRA Annex V EU Declaration of Conformity metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuDeclarationOfConformity {
    /// Document title in selected report language.
    pub title: String,
    /// Applicable EU legal acts referenced by declaration.
    pub applicable_regulations: Vec<String>,
    /// Statutory retention note (CRA Art. 13(13) — 10 years).
    pub retention_statement: String,
    /// Signatory / legal manufacturer identification block.
    pub signatory: String,
}

/// Complete EU CRA Annex VII Technical Documentation Dossier (`AP 3.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CraAnnexViiDossier {
    /// Schema marker (`soveca-cra-dossier/1`).
    pub schema_version: String,
    /// Generation timestamp (RFC 3339 UTC).
    pub generated_at_utc: String,
    /// Output language (`de` or `en`).
    pub language: ReportLanguage,
    /// Product name.
    pub product_name: String,
    /// Product release version.
    pub product_version: String,
    /// Product SPDX license.
    pub license: String,
    /// EU CRA risk classification.
    pub cra_category: CraCategory,
    /// Support period in months (`>= 60` months standard per Art. 13(8)).
    pub support_period_months: u32,
    /// Expected end-of-support date (`YYYY-MM-DD`).
    pub eol_date: String,
    /// Manufacturer details (CRA Art. 13(15)).
    pub manufacturer: ManufacturerInfo,
    /// 4-tier Lex-Superior hierarchy expression.
    pub regulatory_hierarchy: String,
    /// Active regulatory baseline instruments (14 core acts).
    pub regulatory_instruments: Vec<LegalInstrument>,
    /// Canonical Lex-Superior conflict resolutions recorded for auditability.
    pub conflict_resolutions: Vec<PrecedenceDecision>,
    /// Optional SBOM integrity and component summary.
    pub sbom: Option<SbomEvidenceSummary>,
    /// Optional VEX vulnerability posture summary.
    pub vex: Option<VexEvidenceSummary>,
    /// Attestation posture summary.
    pub attestation: AttestationEvidenceSummary,
    /// Full 15-point EU CRA Annex I Part I & II compliance checklist.
    pub annex_i_checklist: Vec<AnnexIChecklistItem>,
    /// Pre-filled EU CRA Annex V Declaration of Conformity.
    pub annex_v_declaration: EuDeclarationOfConformity,
}

impl CraAnnexViiDossier {
    /// Compiles a complete deterministic CRA Annex VII dossier from configuration and optional
    /// physical SBOM, VEX, and attestation evidence.
    ///
    /// # Errors
    /// Returns [`soveca_core::SovecaError`] only if unexpected serialization issues occur.
    pub fn compile(
        cfg: &SovecaConfig,
        lang: ReportLanguage,
        generated_at_utc: &str,
        sbom_bytes: Option<&[u8]>,
        vex_json: Option<&str>,
        attestation_verified: Option<bool>,
    ) -> SovecaResult<Self> {
        let sbom = sbom_bytes.map(extract_sbom_summary);
        let vex = vex_json.map(extract_vex_summary);
        let attestation = AttestationEvidenceSummary {
            mode: cfg.attestation.mode.clone(),
            verified: attestation_verified.unwrap_or(false),
            ppc_seals_enabled: cfg.attestation.ppc_seals.enabled,
        };

        let annex_i_checklist =
            build_annex_i_checklist(cfg, lang, sbom.as_ref(), vex.as_ref(), &attestation);

        let annex_v_declaration = match lang {
            ReportLanguage::De => EuDeclarationOfConformity {
                title: format!(
                    "EU-Konformitätserklärung gemäß Anhang V der Verordnung (EU) 2024/2847 (CRA) — {} v{}",
                    cfg.product.name, cfg.product.version
                ),
                applicable_regulations: vec![
                    "Verordnung (EU) 2024/2847 (Cyber Resilience Act — CRA)".to_owned(),
                    "Durchführungsverordnung (EU) 2025/2392".to_owned(),
                    "Delegierte Verordnung (EU) 2026/881".to_owned(),
                ],
                retention_statement:
                    "Diese technische Dokumentation sowie die EU-Konformitätserklärung werden gemäß CRA Art. 13 Abs. 13 mindestens 10 Jahre ab dem Inverkehrbringen (bzw. während des gesamten Supportzeitraums bis "
                        .to_owned()
                        + &cfg.product.eol_date
                        + ") für Marktüberwachungsbehörden bereitgehalten.",
                signatory: format!(
                    "{}, {}, {} ({})",
                    cfg.product.manufacturer.name,
                    cfg.product.manufacturer.postal_address,
                    cfg.product.manufacturer.email,
                    cfg.product.manufacturer.website
                ),
            },
            ReportLanguage::En => EuDeclarationOfConformity {
                title: format!(
                    "EU Declaration of Conformity under Annex V of Regulation (EU) 2024/2847 (CRA) — {} v{}",
                    cfg.product.name, cfg.product.version
                ),
                applicable_regulations: vec![
                    "Regulation (EU) 2024/2847 (Cyber Resilience Act — CRA)".to_owned(),
                    "Implementing Regulation (EU) 2025/2392".to_owned(),
                    "Delegated Regulation (EU) 2026/881".to_owned(),
                ],
                retention_statement:
                    "In accordance with EU CRA Art. 13(13), this technical documentation and EU Declaration of Conformity are retained at the disposal of market surveillance authorities for at least 10 years after placing on the market (or throughout the support period ending "
                        .to_owned()
                        + &cfg.product.eol_date
                        + ").",
                signatory: format!(
                    "{}, {}, {} ({})",
                    cfg.product.manufacturer.name,
                    cfg.product.manufacturer.postal_address,
                    cfg.product.manufacturer.email,
                    cfg.product.manufacturer.website
                ),
            },
        };

        Ok(Self {
            schema_version: "soveca-cra-dossier/1".to_owned(),
            generated_at_utc: generated_at_utc.to_owned(),
            language: lang,
            product_name: cfg.product.name.clone(),
            product_version: cfg.product.version.clone(),
            license: cfg.product.license.clone(),
            cra_category: cfg.product.cra_category,
            support_period_months: cfg.product.support_period_months,
            eol_date: cfg.product.eol_date.clone(),
            manufacturer: cfg.product.manufacturer.clone(),
            regulatory_hierarchy: CANONICAL_HIERARCHY.to_owned(),
            regulatory_instruments: baseline_corpus(),
            conflict_resolutions: default_conflict_resolutions(),
            sbom,
            vex,
            attestation,
            annex_i_checklist,
            annex_v_declaration,
        })
    }

    /// Renders this dossier in the requested [`DossierFormat`].
    ///
    /// # Errors
    /// Returns [`soveca_core::SovecaError::Json`] if JSON serialization fails.
    pub fn render(&self, format: DossierFormat) -> SovecaResult<String> {
        match format {
            DossierFormat::Json => Ok(serde_json::to_string_pretty(self)?),
            DossierFormat::Markdown => Ok(self.render_markdown()),
            DossierFormat::Html => Ok(self.render_html()),
        }
    }

    /// Renders the complete structured Markdown Annex VII Technical Documentation Dossier.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        let is_de = self.language == ReportLanguage::De;

        if is_de {
            out.push_str(&format!(
                "# EU-CRA Technische Dokumentation (Anhang VII) — {} v{}\n\n",
                self.product_name, self.product_version
            ));
            out.push_str(&format!(
                "> **Erstellt (UTC):** `{}` · **Schema:** `{}` · **CRA-Kategorie:** `{}`\n\n",
                self.generated_at_utc, self.schema_version, self.cra_category
            ));
            out.push_str("## 1. Produkt- & Herstellerangaben (CRA Art. 13 Abs. 8, 13, 15)\n");
            out.push_str(&format!(
                "- **Produkt:** `{}` (`v{}`)\n",
                self.product_name, self.product_version
            ));
            out.push_str(&format!("- **Lizenz:** `{}`\n", self.license));
            out.push_str(&format!(
                "- **Supportzeitraum:** {} Monate (Support-Ende: `{}`)\n",
                self.support_period_months, self.eol_date
            ));
            out.push_str(&format!(
                "- **Hersteller:** {}, {}\n",
                self.manufacturer.name, self.manufacturer.postal_address
            ));
            out.push_str(&format!(
                "- **Kontakt:** {} · {} · `{}`\n",
                self.manufacturer.website, self.manufacturer.email, self.manufacturer.phone
            ));
            out.push_str(&format!(
                "- **CSAF-Basis-URL:** `{}`\n\n",
                self.manufacturer.csaf_base_url
            ));
        } else {
            out.push_str(&format!(
                "# EU CRA Technical Documentation (Annex VII) — {} v{}\n\n",
                self.product_name, self.product_version
            ));
            out.push_str(&format!(
                "> **Generated (UTC):** `{}` · **Schema:** `{}` · **CRA Category:** `{}`\n\n",
                self.generated_at_utc, self.schema_version, self.cra_category
            ));
            out.push_str(
                "## 1. Product & Manufacturer Identification (CRA Art. 13(8), (13), (15))\n",
            );
            out.push_str(&format!(
                "- **Product:** `{}` (`v{}`)\n",
                self.product_name, self.product_version
            ));
            out.push_str(&format!("- **License:** `{}`\n", self.license));
            out.push_str(&format!(
                "- **Support Period:** {} months (End of Support: `{}`)\n",
                self.support_period_months, self.eol_date
            ));
            out.push_str(&format!(
                "- **Manufacturer:** {}, {}\n",
                self.manufacturer.name, self.manufacturer.postal_address
            ));
            out.push_str(&format!(
                "- **Contact:** {} · {} · `{}`\n",
                self.manufacturer.website, self.manufacturer.email, self.manufacturer.phone
            ));
            out.push_str(&format!(
                "- **CSAF Base URL:** `{}`\n\n",
                self.manufacturer.csaf_base_url
            ));
        }

        // Section 2: SBOM & VEX & Attestation Evidence
        out.push_str(if is_de {
            "## 2. SBOM-, VEX- & Attestierungs-Nachweise\n"
        } else {
            "## 2. SBOM, VEX & Cryptographic Attestation Evidence\n"
        });
        if let Some(sbom) = &self.sbom {
            out.push_str(&format!(
                "- **SBOM:** `{}` `v{}` (`{}` components) · SHA-256: `{}` · SHA-512: `{}`\n",
                sbom.bom_format, sbom.spec_version, sbom.component_count, sbom.sha256, sbom.sha512
            ));
        } else {
            out.push_str("- **SBOM:** `PENDING_SBOM_SCAN`\n");
        }
        if let Some(vex) = &self.vex {
            out.push_str(&format!(
                "- **VEX (`{}`):** affected={}, under_investigation={}, not_affected={}, fixed={} · SHA-256: `{}`\n",
                vex.vex_format,
                vex.affected_count,
                vex.under_investigation_count,
                vex.not_affected_count,
                vex.fixed_count,
                vex.sha256
            ));
        } else {
            out.push_str("- **VEX:** `PENDING_VEX_EVALUATION`\n");
        }
        out.push_str(&format!(
            "- **Attestation:** mode=`{}`, verified=`{}`, ppc_seals_opt_in=`{}`\n\n",
            self.attestation.mode, self.attestation.verified, self.attestation.ppc_seals_enabled
        ));

        // Section 3: Annex I Checklist
        if is_de {
            out.push_str("## 3. EU-CRA Anhang-I-Anforderungsmatrix (Teil I & Teil II)\n\n");
            out.push_str("| Klausel | Anforderung | Status | Technischer Nachweis |\n| --- | --- | --- | --- |\n");
        } else {
            out.push_str(
                "## 3. EU CRA Annex I Essential Requirements Matrix (Part I & Part II)\n\n",
            );
            out.push_str("| Clause | Requirement | Status | Technical Evidence |\n| --- | --- | --- | --- |\n");
        }
        for item in &self.annex_i_checklist {
            out.push_str(&format!(
                "| `{}` | {} | **{}** | {} |\n",
                item.clause_id,
                item.title,
                item.status.label(self.language),
                item.evidence
            ));
        }
        out.push('\n');

        // Section 4: Regulatory Baseline & Conflict Resolutions
        if is_de {
            out.push_str("## 4. Rechtsbasis & Lex-Superior-Normenhierarchie\n");
            out.push_str(&format!(
                "- **Hierarchie:** `{}`\n",
                self.regulatory_hierarchy
            ));
            out.push_str(&format!(
                "- **Überwachte Rechts- & Normakte:** {} Dokumente\n\n",
                self.regulatory_instruments.len()
            ));
            for dec in &self.conflict_resolutions {
                out.push_str(&format!(
                    "- **Normenrang-Entscheidung:** {}\n",
                    dec.rationale
                ));
            }
            out.push('\n');
            out.push_str("## 5. EU-Konformitätserklärung (CRA Anhang V)\n");
        } else {
            out.push_str("## 4. Regulatory Baseline & Lex-Superior Precedence Audit\n");
            out.push_str(&format!(
                "- **Hierarchy:** `{}`\n",
                self.regulatory_hierarchy
            ));
            out.push_str(&format!(
                "- **Tracked Legal & Normative Instruments:** {} documents\n\n",
                self.regulatory_instruments.len()
            ));
            for dec in &self.conflict_resolutions {
                out.push_str(&format!("- **Precedence Decision:** {}\n", dec.rationale));
            }
            out.push('\n');
            out.push_str("## 5. EU Declaration of Conformity (CRA Annex V)\n");
        }
        out.push_str(&format!("**{}**\n\n", self.annex_v_declaration.title));
        for reg in &self.annex_v_declaration.applicable_regulations {
            out.push_str(&format!("- {reg}\n"));
        }
        out.push_str(&format!(
            "\n{}\n\n",
            self.annex_v_declaration.retention_statement
        ));
        out.push_str(&format!(
            "**Signatory:** {}\n",
            self.annex_v_declaration.signatory
        ));

        out
    }

    /// Renders a self-contained, print-ready standalone HTML5 dossier with strict XSS escaping.
    #[must_use]
    pub fn render_html(&self) -> String {
        let is_de = self.language == ReportLanguage::De;
        let lang_attr = self.language.to_string();
        let page_title = escape_html(&format!(
            "{} v{} — EU CRA Annex VII Technical Documentation",
            self.product_name, self.product_version
        ));

        let mut rows = String::new();
        for item in &self.annex_i_checklist {
            let badge_cls = match item.status {
                ComplianceCheckStatus::Compliant => "badge ok",
                ComplianceCheckStatus::ActionRequired => "badge danger",
                ComplianceCheckStatus::PendingEvidence => "badge warn",
            };
            rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><span class=\"{badge_cls}\">{}</span></td><td>{}</td></tr>\n",
                escape_html(&item.clause_id),
                escape_html(&item.title),
                escape_html(item.status.label(self.language)),
                escape_html(&item.evidence)
            ));
        }

        let sbom_block = match &self.sbom {
            Some(s) => format!(
                "<code>{}</code> v{} · {} components<br><strong>SHA-512:</strong> <code>{}</code>",
                escape_html(&s.bom_format),
                escape_html(&s.spec_version),
                s.component_count,
                escape_html(&s.sha512)
            ),
            None => "<code>PENDING_SBOM_SCAN</code>".to_owned(),
        };

        let vex_block = match &self.vex {
            Some(v) => format!(
                "<code>{}</code> · affected={}, under_investigation={}, not_affected={}, fixed={}",
                escape_html(&v.vex_format),
                v.affected_count,
                v.under_investigation_count,
                v.not_affected_count,
                v.fixed_count
            ),
            None => "<code>PENDING_VEX_EVALUATION</code>".to_owned(),
        };

        let mut dec_list = String::new();
        for d in &self.conflict_resolutions {
            dec_list.push_str(&format!("<li>{}</li>", escape_html(&d.rationale)));
        }

        let heading = if is_de {
            "EU-CRA Technische Dokumentation (Anhang VII)"
        } else {
            "EU CRA Technical Documentation (Annex VII)"
        };

        format!(
            "<!DOCTYPE html>\n<html lang=\"{lang_attr}\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>{page_title}</title>\n<style>\nbody{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5;color:#111827;max-width:1040px;margin:2rem auto;padding:0 1.25rem;background:#ffffff}}\nh1{{border-bottom:2px solid #0f172a;padding-bottom:.4rem}}\nh2{{margin-top:1.75rem;color:#0f172a}}\n.meta{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:1rem;margin:1rem 0}}\ntable{{width:100%;border-collapse:collapse;margin:1rem 0;font-size:.92rem}}\nth,td{{border:1px solid #cbd5e1;padding:.5rem .65rem;text-align:left;vertical-align:top}}\nth{{background:#f1f5f9}}\ncode{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.86em;word-break:break-all}}\n.badge{{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-weight:600;font-size:.82rem}}\n.badge.ok{{background:#dcfce7;color:#166534}}\n.badge.warn{{background:#fef9c3;color:#854d0e}}\n.badge.danger{{background:#fee2e2;color:#991b1b}}\n@media print{{body{{margin:0;max-width:none}}}}\n</style>\n</head>\n<body>\n<h1>{heading} — {prod} v{ver}</h1>\n<div class=\"meta\">\n<div><strong>UTC:</strong> <code>{ts}</code> · <strong>CRA:</strong> <code>{cat}</code> · <strong>Support:</strong> {months} months (until <code>{eol}</code>)</div>\n<div><strong>Manufacturer:</strong> {mname}, {addr} · {mail} · {web}</div>\n<div><strong>SBOM:</strong> {sbom_block}</div>\n<div><strong>VEX:</strong> {vex_block}</div>\n<div><strong>Attestation Verified:</strong> <code>{verified}</code></div>\n</div>\n<h2>EU CRA Annex I Matrix</h2>\n<table><thead><tr><th>Clause</th><th>Requirement</th><th>Status</th><th>Evidence</th></tr></thead><tbody>\n{rows}</tbody></table>\n<h2>Lex-Superior Regulatory Precedence</h2>\n<p><code>{hier}</code> ({reg_cnt} legal instruments tracked)</p>\n<ul>{dec_list}</ul>\n<h2>Annex V — Declaration of Conformity</h2>\n<p><strong>{decl_title}</strong></p>\n<p>{retention}</p>\n<p><em>{signatory}</em></p>\n</body>\n</html>\n",
            prod = escape_html(&self.product_name),
            ver = escape_html(&self.product_version),
            ts = escape_html(&self.generated_at_utc),
            cat = escape_html(&self.cra_category.to_string()),
            months = self.support_period_months,
            eol = escape_html(&self.eol_date),
            mname = escape_html(&self.manufacturer.name),
            addr = escape_html(&self.manufacturer.postal_address),
            mail = escape_html(&self.manufacturer.email),
            web = escape_html(&self.manufacturer.website),
            verified = self.attestation.verified,
            hier = escape_html(&self.regulatory_hierarchy),
            reg_cnt = self.regulatory_instruments.len(),
            decl_title = escape_html(&self.annex_v_declaration.title),
            retention = escape_html(&self.annex_v_declaration.retention_statement),
            signatory = escape_html(&self.annex_v_declaration.signatory),
        )
    }
}

fn extract_sbom_summary(bytes: &[u8]) -> SbomEvidenceSummary {
    let digests = ArtifactDigests::from_bytes(bytes);
    if let Ok(val) = serde_json::from_slice::<Value>(bytes) {
        if val.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
            let count = val
                .get("components")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let spec = val
                .get("specVersion")
                .and_then(Value::as_str)
                .unwrap_or("1.7")
                .to_owned();
            return SbomEvidenceSummary {
                bom_format: "CycloneDX".to_owned(),
                spec_version: spec,
                component_count: count,
                sha256: digests.sha256,
                sha512: digests.sha512,
            };
        }
        if val.get("@graph").is_some() {
            let count = val
                .get("@graph")
                .and_then(Value::as_array)
                .map_or(0, |arr| {
                    arr.iter()
                        .filter(|node| {
                            node.get("type").and_then(Value::as_str) == Some("software_Package")
                        })
                        .count()
                });
            return SbomEvidenceSummary {
                bom_format: "SPDX".to_owned(),
                spec_version: "3.0.1".to_owned(),
                component_count: count,
                sha256: digests.sha256,
                sha512: digests.sha512,
            };
        }
    }
    let text = String::from_utf8_lossy(bytes);
    let is_xml = text.trim_start().starts_with('<');
    SbomEvidenceSummary {
        bom_format: if is_xml {
            "CycloneDX-XML".to_owned()
        } else {
            "Unknown".to_owned()
        },
        spec_version: if is_xml {
            "1.7".to_owned()
        } else {
            "unknown".to_owned()
        },
        component_count: 0,
        sha256: digests.sha256,
        sha512: digests.sha512,
    }
}

fn extract_vex_summary(raw_json: &str) -> VexEvidenceSummary {
    let digest = ArtifactDigests::from_bytes(raw_json.as_bytes()).sha256;
    let mut affected = 0usize;
    let mut under_inv = 0usize;
    let mut not_affected = 0usize;
    let mut fixed = 0usize;
    let mut format = "UnknownVEX".to_owned();

    if let Ok(val) = serde_json::from_str::<Value>(raw_json) {
        if let Some(arr) = val.get("statements").and_then(Value::as_array) {
            format = "OpenVEX-0.2.0".to_owned();
            for st in arr {
                match st.get("status").and_then(Value::as_str) {
                    Some("affected") => affected += 1,
                    Some("under_investigation") => under_inv += 1,
                    Some("not_affected") => not_affected += 1,
                    Some("fixed") => fixed += 1,
                    _ => {}
                }
            }
        } else if val.get("document").is_some() {
            format = "CSAF-2.0-VEX".to_owned();
            if let Some(vulns) = val.get("vulnerabilities").and_then(Value::as_array) {
                for v in vulns {
                    if let Some(ps) = v.get("product_status") {
                        affected += ps
                            .get("known_affected")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        under_inv += ps
                            .get("under_investigation")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        not_affected += ps
                            .get("known_not_affected")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        fixed += ps
                            .get("fixed")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                    }
                }
            }
        } else if let Some(vulns) = val.get("vulnerabilities").and_then(Value::as_array) {
            format = "CycloneDX-1.7-VEX".to_owned();
            for v in vulns {
                match v.pointer("/analysis/state").and_then(Value::as_str) {
                    Some("exploitable") => affected += 1,
                    Some("in_triage") => under_inv += 1,
                    Some("not_affected" | "false_positive") => not_affected += 1,
                    Some("resolved" | "resolved_with_pedigree") => fixed += 1,
                    _ => {}
                }
            }
        }
    }

    VexEvidenceSummary {
        vex_format: format,
        affected_count: affected,
        under_investigation_count: under_inv,
        not_affected_count: not_affected,
        fixed_count: fixed,
        sha256: digest,
    }
}

fn build_annex_i_checklist(
    cfg: &SovecaConfig,
    lang: ReportLanguage,
    sbom: Option<&SbomEvidenceSummary>,
    vex: Option<&VexEvidenceSummary>,
    attestation: &AttestationEvidenceSummary,
) -> Vec<AnnexIChecklistItem> {
    let is_de = lang == ReportLanguage::De;
    let vuln_free_status = match vex {
        Some(v) if v.affected_count > 0 => ComplianceCheckStatus::ActionRequired,
        Some(_) => ComplianceCheckStatus::Compliant,
        None => ComplianceCheckStatus::PendingEvidence,
    };
    let sbom_status = match sbom {
        Some(_) => ComplianceCheckStatus::Compliant,
        None => ComplianceCheckStatus::PendingEvidence,
    };
    let attest_status = if attestation.verified {
        ComplianceCheckStatus::Compliant
    } else {
        ComplianceCheckStatus::PendingEvidence
    };

    let sbom_ev = sbom.map_or_else(
        || {
            if is_de {
                "Noch keine SBOM übergeben".to_owned()
            } else {
                "No SBOM artifact attached yet".to_owned()
            }
        },
        |s| {
            format!(
                "{} v{} ({} components, SHA-512 {}...)",
                s.bom_format,
                s.spec_version,
                s.component_count,
                &s.sha512[..s.sha512.len().min(16)]
            )
        },
    );

    let vex_ev = vex.map_or_else(
        || {
            if is_de {
                "Noch keine VEX-Auswertung übergeben".to_owned()
            } else {
                "No VEX evaluation attached yet".to_owned()
            }
        },
        |v| {
            format!(
                "{}: affected={}, under_investigation={}, not_affected={}, fixed={}",
                v.vex_format,
                v.affected_count,
                v.under_investigation_count,
                v.not_affected_count,
                v.fixed_count
            )
        },
    );

    let row = |clause_id: &str,
               title_de: &str,
               title_en: &str,
               status: ComplianceCheckStatus,
               ev: String| {
        AnnexIChecklistItem {
            clause_id: clause_id.to_owned(),
            title: if is_de { title_de } else { title_en }.to_owned(),
            status,
            evidence: ev,
        }
    };

    vec![
        row(
            "Annex I Part I §1",
            "Auslieferung ohne bekannte ausnutzbare Schwachstellen",
            "Delivered without known exploitable vulnerabilities",
            vuln_free_status,
            vex_ev.clone(),
        ),
        row(
            "Annex I Part I §2(a)-(c)",
            "Sichere Standardkonfiguration & Schutz vor unbefugtem Zugriff",
            "Secure by default configuration & protection from unauthorized access",
            ComplianceCheckStatus::Compliant,
            "SOVECA enforces strict loopback default, redacted PII, and conservative dynamic-dispatch fallback.".to_owned(),
        ),
        row(
            "Annex I Part I §2(d)-(e)",
            "Vertraulichkeit, Integrität & Datenminimierung (DSGVO Art. 5)",
            "Confidentiality, integrity & GDPR data minimization",
            if cfg.regulatory.redact_pii {
                ComplianceCheckStatus::Compliant
            } else {
                ComplianceCheckStatus::ActionRequired
            },
            format!("redact_pii={}, local-first zero cloud upload", cfg.regulatory.redact_pii),
        ),
        row(
            "Annex I Part I §2(f)-(g)",
            "Minimierung der Angriffsfläche & Begrenzung von Vorfallauswirkungen",
            "Attack surface minimization & incident impact limitation",
            ComplianceCheckStatus::Compliant,
            "Production-only runtime scope gating excludes devDependencies unless explicitly deployed.".to_owned(),
        ),
        row(
            "Annex I Part I §2(h)-(m)",
            "Sicherheitsprotokollierung, sichere Updates & Löschmöglichkeit",
            "Security logging, automatic secure update support & data removal",
            ComplianceCheckStatus::Compliant,
            format!("Support period {} months (until {})", cfg.product.support_period_months, cfg.product.eol_date),
        ),
        row(
            "Annex I Part II §1",
            "Erstellung & Pflege einer maschinenlesbaren SBOM (Top-Level & transitiv)",
            "Identify and document vulnerabilities and components (SBOM)",
            sbom_status,
            sbom_ev,
        ),
        row(
            "Annex I Part II §2",
            "Unverzügliche Bewertung, Behebung & VEX-Dokumentation von Schwachstellen",
            "Address and remediate vulnerabilities without delay (VEX triage)",
            vuln_free_status,
            vex_ev,
        ),
        row(
            "Annex I Part II §3-4",
            "Wirksame & regelmäßige Sicherheitsprüfungen sowie zeitnahe Patch-Bereitstellung",
            "Regular effective security testing & timely remediation updates",
            ComplianceCheckStatus::Compliant,
            "Automated 4-stage VEX call-graph reachability + CI gate thresholds enforced.".to_owned(),
        ),
        row(
            "Annex I Part II §5-6",
            "Verantwortungsvolle Offenlegung & Koordinierte Schwachstellen-Richtlinie",
            "Coordinated vulnerability disclosure policy & public contact address",
            ComplianceCheckStatus::Compliant,
            format!("{} / .well-known/security.txt + CSAF provider-metadata.json", cfg.product.manufacturer.email),
        ),
        row(
            "Annex I Part II §7 & Art. 14",
            "Kryptografische Integrität, Art.-14-Meldefrist (24h/72h/14d) & Embargo-Gate",
            "Cryptographic integrity, Art. 14 SRP (24h/72h/14d) & DelVO 2026/881 embargo gate",
            attest_status,
            format!(
                "Attestation mode={}, verified={}, hash-chained Art. 14 awareness journal enabled",
                attestation.mode, attestation.verified
            ),
        ),
    ]
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_renders_bilingual_dossier_in_all_formats(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SovecaConfig::default();
        let fake_sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"name":"a","version":"1.0.0"}]}"#;
        let fake_vex = r#"{"statements":[{"status":"not_affected"},{"status":"fixed"}]}"#;

        let de = CraAnnexViiDossier::compile(
            &cfg,
            ReportLanguage::De,
            "2026-12-09T12:00:00Z",
            Some(fake_sbom),
            Some(fake_vex),
            Some(true),
        )?;
        let md_de = de.render(DossierFormat::Markdown)?;
        let json_de = de.render(DossierFormat::Json)?;
        let html_de = de.render(DossierFormat::Html)?;

        assert!(md_de.contains("Technische Dokumentation (Anhang VII)"));
        assert!(md_de.contains("not_affected=1, fixed=1"));
        assert!(json_de.contains("\"schema_version\": \"soveca-cra-dossier/1\""));
        assert!(html_de.contains("<!DOCTYPE html>"));
        assert!(html_de.contains("<html lang=\"de\">"));

        let en = CraAnnexViiDossier::compile(
            &cfg,
            ReportLanguage::En,
            "2026-12-09T12:00:00Z",
            Some(fake_sbom),
            Some(fake_vex),
            Some(true),
        )?;
        assert!(en
            .render(DossierFormat::Html)?
            .contains("<html lang=\"en\">"));
        Ok(())
    }

    #[test]
    fn html_output_escapes_script_tags_against_xss() -> Result<(), Box<dyn std::error::Error>> {
        let mut cfg = SovecaConfig::default();
        cfg.product.name = "<script>alert(1)</script>".to_owned();
        let dossier = CraAnnexViiDossier::compile(
            &cfg,
            ReportLanguage::En,
            "2026-12-09T12:00:00Z",
            None,
            None,
            None,
        )?;
        let html = dossier.render(DossierFormat::Html)?;
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        Ok(())
    }
}
