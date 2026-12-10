// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! EU CRA Annex VII dossier generation, Article 14 awareness hash-chain logging,
//! Delegated Regulation (EU) 2026/881 embargo gating, and `.well-known` artifacts.

pub mod article14;
pub mod dossier;
pub mod well_known;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use soveca_core::{
    ArtifactDigests, CraCategory, ManufacturerInfo, ReportLanguage, SovecaConfig, SovecaError,
    SovecaResult,
};
use soveca_regcorpus::{baseline_corpus, LegalRank, NormativeRule, PrecedenceResolver};

pub use article14::{
    draft_enisa_srp_package, AwarenessJournal, EnisaSrpPackage, JournalAppendReport, SrpReportStage,
};
pub use dossier::{
    AnnexIChecklistItem, AttestationEvidenceSummary, ComplianceCheckStatus, CraAnnexViiDossier,
    DossierFormat, EuDeclarationOfConformity, SbomEvidenceSummary, VexEvidenceSummary,
};
pub use well_known::{publish_well_known_bundle, render_ecma428_cle, PublishedWebArtifacts};

/// Summary input for generating a CRA Annex VII Technical Documentation Dossier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnexViiDossierSummary {
    /// Product name.
    pub product_name: String,
    /// Product version.
    pub product_version: String,
    /// Product SPDX license.
    pub license: String,
    /// EU CRA product category.
    pub cra_category: CraCategory,
    /// Support period in months (CRA Art. 13(8)).
    pub support_period_months: u32,
    /// Expected end-of-life date.
    pub eol_date: String,
    /// Legal manufacturer details.
    pub manufacturer: ManufacturerInfo,
    /// Optional SHA-512 of the verified SBOM file.
    pub sbom_sha512: Option<String>,
}

impl AnnexViiDossierSummary {
    /// Builds an Annex VII dossier summary directly from [`SovecaConfig`].
    #[must_use]
    pub fn from_config(cfg: &SovecaConfig, sbom_sha512: Option<String>) -> Self {
        Self {
            product_name: cfg.product.name.clone(),
            product_version: cfg.product.version.clone(),
            license: cfg.product.license.clone(),
            cra_category: cfg.product.cra_category,
            support_period_months: cfg.product.support_period_months,
            eol_date: cfg.product.eol_date.clone(),
            manufacturer: cfg.product.manufacturer.clone(),
            sbom_sha512,
        }
    }

    /// Renders the Annex VII Technical Documentation summary in German (`de`) or English (`en`).
    #[must_use]
    pub fn render_markdown(&self, lang: ReportLanguage) -> String {
        let corpus = baseline_corpus();
        let sbom_digest = self.sbom_sha512.as_deref().unwrap_or("PENDING_SBOM_SCAN");

        match lang {
            ReportLanguage::De => format!(
                "# EU-CRA Technische Dokumentation (Anhang VII) — {name} {ver}\n\n\
                ## 1. Produkt- & Herstellerangaben (CRA Art. 13 Abs. 15)\n\
                - **Produkt:** {name} (`v{ver}`)\n\
                - **Lizenz:** `{lic}`\n\
                - **CRA-Kategorie:** `{cat}`\n\
                - **Supportzeitraum:** {months} Monate (bis `{eol}`)\n\
                - **Hersteller:** {mname}, {addr}\n\
                - **Website / E-Mail / Tel.:** {web} · {mail} · {tel}\n\
                - **SBOM SHA-512:** `{sbom_digest}`\n\n\
                ## 2. Rechtsbasis & Normenhierarchie\n\
                - **Aktiv überwachte Rechts- & Normakte:** {cnt} Dokumente (Rang 1 EU-VO > Rang 2 EU-RL & AT-Recht > Rang 3 Harm. Normen > Rang 4 BSI TR-03183)\n\
                - **Artikel-14-Meldepflicht (seit 11.09.2026):** Hash-verkettetes Awareness-Journal und Embargo-Gate nach DelVO (EU) 2026/881 aktiv.\n",
                name = self.product_name,
                ver = self.product_version,
                lic = self.license,
                cat = self.cra_category,
                months = self.support_period_months,
                eol = self.eol_date,
                mname = self.manufacturer.name,
                addr = self.manufacturer.postal_address,
                web = self.manufacturer.website,
                mail = self.manufacturer.email,
                tel = self.manufacturer.phone,
                cnt = corpus.len(),
            ),
            ReportLanguage::En => format!(
                "# EU CRA Technical Documentation (Annex VII) — {name} {ver}\n\n\
                ## 1. Product & Manufacturer Identification (CRA Art. 13(15))\n\
                - **Product:** {name} (`v{ver}`)\n\
                - **License:** `{lic}`\n\
                - **CRA Category:** `{cat}`\n\
                - **Support Period:** {months} months (until `{eol}`)\n\
                - **Manufacturer:** {mname}, {addr}\n\
                - **Website / Email / Phone:** {web} · {mail} · {tel}\n\
                - **SBOM SHA-512:** `{sbom_digest}`\n\n\
                ## 2. Regulatory Baseline & Precedence\n\
                - **Actively Tracked Legal & Normative Instruments:** {cnt} documents (Rank 1 EU Reg > Rank 2 EU Dir & National Law > Rank 3 Harmonized Std > Rank 4 BSI TR-03183)\n\
                - **Article 14 Reporting (active since 2026-09-11):** Tamper-evident awareness hash-chain and DelVO (EU) 2026/881 embargo gate enabled.\n",
                name = self.product_name,
                ver = self.product_version,
                lic = self.license,
                cat = self.cra_category,
                months = self.support_period_months,
                eol = self.eol_date,
                mname = self.manufacturer.name,
                addr = self.manufacturer.postal_address,
                web = self.manufacturer.website,
                mail = self.manufacturer.email,
                tel = self.manufacturer.phone,
                cnt = corpus.len(),
            ),
        }
    }
}

/// Statutory ENISA Single Reporting Platform (SRP) deadlines under CRA Article 14(2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Article14Deadlines {
    /// Early warning deadline (`awareness + 24 hours`).
    pub early_warning_24h_utc: String,
    /// Vulnerability / incident notification deadline (`awareness + 72 hours`).
    pub notification_72h_utc: String,
    /// Final report deadline (`awareness + 14 days` for exploited vulnerabilities).
    pub final_report_14d_utc: String,
}

/// Computes EU CRA Article 14(2) statutory notification deadlines from an awareness timestamp.
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if `awareness_utc` cannot be parsed as RFC 3339.
pub fn compute_article14_deadlines(awareness_utc: &str) -> SovecaResult<Article14Deadlines> {
    let ts: DateTime<Utc> = DateTime::parse_from_rfc3339(awareness_utc)
        .map_err(|e| SovecaError::InvalidInput(format!("invalid awareness timestamp: {e}")))?
        .with_timezone(&Utc);

    Ok(Article14Deadlines {
        early_warning_24h_utc: (ts + Duration::hours(24)).to_rfc3339(),
        notification_72h_utc: (ts + Duration::hours(72)).to_rfc3339(),
        final_report_14d_utc: (ts + Duration::days(14)).to_rfc3339(),
    })
}

/// Tamper-evident Article 14 awareness journal record (hash-chained SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwarenessLogEntry {
    /// Vulnerability or incident identifier.
    pub vulnerability_id: String,
    /// Awareness timestamp (RFC 3339 UTC).
    pub awareness_utc: String,
    /// Whether active exploitation was confirmed.
    pub actively_exploited: bool,
    /// Statutory 24h / 72h / 14d deadlines.
    pub deadlines: Article14Deadlines,
    /// SHA-256 of the previous entry (`GENESIS` for first entry).
    pub prev_entry_sha256: String,
    /// SHA-256 commitment over this entry + `prev_entry_sha256`.
    pub entry_sha256: String,
}

impl AwarenessLogEntry {
    /// Creates a new hash-chained awareness journal entry.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if `awareness_utc` is invalid RFC 3339.
    pub fn create(
        vulnerability_id: &str,
        awareness_utc: &str,
        actively_exploited: bool,
        prev_entry_sha256: Option<&str>,
    ) -> SovecaResult<Self> {
        let deadlines = compute_article14_deadlines(awareness_utc)?;
        let prev = prev_entry_sha256.unwrap_or("GENESIS").to_owned();
        let commitment_input =
            format!("{vulnerability_id}|{awareness_utc}|{actively_exploited}|{prev}");
        let entry_sha256 = ArtifactDigests::from_bytes(commitment_input.as_bytes()).sha256;

        Ok(Self {
            vulnerability_id: vulnerability_id.to_owned(),
            awareness_utc: awareness_utc.to_owned(),
            actively_exploited,
            deadlines,
            prev_entry_sha256: prev,
            entry_sha256,
        })
    }

    /// Recomputes and checks the SHA-256 chain commitment of this entry.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        let commitment_input = format!(
            "{}|{}|{}|{}",
            self.vulnerability_id,
            self.awareness_utc,
            self.actively_exploited,
            self.prev_entry_sha256
        );
        ArtifactDigests::from_bytes(commitment_input.as_bytes()).sha256 == self.entry_sha256
    }
}

/// Embargo release gate enforcing Delegated Regulation (EU) 2026/881 & CRA Art. 14(5)–(7).
#[derive(Debug, Default, Clone, Copy)]
pub struct EmbargoGate;

impl EmbargoGate {
    /// Prevents accidental public advisory publication (`Paket C`) while an actively exploited
    /// vulnerability remains unpatched without an explicit embargo release.
    ///
    /// # Errors
    /// Returns [`SovecaError::PolicyViolation`] (Exit Code `1`) when public disclosure is blocked.
    pub fn check_public_release(
        actively_exploited: bool,
        patch_available: bool,
        embargo_cleared: bool,
    ) -> SovecaResult<()> {
        if actively_exploited && !patch_available && !embargo_cleared {
            let decision = PrecedenceResolver::resolve(
                NormativeRule {
                    doc_id: "EU-CRA-DELVO-2026-881".to_owned(),
                    rank: LegalRank::Rank1EuRegulation,
                    summary: "Withhold public disclosure of unpatched actively exploited 0-day"
                        .to_owned(),
                },
                NormativeRule {
                    doc_id: "BSI-TR-03183-3-v1.0.0".to_owned(),
                    rank: LegalRank::Rank4TechnicalGuidelineBsi,
                    summary: "Publish public CSAF advisory feed".to_owned(),
                },
            );
            return Err(SovecaError::PolicyViolation(format!(
                "public advisory publication blocked by Embargo Gate: {}",
                decision.rationale
            )));
        }
        Ok(())
    }
}

/// Generates an RFC 9116 compliant `/.well-known/security.txt`.
#[must_use]
pub fn render_security_txt(manufacturer: &ManufacturerInfo, expires_utc: &str) -> String {
    let base = manufacturer.website.trim_end_matches('/');
    let tel_slug = manufacturer.phone.replace(' ', "-");
    format!(
        "Contact: mailto:{email}\n\
        Contact: tel:{tel}\n\
        Expires: {expires_utc}\n\
        Preferred-Languages: de, en\n\
        Canonical: {base}/.well-known/security.txt\n\
        Policy: {base}/security-policy\n\
        CSAF: {base}/.well-known/csaf/provider-metadata.json\n",
        email = manufacturer.email,
        tel = tel_slug,
    )
}

/// Generates an OASIS CSAF 2.0 `/.well-known/csaf/provider-metadata.json`.
///
/// # Errors
/// Returns [`SovecaError::Json`] if serialization fails.
pub fn render_csaf_provider_metadata(
    manufacturer: &ManufacturerInfo,
    last_updated_utc: &str,
) -> SovecaResult<String> {
    let base = manufacturer.website.trim_end_matches('/');
    let payload = serde_json::json!({
        "canonical_url": format!("{base}/.well-known/csaf/provider-metadata.json"),
        "csaf_version": "2.0",
        "last_updated": last_updated_utc,
        "publisher": {
            "category": "vendor",
            "contact_details": format!(
                "{}, {} | {} | {}",
                manufacturer.name,
                manufacturer.postal_address,
                manufacturer.email,
                manufacturer.phone
            ),
            "issuing_authority": format!("{} ({})", manufacturer.name, manufacturer.website),
            "name": manufacturer.name,
            "namespace": manufacturer.website,
        },
        "role": "csaf_publisher"
    });
    Ok(serde_json::to_string_pretty(&payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    #[test]
    fn computes_exact_24h_72h_14d_deadlines_and_hash_chain(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let e1 = AwarenessLogEntry::create("CVE-2026-10001", "2026-12-09T10:00:00Z", true, None)?;
        assert_eq!(e1.prev_entry_sha256, "GENESIS");
        assert!(e1.verify_integrity());
        assert!(e1
            .deadlines
            .early_warning_24h_utc
            .starts_with("2026-12-10T10:00:00"));
        assert!(e1
            .deadlines
            .notification_72h_utc
            .starts_with("2026-12-12T10:00:00"));
        assert!(e1
            .deadlines
            .final_report_14d_utc
            .starts_with("2026-12-23T10:00:00"));

        let e2 = AwarenessLogEntry::create(
            "CVE-2026-10002",
            "2026-12-09T11:00:00Z",
            false,
            Some(&e1.entry_sha256),
        )?;
        assert_eq!(e2.prev_entry_sha256, e1.entry_sha256);
        assert!(e2.verify_integrity());
        Ok(())
    }

    #[test]
    fn embargo_gate_blocks_unpatched_exploited_public_release() {
        let res = EmbargoGate::check_public_release(true, false, false);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.exit_code(), ExitCode::PolicyViolation);
        }
        assert!(EmbargoGate::check_public_release(true, true, false).is_ok());
    }

    #[test]
    fn renders_bilingual_annex_vii_dossier() {
        let summary = AnnexViiDossierSummary::from_config(&SovecaConfig::default(), None);
        let de = summary.render_markdown(ReportLanguage::De);
        let en = summary.render_markdown(ReportLanguage::En);
        assert!(de.contains("Technische Dokumentation (Anhang VII)"));
        assert!(de.contains("Sportplatzgasse 3"));
        assert!(en.contains("Technical Documentation (Annex VII)"));
        assert!(en.contains("Wolfgang Preier"));
    }
}
