// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Regulatory corpus metadata, 4-tier Lex-Superior conflict resolution, and freshness checks.

pub mod bundle;

use std::fmt;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use soveca_core::{SovecaError, SovecaResult};

pub use bundle::{
    default_conflict_resolutions, export_signed_bundle_file, sign_regulatory_bundle,
    sync_regulatory_state, verify_signed_bundle_bytes, verify_signed_bundle_file,
    ActiveRegulatoryState, RegulatoryBundle, SignedRegulatoryBundle, REG_BUNDLE_PREDICATE_TYPE,
    REG_BUNDLE_SCHEMA, REG_BUNDLE_SUBJECT_NAME,
};

/// Canonical 4-tier Lex-Superior normative precedence expression.
pub const CANONICAL_HIERARCHY: &str =
    "Rank 1 (EU Reg) > Rank 2 (EU Dir & AT Law) > Rank 3 (Harmonized Std) > Rank 4 (BSI TR-03183)";

/// Four-tier normative precedence hierarchy enforced by SOVECA.
///
/// Lower numeric rank corresponds to higher legal authority:
/// `Rank 1 (EU Regulations) > Rank 2 (EU Directives & National Law) > Rank 3 (Harmonized EU Standards) > Rank 4 (Technical Guidelines)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum LegalRank {
    /// Directly applicable EU Regulations (CRA, DVO 2025/2392, DelVO 2026/881, GDPR, CSA).
    Rank1EuRegulation = 1,
    /// EU Directives (PLD, NIS-2) and national federal statutes (AT NISG 2026, DSG, PHG).
    Rank2EuDirectiveOrNationalLaw = 2,
    /// Harmonized European standards published in the Official Journal under CRA Art. 27.
    Rank3HarmonizedEuStandard = 3,
    /// Authoritative technical guidelines (BSI TR-03183 Parts 1–3, CISA Minimum Elements).
    Rank4TechnicalGuidelineBsi = 4,
}

impl LegalRank {
    /// Returns numeric rank (`1` = highest).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` if `self` outranks `other` under the Lex-Superior hierarchy.
    #[must_use]
    pub const fn outranks(self, other: Self) -> bool {
        self.as_u8() < other.as_u8()
    }
}

impl fmt::Display for LegalRank {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rank1EuRegulation => f.write_str("Rank 1: Directly Applicable EU Regulation"),
            Self::Rank2EuDirectiveOrNationalLaw => {
                f.write_str("Rank 2: EU Directive / National Federal Law")
            }
            Self::Rank3HarmonizedEuStandard => {
                f.write_str("Rank 3: Harmonized EU Standard (CRA Art. 27)")
            }
            Self::Rank4TechnicalGuidelineBsi => {
                f.write_str("Rank 4: Technical Guideline (BSI TR-03183 / De-facto)")
            }
        }
    }
}

/// Statutory or normative instrument tracked in the legal corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalInstrument {
    /// Stable identifier (e.g., `EU-CRA-2024-2847`).
    pub doc_id: String,
    /// Full official title.
    pub title: String,
    /// Jurisdiction code (`EU`, `AT`, `DE`).
    pub jurisdiction: String,
    /// Legal precedence rank (`1`–`4`).
    pub rank: LegalRank,
    /// Official reference (CELEX, ELI, RIS ID, or BSI version).
    pub official_ref: String,
    /// Optional statutory application / publication date (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_date: Option<String>,
    /// Optional SHA-256 hash of the canonical normalized legal text file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
}

fn inst(
    doc_id: &str,
    title: &str,
    jurisdiction: &str,
    rank: LegalRank,
    official_ref: &str,
    effective_date: &str,
) -> LegalInstrument {
    LegalInstrument {
        doc_id: doc_id.to_owned(),
        title: title.to_owned(),
        jurisdiction: jurisdiction.to_owned(),
        rank,
        official_ref: official_ref.to_owned(),
        effective_date: Some(effective_date.to_owned()),
        content_sha256: None,
    }
}

/// Returns the embedded baseline registry of all 14 core statutory and normative instruments.
#[must_use]
pub fn baseline_corpus() -> Vec<LegalInstrument> {
    vec![
        inst("EU-CRA-2024-2847", "Regulation (EU) 2024/2847 — Cyber Resilience Act (CRA)", "EU", LegalRank::Rank1EuRegulation, "CELEX: 32024R2847", "2024-11-20"),
        inst("EU-CRA-DVO-2025-2392", "Implementing Regulation (EU) 2025/2392 — Technical Description of Important/Critical Products", "EU", LegalRank::Rank1EuRegulation, "CELEX: 32025R2392", "2025-11-21"),
        inst("EU-CRA-DELVO-2026-881", "Delegated Regulation (EU) 2026/881 — Cybersecurity Grounds for Delayed Notifications", "EU", LegalRank::Rank1EuRegulation, "CELEX: 32026R0881", "2026-04-20"),
        inst("EU-DSGVO-2016-679", "Regulation (EU) 2016/679 — General Data Protection Regulation (GDPR)", "EU", LegalRank::Rank1EuRegulation, "CELEX: 02016R0679-20160504", "2018-05-25"),
        inst("EU-CSA-2019-881", "Regulation (EU) 2019/881 — EU Cybersecurity Act (ENISA)", "EU", LegalRank::Rank1EuRegulation, "CELEX: 32019R0881", "2019-06-27"),
        inst("EU-PLD-2024-2853", "Directive (EU) 2024/2853 — Liability for Defective Products (incl. Software)", "EU", LegalRank::Rank2EuDirectiveOrNationalLaw, "CELEX: 32024L2853", "2024-12-08"),
        inst("EU-NIS2-2022-2555", "Directive (EU) 2022/2555 — NIS-2 Directive & ENISA EUVD", "EU", LegalRank::Rank2EuDirectiveOrNationalLaw, "CELEX: 32022L2555", "2023-01-16"),
        inst("AT-NISG-2026", "Austrian Network and Information System Security Act (NISG 2026)", "AT", LegalRank::Rank2EuDirectiveOrNationalLaw, "RIS: 20013065 / BGBl. I Nr. 94/2025", "2026-10-01"),
        inst("AT-DSG", "Austrian Data Protection Act (Datenschutzgesetz — DSG)", "AT", LegalRank::Rank2EuDirectiveOrNationalLaw, "RIS: 10001597", "2018-05-25"),
        inst("AT-PHG", "Austrian Product Liability Act (Produkthaftungsgesetz — PHG)", "AT", LegalRank::Rank2EuDirectiveOrNationalLaw, "RIS: 10002864", "1988-07-01"),
        inst("BSI-TR-03183-1-v1.0.0", "BSI TR-03183-1 v1.0.0 — Cyber Resilience Requirements (General)", "DE", LegalRank::Rank4TechnicalGuidelineBsi, "BSI TR-03183-1 v1.0.0", "2025-07-01"),
        inst("BSI-TR-03183-2-DE", "BSI TR-03183-2 (DE) — Anforderungen an SBOM", "DE", LegalRank::Rank4TechnicalGuidelineBsi, "BSI TR-03183-2 DE", "2025-07-01"),
        inst("BSI-TR-03183-2-v2.2.0-EN", "BSI TR-03183-2 v2.2.0 (EN) — Software Bill of Materials (SBOM)", "DE", LegalRank::Rank4TechnicalGuidelineBsi, "BSI TR-03183-2 v2.2.0 EN", "2026-03-01"),
        inst("BSI-TR-03183-3-v1.0.0", "BSI TR-03183-3 v1.0.0 — Vulnerability Reports & Notifications", "DE", LegalRank::Rank4TechnicalGuidelineBsi, "BSI TR-03183-3 v1.0.0", "2025-07-01"),
    ]
}

/// Candidate legal requirement entering conflict resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormativeRule {
    /// Instrument identifier.
    pub doc_id: String,
    /// Authority rank in the 4-tier hierarchy.
    pub rank: LegalRank,
    /// Human-readable rule summary.
    pub summary: String,
}

/// Audit record of a deterministic conflict resolution decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecedenceDecision {
    /// Prevailing rule.
    pub prevailing: NormativeRule,
    /// Superseded rule (if strictly lower rank) or co-existing rule.
    pub subordinated: NormativeRule,
    /// Clear explanation recorded in the CRA Annex VII audit dossier.
    pub rationale: String,
}

/// Deterministic Lex-Superior conflict resolver across the 4-tier legal hierarchy.
#[derive(Debug, Default, Clone, Copy)]
pub struct PrecedenceResolver;

impl PrecedenceResolver {
    /// Resolves two competing normative rules deterministically by [`LegalRank`].
    #[must_use]
    pub fn resolve(rule_a: NormativeRule, rule_b: NormativeRule) -> PrecedenceDecision {
        if rule_a.rank.outranks(rule_b.rank) {
            let rationale = format!(
                "{} ({}) supersedes {} ({}) under the Lex-Superior hierarchy.",
                rule_a.doc_id, rule_a.rank, rule_b.doc_id, rule_b.rank
            );
            PrecedenceDecision {
                prevailing: rule_a,
                subordinated: rule_b,
                rationale,
            }
        } else if rule_b.rank.outranks(rule_a.rank) {
            let rationale = format!(
                "{} ({}) supersedes {} ({}) under the Lex-Superior hierarchy.",
                rule_b.doc_id, rule_b.rank, rule_a.doc_id, rule_a.rank
            );
            PrecedenceDecision {
                prevailing: rule_b,
                subordinated: rule_a,
                rationale,
            }
        } else {
            let rationale = format!(
                "{} and {} share equal rank ({}); both requirements apply cumulatively (stricter constraint wins).",
                rule_a.doc_id, rule_b.doc_id, rule_a.rank
            );
            PrecedenceDecision {
                prevailing: rule_a,
                subordinated: rule_b,
                rationale,
            }
        }
    }
}

/// Freshness TTL check result for the active regulatory corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessReport {
    /// Age of the regulatory snapshot in whole days.
    pub age_days: i64,
    /// Configured threshold (`max_age_days`).
    pub max_age_days: u32,
    /// Whether the corpus is within TTL.
    pub is_fresh: bool,
}

/// Evaluates whether the active regulatory corpus timestamp is within `max_age_days`.
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if `last_synced_utc` is not valid RFC 3339,
/// or [`SovecaError::Other`] (exit code `4`) when `strict` is `true` and the TTL expired.
pub fn evaluate_freshness(
    last_synced_utc: &str,
    max_age_days: u32,
    now_utc: DateTime<Utc>,
    strict: bool,
) -> SovecaResult<FreshnessReport> {
    let parsed: DateTime<Utc> = DateTime::parse_from_rfc3339(last_synced_utc)
        .map_err(|e| SovecaError::InvalidInput(format!("invalid RFC 3339 timestamp: {e}")))?
        .with_timezone(&Utc);
    let age: Duration = now_utc.signed_duration_since(parsed);
    let age_days = age.num_days().max(0);
    let is_fresh = age_days <= i64::from(max_age_days);

    if strict && !is_fresh {
        return Err(SovecaError::Other(format!(
            "regulatory corpus snapshot is {age_days} days old (limit: {max_age_days} days); run 'soveca reg sync'"
        )));
    }

    Ok(FreshnessReport {
        age_days,
        max_age_days,
        is_fresh,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_corpus_has_all_14_instruments() {
        let corpus = baseline_corpus();
        assert_eq!(corpus.len(), 14);
        assert!(corpus.iter().any(|d| d.doc_id == "EU-CRA-2024-2847"));
        assert!(corpus.iter().any(|d| d.doc_id == "AT-NISG-2026"));
        assert!(corpus
            .iter()
            .any(|d| d.doc_id == "BSI-TR-03183-2-v2.2.0-EN"));
    }

    #[test]
    fn rank1_delvo_2026_881_supersedes_rank4_bsi_guideline() {
        let bsi = NormativeRule {
            doc_id: "BSI-TR-03183-3-v1.0.0".to_owned(),
            rank: LegalRank::Rank4TechnicalGuidelineBsi,
            summary: "Publish public CSAF advisory upon vulnerability release".to_owned(),
        };
        let delvo = NormativeRule {
            doc_id: "EU-CRA-DELVO-2026-881".to_owned(),
            rank: LegalRank::Rank1EuRegulation,
            summary: "Embargo public disclosure during active unpatched 0-day coordination"
                .to_owned(),
        };

        let decision = PrecedenceResolver::resolve(bsi, delvo);
        assert_eq!(decision.prevailing.doc_id, "EU-CRA-DELVO-2026-881");
        assert_eq!(decision.subordinated.doc_id, "BSI-TR-03183-3-v1.0.0");
    }

    #[test]
    fn freshness_enforces_strict_ttl() -> Result<(), Box<dyn std::error::Error>> {
        let now = DateTime::parse_from_rfc3339("2026-12-09T10:00:00Z")?.with_timezone(&Utc);
        let ok = evaluate_freshness("2026-12-01T10:00:00Z", 30, now, true)?;
        assert!(ok.is_fresh);
        assert_eq!(ok.age_days, 8);

        let expired = evaluate_freshness("2026-10-01T10:00:00Z", 30, now, true);
        assert!(expired.is_err());
        Ok(())
    }
}
