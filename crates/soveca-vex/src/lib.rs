// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Four-stage automated VEX evaluation pipeline, static call-graph reachability analysis,
//! audited `.soveca/vex-policy.yaml` overlay, and multi-standard VEX exporters
//! (OpenVEX v0.2.0, CycloneDX 1.7 VEX, OASIS CSAF 2.0 VEX).

pub mod exporter;
pub mod policy;
pub mod reachability;

use std::path::Path;

use serde::{Deserialize, Serialize};
use soveca_core::{
    BomComponent, ComponentScope, InternalBom, InternalVex, SovecaResult, VexJustification,
    VexStatement, VexStatus,
};
use soveca_vulndb::{match_bom_against_store, VulnerabilityAdvisory, VulnerabilityStore};

pub use exporter::{
    export_csaf_2_0_vex_json, export_cyclonedx_1_7_vex_json, export_openvex_json, export_vex,
    VexExportContext, VexFormat,
};
pub use policy::{VexPolicyFile, VexPolicyOverride};
pub use reachability::{analyze_component_reachability, SourceReachabilityIndex};

/// Stages of the deterministic 4-stage VEX evaluation pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationStage {
    /// Stage 1: Deployment scope, dev-only, or runtime environment check.
    Stage1ScopeGate,
    /// Stage 2: Static AST & call-graph reachability analysis.
    Stage2AstReachability,
    /// Stage 3: Patch / configuration mitigation verification.
    Stage3PatchMitigation,
    /// Stage 4: Audited YAML policy overlay (`.soveca/vex-policy.yaml`).
    Stage4PolicyOverlay,
}

/// Output of static AST / call-graph reachability analysis (`Stage2AstReachability`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityFinding {
    /// No path exists from any application entrypoint to the vulnerable symbol.
    Unreachable { evidence: String },
    /// Concrete call path verified from application code to the vulnerable symbol.
    Reachable { call_path: String },
    /// Dynamic dispatch (`call_user_func`, Reflection, dynamic import) prevents proving unreachability.
    DynamicDispatchUncertain { location: String },
}

/// Complete evaluation record pairing a VEX statement with the deciding pipeline stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedFinding {
    /// Pipeline stage that produced the determination.
    pub decided_at: EvaluationStage,
    /// Resulting VEX statement.
    pub statement: VexStatement,
}

/// Summary report returned by [`evaluate_bom_against_store`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexEvaluationSummary {
    pub vex: InternalVex,
    pub findings: Vec<EvaluatedFinding>,
    pub affected_count: usize,
    pub under_investigation_count: usize,
    pub not_affected_count: usize,
    pub fixed_count: usize,
}

/// Evaluates an advisory against a scanned component using stages 1 & 2 (preserved API).
#[must_use]
pub fn evaluate_finding(
    component: &BomComponent,
    advisory: &VulnerabilityAdvisory,
    include_dev_in_release: bool,
    reachability: Option<&ReachabilityFinding>,
    timestamp_utc: &str,
) -> EvaluatedFinding {
    evaluate_finding_full(
        component,
        advisory,
        include_dev_in_release,
        reachability,
        None,
        timestamp_utc,
    )
}

/// Full 4-stage deterministic CRA VEX evaluation:
///
/// 1. **Stage 1 (Scope Gate):** Production builds (`!include_dev_in_release`) mark
///    `ComponentScope::Dev` components as `not_affected` (`component_not_present`).
/// 2. **Stage 3 (Patch / Mitigation Gate):** Checks whether an applied `composer-patches` entry
///    explicitly references the CVE/advisory ID (yields `not_affected` with
///    `inline_mitigations_already_exist`), or if the installed version is already >= `fixed_version`
///    (yields `fixed`).
/// 3. **Stage 4 (Audited Policy Overlay):** Non-expired `.soveca/vex-policy.yaml` override
///    matching `(vulnerability_id, aliases, purl)` takes effect with full reviewer traceability.
/// 4. **Stage 2 (Call-Graph Reachability):** Confirmed unreachable -> `not_affected`
///    (`vulnerable_code_not_in_execute_path`); dynamic dispatch -> conservative
///    `under_investigation`; reachable or unanalyzed -> `affected`.
#[must_use]
pub fn evaluate_finding_full(
    component: &BomComponent,
    advisory: &VulnerabilityAdvisory,
    include_dev_in_release: bool,
    reachability: Option<&ReachabilityFinding>,
    policy: Option<&VexPolicyFile>,
    timestamp_utc: &str,
) -> EvaluatedFinding {
    // Stage 1: Dev dependency excluded from production artifact.
    if component.scope == ComponentScope::Dev && !include_dev_in_release {
        return EvaluatedFinding {
            decided_at: EvaluationStage::Stage1ScopeGate,
            statement: VexStatement {
                vulnerability_id: advisory.id.clone(),
                products: vec![component.purl.clone()],
                status: VexStatus::NotAffected,
                justification: Some(VexJustification::ComponentNotPresent),
                impact_statement: format!(
                    "Development dependency {} is excluded from the deployable production artifact.",
                    component.purl
                ),
                timestamp_utc: timestamp_utc.to_owned(),
            },
        };
    }

    // Stage 1b: Explicitly disabled/inactive CMS or shop module gate (`[cms-state:inactive]`).
    if !include_dev_in_release
        && component
            .description
            .as_deref()
            .is_some_and(|d| d.contains("[cms-state:inactive]"))
    {
        return EvaluatedFinding {
            decided_at: EvaluationStage::Stage1ScopeGate,
            statement: VexStatement {
                vulnerability_id: advisory.id.clone(),
                products: vec![component.purl.clone()],
                status: VexStatus::NotAffected,
                justification: Some(VexJustification::VulnerableCodeNotInExecutePath),
                impact_statement: format!(
                    "CMS/shop component {} is marked [cms-state:inactive] in active runtime configuration.",
                    component.purl
                ),
                timestamp_utc: timestamp_utc.to_owned(),
            },
        };
    }

    // Stage 3: Patch / Fixed-version mitigation check.
    if let Some(false) = advisory.is_version_before_fix(&component.version) {
        let fix = advisory.fixed_version.as_deref().unwrap_or("patched");
        return EvaluatedFinding {
            decided_at: EvaluationStage::Stage3PatchMitigation,
            statement: VexStatement {
                vulnerability_id: advisory.id.clone(),
                products: vec![component.purl.clone()],
                status: VexStatus::Fixed,
                justification: None,
                impact_statement: format!(
                    "Installed version {} meets or exceeds fixed version {}.",
                    component.version, fix
                ),
                timestamp_utc: timestamp_utc.to_owned(),
            },
        };
    }

    if let Some(desc) = component.description.as_deref() {
        let desc_upper = desc.to_ascii_uppercase();
        let patched_by_composer = desc.contains("composer-patches:")
            && (desc_upper.contains(&advisory.id.to_ascii_uppercase())
                || advisory
                    .aliases
                    .iter()
                    .any(|a| desc_upper.contains(&a.to_ascii_uppercase())));
        if patched_by_composer {
            return EvaluatedFinding {
                decided_at: EvaluationStage::Stage3PatchMitigation,
                statement: VexStatement {
                    vulnerability_id: advisory.id.clone(),
                    products: vec![component.purl.clone()],
                    status: VexStatus::NotAffected,
                    justification: Some(VexJustification::InlineMitigationsAlreadyExist),
                    impact_statement: format!(
                        "Component carries an applied composer-patches mitigation referencing {}.",
                        advisory.id
                    ),
                    timestamp_utc: timestamp_utc.to_owned(),
                },
            };
        }
    }

    // Stage 4: Audited non-expired policy overlay (`.soveca/vex-policy.yaml`).
    if let Some(pol) = policy {
        if let Some(ov) = pol.find_active_override(
            &advisory.id,
            &advisory.aliases,
            &component.purl,
            timestamp_utc,
        ) {
            return EvaluatedFinding {
                decided_at: EvaluationStage::Stage4PolicyOverlay,
                statement: VexStatement {
                    vulnerability_id: advisory.id.clone(),
                    products: vec![component.purl.clone()],
                    status: ov.status,
                    justification: ov.justification,
                    impact_statement: format!(
                        "{} [policy override approved by {}, valid until {}]",
                        ov.impact_statement, ov.reviewer, ov.expires_at_utc
                    ),
                    timestamp_utc: timestamp_utc.to_owned(),
                },
            };
        }
    }

    // Stage 2: AST / Call-Graph reachability with conservative dynamic-dispatch fallback.
    if let Some(finding) = reachability {
        match finding {
            ReachabilityFinding::Unreachable { evidence } => {
                return EvaluatedFinding {
                    decided_at: EvaluationStage::Stage2AstReachability,
                    statement: VexStatement {
                        vulnerability_id: advisory.id.clone(),
                        products: vec![component.purl.clone()],
                        status: VexStatus::NotAffected,
                        justification: Some(VexJustification::VulnerableCodeNotInExecutePath),
                        impact_statement: format!(
                            "Static call-graph reachability confirmed vulnerable code is unreachable: {evidence}"
                        ),
                        timestamp_utc: timestamp_utc.to_owned(),
                    },
                };
            }
            ReachabilityFinding::DynamicDispatchUncertain { location } => {
                return EvaluatedFinding {
                    decided_at: EvaluationStage::Stage2AstReachability,
                    statement: VexStatement {
                        vulnerability_id: advisory.id.clone(),
                        products: vec![component.purl.clone()],
                        status: VexStatus::UnderInvestigation,
                        justification: None,
                        impact_statement: format!(
                            "Conservative CRA fallback: dynamic dispatch encountered at '{location}'; manual review required."
                        ),
                        timestamp_utc: timestamp_utc.to_owned(),
                    },
                };
            }
            ReachabilityFinding::Reachable { call_path } => {
                return EvaluatedFinding {
                    decided_at: EvaluationStage::Stage2AstReachability,
                    statement: VexStatement {
                        vulnerability_id: advisory.id.clone(),
                        products: vec![component.purl.clone()],
                        status: VexStatus::Affected,
                        justification: None,
                        impact_statement: format!("Vulnerable code path is reachable: {call_path}"),
                        timestamp_utc: timestamp_utc.to_owned(),
                    },
                };
            }
        }
    }

    EvaluatedFinding {
        decided_at: EvaluationStage::Stage1ScopeGate,
        statement: VexStatement {
            vulnerability_id: advisory.id.clone(),
            products: vec![component.purl.clone()],
            status: VexStatus::Affected,
            justification: None,
            impact_statement: advisory.summary.clone(),
            timestamp_utc: timestamp_utc.to_owned(),
        },
    }
}

/// Evaluates an entire [`InternalBom`] against a [`VulnerabilityStore`], optionally performing
/// call-graph reachability analysis over `src_root` and applying an audited [`VexPolicyFile`].
///
/// # Errors
/// Returns [`soveca_core::SovecaError`] if vulnerability lookup or source scanning fails.
pub fn evaluate_bom_against_store(
    bom: &InternalBom,
    store: &dyn VulnerabilityStore,
    src_root: Option<&Path>,
    policy: Option<&VexPolicyFile>,
    include_dev_in_release: bool,
    author: &str,
    timestamp_utc: &str,
) -> SovecaResult<VexEvaluationSummary> {
    let matches = match_bom_against_store(bom, store)?;
    let reach_index = match src_root {
        Some(dir) if dir.is_dir() => Some(SourceReachabilityIndex::build(dir)?),
        _ => None,
    };

    let mut findings = Vec::with_capacity(matches.len());
    let mut statements = Vec::with_capacity(matches.len());
    let mut affected_count = 0usize;
    let mut under_investigation_count = 0usize;
    let mut not_affected_count = 0usize;
    let mut fixed_count = 0usize;

    for m in &matches {
        let reach = reach_index
            .as_ref()
            .map(|idx| idx.evaluate_component(&m.component, &[]));
        let eval = evaluate_finding_full(
            &m.component,
            &m.advisory,
            include_dev_in_release,
            reach.as_ref(),
            policy,
            timestamp_utc,
        );
        match eval.statement.status {
            VexStatus::Affected => affected_count += 1,
            VexStatus::UnderInvestigation => under_investigation_count += 1,
            VexStatus::NotAffected => not_affected_count += 1,
            VexStatus::Fixed => fixed_count += 1,
        }
        statements.push(eval.statement.clone());
        findings.push(eval);
    }

    let doc_id = format!(
        "https://www.ppc.at/vex/{}",
        uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_URL,
            format!("{}|{}", bom.serial_number, timestamp_utc).as_bytes()
        )
    );

    Ok(VexEvaluationSummary {
        vex: InternalVex {
            id: doc_id,
            author: author.to_owned(),
            timestamp_utc: timestamp_utc.to_owned(),
            statements,
        },
        findings,
        affected_count,
        under_investigation_count,
        not_affected_count,
        fixed_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_vulndb::FeedSource;

    fn sample_component(scope: ComponentScope) -> BomComponent {
        BomComponent {
            bom_ref: "comp-1".to_owned(),
            name: "vendor/mailer".to_owned(),
            version: "1.2.3".to_owned(),
            purl: "pkg:composer/vendor/mailer@1.2.3".to_owned(),
            scope,
            licenses: vec!["MIT".to_owned()],
            sha256: None,
            sha512: None,
            supplier: None,
            description: None,
        }
    }

    fn sample_advisory() -> VulnerabilityAdvisory {
        VulnerabilityAdvisory {
            id: "CVE-2026-55555".to_owned(),
            aliases: vec![],
            source: FeedSource::Osv,
            purl_prefix: "pkg:composer/vendor/mailer".to_owned(),
            affected_range: "<1.2.4".to_owned(),
            fixed_version: Some("1.2.4".to_owned()),
            cvss_score: Some(8.1),
            epss_score: Some(0.25),
            actively_exploited: false,
            summary: "Arbitrary SMTP header injection".to_owned(),
        }
    }

    #[test]
    fn dev_scope_yields_not_affected_component_not_present() {
        let res = evaluate_finding(
            &sample_component(ComponentScope::Dev),
            &sample_advisory(),
            false,
            None,
            "2026-12-09T09:00:00Z",
        );
        assert_eq!(res.decided_at, EvaluationStage::Stage1ScopeGate);
        assert_eq!(res.statement.status, VexStatus::NotAffected);
        assert_eq!(
            res.statement.justification,
            Some(VexJustification::ComponentNotPresent)
        );
    }

    #[test]
    fn dynamic_dispatch_conservatively_blocks_not_affected() {
        let finding = ReachabilityFinding::DynamicDispatchUncertain {
            location: "src/MailDispatcher.php:42 (call_user_func)".to_owned(),
        };
        let res = evaluate_finding(
            &sample_component(ComponentScope::Runtime),
            &sample_advisory(),
            false,
            Some(&finding),
            "2026-12-09T09:00:00Z",
        );
        assert_eq!(res.statement.status, VexStatus::UnderInvestigation);
        assert_eq!(res.statement.justification, None);
    }

    #[test]
    fn php_call_graph_distinguishes_reachable_unreachable_and_dynamic(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // 1. Reachable via import
        let tmp_reach = tempfile::tempdir()?;
        std::fs::write(
            tmp_reach.path().join("index.php"),
            "<?php\nuse Vendor\\Mailer\\SmtpClient;\nfunction send() { SmtpClient::send(); }\n",
        )?;
        let r1 = analyze_component_reachability(
            tmp_reach.path(),
            &sample_component(ComponentScope::Runtime),
            &[],
        )?;
        assert!(matches!(r1, ReachabilityFinding::Reachable { .. }));

        // 2. Unreachable clean source tree
        let tmp_clean = tempfile::tempdir()?;
        std::fs::write(
            tmp_clean.path().join("index.php"),
            "<?php\nfunction hello() { return 'ok'; }\n",
        )?;
        let r2 = analyze_component_reachability(
            tmp_clean.path(),
            &sample_component(ComponentScope::Runtime),
            &[],
        )?;
        assert!(matches!(r2, ReachabilityFinding::Unreachable { .. }));

        // 3. Dynamic dispatch -> conservative fallback
        let tmp_dyn = tempfile::tempdir()?;
        std::fs::write(
            tmp_dyn.path().join("dispatcher.php"),
            "<?php\nfunction run($cb) { return call_user_func($cb); }\n",
        )?;
        let r3 = analyze_component_reachability(
            tmp_dyn.path(),
            &sample_component(ComponentScope::Runtime),
            &[],
        )?;
        assert!(matches!(
            r3,
            ReachabilityFinding::DynamicDispatchUncertain { .. }
        ));
        Ok(())
    }

    #[test]
    fn stage4_policy_respects_expiration_and_stage3_detects_composer_patches(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let policy = VexPolicyFile::from_yaml_str(
            r#"
version: 1
overrides:
  - vulnerability_id: CVE-2026-55555
    purl_prefix: pkg:composer/vendor/mailer
    status: not_affected
    justification: inline_mitigations_already_exist
    impact_statement: "Reverse proxy strips CR/LF headers before reaching mailer."
    reviewer: "Wolfgang Preier"
    expires_at_utc: "2027-06-01T00:00:00Z"
"#,
        )?;

        // Before expiration -> policy applies
        let active = evaluate_finding_full(
            &sample_component(ComponentScope::Runtime),
            &sample_advisory(),
            false,
            None,
            Some(&policy),
            "2026-12-09T09:00:00Z",
        );
        assert_eq!(active.decided_at, EvaluationStage::Stage4PolicyOverlay);
        assert_eq!(active.statement.status, VexStatus::NotAffected);

        // After expiration -> policy is ignored, falls back to Affected
        let expired = evaluate_finding_full(
            &sample_component(ComponentScope::Runtime),
            &sample_advisory(),
            false,
            None,
            Some(&policy),
            "2027-07-01T00:00:00Z",
        );
        assert_eq!(expired.statement.status, VexStatus::Affected);

        // Stage 3 composer-patches mitigation
        let mut patched_comp = sample_component(ComponentScope::Runtime);
        patched_comp.description =
            Some("composer-patches: Fix CVE-2026-55555 SMTP injection".to_owned());
        let patched = evaluate_finding_full(
            &patched_comp,
            &sample_advisory(),
            false,
            None,
            None,
            "2026-12-09T09:00:00Z",
        );
        assert_eq!(patched.decided_at, EvaluationStage::Stage3PatchMitigation);
        assert_eq!(patched.statement.status, VexStatus::NotAffected);
        Ok(())
    }

    #[test]
    fn exports_openvex_cyclonedx_vex_and_csaf_2_0_vex() -> Result<(), Box<dyn std::error::Error>> {
        let eval = evaluate_finding(
            &sample_component(ComponentScope::Dev),
            &sample_advisory(),
            false,
            None,
            "2026-12-09T09:00:00Z",
        );
        let vex = InternalVex {
            id: "https://www.ppc.at/vex/soveca-001".to_owned(),
            author: "Wolfgang Preier <preier@ppc.at>".to_owned(),
            timestamp_utc: "2026-12-09T09:00:00Z".to_owned(),
            statements: vec![eval.statement],
        };
        let ctx = VexExportContext {
            linked_sbom_serial: Some("urn:uuid:11111111-2222-3333-4444-555555555555".to_owned()),
            ..VexExportContext::default()
        };

        let openvex = export_vex(&vex, VexFormat::OpenVex020, &ctx)?;
        let ov: serde_json::Value = serde_json::from_str(&openvex)?;
        assert_eq!(ov["@context"], "https://openvex.dev/ns/v0.2.0");
        assert_eq!(ov["statements"][0]["status"], "not_affected");

        let cdx = export_vex(&vex, VexFormat::CycloneDx17Vex, &ctx)?;
        let cv: serde_json::Value = serde_json::from_str(&cdx)?;
        assert_eq!(cv["bomFormat"], "CycloneDX");
        assert_eq!(cv["specVersion"], "1.7");
        assert_eq!(
            cv["vulnerabilities"][0]["analysis"]["state"],
            "not_affected"
        );
        assert!(cv["vulnerabilities"][0]["affects"][0]["ref"]
            .as_str()
            .unwrap_or("")
            .starts_with("urn:cdx:11111111-2222-3333-4444-555555555555/1#"));

        let csaf = export_vex(&vex, VexFormat::Csaf20Vex, &ctx)?;
        let cs: serde_json::Value = serde_json::from_str(&csaf)?;
        assert_eq!(cs["document"]["category"], "csaf_vex");
        assert_eq!(cs["document"]["csaf_version"], "2.0");
        assert_eq!(
            cs["vulnerabilities"][0]["flags"][0]["label"],
            "component_not_present"
        );
        Ok(())
    }
}
