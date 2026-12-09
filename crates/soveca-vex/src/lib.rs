// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Four-stage VEX evaluation pipeline and OpenVEX v0.2.0 exporter.

use serde::{Deserialize, Serialize};
use soveca_core::{
    BomComponent, ComponentScope, InternalVex, SovecaResult, VexJustification, VexStatement,
    VexStatus,
};
use soveca_vulndb::VulnerabilityAdvisory;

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

/// Evaluates an advisory against a scanned component using strict conservative CRA safety rules:
///
/// 1. Production builds (`!include_dev`) mark `ComponentScope::Dev` components as `not_affected`
///    with justification `component_not_present`.
/// 2. Confirmed unreachable symbols become `not_affected` with `vulnerable_code_not_in_execute_path`.
/// 3. Uncertain dynamic dispatch (`call_user_func`, Reflection, dynamic imports) **never**
///    suppresses an alert to `not_affected`; it conservatively yields `under_investigation`.
#[must_use]
pub fn evaluate_finding(
    component: &BomComponent,
    advisory: &VulnerabilityAdvisory,
    include_dev_in_release: bool,
    reachability: Option<&ReachabilityFinding>,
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
                            "Static AST reachability confirmed vulnerable symbol is unreachable: {evidence}"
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

#[derive(Serialize)]
struct OpenVexDocument<'a> {
    #[serde(rename = "@context")]
    context: &'static str,
    #[serde(rename = "@id")]
    id: &'a str,
    author: &'a str,
    timestamp: &'a str,
    version: u32,
    tooling: &'static str,
    statements: Vec<OpenVexStatement<'a>>,
}

#[derive(Serialize)]
struct OpenVexStatement<'a> {
    vulnerability: OpenVexVulnerability<'a>,
    products: Vec<OpenVexProduct<'a>>,
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    justification: Option<&'a str>,
    impact_statement: &'a str,
    timestamp: &'a str,
}

#[derive(Serialize)]
struct OpenVexVulnerability<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct OpenVexProduct<'a> {
    #[serde(rename = "@id")]
    id: &'a str,
}

const fn map_status(status: VexStatus) -> &'static str {
    match status {
        VexStatus::NotAffected => "not_affected",
        VexStatus::Affected => "affected",
        VexStatus::Fixed => "fixed",
        VexStatus::UnderInvestigation => "under_investigation",
    }
}

const fn map_justification(justification: VexJustification) -> &'static str {
    match justification {
        VexJustification::ComponentNotPresent => "component_not_present",
        VexJustification::VulnerableCodeNotPresent => "vulnerable_code_not_present",
        VexJustification::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
        VexJustification::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        VexJustification::VulnerableCodeCannotBeControlledByAdversary => {
            "vulnerable_code_cannot_be_controlled_by_adversary"
        }
    }
}

/// Serializes an [`InternalVex`] container deterministically as OpenVEX v0.2.0 JSON.
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if serialization fails.
pub fn export_openvex_json(vex: &InternalVex) -> SovecaResult<String> {
    let doc = OpenVexDocument {
        context: "https://openvex.dev/ns/v0.2.0",
        id: &vex.id,
        author: &vex.author,
        timestamp: &vex.timestamp_utc,
        version: 1,
        tooling: "soveca",
        statements: vex
            .statements
            .iter()
            .map(|s| OpenVexStatement {
                vulnerability: OpenVexVulnerability {
                    name: &s.vulnerability_id,
                },
                products: s
                    .products
                    .iter()
                    .map(|p| OpenVexProduct { id: p })
                    .collect(),
                status: map_status(s.status),
                justification: s.justification.map(map_justification),
                impact_statement: &s.impact_statement,
                timestamp: &s.timestamp_utc,
            })
            .collect(),
    };
    Ok(serde_json::to_string_pretty(&doc)?)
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
    fn openvex_export_serializes_valid_v020_document() -> Result<(), Box<dyn std::error::Error>> {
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
        let json_str = export_openvex_json(&vex)?;
        let val: serde_json::Value = serde_json::from_str(&json_str)?;
        assert_eq!(val["@context"], "https://openvex.dev/ns/v0.2.0");
        assert_eq!(val["statements"][0]["status"], "not_affected");
        assert_eq!(
            val["statements"][0]["justification"],
            "component_not_present"
        );
        Ok(())
    }
}
