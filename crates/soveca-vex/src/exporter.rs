// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Multi-standard VEX exporters:
//! - OpenVEX v0.2.0 (`export_openvex_json`)
//! - OWASP CycloneDX 1.7 VEX (`export_cyclonedx_1_7_vex_json` — BSI TR-03183-2 separate VEX BOM)
//! - OASIS CSAF 2.0 VEX (`export_csaf_2_0_vex_json`)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use soveca_core::{InternalVex, SovecaResult, VexJustification, VexStatus};
use uuid::Uuid;

/// Supported VEX output formats (`AP 2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VexFormat {
    /// OpenVEX v0.2.0 JSON (`https://openvex.dev/ns/v0.2.0`).
    OpenVex020,
    /// Separate OWASP CycloneDX 1.7 VEX document linked to an external SBOM.
    CycloneDx17Vex,
    /// OASIS CSAF 2.0 `csaf_vex` profile document.
    Csaf20Vex,
}

/// Optional contextual metadata used by CycloneDX VEX & OASIS CSAF 2.0 exporters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexExportContext {
    /// Linked SBOM serial number (e.g., `urn:uuid:...`) for CycloneDX `bomLink`.
    pub linked_sbom_serial: Option<String>,
    /// Publisher / manufacturer display name.
    pub publisher_name: String,
    /// Publisher namespace URI (e.g., `https://www.ppc.at`).
    pub publisher_namespace: String,
    /// Document title for CSAF 2.0 `document.title`.
    pub document_title: String,
}

impl Default for VexExportContext {
    fn default() -> Self {
        Self {
            linked_sbom_serial: None,
            publisher_name: "Wolfgang Preier (PPC)".to_owned(),
            publisher_namespace: "https://www.ppc.at".to_owned(),
            document_title: "SOVECA Automated VEX Assessment".to_owned(),
        }
    }
}

/// Dispatches serialization of `vex` into the requested [`VexFormat`].
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if serialization fails.
pub fn export_vex(
    vex: &InternalVex,
    format: VexFormat,
    ctx: &VexExportContext,
) -> SovecaResult<String> {
    match format {
        VexFormat::OpenVex020 => export_openvex_json(vex),
        VexFormat::CycloneDx17Vex => export_cyclonedx_1_7_vex_json(vex, ctx),
        VexFormat::Csaf20Vex => export_csaf_2_0_vex_json(vex, ctx),
    }
}

// ---------- OpenVEX v0.2.0 ----------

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

const fn map_openvex_status(status: VexStatus) -> &'static str {
    match status {
        VexStatus::NotAffected => "not_affected",
        VexStatus::Affected => "affected",
        VexStatus::Fixed => "fixed",
        VexStatus::UnderInvestigation => "under_investigation",
    }
}

const fn map_openvex_justification(justification: VexJustification) -> &'static str {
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
                status: map_openvex_status(s.status),
                justification: s.justification.map(map_openvex_justification),
                impact_statement: &s.impact_statement,
                timestamp: &s.timestamp_utc,
            })
            .collect(),
    };
    Ok(serde_json::to_string_pretty(&doc)?)
}

// ---------- OWASP CycloneDX 1.7 VEX (Separate VEX Document) ----------

const fn map_cdx_state(status: VexStatus) -> &'static str {
    match status {
        VexStatus::NotAffected => "not_affected",
        VexStatus::Affected => "exploitable",
        VexStatus::Fixed => "resolved",
        VexStatus::UnderInvestigation => "in_triage",
    }
}

const fn map_cdx_justification(justification: VexJustification) -> &'static str {
    match justification {
        VexJustification::ComponentNotPresent => "code_not_present",
        VexJustification::VulnerableCodeNotPresent => "code_not_present",
        VexJustification::VulnerableCodeNotInExecutePath => "code_not_reachable",
        VexJustification::InlineMitigationsAlreadyExist => "protected_at_runtime",
        VexJustification::VulnerableCodeCannotBeControlledByAdversary => "protected_at_perimeter",
    }
}

/// Serializes an [`InternalVex`] as a separate **CycloneDX 1.7 VEX** JSON document
/// (strictly separated from the SBOM per BSI TR-03183-2, linked via `urn:cdx:` BOM-Link).
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if serialization fails.
pub fn export_cyclonedx_1_7_vex_json(
    vex: &InternalVex,
    ctx: &VexExportContext,
) -> SovecaResult<String> {
    let serial_uuid = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("cdx-vex|{}|{}", vex.id, vex.timestamp_utc).as_bytes(),
    );

    let vulnerabilities: Vec<serde_json::Value> = vex
        .statements
        .iter()
        .map(|s| {
            let affects: Vec<serde_json::Value> = s
                .products
                .iter()
                .map(|p| {
                    let target_ref = match ctx.linked_sbom_serial.as_deref() {
                        Some(serial) => {
                            let bare = serial.strip_prefix("urn:uuid:").unwrap_or(serial);
                            let comp_ref =
                                format!("pkg-{}", Uuid::new_v5(&Uuid::NAMESPACE_URL, p.as_bytes()));
                            format!("urn:cdx:{bare}/1#{comp_ref}")
                        }
                        None => p.clone(),
                    };
                    serde_json::json!({ "ref": target_ref })
                })
                .collect();

            let mut analysis = serde_json::json!({
                "state": map_cdx_state(s.status),
                "detail": s.impact_statement,
                "firstIssued": s.timestamp_utc,
                "lastUpdated": s.timestamp_utc,
            });
            if let Some(just) = s.justification {
                if let Some(obj) = analysis.as_object_mut() {
                    obj.insert(
                        "justification".to_owned(),
                        serde_json::Value::String(map_cdx_justification(just).to_owned()),
                    );
                }
            }

            serde_json::json!({
                "id": s.vulnerability_id,
                "analysis": analysis,
                "affects": affects,
            })
        })
        .collect();

    let doc = serde_json::json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": format!("urn:uuid:{serial_uuid}"),
        "version": 1,
        "metadata": {
            "timestamp": vex.timestamp_utc,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "soveca",
                    "version": env!("CARGO_PKG_VERSION"),
                }]
            },
            "authors": [{
                "name": vex.author,
            }],
            "manufacturer": {
                "name": ctx.publisher_name,
                "url": [ctx.publisher_namespace],
            }
        },
        "vulnerabilities": vulnerabilities,
    });

    Ok(serde_json::to_string_pretty(&doc)?)
}

// ---------- OASIS CSAF 2.0 VEX (`csaf_vex`) ----------

const fn map_csaf_flag_label(justification: VexJustification) -> &'static str {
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

/// Serializes an [`InternalVex`] as a deterministic **OASIS CSAF 2.0 VEX** (`category: "csaf_vex"`)
/// JSON document conforming to OASIS CSAF 2.0 Profile 5 (`VEX`).
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if serialization fails.
pub fn export_csaf_2_0_vex_json(vex: &InternalVex, ctx: &VexExportContext) -> SovecaResult<String> {
    // Collect unique products deterministically and assign stable CSAF product IDs.
    let mut product_id_map: BTreeMap<String, String> = BTreeMap::new();
    for stmt in &vex.statements {
        for prod in &stmt.products {
            if !product_id_map.contains_key(prod) {
                let pid = format!("CSAFPID-{:04}", product_id_map.len() + 1);
                product_id_map.insert(prod.clone(), pid);
            }
        }
    }

    let full_product_names: Vec<serde_json::Value> = product_id_map
        .iter()
        .map(|(purl, pid)| {
            serde_json::json!({
                "name": purl,
                "product_id": pid,
                "product_identification_helper": {
                    "purl": purl
                }
            })
        })
        .collect();

    let tracking_id = format!(
        "SOVECA-VEX-{}",
        Uuid::new_v5(&Uuid::NAMESPACE_URL, vex.id.as_bytes())
            .to_string()
            .to_ascii_uppercase()
            .chars()
            .take(8)
            .collect::<String>()
    );

    let vulnerabilities: Vec<serde_json::Value> = vex
        .statements
        .iter()
        .map(|s| {
            let pids: Vec<String> = s
                .products
                .iter()
                .filter_map(|p| product_id_map.get(p).cloned())
                .collect();

            let mut product_status = serde_json::Map::new();
            let status_key = match s.status {
                VexStatus::Affected => "known_affected",
                VexStatus::NotAffected => "known_not_affected",
                VexStatus::Fixed => "fixed",
                VexStatus::UnderInvestigation => "under_investigation",
            };
            product_status.insert(status_key.to_owned(), serde_json::json!(pids));

            let mut vuln_obj = serde_json::Map::new();
            if s.vulnerability_id.to_ascii_uppercase().starts_with("CVE-") {
                vuln_obj.insert("cve".to_owned(), serde_json::json!(s.vulnerability_id));
            } else {
                vuln_obj.insert(
                    "ids".to_owned(),
                    serde_json::json!([{
                        "system_name": "SOVECA Advisory ID",
                        "text": s.vulnerability_id
                    }]),
                );
            }
            vuln_obj.insert(
                "product_status".to_owned(),
                serde_json::Value::Object(product_status),
            );
            vuln_obj.insert(
                "threats".to_owned(),
                serde_json::json!([{
                    "category": "impact",
                    "details": s.impact_statement,
                    "product_ids": pids,
                }]),
            );
            if s.status == VexStatus::NotAffected {
                if let Some(just) = s.justification {
                    vuln_obj.insert(
                        "flags".to_owned(),
                        serde_json::json!([{
                            "label": map_csaf_flag_label(just),
                            "product_ids": pids,
                        }]),
                    );
                }
            }
            serde_json::Value::Object(vuln_obj)
        })
        .collect();

    let doc = serde_json::json!({
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": ctx.document_title,
            "publisher": {
                "category": "vendor",
                "name": ctx.publisher_name,
                "namespace": ctx.publisher_namespace,
            },
            "tracking": {
                "id": tracking_id,
                "status": "final",
                "version": "1",
                "initial_release_date": vex.timestamp_utc,
                "current_release_date": vex.timestamp_utc,
                "generator": {
                    "engine": {
                        "name": "soveca",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                },
                "revision_history": [{
                    "number": "1",
                    "date": vex.timestamp_utc,
                    "summary": "Initial automated VEX evaluation generated by SOVECA."
                }]
            }
        },
        "product_tree": {
            "full_product_names": full_product_names,
        },
        "vulnerabilities": vulnerabilities,
    });

    Ok(serde_json::to_string_pretty(&doc)?)
}
