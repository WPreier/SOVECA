// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Normative SBOM validators for CycloneDX 1.6/1.7 (JSON/XML) and SPDX 3.0.1 (JSON-LD)
//! enforcing BSI TR-03183-2 (v2.1.0/v2.2.0) and CISA 2026 Minimum Elements.

use std::collections::BTreeSet;
use std::str::FromStr;

use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soveca_core::{SovecaError, SovecaResult};

use crate::util::is_valid_hex_digest;

/// Structured SBOM validation result returned by SOVECA validators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Whether all required checks passed.
    pub valid: bool,
    /// Detected format name (`CycloneDX`, `CycloneDX-XML`, `SPDX`).
    pub bom_format: String,
    /// Detected specification version (`1.6`, `1.7`, `3.0.1`).
    pub spec_version: String,
    /// Number of validated library/software components.
    pub component_count: usize,
    /// Normative validation errors (failing checks).
    pub errors: Vec<String>,
    /// Non-blocking advisories.
    pub warnings: Vec<String>,
}

/// Auto-detects the SBOM wire format (CycloneDX JSON, SPDX 3.0.1 JSON-LD, or CycloneDX XML)
/// and validates it against BSI TR-03183-2 & CISA 2026 rules.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if the payload cannot be parsed as JSON or XML.
pub fn validate_sbom(raw: &str, bsi_strict: bool) -> SovecaResult<ValidationReport> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('<') {
        return validate_cyclonedx_xml(raw, bsi_strict);
    }

    let val: Value = serde_json::from_str(raw)
        .map_err(|e| SovecaError::SbomQuality(format!("invalid SBOM JSON: {e}")))?;

    if val.get("@graph").is_some()
        || val
            .get("@context")
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains("spdx.org"))
    {
        validate_spdx_3_0_1_jsonld_value(&val, bsi_strict)
    } else {
        validate_cyclonedx_json_value(&val, bsi_strict)
    }
}

/// Auto-detecting SBOM validator that returns [`SovecaError::SbomQuality`] (Exit Code `2`) on failure.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if validation fails.
pub fn validate_sbom_strict_or_err(raw: &str, bsi_strict: bool) -> SovecaResult<ValidationReport> {
    let report = validate_sbom(raw, bsi_strict)?;
    if !report.valid {
        return Err(SovecaError::SbomQuality(report.errors.join("; ")));
    }
    Ok(report)
}

/// Validates a CycloneDX JSON document against BSI TR-03183-2 and CISA 2026 rules.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if `raw_json` is not valid JSON.
pub fn validate_cyclonedx_json(raw_json: &str, bsi_strict: bool) -> SovecaResult<ValidationReport> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| SovecaError::SbomQuality(format!("invalid SBOM JSON: {e}")))?;
    validate_cyclonedx_json_value(&val, bsi_strict)
}

/// Validates CycloneDX JSON and returns [`SovecaError::SbomQuality`] (Exit Code `2`) on failure.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if validation fails.
pub fn validate_cyclonedx_strict_or_err(
    raw_json: &str,
    bsi_strict: bool,
) -> SovecaResult<ValidationReport> {
    let report = validate_cyclonedx_json(raw_json, bsi_strict)?;
    if !report.valid {
        return Err(SovecaError::SbomQuality(report.errors.join("; ")));
    }
    Ok(report)
}

/// Validates an SPDX 3.0.1 JSON-LD document against BSI TR-03183-2 and CISA 2026 rules.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if `raw_jsonld` is not valid JSON.
pub fn validate_spdx_3_0_1_jsonld(
    raw_jsonld: &str,
    bsi_strict: bool,
) -> SovecaResult<ValidationReport> {
    let val: Value = serde_json::from_str(raw_jsonld)
        .map_err(|e| SovecaError::SbomQuality(format!("invalid SPDX 3.0.1 JSON-LD: {e}")))?;
    validate_spdx_3_0_1_jsonld_value(&val, bsi_strict)
}

fn validate_cyclonedx_json_value(val: &Value, bsi_strict: bool) -> SovecaResult<ValidationReport> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let bom_format = val
        .get("bomFormat")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if bom_format != "CycloneDX" {
        errors.push(format!(
            "expected bomFormat 'CycloneDX', found '{bom_format}'"
        ));
    }

    let spec_version = val
        .get("specVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if bsi_strict {
        if spec_version != "1.6" && spec_version != "1.7" {
            errors.push(format!(
                "BSI TR-03183-2 requires CycloneDX specVersion >= 1.6 (found '{spec_version}')"
            ));
        }
    } else if spec_version.is_empty() {
        errors.push("missing CycloneDX specVersion".to_owned());
    }

    if let Some(serial) = val.get("serialNumber").and_then(Value::as_str) {
        if !serial.starts_with("urn:uuid:") || serial.len() < 45 {
            let msg = format!("serialNumber '{serial}' is not a valid urn:uuid");
            if bsi_strict {
                errors.push(msg);
            } else {
                warnings.push(msg);
            }
        }
    } else if bsi_strict {
        warnings.push("missing serialNumber (urn:uuid recommended by BSI TR-03183-2)".to_owned());
    }

    let metadata = val.get("metadata");
    let ts = metadata
        .and_then(|m| m.get("timestamp"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if ts.is_empty() {
        errors.push("missing mandatory metadata.timestamp".to_owned());
    } else if chrono::DateTime::parse_from_rfc3339(ts).is_err() {
        errors.push(format!(
            "metadata.timestamp '{ts}' is not valid RFC 3339 UTC"
        ));
    }

    let has_tools = metadata.and_then(|m| m.get("tools")).is_some_and(|t| {
        t.as_array().is_some_and(|a| !a.is_empty())
            || t.get("components")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
    });
    if !has_tools {
        errors.push("missing mandatory metadata.tools".to_owned());
    }

    let has_creator = metadata
        .and_then(|m| m.get("manufacturer"))
        .and_then(|mf| mf.get("name"))
        .and_then(Value::as_str)
        .is_some_and(|n| !n.is_empty())
        || metadata
            .and_then(|m| m.get("authors"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
    if !has_creator {
        warnings.push(
            "missing metadata.manufacturer or metadata.authors (CISA 2026 / BSI TR-03183-2)"
                .to_owned(),
        );
    }

    if let Some(vulns) = val.get("vulnerabilities").and_then(Value::as_array) {
        if !vulns.is_empty() {
            let msg = "SBOM embeds 'vulnerabilities[]'; BSI TR-03183-2 requires separating SBOM and VEX documents".to_owned();
            if bsi_strict {
                errors.push(msg);
            } else {
                warnings.push(msg);
            }
        }
    }

    let components = val
        .get("components")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut known_refs = BTreeSet::new();
    if let Some(root_ref) = metadata
        .and_then(|m| m.get("component"))
        .and_then(|c| c.get("bom-ref"))
        .and_then(Value::as_str)
    {
        known_refs.insert(root_ref.to_owned());
    }

    for (idx, comp) in components.iter().enumerate() {
        let name = comp.get("name").and_then(Value::as_str).unwrap_or("");
        if name.is_empty() {
            errors.push(format!("component[{idx}] is missing 'name'"));
        }
        let version = comp.get("version").and_then(Value::as_str).unwrap_or("");
        if bsi_strict && version.is_empty() {
            errors.push(format!(
                "component '{name}' is missing mandatory 'version' (CISA 2026 / BSI TR-03183-2)"
            ));
        }

        if let Some(bom_ref) = comp.get("bom-ref").and_then(Value::as_str) {
            if !known_refs.insert(bom_ref.to_owned()) {
                errors.push(format!("duplicate bom-ref '{bom_ref}'"));
            }
        }

        if let Some(purl_str) = comp.get("purl").and_then(Value::as_str) {
            if PackageUrl::from_str(purl_str).is_err() {
                errors.push(format!(
                    "component '{name}' has invalid PURL syntax '{purl_str}'"
                ));
            }
        } else if bsi_strict {
            errors.push(format!(
                "component '{name}' lacks mandatory 'purl' identifier for BSI TR-03183-2"
            ));
        }

        let mut has_sha512 = false;
        if let Some(hashes) = comp.get("hashes").and_then(Value::as_array) {
            for h in hashes {
                let alg = h.get("alg").and_then(Value::as_str).unwrap_or("");
                let content = h.get("content").and_then(Value::as_str).unwrap_or("");
                if alg == "SHA-512" {
                    if is_valid_hex_digest(content, 128) {
                        has_sha512 = true;
                    } else {
                        errors.push(format!(
                            "component '{name}' has malformed SHA-512 digest (expected 128 hex chars)"
                        ));
                    }
                } else if alg == "SHA-256" && !is_valid_hex_digest(content, 64) {
                    errors.push(format!(
                        "component '{name}' has malformed SHA-256 digest (expected 64 hex chars)"
                    ));
                }
            }
        }
        if bsi_strict && !has_sha512 {
            errors.push(format!(
                "component '{name}' lacks mandatory SHA-512 hash for BSI TR-03183-2"
            ));
        }
    }

    // Verify dependency graph referential integrity when dependencies are declared.
    if let Some(deps) = val.get("dependencies").and_then(Value::as_array) {
        for dep in deps {
            if let Some(targets) = dep.get("dependsOn").and_then(Value::as_array) {
                for target in targets {
                    if let Some(t_ref) = target.as_str() {
                        if !known_refs.is_empty() && !known_refs.contains(t_ref) {
                            warnings.push(format!(
                                "dependency target '{t_ref}' does not match any component bom-ref"
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(ValidationReport {
        valid: errors.is_empty(),
        bom_format,
        spec_version,
        component_count: components.len(),
        errors,
        warnings,
    })
}

fn validate_spdx_3_0_1_jsonld_value(
    val: &Value,
    bsi_strict: bool,
) -> SovecaResult<ValidationReport> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let context = val.get("@context").and_then(Value::as_str).unwrap_or("");
    if !context.contains("spdx.org/rdf/3.0.1") {
        errors.push(format!(
            "SPDX 3.0.1 JSON-LD requires @context referencing 'spdx.org/rdf/3.0.1' (found '{context}')"
        ));
    }

    let Some(graph) = val.get("@graph").and_then(Value::as_array) else {
        return Ok(ValidationReport {
            valid: false,
            bom_format: "SPDX".to_owned(),
            spec_version: String::new(),
            component_count: 0,
            errors: vec!["SPDX 3.0.1 JSON-LD is missing '@graph' array".to_owned()],
            warnings,
        });
    };

    let mut spec_version = String::new();
    let mut has_document = false;
    let mut has_creation_info = false;
    let mut package_count = 0usize;
    let mut seen_spdx_ids = BTreeSet::new();

    for node in graph {
        let node_type = node
            .get("type")
            .or_else(|| node.get("@type"))
            .and_then(Value::as_str)
            .unwrap_or("");

        if let Some(spdx_id) = node.get("spdxId").and_then(Value::as_str) {
            if !seen_spdx_ids.insert(spdx_id.to_owned()) {
                errors.push(format!("duplicate spdxId '{spdx_id}'"));
            }
        }

        match node_type {
            "CreationInfo" => {
                has_creation_info = true;
                spec_version = node
                    .get("specVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if bsi_strict && spec_version != "3.0.1" {
                    errors.push(format!(
                        "BSI TR-03183-2 requires SPDX specVersion '3.0.1' (found '{spec_version}')"
                    ));
                }
                let created = node.get("created").and_then(Value::as_str).unwrap_or("");
                if chrono::DateTime::parse_from_rfc3339(created).is_err() {
                    errors.push(format!(
                        "SPDX CreationInfo.created '{created}' is not valid RFC 3339"
                    ));
                }
            }
            "SpdxDocument" => {
                has_document = true;
            }
            "security_Vulnerability" | "security_VexAffectedVulnAssessmentRelationship" => {
                let msg = "SPDX SBOM embeds vulnerability/VEX elements; BSI TR-03183-2 requires separating SBOM and VEX".to_owned();
                if bsi_strict {
                    errors.push(msg);
                } else {
                    warnings.push(msg);
                }
            }
            "software_Package" => {
                let purpose = node
                    .get("software_primaryPurpose")
                    .and_then(Value::as_str)
                    .unwrap_or("library");
                if purpose == "application" {
                    // Root application package does not require a PURL/SHA-512 hash itself.
                    continue;
                }
                package_count += 1;
                let name = node.get("name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() {
                    errors.push("SPDX software_Package is missing 'name'".to_owned());
                }
                let ver = node
                    .get("software_packageVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if bsi_strict && ver.is_empty() {
                    errors.push(format!(
                        "SPDX package '{name}' is missing 'software_packageVersion'"
                    ));
                }

                if let Some(purl_str) = node.get("software_packageUrl").and_then(Value::as_str) {
                    if PackageUrl::from_str(purl_str).is_err() {
                        errors.push(format!(
                            "SPDX package '{name}' has invalid PURL '{purl_str}'"
                        ));
                    }
                } else if bsi_strict {
                    errors.push(format!(
                        "SPDX package '{name}' is missing 'software_packageUrl'"
                    ));
                }

                let has_sha512 = node
                    .get("verifiedUsing")
                    .and_then(Value::as_array)
                    .is_some_and(|hashes| {
                        hashes.iter().any(|h| {
                            h.get("algorithm").and_then(Value::as_str) == Some("sha512")
                                && is_valid_hex_digest(
                                    h.get("hashValue").and_then(Value::as_str).unwrap_or(""),
                                    128,
                                )
                        })
                    });
                if bsi_strict && !has_sha512 {
                    errors.push(format!(
                        "SPDX package '{name}' lacks mandatory SHA-512 hash for BSI TR-03183-2"
                    ));
                }
            }
            _ => {}
        }
    }

    if !has_creation_info {
        errors.push("SPDX 3.0.1 document is missing 'CreationInfo' node".to_owned());
    }
    if !has_document {
        errors.push("SPDX 3.0.1 document is missing 'SpdxDocument' node".to_owned());
    }

    Ok(ValidationReport {
        valid: errors.is_empty(),
        bom_format: "SPDX".to_owned(),
        spec_version,
        component_count: package_count,
        errors,
        warnings,
    })
}

/// Validates a CycloneDX XML document (`1.6` or `1.7`) against BSI TR-03183-2 rules.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if XML structure is critically malformed.
pub fn validate_cyclonedx_xml(raw_xml: &str, bsi_strict: bool) -> SovecaResult<ValidationReport> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if !raw_xml.contains("<bom") || !raw_xml.contains("</bom>") {
        return Err(SovecaError::SbomQuality(
            "invalid CycloneDX XML: missing <bom> root element".to_owned(),
        ));
    }

    let spec_version = if raw_xml.contains("http://cyclonedx.org/schema/bom/1.7") {
        "1.7".to_owned()
    } else if raw_xml.contains("http://cyclonedx.org/schema/bom/1.6") {
        "1.6".to_owned()
    } else {
        String::new()
    };

    if bsi_strict && spec_version != "1.6" && spec_version != "1.7" {
        errors.push(format!(
            "BSI TR-03183-2 requires CycloneDX XML namespace 1.6 or 1.7 (found '{spec_version}')"
        ));
    }

    if let Some(ts) = extract_xml_tag(raw_xml, "timestamp") {
        if chrono::DateTime::parse_from_rfc3339(ts).is_err() {
            errors.push(format!(
                "metadata <timestamp> '{ts}' is not valid RFC 3339 UTC"
            ));
        }
    } else {
        errors.push("missing mandatory <timestamp> inside <metadata>".to_owned());
    }

    if !raw_xml.contains("<tools>") {
        errors.push("missing mandatory <tools> inside <metadata>".to_owned());
    }

    if raw_xml.contains("<vulnerabilities>") {
        let msg = "CycloneDX XML embeds <vulnerabilities>; BSI TR-03183-2 requires separating SBOM and VEX".to_owned();
        if bsi_strict {
            errors.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    // Count library components inside <components>...</components>.
    let mut component_count = 0usize;
    if let Some(comp_section) = extract_xml_section(raw_xml, "components") {
        let mut cursor = comp_section;
        while let Some(start) = cursor.find("<component ") {
            let after_start = &cursor[start..];
            let Some(end) = after_start.find("</component>") else {
                errors.push("unclosed <component> tag in CycloneDX XML".to_owned());
                break;
            };
            let block = &after_start[..end];
            if block.contains("type=\"library\"") {
                component_count += 1;
                let name = extract_xml_tag(block, "name").unwrap_or("");
                if name.is_empty() {
                    errors.push("XML component is missing <name>".to_owned());
                }
                if bsi_strict {
                    let has_sha512 = extract_xml_hash(block, "SHA-512")
                        .is_some_and(|h| is_valid_hex_digest(h, 128));
                    if !has_sha512 {
                        errors.push(format!(
                            "XML component '{name}' lacks mandatory SHA-512 hash for BSI TR-03183-2"
                        ));
                    }
                    let purl = extract_xml_tag(block, "purl").unwrap_or("");
                    if PackageUrl::from_str(purl).is_err() {
                        errors.push(format!(
                            "XML component '{name}' has missing or invalid <purl>"
                        ));
                    }
                }
            }
            cursor = &after_start[end + "</component>".len()..];
        }
    }

    Ok(ValidationReport {
        valid: errors.is_empty(),
        bom_format: "CycloneDX-XML".to_owned(),
        spec_version,
        component_count,
        errors,
        warnings,
    })
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim())
}

fn extract_xml_section<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    // Match the top-level <components> section (after </metadata> when present).
    let search_area = xml
        .find("</metadata>")
        .map_or(xml, |idx| &xml[idx + "</metadata>".len()..]);
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = search_area.find(&open)? + open.len();
    let rest = &search_area[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

fn extract_xml_hash<'a>(block: &'a str, alg: &str) -> Option<&'a str> {
    let marker = format!("<hash alg=\"{alg}\">");
    let start = block.find(&marker)? + marker.len();
    let rest = &block[start..];
    let end = rest.find("</hash>")?;
    Some(rest[..end].trim())
}
