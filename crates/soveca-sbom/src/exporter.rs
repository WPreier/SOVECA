// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Deterministic SBOM exporters: CycloneDX 1.7 (JSON & XML) and SPDX 3.0.1 (JSON-LD).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soveca_core::{ComponentScope, InternalBom, SovecaResult};

/// Supported SBOM output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SbomFormat {
    /// OWASP CycloneDX 1.7 JSON (compatible with 1.6+).
    CycloneDx17Json,
    /// OWASP CycloneDX 1.7 XML (compatible with 1.6+).
    CycloneDx17Xml,
    /// ISO/IEC SPDX 3.0.1 JSON-LD.
    Spdx301JsonLd,
}

/// Exports [`InternalBom`] in the requested [`SbomFormat`].
///
/// # Errors
/// Returns [`soveca_core::SovecaError`] if serialization fails.
pub fn export_sbom(
    bom: &InternalBom,
    format: SbomFormat,
    include_dev: bool,
) -> SovecaResult<String> {
    match format {
        SbomFormat::CycloneDx17Json => export_cyclonedx_1_7_json(bom, include_dev),
        SbomFormat::CycloneDx17Xml => export_cyclonedx_1_7_xml(bom, include_dev),
        SbomFormat::Spdx301JsonLd => export_spdx_3_0_1_jsonld(bom, include_dev),
    }
}

/// Exports [`InternalBom`] as deterministic, vulnerability-free CycloneDX 1.7 JSON
/// conforming to BSI TR-03183-2 and CISA 2026 Minimum Elements.
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if serialization fails.
pub fn export_cyclonedx_1_7_json(bom: &InternalBom, include_dev: bool) -> SovecaResult<String> {
    let mut normalized = bom.clone();
    normalized.canonicalize();

    let filtered_components: Vec<Value> = normalized
        .components
        .iter()
        .filter(|c| include_dev || c.scope != ComponentScope::Dev)
        .map(|c| {
            let mut hashes = Vec::new();
            if let Some(h256) = &c.sha256 {
                hashes.push(json!({ "alg": "SHA-256", "content": h256 }));
            }
            if let Some(h512) = &c.sha512 {
                hashes.push(json!({ "alg": "SHA-512", "content": h512 }));
            }
            let licenses: Vec<Value> = c
                .licenses
                .iter()
                .map(|l| json!({ "license": { "id": l } }))
                .collect();

            let cdx_scope = match c.scope {
                ComponentScope::Runtime | ComponentScope::Bundled => "required",
                ComponentScope::Optional => "optional",
                ComponentScope::Dev => "excluded",
            };

            let mut obj = json!({
                "bom-ref": c.bom_ref,
                "type": "library",
                "name": c.name,
                "version": c.version,
                "scope": cdx_scope,
                "purl": c.purl,
                "licenses": licenses,
                "hashes": hashes,
            });
            if let Some(desc) = &c.description {
                obj["description"] = json!(desc);
            }
            if let Some(sup) = &c.supplier {
                obj["supplier"] = json!({ "name": sup });
            }
            obj
        })
        .collect();

    let allowed_refs: BTreeMap<&str, ()> = normalized
        .components
        .iter()
        .filter(|c| include_dev || c.scope != ComponentScope::Dev)
        .map(|c| (c.bom_ref.as_str(), ()))
        .collect();

    let root_ref = normalized
        .dependencies
        .iter()
        .find(|d| d.ref_id.starts_with("root-"))
        .map_or_else(|| "root-application".to_owned(), |d| d.ref_id.clone());
    let root_name = root_ref
        .strip_prefix("root-")
        .unwrap_or(&root_ref)
        .to_owned();

    let deps: Vec<Value> = normalized
        .dependencies
        .iter()
        .filter(|d| d.ref_id == root_ref || allowed_refs.contains_key(d.ref_id.as_str()))
        .map(|d| {
            let filtered_deps: Vec<&String> = d
                .depends_on
                .iter()
                .filter(|r| allowed_refs.contains_key(r.as_str()))
                .collect();
            json!({
                "ref": d.ref_id,
                "dependsOn": filtered_deps,
            })
        })
        .collect();

    let authors_json: Vec<Value> = normalized
        .authors
        .iter()
        .map(|a| json!({ "name": a }))
        .collect();

    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": normalized.serial_number,
        "version": 1,
        "metadata": {
            "timestamp": normalized.created_at_utc,
            "lifecycles": [{ "phase": "build" }],
            "tools": {
                "components": [{
                    "type": "application",
                    "name": normalized.tool_name,
                    "version": normalized.tool_version,
                    "publisher": format!("{} ({})", normalized.manufacturer.name, normalized.manufacturer.website)
                }]
            },
            "authors": authors_json,
            "manufacturer": {
                "name": normalized.manufacturer.name,
                "url": [normalized.manufacturer.website],
                "contact": [{
                    "email": normalized.manufacturer.email,
                    "phone": normalized.manufacturer.phone
                }]
            },
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": root_name,
                "version": normalized.tool_version,
                "supplier": {
                    "name": normalized.manufacturer.name,
                    "url": [normalized.manufacturer.website]
                }
            }
        },
        "components": filtered_components,
        "dependencies": deps
    });

    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Exports [`InternalBom`] as deterministic, vulnerability-free CycloneDX 1.7 XML
/// conforming to `http://cyclonedx.org/schema/bom/1.7` and BSI TR-03183-2.
///
/// # Errors
/// Returns [`soveca_core::SovecaError`] only on unexpected formatting failures.
pub fn export_cyclonedx_1_7_xml(bom: &InternalBom, include_dev: bool) -> SovecaResult<String> {
    let mut normalized = bom.clone();
    normalized.canonicalize();

    let filtered: Vec<_> = normalized
        .components
        .iter()
        .filter(|c| include_dev || c.scope != ComponentScope::Dev)
        .collect();
    let allowed_refs: BTreeMap<&str, ()> =
        filtered.iter().map(|c| (c.bom_ref.as_str(), ())).collect();

    let root_ref = normalized
        .dependencies
        .iter()
        .find(|d| d.ref_id.starts_with("root-"))
        .map_or_else(|| "root-application".to_owned(), |d| d.ref_id.clone());
    let root_name = root_ref
        .strip_prefix("root-")
        .unwrap_or(&root_ref)
        .to_owned();

    let mut xml = String::with_capacity(4096);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.7\" serialNumber=\"{}\" version=\"1\">",
        xml_escape(&normalized.serial_number)
    );
    xml.push_str("  <metadata>\n");
    let _ = writeln!(
        xml,
        "    <timestamp>{}</timestamp>",
        xml_escape(&normalized.created_at_utc)
    );
    xml.push_str(
        "    <lifecycles>\n      <lifecycle><phase>build</phase></lifecycle>\n    </lifecycles>\n",
    );
    xml.push_str("    <tools>\n      <components>\n");
    xml.push_str("        <component type=\"application\">\n");
    let _ = writeln!(
        xml,
        "          <name>{}</name>",
        xml_escape(&normalized.tool_name)
    );
    let _ = writeln!(
        xml,
        "          <version>{}</version>",
        xml_escape(&normalized.tool_version)
    );
    let _ = writeln!(
        xml,
        "          <publisher>{} ({})</publisher>",
        xml_escape(&normalized.manufacturer.name),
        xml_escape(&normalized.manufacturer.website)
    );
    xml.push_str("        </component>\n      </components>\n    </tools>\n");

    if !normalized.authors.is_empty() {
        xml.push_str("    <authors>\n");
        for author in &normalized.authors {
            let _ = writeln!(
                xml,
                "      <author><name>{}</name></author>",
                xml_escape(author)
            );
        }
        xml.push_str("    </authors>\n");
    }

    xml.push_str("    <manufacturer>\n");
    let _ = writeln!(
        xml,
        "      <name>{}</name>",
        xml_escape(&normalized.manufacturer.name)
    );
    let _ = writeln!(
        xml,
        "      <url>{}</url>",
        xml_escape(&normalized.manufacturer.website)
    );
    xml.push_str("      <contact>\n");
    let _ = writeln!(
        xml,
        "        <email>{}</email>",
        xml_escape(&normalized.manufacturer.email)
    );
    let _ = writeln!(
        xml,
        "        <phone>{}</phone>",
        xml_escape(&normalized.manufacturer.phone)
    );
    xml.push_str("      </contact>\n    </manufacturer>\n");

    let _ = writeln!(
        xml,
        "    <component type=\"application\" bom-ref=\"{}\">",
        xml_escape(&root_ref)
    );
    let _ = writeln!(xml, "      <name>{}</name>", xml_escape(&root_name));
    let _ = writeln!(
        xml,
        "      <version>{}</version>",
        xml_escape(&normalized.tool_version)
    );
    xml.push_str("    </component>\n");
    xml.push_str("  </metadata>\n");

    xml.push_str("  <components>\n");
    for c in &filtered {
        let cdx_scope = match c.scope {
            ComponentScope::Runtime | ComponentScope::Bundled => "required",
            ComponentScope::Optional => "optional",
            ComponentScope::Dev => "excluded",
        };
        let _ = writeln!(
            xml,
            "    <component type=\"library\" bom-ref=\"{}\">",
            xml_escape(&c.bom_ref)
        );
        if let Some(sup) = &c.supplier {
            let _ = writeln!(
                xml,
                "      <supplier><name>{}</name></supplier>",
                xml_escape(sup)
            );
        }
        let _ = writeln!(xml, "      <name>{}</name>", xml_escape(&c.name));
        let _ = writeln!(xml, "      <version>{}</version>", xml_escape(&c.version));
        if let Some(desc) = &c.description {
            let _ = writeln!(xml, "      <description>{}</description>", xml_escape(desc));
        }
        let _ = writeln!(xml, "      <scope>{cdx_scope}</scope>");
        if c.sha256.is_some() || c.sha512.is_some() {
            xml.push_str("      <hashes>\n");
            if let Some(h256) = &c.sha256 {
                let _ = writeln!(
                    xml,
                    "        <hash alg=\"SHA-256\">{}</hash>",
                    xml_escape(h256)
                );
            }
            if let Some(h512) = &c.sha512 {
                let _ = writeln!(
                    xml,
                    "        <hash alg=\"SHA-512\">{}</hash>",
                    xml_escape(h512)
                );
            }
            xml.push_str("      </hashes>\n");
        }
        if !c.licenses.is_empty() {
            xml.push_str("      <licenses>\n");
            for lic in &c.licenses {
                let _ = writeln!(
                    xml,
                    "        <license><id>{}</id></license>",
                    xml_escape(lic)
                );
            }
            xml.push_str("      </licenses>\n");
        }
        let _ = writeln!(xml, "      <purl>{}</purl>", xml_escape(&c.purl));
        xml.push_str("    </component>\n");
    }
    xml.push_str("  </components>\n");

    xml.push_str("  <dependencies>\n");
    for d in normalized
        .dependencies
        .iter()
        .filter(|d| d.ref_id == root_ref || allowed_refs.contains_key(d.ref_id.as_str()))
    {
        let deps: Vec<&String> = d
            .depends_on
            .iter()
            .filter(|r| allowed_refs.contains_key(r.as_str()))
            .collect();
        if deps.is_empty() {
            let _ = writeln!(xml, "    <dependency ref=\"{}\"/>", xml_escape(&d.ref_id));
        } else {
            let _ = writeln!(xml, "    <dependency ref=\"{}\">", xml_escape(&d.ref_id));
            for target in deps {
                let _ = writeln!(xml, "      <dependency ref=\"{}\"/>", xml_escape(target));
            }
            xml.push_str("    </dependency>\n");
        }
    }
    xml.push_str("  </dependencies>\n");
    xml.push_str("</bom>\n");

    Ok(xml)
}

/// Exports [`InternalBom`] as deterministic, vulnerability-free ISO/IEC **SPDX 3.0.1 JSON-LD**
/// conforming to BSI TR-03183-2 and CISA 2026 Minimum Elements.
///
/// # Errors
/// Returns [`soveca_core::SovecaError::Json`] if serialization fails.
pub fn export_spdx_3_0_1_jsonld(bom: &InternalBom, include_dev: bool) -> SovecaResult<String> {
    let mut normalized = bom.clone();
    normalized.canonicalize();

    let base_iri = format!("https://www.ppc.at/spdx/{}", normalized.serial_number);
    let creation_info_id = "_:creationInfo_0";
    let org_id = format!("{base_iri}#agent-manufacturer");
    let tool_id = format!("{base_iri}#tool-soveca");
    let doc_id = format!("{base_iri}#document");

    let filtered: Vec<_> = normalized
        .components
        .iter()
        .filter(|c| include_dev || c.scope != ComponentScope::Dev)
        .collect();
    let allowed_refs: BTreeMap<&str, String> = filtered
        .iter()
        .map(|c| (c.bom_ref.as_str(), format!("{base_iri}#{}", c.bom_ref)))
        .collect();

    let root_ref = normalized
        .dependencies
        .iter()
        .find(|d| d.ref_id.starts_with("root-"))
        .map_or_else(|| "root-application".to_owned(), |d| d.ref_id.clone());
    let root_name = root_ref
        .strip_prefix("root-")
        .unwrap_or(&root_ref)
        .to_owned();
    let root_spdx_id = format!("{base_iri}#{root_ref}");

    let mut graph: Vec<Value> = Vec::with_capacity(filtered.len() + 8);

    graph.push(json!({
        "@id": creation_info_id,
        "type": "CreationInfo",
        "specVersion": "3.0.1",
        "created": normalized.created_at_utc,
        "createdBy": [org_id],
        "createdUsing": [tool_id],
        "comment": "Generated deterministically by SOVECA (Open CRA & VEX Compliance Engine)"
    }));

    graph.push(json!({
        "type": "Organization",
        "spdxId": org_id,
        "creationInfo": creation_info_id,
        "name": normalized.manufacturer.name,
        "externalIdentifier": [
            {
                "type": "ExternalIdentifier",
                "externalIdentifierType": "email",
                "identifier": normalized.manufacturer.email
            },
            {
                "type": "ExternalIdentifier",
                "externalIdentifierType": "urlScheme",
                "identifier": normalized.manufacturer.website
            }
        ]
    }));

    graph.push(json!({
        "type": "Tool",
        "spdxId": tool_id,
        "creationInfo": creation_info_id,
        "name": normalized.tool_name,
        "comment": format!("version {}", normalized.tool_version)
    }));

    let mut element_ids: Vec<String> = vec![org_id.clone(), tool_id.clone(), root_spdx_id.clone()];
    for spdx_id in allowed_refs.values() {
        element_ids.push(spdx_id.clone());
    }

    graph.push(json!({
        "type": "SpdxDocument",
        "spdxId": doc_id,
        "creationInfo": creation_info_id,
        "name": format!("SOVECA SBOM for {root_name}"),
        "dataLicense": "CC0-1.0",
        "profileConformance": ["core", "software", "simpleLicensing"],
        "rootElement": [root_spdx_id],
        "element": element_ids
    }));

    graph.push(json!({
        "type": "software_Package",
        "spdxId": root_spdx_id,
        "creationInfo": creation_info_id,
        "name": root_name,
        "software_packageVersion": normalized.tool_version,
        "software_primaryPurpose": "application",
        "suppliedBy": org_id
    }));

    for c in &filtered {
        let pkg_spdx_id = format!("{base_iri}#{}", c.bom_ref);
        let mut verified_using = Vec::new();
        if let Some(h256) = &c.sha256 {
            verified_using.push(json!({
                "type": "Hash",
                "algorithm": "sha256",
                "hashValue": h256
            }));
        }
        if let Some(h512) = &c.sha512 {
            verified_using.push(json!({
                "type": "Hash",
                "algorithm": "sha512",
                "hashValue": h512
            }));
        }

        let license_expr = if c.licenses.is_empty() {
            "NOASSERTION".to_owned()
        } else {
            c.licenses.join(" AND ")
        };

        let mut pkg_obj = json!({
            "type": "software_Package",
            "spdxId": pkg_spdx_id,
            "creationInfo": creation_info_id,
            "name": c.name,
            "software_packageVersion": c.version,
            "software_primaryPurpose": "library",
            "software_packageUrl": c.purl,
            "declaredLicense": license_expr,
            "verifiedUsing": verified_using,
            "externalIdentifier": [{
                "type": "ExternalIdentifier",
                "externalIdentifierType": "packageUrl",
                "identifier": c.purl
            }]
        });

        if let Some(desc) = &c.description {
            pkg_obj["summary"] = json!(desc);
        }
        if let Some(sup) = &c.supplier {
            pkg_obj["comment"] = json!(format!("supplier: {sup}"));
        }
        graph.push(pkg_obj);
    }

    for (idx, d) in normalized.dependencies.iter().enumerate() {
        let from_id = if d.ref_id == root_ref {
            Some(root_spdx_id.clone())
        } else {
            allowed_refs.get(d.ref_id.as_str()).cloned()
        };
        let Some(from_spdx) = from_id else {
            continue;
        };
        let to_ids: Vec<&String> = d
            .depends_on
            .iter()
            .filter_map(|target| allowed_refs.get(target.as_str()))
            .collect();
        if to_ids.is_empty() {
            continue;
        }
        graph.push(json!({
            "type": "Relationship",
            "spdxId": format!("{base_iri}#rel-depends-{idx}"),
            "creationInfo": creation_info_id,
            "relationshipType": "dependsOn",
            "from": from_spdx,
            "to": to_ids
        }));
    }

    let doc = json!({
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": graph
    });

    Ok(serde_json::to_string_pretty(&doc)?)
}

fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}
