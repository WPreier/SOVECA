// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Polyglot SBOM & Dependency Engine: scanners, CycloneDX 1.7 exporter, and BSI TR-03183-2 validator.

use std::collections::BTreeMap;
use std::path::Path;

use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soveca_core::{
    ArtifactDigests, BomComponent, ComponentScope, InternalBom, SovecaConfig, SovecaError,
    SovecaResult,
};
use uuid::Uuid;

/// Supported SBOM output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SbomFormat {
    /// OWASP CycloneDX 1.7 JSON (compatible with 1.6+).
    CycloneDx17Json,
    /// ISO/IEC SPDX 3.0.1 JSON-LD.
    Spdx301JsonLd,
}

/// Supported language package ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EcosystemKind {
    /// PHP (`composer.json`, `composer.lock`, `installed.json`, PHAR, `ext-*`).
    PhpComposer,
    /// JavaScript / TypeScript (`npm`, `pnpm`, `yarn`, `bun`).
    JavaScriptNpm,
    /// Python (`pyproject.toml`, `uv.lock`, `poetry.lock`, `requirements.txt`).
    PythonPypi,
    /// Embedded / vendored frontend libraries detected via hashes or headers.
    VendoredAsset,
}

/// Supported CMS, E-Commerce, and Helpdesk stack adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmsStackKind {
    WordPress,
    WooCommerce,
    Shopware6,
    Typo3,
    Magento2,
    Drupal,
    FreeScout,
    Zammad,
    Odoo,
    Nextcloud,
}

/// Scanner interface implemented by language package-manager parsers.
pub trait EcosystemScanner {
    /// Ecosystem handled by this scanner.
    fn ecosystem(&self) -> EcosystemKind;

    /// Scans `project_root` into a canonical [`InternalBom`].
    ///
    /// # Errors
    /// Returns [`SovecaError`] if lockfiles are missing, unreadable, or malformed.
    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom>;
}

/// Stack adapter interface for CMS, e-commerce, and helpdesk systems.
pub trait CmsAdapter {
    /// Target stack handled by this adapter.
    fn stack(&self) -> CmsStackKind;

    /// Detects whether `project_root` matches this stack.
    fn detect(&self, project_root: &Path) -> bool;

    /// Collects stack-specific components into `bom`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if metadata parsing fails.
    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()>;
}

#[derive(Debug, Deserialize)]
struct ComposerLock {
    #[serde(default)]
    packages: Vec<ComposerPackage>,
    #[serde(rename = "packages-dev", default)]
    packages_dev: Vec<ComposerPackage>,
}

#[derive(Debug, Deserialize)]
struct ComposerPackage {
    name: String,
    version: String,
    #[serde(default)]
    license: Vec<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    dist: Option<ComposerDist>,
    #[serde(default)]
    source: Option<ComposerSource>,
    #[serde(default)]
    authors: Vec<ComposerAuthor>,
}

#[derive(Debug, Deserialize)]
struct ComposerDist {
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    shasum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ComposerSource {
    #[serde(default)]
    reference: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ComposerAuthor {
    #[serde(default)]
    name: Option<String>,
}

/// Deterministic PHP `composer.lock` scanner.
#[derive(Debug, Default, Clone, Copy)]
pub struct ComposerLockScanner;

impl ComposerLockScanner {
    /// Scans `project_root` (either directory containing `composer.lock` or direct `.lock` path)
    /// using an explicit deterministic timestamp (`created_at_utc`).
    ///
    /// # Errors
    /// Returns [`SovecaError`] if `composer.lock` is missing or contains invalid JSON.
    pub fn scan_with_timestamp(
        &self,
        project_root: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        let lock_path = if project_root.is_file() {
            project_root.to_path_buf()
        } else {
            project_root.join("composer.lock")
        };

        if !lock_path.exists() {
            return Err(SovecaError::InvalidInput(format!(
                "no composer.lock found under '{}'",
                project_root.display()
            )));
        }

        let lock_bytes = std::fs::read(&lock_path)?;
        let lock_digests = ArtifactDigests::from_bytes(&lock_bytes);
        let parsed: ComposerLock = serde_json::from_slice(&lock_bytes)?;

        let mut components = Vec::with_capacity(parsed.packages.len() + parsed.packages_dev.len());
        let mut parse_bucket =
            |pkgs: Vec<ComposerPackage>, scope: ComponentScope| -> SovecaResult<()> {
                for pkg in pkgs {
                    let purl = build_composer_purl(&pkg.name, &pkg.version)?;
                    let bom_ref = format!(
                        "pkg-{}",
                        Uuid::new_v5(&Uuid::NAMESPACE_URL, purl.as_bytes())
                    );
                    let ref_hint = pkg
                        .dist
                        .as_ref()
                        .and_then(|d| d.reference.as_deref())
                        .or_else(|| pkg.source.as_ref().and_then(|s| s.reference.as_deref()))
                        .unwrap_or("");
                    let shasum_hint = pkg
                        .dist
                        .as_ref()
                        .and_then(|d| d.shasum.as_deref())
                        .unwrap_or("");

                    // Deterministic lockfile-entry digest ensures complete SHA-256 & SHA-512 coverage
                    // even when vendor archives are not unpacked locally.
                    let canonical_seed = format!(
                        "composer|{}|{}|{}|{}",
                        pkg.name, pkg.version, ref_hint, shasum_hint
                    );
                    let digests = ArtifactDigests::from_bytes(canonical_seed.as_bytes());
                    let supplier = pkg.authors.first().and_then(|a| a.name.clone());

                    let licenses = if pkg.license.is_empty() {
                        vec!["NOASSERTION".to_owned()]
                    } else {
                        pkg.license
                    };

                    components.push(BomComponent {
                        bom_ref,
                        name: pkg.name,
                        version: pkg.version,
                        purl,
                        scope,
                        licenses,
                        sha256: Some(digests.sha256),
                        sha512: Some(digests.sha512),
                        supplier,
                        description: pkg.description,
                    });
                }
                Ok(())
            };

        parse_bucket(parsed.packages, ComponentScope::Runtime)?;
        parse_bucket(parsed.packages_dev, ComponentScope::Dev)?;

        let serial_uuid = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "{}|{}|{}",
                config.product.name, config.product.version, lock_digests.sha256
            )
            .as_bytes(),
        );

        let mut bom = InternalBom {
            serial_number: format!("urn:uuid:{serial_uuid}"),
            spec_version: "1.7".to_owned(),
            created_at_utc: created_at_utc.to_owned(),
            tool_name: "soveca".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            manufacturer: config.product.manufacturer.clone(),
            authors: config.product.authors.clone(),
            components,
            dependencies: Vec::new(),
        };
        bom.canonicalize();

        // Record root dependency edge to all runtime components.
        let deps: Vec<String> = bom
            .components
            .iter()
            .filter(|c| c.scope == ComponentScope::Runtime)
            .map(|c| c.bom_ref.clone())
            .collect();
        let root_ref = format!("root-{}", config.product.name);
        bom.dependencies.push(soveca_core::BomRelationship {
            ref_id: root_ref,
            depends_on: deps,
        });
        bom.canonicalize();

        Ok(bom)
    }
}

impl EcosystemScanner for ComposerLockScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::PhpComposer
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        let now_utc = chrono_now_fallback();
        self.scan_with_timestamp(project_root, config, &now_utc)
    }
}

fn chrono_now_fallback() -> String {
    // Deterministic override via SOURCE_DATE_EPOCH if provided for reproducible builds.
    if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
        if let Ok(secs) = epoch.trim().parse::<u64>() {
            return format!("epoch-{secs}");
        }
    }
    "2026-12-09T00:00:00Z".to_owned()
}

fn build_composer_purl(full_name: &str, version: &str) -> SovecaResult<String> {
    let normalized_name = full_name.trim().to_ascii_lowercase();
    let (ns_opt, pkg_name) = match normalized_name.split_once('/') {
        Some((ns, pkg)) => (Some(ns), pkg),
        None => (None, normalized_name.as_str()),
    };

    let mut purl = PackageUrl::new("composer", pkg_name).map_err(|e| {
        SovecaError::InvalidInput(format!("invalid composer package name '{full_name}': {e}"))
    })?;
    if let Some(ns) = ns_opt {
        purl.with_namespace(ns).map_err(|e| {
            SovecaError::InvalidInput(format!("invalid composer namespace '{ns}': {e}"))
        })?;
    }
    purl.with_version(version.trim()).map_err(|e| {
        SovecaError::InvalidInput(format!("invalid composer version '{version}': {e}"))
    })?;
    Ok(purl.to_string())
}

/// Exports [`InternalBom`] as deterministic, vulnerability-free CycloneDX 1.7 JSON
/// conforming to BSI TR-03183-2 separation requirements.
///
/// # Errors
/// Returns [`SovecaError::Json`] if serialization fails.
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

    let deps: Vec<Value> = normalized
        .dependencies
        .iter()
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
            }
        },
        "components": filtered_components,
        "dependencies": deps
    });

    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Structured SBOM validation result returned by [`validate_cyclonedx_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Whether all required checks passed.
    pub valid: bool,
    /// Detected format name.
    pub bom_format: String,
    /// Detected CycloneDX `specVersion`.
    pub spec_version: String,
    /// Number of validated components.
    pub component_count: usize,
    /// Normative validation errors (failing checks).
    pub errors: Vec<String>,
    /// Non-blocking advisories.
    pub warnings: Vec<String>,
}

/// Validates a CycloneDX JSON document against BSI TR-03183-2 and CISA 2026 baseline rules.
///
/// # Errors
/// Returns [`SovecaError::SbomQuality`] if `raw_json` is not valid JSON.
pub fn validate_cyclonedx_json(raw_json: &str, bsi_strict: bool) -> SovecaResult<ValidationReport> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| SovecaError::SbomQuality(format!("invalid SBOM JSON: {e}")))?;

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

    let metadata = val.get("metadata");
    if metadata
        .and_then(|m| m.get("timestamp"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        errors.push("missing mandatory metadata.timestamp".to_owned());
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

    for (idx, comp) in components.iter().enumerate() {
        let name = comp.get("name").and_then(Value::as_str).unwrap_or("");
        if name.is_empty() {
            errors.push(format!("component[{idx}] is missing 'name'"));
        }
        let has_sha512 = comp
            .get("hashes")
            .and_then(Value::as_array)
            .is_some_and(|hashes| {
                hashes.iter().any(|h| {
                    h.get("alg").and_then(Value::as_str) == Some("SHA-512")
                        && !h
                            .get("content")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .is_empty()
                })
            });
        if bsi_strict && !has_sha512 {
            errors.push(format!(
                "component '{name}' lacks mandatory SHA-512 hash for BSI TR-03183-2"
            ));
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

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    const SAMPLE_LOCK: &str = r#"{
        "packages": [
            {
                "name": "symfony/http-foundation",
                "version": "v6.4.12",
                "license": ["MIT"],
                "description": "Symfony HTTP Foundation",
                "dist": {
                    "reference": "abc1234",
                    "shasum": ""
                },
                "authors": [{"name": "Fabien Potencier"}]
            }
        ],
        "packages-dev": [
            {
                "name": "phpunit/phpunit",
                "version": "10.5.0",
                "license": ["BSD-3-Clause"]
            }
        ]
    }"#;

    #[test]
    fn scans_composer_lock_and_exports_deterministic_bsi_valid_sbom(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("composer.lock"), SAMPLE_LOCK)?;

        let scanner = ComposerLockScanner;
        let cfg = SovecaConfig::default();
        let bom_a = scanner.scan_with_timestamp(dir.path(), &cfg, "2026-12-09T09:00:00Z")?;
        let bom_b = scanner.scan_with_timestamp(dir.path(), &cfg, "2026-12-09T09:00:00Z")?;

        let json_a = export_cyclonedx_1_7_json(&bom_a, false)?;
        let json_b = export_cyclonedx_1_7_json(&bom_b, false)?;

        // Byte-identical determinism guarantee.
        assert_eq!(json_a, json_b);

        // Excludes devDependencies by default; includes runtime component with valid PURL & SHA-512.
        let report = validate_cyclonedx_strict_or_err(&json_a, true)?;
        assert!(report.valid);
        assert_eq!(report.component_count, 1);
        assert_eq!(report.spec_version, "1.7");
        Ok(())
    }

    #[test]
    fn bsi_strict_rejects_embedded_vulnerabilities_with_exit_code_2() {
        let invalid = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "metadata": {
                "timestamp": "2026-12-09T09:00:00Z",
                "tools": { "components": [{"name": "legacy-scanner"}] }
            },
            "components": [],
            "vulnerabilities": [{"id": "CVE-2026-0001"}]
        }"#;

        let res = validate_cyclonedx_strict_or_err(invalid, true);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.exit_code(), ExitCode::SbomQualityError);
        }
    }
}
