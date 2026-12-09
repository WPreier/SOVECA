// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Canonical internal models for BOM, VEX, EU CRA metadata, and digests.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::error::SovecaError;

/// Canonical EU Cyber Resilience Act (CRA) manufacturer details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManufacturerInfo {
    /// Legal name of the manufacturer.
    pub name: String,
    /// Full postal address per CRA Art. 13(15).
    pub postal_address: String,
    /// Official manufacturer URL.
    pub website: String,
    /// Security & compliance contact email.
    pub email: String,
    /// Security & regulatory emergency phone number.
    pub phone: String,
    /// CSAF provider base URL.
    pub csaf_base_url: String,
}

impl ManufacturerInfo {
    /// Returns the default manufacturer profile for Wolfgang Preier / PPC.
    #[must_use]
    pub fn default_manufacturer() -> Self {
        Self {
            name: "Wolfgang Preier".to_owned(),
            postal_address: "Sportplatzgasse 3, 7441 Pilgersdorf, Austria".to_owned(),
            website: "https://www.ppc.at".to_owned(),
            email: "preier@ppc.at".to_owned(),
            phone: "+43 664 8585826".to_owned(),
            csaf_base_url: "https://www.ppc.at/.well-known/csaf/".to_owned(),
        }
    }
}

impl Default for ManufacturerInfo {
    fn default() -> Self {
        Self::default_manufacturer()
    }
}

/// Product classification under EU CRA Art. 6–8 and Implementing Regulation (EU) 2025/2392.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CraCategory {
    /// Standard product with digital elements (self-assessment allowed).
    #[default]
    Standard,
    /// Important product Class I (CRA Annex III Part I).
    ImportantClass1,
    /// Important product Class II (CRA Annex III Part II).
    ImportantClass2,
    /// Critical product (CRA Annex IV).
    Critical,
}

impl fmt::Display for CraCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Standard => "standard",
            Self::ImportantClass1 => "important_class_1",
            Self::ImportantClass2 => "important_class_2",
            Self::Critical => "critical",
        };
        f.write_str(label)
    }
}

/// Output language for bilingual CRA dossiers and Article 14 incident reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReportLanguage {
    /// German (`de`).
    De,
    /// English (`en`).
    #[default]
    En,
}

impl FromStr for ReportLanguage {
    type Err = SovecaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "de" | "de-at" | "de-de" | "german" => Ok(Self::De),
            "en" | "en-us" | "en-gb" | "english" => Ok(Self::En),
            other => Err(SovecaError::InvalidInput(format!(
                "unsupported report language '{other}', expected 'de' or 'en'"
            ))),
        }
    }
}

impl fmt::Display for ReportLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::De => f.write_str("de"),
            Self::En => f.write_str("en"),
        }
    }
}

/// Cryptographic digest pair (`SHA-256` and `SHA-512` lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDigests {
    /// Lowercase hexadecimal SHA-256 digest.
    pub sha256: String,
    /// Lowercase hexadecimal SHA-512 digest (required by BSI TR-03183-2).
    pub sha512: String,
}

impl ArtifactDigests {
    /// Computes deterministic SHA-256 and SHA-512 digests over raw artifact bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut h256 = Sha256::new();
        h256.update(bytes);
        let sha256 = hex::encode(h256.finalize());

        let mut h512 = Sha512::new();
        h512.update(bytes);
        let sha512 = hex::encode(h512.finalize());

        Self { sha256, sha512 }
    }
}

/// Deployment scope of a software dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ComponentScope {
    /// Shipped and active at runtime in production.
    #[default]
    Runtime,
    /// Development/test-only dependency (`require-dev`, `devDependencies`).
    Dev,
    /// Optional runtime dependency.
    Optional,
    /// Bundled or vendored asset without separate lockfile entry.
    Bundled,
}

/// Normalized software component inside [`InternalBom`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomComponent {
    /// Deterministic CycloneDX/SPDX reference ID.
    pub bom_ref: String,
    /// Component name (e.g., `symfony/http-foundation`).
    pub name: String,
    /// Normalized component version.
    pub version: String,
    /// Canonical Package URL (`pkg:...`).
    pub purl: String,
    /// Dependency deployment scope.
    pub scope: ComponentScope,
    /// Validated SPDX license IDs or expressions.
    pub licenses: Vec<String>,
    /// Optional SHA-256 archive/file digest.
    pub sha256: Option<String>,
    /// Optional SHA-512 archive/file digest.
    pub sha512: Option<String>,
    /// Upstream supplier or publisher.
    pub supplier: Option<String>,
    /// Short human description.
    pub description: Option<String>,
}

/// Directed dependency graph edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomRelationship {
    /// Subject component `bom_ref`.
    pub ref_id: String,
    /// Direct dependencies of `ref_id`.
    pub depends_on: Vec<String>,
}

/// Canonical lossless SBOM representation decoupled from output wire formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalBom {
    /// URN UUID for the BOM document (`urn:uuid:...`).
    pub serial_number: String,
    /// Target format version metadata (`1.7`).
    pub spec_version: String,
    /// Deterministic RFC 3339 timestamp string (`YYYY-MM-DDTHH:MM:SSZ`).
    pub created_at_utc: String,
    /// Generating tool name (`soveca`).
    pub tool_name: String,
    /// Generating tool SemVer.
    pub tool_version: String,
    /// CRA manufacturer identity.
    pub manufacturer: ManufacturerInfo,
    /// SBOM authors.
    pub authors: Vec<String>,
    /// Deduplicated, sorted software components.
    pub components: Vec<BomComponent>,
    /// Dependency graph edges.
    pub dependencies: Vec<BomRelationship>,
}

impl InternalBom {
    /// Sorts components, licenses, and dependency edges deterministically and deduplicates by PURL.
    pub fn canonicalize(&mut self) {
        let mut by_purl: BTreeMap<String, BomComponent> = BTreeMap::new();
        for mut comp in self.components.drain(..) {
            comp.licenses.sort();
            comp.licenses.dedup();
            let key = comp.purl.clone();
            if let Some(existing) = by_purl.get_mut(&key) {
                // Runtime scope always takes precedence over Dev if referenced in both places.
                if comp.scope < existing.scope {
                    existing.scope = comp.scope;
                }
                if existing.sha256.is_none() {
                    existing.sha256 = comp.sha256;
                }
                if existing.sha512.is_none() {
                    existing.sha512 = comp.sha512;
                }
            } else {
                by_purl.insert(key, comp);
            }
        }
        self.components = by_purl.into_values().collect();
        self.components.sort_by(|a, b| {
            a.purl
                .cmp(&b.purl)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.version.cmp(&b.version))
        });

        for rel in &mut self.dependencies {
            rel.depends_on.sort();
            rel.depends_on.dedup();
        }
        self.dependencies.sort_by(|a, b| a.ref_id.cmp(&b.ref_id));
    }
}

/// Standard VEX vulnerability status values (OpenVEX / CSAF / CycloneDX VEX).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    /// Component or vulnerable code is confirmed not exploitable in this deployment.
    NotAffected,
    /// Vulnerability is reachable and actionable.
    Affected,
    /// Patched or upgraded version addresses the vulnerability.
    Fixed,
    /// Cannot yet rule out reachability (conservative fallback for dynamic dispatch).
    UnderInvestigation,
}

/// Machine-readable justification required when [`VexStatus::NotAffected`] is asserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexJustification {
    /// Vulnerable component is not present in the deployable artifact (e.g., dev-only).
    ComponentNotPresent,
    /// Vulnerable code is absent from the shipped build/version.
    VulnerableCodeNotPresent,
    /// Vulnerable function/symbol cannot be reached from any application entrypoint.
    VulnerableCodeNotInExecutePath,
    /// Configuration or environmental hardening blocks exploitation.
    InlineMitigationsAlreadyExist,
    /// Inputs cannot reach the vulnerable path under attacker control.
    VulnerableCodeCannotBeControlledByAdversary,
}

/// Individual VEX evaluation statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStatement {
    /// CVE or ENISA EUVD identifier (e.g., `CVE-2026-12345`).
    pub vulnerability_id: String,
    /// Target component PURL(s).
    pub products: Vec<String>,
    /// VEX determination status.
    pub status: VexStatus,
    /// Justification (mandatory if `status == VexStatus::NotAffected`).
    pub justification: Option<VexJustification>,
    /// Human-readable technical evidence (callstack, config key, patch SHA-256).
    pub impact_statement: String,
    /// Assessment timestamp (RFC 3339 UTC).
    pub timestamp_utc: String,
}

/// Canonical VEX document container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalVex {
    /// Document IRI / identifier.
    pub id: String,
    /// Author string.
    pub author: String,
    /// Publication / generation timestamp (RFC 3339 UTC).
    pub timestamp_utc: String,
    /// VEX statements.
    pub statements: Vec<VexStatement>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_deterministic_and_non_empty() {
        let a = ArtifactDigests::from_bytes(b"soveca-cra-test");
        let b = ArtifactDigests::from_bytes(b"soveca-cra-test");
        assert_eq!(a, b);
        assert_eq!(a.sha256.len(), 64);
        assert_eq!(a.sha512.len(), 128);
    }

    #[test]
    fn canonicalize_sorts_and_prefers_runtime_over_dev() {
        let mut bom = InternalBom {
            serial_number: "urn:uuid:00000000-0000-0000-0000-000000000001".to_owned(),
            spec_version: "1.7".to_owned(),
            created_at_utc: "2026-12-09T00:00:00Z".to_owned(),
            tool_name: "soveca".to_owned(),
            tool_version: "0.1.0".to_owned(),
            manufacturer: ManufacturerInfo::default(),
            authors: vec!["Wolfgang Preier <preier@ppc.at>".to_owned()],
            components: vec![
                BomComponent {
                    bom_ref: "b".to_owned(),
                    name: "zeta/pkg".to_owned(),
                    version: "1.0.0".to_owned(),
                    purl: "pkg:composer/zeta/pkg@1.0.0".to_owned(),
                    scope: ComponentScope::Runtime,
                    licenses: vec!["MIT".to_owned(), "Apache-2.0".to_owned(), "MIT".to_owned()],
                    sha256: None,
                    sha512: None,
                    supplier: None,
                    description: None,
                },
                BomComponent {
                    bom_ref: "a-dev".to_owned(),
                    name: "alpha/pkg".to_owned(),
                    version: "2.0.0".to_owned(),
                    purl: "pkg:composer/alpha/pkg@2.0.0".to_owned(),
                    scope: ComponentScope::Dev,
                    licenses: vec!["MIT".to_owned()],
                    sha256: None,
                    sha512: None,
                    supplier: None,
                    description: None,
                },
                BomComponent {
                    bom_ref: "a-rt".to_owned(),
                    name: "alpha/pkg".to_owned(),
                    version: "2.0.0".to_owned(),
                    purl: "pkg:composer/alpha/pkg@2.0.0".to_owned(),
                    scope: ComponentScope::Runtime,
                    licenses: vec!["MIT".to_owned()],
                    sha256: Some("abc".to_owned()),
                    sha512: None,
                    supplier: None,
                    description: None,
                },
            ],
            dependencies: Vec::new(),
        };

        bom.canonicalize();
        assert_eq!(bom.components.len(), 2);
        assert_eq!(bom.components[0].purl, "pkg:composer/alpha/pkg@2.0.0");
        assert_eq!(bom.components[0].scope, ComponentScope::Runtime);
        assert_eq!(bom.components[0].sha256.as_deref(), Some("abc"));
        assert_eq!(bom.components[1].licenses, vec!["Apache-2.0", "MIT"]);
    }
}
