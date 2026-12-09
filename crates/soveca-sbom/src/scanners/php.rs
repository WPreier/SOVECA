// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Deterministic PHP ecosystem scanners:
//! - `composer.lock` (runtime, dev, transitive `require` edges)
//! - `vendor/composer/installed.json` (Composer v1 & v2)
//! - `composer.json` (packages, `php`, `ext-*` extensions, `cweagans/composer-patches`)
//! - `.phar` archives (real file SHA-256 / SHA-512 with size guard)

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use soveca_core::{
    ArtifactDigests, BomComponent, BomRelationship, ComponentScope, InternalBom, SovecaConfig,
    SovecaError, SovecaResult,
};
use uuid::Uuid;

use crate::util::{
    build_composer_purl, build_purl, default_timestamp_utc, make_component,
    normalize_version_constraint, ComponentSpec,
};
use crate::{EcosystemKind, EcosystemScanner};

/// Maximum `.phar` file size read into memory (64 MiB) to guard against resource exhaustion.
const MAX_PHAR_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ComposerLock {
    #[serde(default)]
    packages: Vec<ComposerPackage>,
    #[serde(rename = "packages-dev", default)]
    packages_dev: Vec<ComposerPackage>,
    #[serde(default)]
    platform: BTreeMap<String, String>,
    #[serde(rename = "platform-overrides", default)]
    platform_overrides: BTreeMap<String, String>,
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
    #[serde(default)]
    require: BTreeMap<String, String>,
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

#[derive(Debug, Deserialize)]
struct InstalledV2 {
    #[serde(default)]
    packages: Vec<ComposerPackage>,
    #[serde(rename = "dev-package-names", default)]
    dev_package_names: Vec<String>,
}

/// Output fragment produced by scanning PHP files before BOM assembly.
#[derive(Debug, Default)]
pub struct PhpScanOutput {
    pub components: Vec<BomComponent>,
    pub dependencies: Vec<BomRelationship>,
    pub seed_hashes: Vec<String>,
}

/// Deterministic PHP `composer.lock` scanner (preserved for backwards compatibility).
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

        let mut output = PhpScanOutput::default();
        let patches = lock_path
            .parent()
            .map(|p| p.join("composer.json"))
            .filter(|p| p.is_file())
            .and_then(|p| std::fs::read(&p).ok())
            .map(|b| extract_composer_patches(&b))
            .unwrap_or_default();

        scan_composer_lock_file(&lock_path, &patches, &mut output)?;
        assemble_php_bom(output, config, created_at_utc)
    }
}

impl EcosystemScanner for ComposerLockScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::PhpComposer
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        let now_utc = default_timestamp_utc();
        self.scan_with_timestamp(project_root, config, &now_utc)
    }
}

/// Comprehensive PHP ecosystem scanner (`composer.lock`, `installed.json`, `composer.json`,
/// `ext-*` platform extensions, `composer-patches`, and `.phar` archives).
#[derive(Debug, Default, Clone, Copy)]
pub struct PhpScanner;

impl PhpScanner {
    /// Returns `true` if `path` is a PHP manifest/lockfile/phar or a directory containing one.
    #[must_use]
    pub fn can_scan(path: &Path) -> bool {
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            return matches!(name, "composer.lock" | "composer.json" | "installed.json")
                || name.ends_with(".phar");
        }
        path.join("composer.lock").is_file()
            || path.join("vendor/composer/installed.json").is_file()
            || path.join("composer.json").is_file()
            || has_phar_files(path)
    }

    /// Collects all PHP components and relationships found under `path`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if a detected PHP manifest or lockfile is malformed.
    pub fn collect(&self, path: &Path) -> SovecaResult<PhpScanOutput> {
        let mut out = PhpScanOutput::default();

        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            match name {
                "composer.lock" => {
                    let patches = path
                        .parent()
                        .map(|p| p.join("composer.json"))
                        .filter(|p| p.is_file())
                        .and_then(|p| std::fs::read(&p).ok())
                        .map(|b| extract_composer_patches(&b))
                        .unwrap_or_default();
                    scan_composer_lock_file(path, &patches, &mut out)?;
                }
                "installed.json" => {
                    scan_installed_json_file(path, &BTreeMap::new(), &mut out)?;
                }
                "composer.json" => {
                    scan_composer_json_file(path, true, &mut out)?;
                }
                other if other.ends_with(".phar") => {
                    scan_phar_file(path, &mut out)?;
                }
                _ => {}
            }
            return Ok(out);
        }

        let composer_json = path.join("composer.json");
        let patches = if composer_json.is_file() {
            let bytes = std::fs::read(&composer_json)?;
            extract_composer_patches(&bytes)
        } else {
            BTreeMap::new()
        };

        let lock_path = path.join("composer.lock");
        let installed_path = path.join("vendor/composer/installed.json");

        let has_lock_or_installed = if lock_path.is_file() {
            scan_composer_lock_file(&lock_path, &patches, &mut out)?;
            true
        } else if installed_path.is_file() {
            scan_installed_json_file(&installed_path, &patches, &mut out)?;
            true
        } else {
            false
        };

        // Always read composer.json for PHP extensions (`ext-*`) and patches; if no lockfile
        // existed, also include declared packages from `require` / `require-dev`.
        if composer_json.is_file() {
            scan_composer_json_file(&composer_json, !has_lock_or_installed, &mut out)?;
        }

        // Scan `.phar` archives in project root and `bin/`.
        for phar in find_phar_files(path) {
            scan_phar_file(&phar, &mut out)?;
        }

        Ok(out)
    }

    /// Scans `path` into a standalone [`InternalBom`] with an explicit deterministic timestamp.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if no PHP files exist or parsing fails.
    pub fn scan_with_timestamp(
        &self,
        path: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        let out = self.collect(path)?;
        if out.components.is_empty() && out.seed_hashes.is_empty() {
            return Err(SovecaError::InvalidInput(format!(
                "no PHP composer or PHAR files found under '{}'",
                path.display()
            )));
        }
        assemble_php_bom(out, config, created_at_utc)
    }
}

impl EcosystemScanner for PhpScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::PhpComposer
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        self.scan_with_timestamp(project_root, config, &default_timestamp_utc())
    }
}

fn assemble_php_bom(
    out: PhpScanOutput,
    config: &SovecaConfig,
    created_at_utc: &str,
) -> SovecaResult<InternalBom> {
    let seed = format!(
        "{}|{}|{}",
        config.product.name,
        config.product.version,
        out.seed_hashes.join("|")
    );
    let serial_uuid = Uuid::new_v5(&Uuid::NAMESPACE_URL, seed.as_bytes());

    let mut bom = InternalBom {
        serial_number: format!("urn:uuid:{serial_uuid}"),
        spec_version: "1.7".to_owned(),
        created_at_utc: created_at_utc.to_owned(),
        tool_name: "soveca".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        manufacturer: config.product.manufacturer.clone(),
        authors: config.product.authors.clone(),
        components: out.components,
        dependencies: out.dependencies,
    };
    bom.canonicalize();

    let deps: Vec<String> = bom
        .components
        .iter()
        .filter(|c| c.scope != ComponentScope::Dev)
        .map(|c| c.bom_ref.clone())
        .collect();
    let root_ref = format!("root-{}", config.product.name);
    bom.dependencies.push(BomRelationship {
        ref_id: root_ref,
        depends_on: deps,
    });
    bom.canonicalize();
    Ok(bom)
}

fn scan_composer_lock_file(
    lock_path: &Path,
    patches: &BTreeMap<String, Vec<String>>,
    out: &mut PhpScanOutput,
) -> SovecaResult<()> {
    let lock_bytes = std::fs::read(lock_path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(&lock_bytes).sha256);
    let parsed: ComposerLock = serde_json::from_slice(&lock_bytes)?;

    let mut name_to_ref: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_edges: Vec<(String, BTreeMap<String, String>)> = Vec::new();

    let mut ingest = |pkgs: Vec<ComposerPackage>, scope: ComponentScope| -> SovecaResult<()> {
        for pkg in pkgs {
            let normalized_key = pkg.name.trim().to_ascii_lowercase();
            let comp = composer_pkg_to_component(&pkg, scope, patches)?;
            name_to_ref.insert(normalized_key, comp.bom_ref.clone());
            if !pkg.require.is_empty() {
                pending_edges.push((comp.bom_ref.clone(), pkg.require));
            }
            out.components.push(comp);
        }
        Ok(())
    };

    ingest(parsed.packages, ComponentScope::Runtime)?;
    ingest(parsed.packages_dev, ComponentScope::Dev)?;

    for (raw_name, constraint) in &parsed.platform {
        let lower = raw_name.trim().to_ascii_lowercase();
        if let Some(ext) = lower.strip_prefix("ext-") {
            let effective_ver = parsed
                .platform_overrides
                .get(raw_name)
                .map(|v| normalize_version_constraint(v))
                .unwrap_or_else(|| normalize_version_constraint(constraint));
            let comp_name = format!("php-ext-{ext}");
            let purl = build_purl("generic", None, &comp_name, &effective_ver)?;
            let seed = format!("composer-lock-platform|{comp_name}|{effective_ver}");
            out.components.push(make_component(ComponentSpec {
                name: comp_name,
                version: effective_ver,
                purl,
                scope: ComponentScope::Runtime,
                licenses: vec!["PHP-3.01".to_owned()],
                supplier: Some("The PHP Group".to_owned()),
                description: Some("Required PHP platform extension from composer.lock".to_owned()),
                explicit_sha256: None,
                explicit_sha512: None,
                digest_seed: &seed,
            }));
        }
    }

    for (ref_id, reqs) in pending_edges {
        let mut depends_on = Vec::new();
        for dep_name in reqs.keys() {
            let key = dep_name.trim().to_ascii_lowercase();
            if let Some(target_ref) = name_to_ref.get(&key) {
                depends_on.push(target_ref.clone());
            }
        }
        if !depends_on.is_empty() {
            out.dependencies
                .push(BomRelationship { ref_id, depends_on });
        }
    }

    Ok(())
}

fn scan_installed_json_file(
    installed_path: &Path,
    patches: &BTreeMap<String, Vec<String>>,
    out: &mut PhpScanOutput,
) -> SovecaResult<()> {
    let bytes = std::fs::read(installed_path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(&bytes).sha256);

    let val: Value = serde_json::from_slice(&bytes)?;
    let (pkgs, dev_names): (Vec<ComposerPackage>, BTreeSet<String>) = if val.is_array() {
        (serde_json::from_value(val)?, BTreeSet::new())
    } else {
        let v2: InstalledV2 = serde_json::from_value(val)?;
        let dev_set = v2
            .dev_package_names
            .into_iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();
        (v2.packages, dev_set)
    };

    for pkg in pkgs {
        let scope = if dev_names.contains(&pkg.name.to_ascii_lowercase()) {
            ComponentScope::Dev
        } else {
            ComponentScope::Runtime
        };
        out.components
            .push(composer_pkg_to_component(&pkg, scope, patches)?);
    }

    Ok(())
}

fn scan_composer_json_file(
    manifest_path: &Path,
    include_packages: bool,
    out: &mut PhpScanOutput,
) -> SovecaResult<()> {
    let bytes = std::fs::read(manifest_path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(&bytes).sha256);
    let val: Value = serde_json::from_slice(&bytes)?;
    let patches = extract_composer_patches(&bytes);

    let mut process_map = |field: &str, scope: ComponentScope| -> SovecaResult<()> {
        let Some(map) = val.get(field).and_then(Value::as_object) else {
            return Ok(());
        };
        for (raw_name, raw_ver) in map {
            let ver_str = raw_ver.as_str().unwrap_or("*");
            let norm_ver = normalize_version_constraint(ver_str);
            let lower = raw_name.trim().to_ascii_lowercase();

            if let Some(ext_name) = lower.strip_prefix("ext-") {
                let purl = build_purl("generic", Some("php-ext"), ext_name, &norm_ver)?;
                let seed = format!("php-ext|{ext_name}|{ver_str}");
                out.components.push(make_component(ComponentSpec {
                    name: format!("ext-{ext_name}"),
                    version: norm_ver,
                    purl,
                    scope,
                    licenses: vec!["PHP-3.01".to_owned()],
                    supplier: Some("The PHP Group".to_owned()),
                    description: Some(format!("PHP runtime extension requirement ({ver_str})")),
                    explicit_sha256: None,
                    explicit_sha512: None,
                    digest_seed: &seed,
                }));
                continue;
            }

            if lower == "php" || lower.starts_with("lib-") || lower.starts_with("composer-") {
                continue;
            }

            if !include_packages || !lower.contains('/') {
                continue;
            }

            let purl = build_composer_purl(&lower, &norm_ver)?;
            let mut desc = format!("Declared in composer.json ({ver_str})");
            if let Some(pkg_patches) = patches.get(&lower) {
                desc.push_str(&format!("; composer-patches: {}", pkg_patches.join(", ")));
            }
            let seed = format!("composer-json|{lower}|{ver_str}");
            out.components.push(make_component(ComponentSpec {
                name: lower,
                version: norm_ver,
                purl,
                scope,
                licenses: Vec::new(),
                supplier: None,
                description: Some(desc),
                explicit_sha256: None,
                explicit_sha512: None,
                digest_seed: &seed,
            }));
        }
        Ok(())
    };

    process_map("require", ComponentScope::Runtime)?;
    process_map("require-dev", ComponentScope::Dev)?;
    Ok(())
}

fn composer_pkg_to_component(
    pkg: &ComposerPackage,
    scope: ComponentScope,
    patches: &BTreeMap<String, Vec<String>>,
) -> SovecaResult<BomComponent> {
    let purl = build_composer_purl(&pkg.name, &pkg.version)?;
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
    let canonical_seed = format!(
        "composer|{}|{}|{}|{}",
        pkg.name, pkg.version, ref_hint, shasum_hint
    );
    let supplier = pkg.authors.first().and_then(|a| a.name.clone());

    let mut description = pkg.description.clone();
    let lower = pkg.name.trim().to_ascii_lowercase();
    if let Some(pkg_patches) = patches.get(&lower) {
        let patch_note = format!("[composer-patches: {}]", pkg_patches.join(", "));
        description = Some(match description {
            Some(d) => format!("{d} {patch_note}"),
            None => patch_note,
        });
    }

    Ok(make_component(ComponentSpec {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        purl,
        scope,
        licenses: pkg.license.clone(),
        supplier,
        description,
        explicit_sha256: None,
        explicit_sha512: None,
        digest_seed: &canonical_seed,
    }))
}

/// Extracts `extra.patches` entries configured for `cweagans/composer-patches`.
#[must_use]
pub fn extract_composer_patches(composer_json_bytes: &[u8]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Ok(val) = serde_json::from_slice::<Value>(composer_json_bytes) else {
        return out;
    };
    let Some(patches_obj) = val
        .get("extra")
        .and_then(|e| e.get("patches"))
        .and_then(Value::as_object)
    else {
        return out;
    };
    for (pkg, patch_map) in patches_obj {
        let mut entries = Vec::new();
        if let Some(obj) = patch_map.as_object() {
            for (desc, target) in obj {
                let t = target.as_str().unwrap_or("");
                entries.push(format!("{desc} ({t})"));
            }
        } else if let Some(arr) = patch_map.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    entries.push(s.to_owned());
                }
            }
        }
        if !entries.is_empty() {
            entries.sort();
            out.insert(pkg.trim().to_ascii_lowercase(), entries);
        }
    }
    out
}

fn has_phar_files(root: &Path) -> bool {
    !find_phar_files(root).is_empty()
}

fn find_phar_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in [root.to_path_buf(), root.join("bin")] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("phar"))
            {
                found.push(p);
            }
        }
    }
    found.sort();
    found
}

fn scan_phar_file(phar_path: &Path, out: &mut PhpScanOutput) -> SovecaResult<()> {
    let meta = std::fs::metadata(phar_path)?;
    if meta.len() > MAX_PHAR_BYTES {
        return Err(SovecaError::InvalidInput(format!(
            "PHAR archive '{}' exceeds 64 MiB safety limit ({} bytes)",
            phar_path.display(),
            meta.len()
        )));
    }
    let bytes = std::fs::read(phar_path)?;
    let digests = ArtifactDigests::from_bytes(&bytes);
    out.seed_hashes.push(digests.sha256.clone());

    let stem = phar_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown-phar")
        .to_ascii_lowercase();
    let version = extract_phar_version_hint(&bytes)
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let purl = build_purl("generic", Some("phar"), &stem, &version)?;
    let seed = format!("phar|{stem}|{}", digests.sha256);

    out.components.push(make_component(ComponentSpec {
        name: format!("{stem}.phar"),
        version,
        purl,
        scope: ComponentScope::Bundled,
        licenses: Vec::new(),
        supplier: None,
        description: Some("Bundled PHP PHAR executable archive".to_owned()),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

fn extract_phar_version_hint(bytes: &[u8]) -> Option<String> {
    // Inspect only the ASCII stub prefix (up to 4 KiB) for `@version` or `VERSION = '...'`.
    let prefix_len = bytes.len().min(4096);
    let prefix = String::from_utf8_lossy(&bytes[..prefix_len]);
    for line in prefix.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("* @version") {
            let v = rest.trim();
            if !v.is_empty() && v.len() <= 32 {
                return Some(v.to_owned());
            }
        }
        if trimmed.contains("VERSION") && trimmed.contains('=') {
            if let Some((_, rhs)) = trimmed.split_once('=') {
                let cleaned = rhs
                    .trim()
                    .trim_end_matches(';')
                    .trim()
                    .trim_matches(['\'', '"']);
                if !cleaned.is_empty()
                    && cleaned.len() <= 32
                    && cleaned
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_digit() || c == 'v')
                {
                    return Some(cleaned.to_owned());
                }
            }
        }
    }
    None
}
