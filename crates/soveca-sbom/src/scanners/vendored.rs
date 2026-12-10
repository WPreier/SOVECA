// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Vendored JavaScript & CSS embedded frontend asset detector (`AP 4.2`):
//! 1. Physical SHA-256 hash DB match (built-in + optional `.soveca/vendored-hashes.json`)
//! 2. Linear header banner comment & `SPDX-License-Identifier` parser (first 8 KiB)
//! 3. Minified constant/AST token signatures & unambiguous versioned filenames

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use soveca_core::{
    ArtifactDigests, BomComponent, BomRelationship, ComponentScope, InternalBom, SovecaConfig,
    SovecaError, SovecaResult,
};
use uuid::Uuid;

use crate::util::{build_npm_purl, default_timestamp_utc, make_component, ComponentSpec};
use crate::{EcosystemKind, EcosystemScanner};

const MAX_ASSET_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WALKED_FILES: usize = 10_000;
const MAX_WALK_DEPTH: usize = 12;
const HEADER_INSPECT_BYTES: usize = 8192;

#[derive(Debug, Clone)]
struct HashDbRecord {
    name: String,
    version: String,
    license: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CustomHashJsonEntry {
    sha256: String,
    name: String,
    version: String,
    #[serde(default)]
    license: Option<String>,
}

/// Output fragment produced by scanning vendored JS/CSS assets.
#[derive(Debug, Default)]
pub struct VendoredScanOutput {
    pub components: Vec<BomComponent>,
    pub dependencies: Vec<BomRelationship>,
    pub seed_hashes: Vec<String>,
}

/// Embedded and vendored JS/CSS library detector for CMS/Shop themes and plugins.
#[derive(Debug, Default, Clone, Copy)]
pub struct VendoredAssetScanner;

impl VendoredAssetScanner {
    /// Returns `true` if `path` is an inspectable JS/CSS asset file or non-empty directory.
    #[must_use]
    pub fn can_scan(path: &Path) -> bool {
        if path.is_file() {
            return is_asset_extension(path);
        }
        path.is_dir()
    }

    /// Scans `path` for vendored JS/CSS libraries using bounded, ReDoS-free linear passes.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if a custom `.soveca/vendored-hashes.json` file is malformed.
    pub fn collect(&self, path: &Path) -> SovecaResult<VendoredScanOutput> {
        let mut out = VendoredScanOutput::default();
        if !path.exists() {
            return Ok(out);
        }

        let root_dir = if path.is_file() {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        let hash_db = load_hash_database(root_dir)?;

        if path.is_file() {
            if is_asset_extension(path) && !is_symlink(path) {
                inspect_asset_file(root_dir, path, &hash_db, &mut out)?;
            }
            return Ok(out);
        }

        let mut walked_files = 0usize;
        let mut files = Vec::new();
        collect_asset_files(path, 0, &mut walked_files, &mut files);
        files.sort();

        for file_path in files {
            inspect_asset_file(root_dir, &file_path, &hash_db, &mut out)?;
        }

        Ok(out)
    }

    /// Scans `path` into a standalone [`InternalBom`] with explicit UTC timestamp.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if scanning fails or no vendored assets are found.
    pub fn scan_with_timestamp(
        &self,
        path: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        let out = self.collect(path)?;
        if out.components.is_empty() {
            return Err(SovecaError::InvalidInput(format!(
                "no vendored JavaScript/CSS assets detected under '{}'",
                path.display()
            )));
        }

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
        bom.dependencies.push(BomRelationship {
            ref_id: format!("root-{}", config.product.name),
            depends_on: deps,
        });
        bom.canonicalize();
        Ok(bom)
    }
}

impl EcosystemScanner for VendoredAssetScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::VendoredAsset
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        self.scan_with_timestamp(project_root, config, &default_timestamp_utc())
    }
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
}

fn is_asset_extension(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        matches!(
            e.to_ascii_lowercase().as_str(),
            "js" | "mjs" | "cjs" | "css"
        )
    })
}

fn should_skip_dir(dir: &Path) -> bool {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".soveca-cache"
            | "fuzz"
    ) {
        return true;
    }
    if name == "vendor" {
        // Only skip Composer PHP `vendor/` directories; preserve `public/vendor/`, `assets/vendor/`, etc.
        return dir.join("autoload.php").is_file() || dir.join("composer/installed.json").is_file();
    }
    false
}

fn collect_asset_files(dir: &Path, depth: usize, walked: &mut usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_WALK_DEPTH || *walked >= MAX_WALKED_FILES || is_symlink(dir) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for p in paths {
        if *walked >= MAX_WALKED_FILES {
            break;
        }
        if is_symlink(&p) {
            continue;
        }
        if p.is_dir() {
            if !should_skip_dir(&p) {
                collect_asset_files(&p, depth + 1, walked, out);
            }
        } else if p.is_file() {
            *walked += 1;
            if is_asset_extension(&p) {
                out.push(p);
            }
        }
    }
}

fn load_hash_database(root_dir: &Path) -> SovecaResult<BTreeMap<String, HashDbRecord>> {
    let mut map = BTreeMap::new();
    let custom_path = root_dir.join(".soveca/vendored-hashes.json");
    if custom_path.is_file() && !is_symlink(&custom_path) {
        let meta = std::fs::metadata(&custom_path)?;
        if meta.len() <= 8 * 1024 * 1024 {
            let raw = std::fs::read_to_string(&custom_path)?;
            let parsed: Vec<CustomHashJsonEntry> = serde_json::from_str(&raw)?;
            for entry in parsed {
                let sha = entry.sha256.trim().to_ascii_lowercase();
                if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    map.insert(
                        sha,
                        HashDbRecord {
                            name: entry.name.trim().to_owned(),
                            version: entry.version.trim().to_owned(),
                            license: entry.license,
                        },
                    );
                }
            }
        }
    }
    Ok(map)
}

#[derive(Debug, Clone)]
struct DetectedAsset {
    name: String,
    version: String,
    license: Option<String>,
    method: &'static str,
}

fn inspect_asset_file(
    root_dir: &Path,
    file_path: &Path,
    hash_db: &BTreeMap<String, HashDbRecord>,
    out: &mut VendoredScanOutput,
) -> SovecaResult<()> {
    let meta = std::fs::metadata(file_path)?;
    if meta.len() == 0 || meta.len() > MAX_ASSET_FILE_BYTES {
        return Ok(());
    }
    let bytes = std::fs::read(file_path)?;
    let digests = ArtifactDigests::from_bytes(&bytes);

    let rel_display = file_path
        .strip_prefix(root_dir)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");

    let header_len = bytes.len().min(HEADER_INSPECT_BYTES);
    let header_str = String::from_utf8_lossy(&bytes[..header_len]);
    let spdx_header_license = extract_spdx_license(&header_str);

    let detected = if let Some(hit) = hash_db.get(&digests.sha256) {
        Some(DetectedAsset {
            name: hit.name.clone(),
            version: hit.version.clone(),
            license: hit.license.clone().or(spdx_header_license),
            method: "sha256-db",
        })
    } else if let Some(mut hit) = detect_header_banner(&header_str) {
        if hit.license.is_none() {
            hit.license = spdx_header_license;
        }
        Some(hit)
    } else {
        let full_text = String::from_utf8_lossy(&bytes);
        detect_minified_signature(&full_text).or_else(|| detect_filename_pattern(file_path))
    };

    let Some(mut hit) = detected else {
        return Ok(());
    };
    if hit.license.is_none() {
        hit.license = extract_spdx_license(&header_str);
    }

    let Ok(purl) = build_npm_purl(&hit.name, &hit.version) else {
        return Ok(());
    };
    let licenses = hit.license.map(|l| vec![l]).unwrap_or_default();
    let seed = format!("vendored|{}|{}|{}", hit.name, hit.version, digests.sha256);
    out.seed_hashes.push(digests.sha256.clone());

    out.components.push(make_component(ComponentSpec {
        name: hit.name,
        version: hit.version,
        purl,
        scope: ComponentScope::Bundled,
        licenses,
        supplier: None,
        description: Some(format!(
            "Vendored frontend asset (detection={}; path={rel_display})",
            hit.method
        )),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

fn extract_spdx_license(header: &str) -> Option<String> {
    if let Some(pos) = header.find("SPDX-License-Identifier:") {
        let rest = &header[pos + "SPDX-License-Identifier:".len()..];
        let end_line = rest.find(['\n', '\r', '*']).unwrap_or(rest.len());
        let token = rest[..end_line].trim().trim_end_matches("*/").trim();
        if !token.is_empty() && token.len() <= 64 {
            return Some(token.to_owned());
        }
    }
    if header.contains("Released under the MIT license")
        || header.contains("Licensed MIT")
        || header.contains("MIT License")
    {
        return Some("MIT".to_owned());
    }
    None
}

fn detect_header_banner(header: &str) -> Option<DetectedAsset> {
    let patterns: &[(&str, &str, Option<&str>)] = &[
        ("jQuery Migrate v", "jquery-migrate", Some("MIT")),
        ("jQuery UI - v", "jquery-ui", Some("MIT")),
        ("jQuery JavaScript Library v", "jquery", Some("MIT")),
        ("jQuery v", "jquery", Some("MIT")),
        ("Bootstrap v", "bootstrap", Some("MIT")),
        ("TinyMCE ", "tinymce", Some("MIT")),
        ("CKEditor ", "ckeditor", None),
        ("DataTables ", "datatables.net", Some("MIT")),
        ("Moment.js ", "moment", Some("MIT")),
        ("moment.js ", "moment", Some("MIT")),
        ("Lodash ", "lodash", Some("MIT")),
        ("Underscore.js ", "underscore", Some("MIT")),
        ("Vue.js v", "vue", Some("MIT")),
        ("React v", "react", Some("MIT")),
        ("DOMPurify ", "dompurify", Some("Apache-2.0 OR MPL-2.0")),
        ("Chart.js v", "chart.js", Some("MIT")),
        ("Select2 ", "select2", Some("MIT")),
        ("Swiper ", "swiper", Some("MIT")),
        ("Alpine.js v", "alpinejs", Some("MIT")),
        ("htmx.org v", "htmx.org", Some("BSD-0-Clause")),
        ("Handlebars v", "handlebars", Some("MIT")),
        ("Popper v", "@popperjs/core", Some("MIT")),
        ("SweetAlert2 v", "sweetalert2", Some("MIT")),
    ];

    for &(prefix, pkg_name, default_license) in patterns {
        if let Some(ver) = extract_semver_after_marker(header, prefix) {
            return Some(DetectedAsset {
                name: pkg_name.to_owned(),
                version: ver,
                license: default_license.map(ToOwned::to_owned),
                method: "header-banner",
            });
        }
    }
    None
}

fn detect_minified_signature(content: &str) -> Option<DetectedAsset> {
    if (content.contains("jQuery") || content.contains(".fn.")) && content.contains("jquery:") {
        if let Some(ver) = extract_quoted_semver_after_key(content, "jquery:") {
            return Some(DetectedAsset {
                name: "jquery".to_owned(),
                version: ver,
                license: Some("MIT".to_owned()),
                method: "minified-signature",
            });
        }
    }

    if (content.contains("Tooltip") || content.contains("bs.tooltip"))
        && content.contains("VERSION")
    {
        if let Some(ver) = extract_quoted_semver_after_key(content, "VERSION") {
            return Some(DetectedAsset {
                name: "bootstrap".to_owned(),
                version: ver,
                license: Some("MIT".to_owned()),
                method: "minified-signature",
            });
        }
    }

    if content.contains("__lodash_hash_undefined__") {
        if let Some(ver) = extract_quoted_semver_after_key(content, "VERSION") {
            return Some(DetectedAsset {
                name: "lodash".to_owned(),
                version: ver,
                license: Some("MIT".to_owned()),
                method: "minified-signature",
            });
        }
    }

    if content.contains("isMoment") {
        if let Some(ver) = extract_quoted_semver_after_key(content, ".version") {
            return Some(DetectedAsset {
                name: "moment".to_owned(),
                version: ver,
                license: Some("MIT".to_owned()),
                method: "minified-signature",
            });
        }
    }

    if content.contains("tinymce") && content.contains("majorVersion") {
        if let (Some(maj), Some(min)) = (
            extract_quoted_alnum_after_key(content, "majorVersion"),
            extract_quoted_alnum_after_key(content, "minorVersion"),
        ) {
            return Some(DetectedAsset {
                name: "tinymce".to_owned(),
                version: format!("{maj}.{min}"),
                license: Some("MIT".to_owned()),
                method: "minified-signature",
            });
        }
    }

    if content.contains("CKEDITOR") {
        if let Some(ver) = extract_quoted_semver_after_key(content, "version:") {
            return Some(DetectedAsset {
                name: "ckeditor".to_owned(),
                version: ver,
                license: None,
                method: "minified-signature",
            });
        }
    }

    if content.contains("DOMPurify") {
        if let Some(ver) = extract_quoted_semver_after_key(content, "version") {
            return Some(DetectedAsset {
                name: "dompurify".to_owned(),
                version: ver,
                license: Some("Apache-2.0 OR MPL-2.0".to_owned()),
                method: "minified-signature",
            });
        }
    }

    if let Some(ver) = extract_quoted_semver_after_key(content, "DataTable.version") {
        return Some(DetectedAsset {
            name: "datatables.net".to_owned(),
            version: ver,
            license: Some("MIT".to_owned()),
            method: "minified-signature",
        });
    }

    None
}

fn detect_filename_pattern(path: &Path) -> Option<DetectedAsset> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();
    let known: &[(&str, &str, Option<&str>)] = &[
        ("jquery-migrate-", "jquery-migrate", Some("MIT")),
        ("jquery-ui-", "jquery-ui", Some("MIT")),
        ("jquery-", "jquery", Some("MIT")),
        ("bootstrap-", "bootstrap", Some("MIT")),
        ("lodash-", "lodash", Some("MIT")),
        ("underscore-", "underscore", Some("MIT")),
        ("moment-", "moment", Some("MIT")),
        ("dompurify-", "dompurify", Some("Apache-2.0 OR MPL-2.0")),
        ("chart-", "chart.js", Some("MIT")),
        ("select2-", "select2", Some("MIT")),
        ("swiper-", "swiper", Some("MIT")),
        ("alpine-", "alpinejs", Some("MIT")),
        ("htmx-", "htmx.org", Some("BSD-0-Clause")),
        ("handlebars-", "handlebars", Some("MIT")),
        ("sweetalert2-", "sweetalert2", Some("MIT")),
        ("datatables-", "datatables.net", Some("MIT")),
    ];

    for &(prefix, pkg, lic) in known {
        if let Some(rest) = fname.strip_prefix(prefix) {
            if let Some(ver) = parse_leading_semver(rest) {
                return Some(DetectedAsset {
                    name: pkg.to_owned(),
                    version: ver,
                    license: lic.map(ToOwned::to_owned),
                    method: "filename-pattern",
                });
            }
        }
    }
    None
}

fn extract_semver_after_marker(text: &str, marker: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(idx) = text[pos..].find(marker) {
        let after = &text[pos + idx + marker.len()..];
        let trimmed = after.trim_start_matches([' ', '-', 'v', 'V', '@']);
        if let Some(ver) = parse_leading_semver(trimmed) {
            return Some(ver);
        }
        pos += idx + marker.len();
        if pos >= text.len() {
            break;
        }
    }
    None
}

fn extract_quoted_semver_after_key(text: &str, key: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(idx) = text[pos..].find(key) {
        let mut cursor = pos + idx + key.len();
        let bytes = text.as_bytes();
        // Skip optional separator (`:`, `=`) and spaces.
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b':' | b'=') {
            cursor += 1;
        }
        if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
            let quote = bytes[cursor];
            cursor += 1;
            let start = cursor;
            while cursor < bytes.len() && bytes[cursor] != quote && cursor - start < 48 {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == quote {
                if let Some(candidate) = text.get(start..cursor) {
                    if let Some(ver) = parse_leading_semver(candidate.trim()) {
                        if ver.len() == candidate.trim().len() {
                            return Some(ver);
                        }
                    }
                }
            }
        }
        pos += idx + key.len();
        if pos >= text.len() {
            break;
        }
    }
    None
}

fn extract_quoted_alnum_after_key(text: &str, key: &str) -> Option<String> {
    let idx = text.find(key)?;
    let mut cursor = idx + key.len();
    let bytes = text.as_bytes();
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b':' | b'=') {
        cursor += 1;
    }
    if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
        let quote = bytes[cursor];
        cursor += 1;
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor] != quote && cursor - start < 24 {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == quote {
            let val = text.get(start..cursor)?.trim();
            if !val.is_empty()
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn parse_leading_semver(slice: &str) -> Option<String> {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    let mut dots = 0usize;
    let mut had_digit = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            had_digit = true;
            i += 1;
        } else if b == b'.' && had_digit {
            // Stop before `.min.` or `.js` / `.css` file suffixes.
            if slice[i..].starts_with(".min.")
                || slice[i..].starts_with(".js")
                || slice[i..].starts_with(".mjs")
                || slice[i..].starts_with(".css")
            {
                break;
            }
            dots += 1;
            had_digit = false;
            i += 1;
        } else if b == b'-' && had_digit && dots >= 1 {
            if slice[i..].starts_with("-beta")
                || slice[i..].starts_with("-alpha")
                || slice[i..].starts_with("-rc")
            {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'-')
                {
                    if slice[i..].starts_with(".min.")
                        || slice[i..].starts_with(".js")
                        || slice[i..].starts_with(".css")
                    {
                        break;
                    }
                    i += 1;
                }
            }
            break;
        } else {
            break;
        }
    }

    if dots == 0 {
        return None;
    }
    let token = slice[..i].trim_end_matches('.');
    if token.matches('.').count() >= 1 && token.bytes().any(|b| b.is_ascii_digit()) {
        Some(token.to_owned())
    } else {
        None
    }
}
