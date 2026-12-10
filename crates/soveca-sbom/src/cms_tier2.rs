// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Tier-2 CMS, E-Commerce, and Collaboration platform adapters (`AP 4.1`):
//! - **TYPO3 CMS** (`composer.json`, `PackageStates.php`, `ext_emconf.php`)
//! - **Magento 2 / Adobe Commerce** (`app/etc/config.php`, `app/code/*/etc/module.xml`, `patches/`)
//! - **Drupal (10/11)** (`core/lib/Drupal.php`, `*.info.yml`, `recipe.yml`)
//! - **Joomla CMS** (`administrator/manifests/files/joomla.xml`, packages, templates)
//! - **PrestaShop** (`config/defines.inc.php`, `modules/*/config.xml`)
//! - **Nextcloud** (`version.php` `$OC_VersionString`, `apps/*/appinfo/info.xml`)

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use soveca_core::{ArtifactDigests, ComponentScope, InternalBom, SovecaResult};

use crate::cms::{extract_json_licenses, extract_php_string_var, extract_simple_xml_tag};
use crate::util::{build_composer_purl, build_purl, make_component, ComponentSpec};
use crate::{CmsAdapter, CmsStackKind};

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 4;

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
}

fn read_bounded_bytes(path: &Path) -> SovecaResult<Option<Vec<u8>>> {
    if !path.is_file() || is_symlink(path) {
        return Ok(None);
    }
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_MANIFEST_BYTES {
        return Ok(None);
    }
    Ok(Some(std::fs::read(path)?))
}

pub(crate) fn file_mentions_any(path: &Path, needles: &[&str]) -> bool {
    let Ok(Some(bytes)) = read_bounded_bytes(path) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    needles.iter().any(|needle| text.contains(needle))
}

fn sorted_child_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && !is_symlink(p))
        .collect();
    dirs.sort();
    dirs
}

fn dir_has_child_file(dir: &Path, filename: &str) -> bool {
    sorted_child_dirs(dir)
        .into_iter()
        .any(|sub| sub.join(filename).is_file() && !is_symlink(&sub.join(filename)))
}

fn slugify_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "component".to_owned()
    } else {
        out
    }
}

/// Parses PHP single- or double-quoted `define('CONST', 'val')` declarations linearly.
pub(crate) fn extract_php_define(content: &str, const_name: &str) -> Option<String> {
    let bytes = content.as_bytes();
    let mut pos = 0usize;
    while let Some(idx) = content[pos..].find("define") {
        let abs = pos + idx;
        let rest = &content[abs + 6..];
        let after_ws = rest.trim_start();
        if let Some(after_paren) = after_ws.strip_prefix('(') {
            let trimmed = after_paren.trim_start();
            if let Some(quote) = trimmed.chars().next().filter(|c| *c == '\'' || *c == '"') {
                if let Some(after_q) = trimmed.strip_prefix(quote) {
                    if let Some(end_name) = after_q.find(quote) {
                        let name = &after_q[..end_name];
                        if name == const_name {
                            let after_comma = after_q[end_name + 1..].trim_start();
                            if let Some(val_part) = after_comma.strip_prefix(',') {
                                let v_trim = val_part.trim_start();
                                if let Some(vq) =
                                    v_trim.chars().next().filter(|c| *c == '\'' || *c == '"')
                                {
                                    if let Some(after_vq) = v_trim.strip_prefix(vq) {
                                        if let Some(end_v) = after_vq.find(vq) {
                                            let val = after_vq[..end_v].trim();
                                            if !val.is_empty() {
                                                return Some(val.to_owned());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        pos = abs.saturating_add(6);
        if pos >= bytes.len() {
            break;
        }
    }
    None
}

fn skip_ws_bytes(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn read_php_quoted_at(bytes: &[u8], start_quote: usize) -> Option<(String, usize)> {
    if start_quote >= bytes.len() {
        return None;
    }
    let quote = bytes[start_quote];
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut out = Vec::new();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if b == quote {
            let s = String::from_utf8_lossy(&out).into_owned();
            return Some((s, i + 1));
        }
        out.push(b);
        i += 1;
    }
    None
}

/// Parses PHP associative array scalar pairs (`'key' => 'val'`, `'key' => 0|1`) linearly across single-line and multi-line PHP files.
pub(crate) fn extract_all_php_assoc_scalars(content: &str) -> Vec<(String, String)> {
    let bytes = content.as_bytes();
    let mut pairs = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            if let Some((key, after_key)) = read_php_quoted_at(bytes, i) {
                let ws1 = skip_ws_bytes(bytes, after_key);
                if ws1 + 1 < bytes.len() && bytes[ws1] == b'=' && bytes[ws1 + 1] == b'>' {
                    let ws2 = skip_ws_bytes(bytes, ws1 + 2);
                    if ws2 < bytes.len() {
                        if bytes[ws2] == b'\'' || bytes[ws2] == b'"' {
                            if let Some((val, after_val)) = read_php_quoted_at(bytes, ws2) {
                                pairs.push((key, val));
                                i = after_val;
                                continue;
                            }
                        } else if bytes[ws2].is_ascii_alphanumeric()
                            && !bytes[ws2..].starts_with(b"array(")
                        {
                            let mut end = ws2;
                            while end < bytes.len()
                                && (bytes[end].is_ascii_alphanumeric()
                                    || bytes[end] == b'.'
                                    || bytes[end] == b'_')
                            {
                                end += 1;
                            }
                            if end > ws2 {
                                let scalar = String::from_utf8_lossy(&bytes[ws2..end]).into_owned();
                                pairs.push((key, scalar));
                                i = end;
                                continue;
                            }
                        }
                    }
                }
                i = after_key;
                continue;
            }
        }
        i += 1;
    }
    pairs
}

/// Scans `content` linearly for unique `CVE-YYYY-NNNN+` identifiers (case-normalized uppercase).
pub(crate) fn extract_cve_ids(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let mut found = BTreeSet::new();
    let mut i = 0usize;
    while i + 9 <= bytes.len() {
        let slice = &bytes[i..i + 4];
        if (slice == b"CVE-" || slice == b"cve-")
            && bytes[i + 4..i + 8].iter().all(u8::is_ascii_digit)
            && bytes.get(i + 8) == Some(&b'-')
        {
            let mut j = i + 9;
            while j < bytes.len() && bytes[j].is_ascii_digit() && (j - (i + 9)) < 8 {
                j += 1;
            }
            if j - (i + 9) >= 4 {
                if let Ok(token) = std::str::from_utf8(&bytes[i..j]) {
                    found.insert(token.to_ascii_uppercase());
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    found.into_iter().collect()
}

// ============================================================================
// 1. TYPO3 CMS Adapter
// ============================================================================

/// Tier-2 CMS adapter for **TYPO3 CMS** (`composer.json`, `PackageStates.php`, `ext_emconf.php`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Typo3Adapter;

impl CmsAdapter for Typo3Adapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Typo3
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "composer.json" || name == "composer.lock" {
                return file_mentions_any(
                    project_root,
                    &[
                        "\"typo3/cms-core\"",
                        "\"typo3/cms\"",
                        "\"typo3-cms-extension\"",
                    ],
                );
            }
            return name == "PackageStates.php" || name == "ext_emconf.php";
        }

        file_mentions_any(
            &project_root.join("composer.json"),
            &[
                "\"typo3/cms-core\"",
                "\"typo3/cms\"",
                "\"typo3-cms-extension\"",
            ],
        ) || file_mentions_any(
            &project_root.join("composer.lock"),
            &[
                "\"typo3/cms-core\"",
                "\"typo3/cms\"",
                "\"typo3-cms-extension\"",
            ],
        ) || project_root.join("typo3conf/PackageStates.php").is_file()
            || project_root
                .join("public/typo3conf/PackageStates.php")
                .is_file()
            || project_root.join("typo3conf/ext").is_dir()
            || project_root.join("public/typo3conf/ext").is_dir()
            || dir_has_child_file(&project_root.join("packages"), "ext_emconf.php")
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "composer.json" {
                enrich_typo3_core_composer(project_root, bom)?;
            } else if name == "ext_emconf.php" {
                let ext_key = project_root
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("typo3-ext");
                enrich_typo3_emconf(project_root, ext_key, None, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        if project_root.join("composer.json").is_file() {
            enrich_typo3_core_composer(&project_root.join("composer.json"), bom)?;
        }

        let mut package_states = BTreeMap::new();
        for states_rel in [
            "typo3conf/PackageStates.php",
            "public/typo3conf/PackageStates.php",
            "config/system/PackageStates.php",
        ] {
            let states_path = project_root.join(states_rel);
            if let Some(bytes) = read_bounded_bytes(&states_path)? {
                let parsed = parse_typo3_package_states(&String::from_utf8_lossy(&bytes));
                package_states.extend(parsed);
            }
        }

        for ext_root_rel in ["typo3conf/ext", "public/typo3conf/ext", "packages"] {
            let ext_root = project_root.join(ext_root_rel);
            for ext_dir in sorted_child_dirs(&ext_root) {
                let emconf = ext_dir.join("ext_emconf.php");
                if emconf.is_file() {
                    let key = ext_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("extension");
                    let state = package_states.get(key).map(String::as_str);
                    enrich_typo3_emconf(&emconf, key, state, bom)?;
                }
            }
        }

        // Propagate inactive state to any matching TYPO3 extension components already parsed from lockfiles.
        for (ext_key, state) in &package_states {
            if state == "inactive" {
                let dashed = ext_key.replace('_', "-");
                for comp in &mut bom.components {
                    let lower = comp.purl.to_ascii_lowercase();
                    if lower.contains(&format!("/{ext_key}@"))
                        || lower.contains(&format!("/{dashed}@"))
                    {
                        comp.scope = ComponentScope::Optional;
                        let existing = comp.description.take().unwrap_or_default();
                        if !existing.contains("[cms-state:inactive]") {
                            comp.description = Some(if existing.is_empty() {
                                "TYPO3 extension [cms-state:inactive]".to_owned()
                            } else {
                                format!("{existing} [cms-state:inactive]")
                            });
                        } else {
                            comp.description = Some(existing);
                        }
                    }
                }
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn enrich_typo3_core_composer(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Some(bytes) = read_bounded_bytes(path)? else {
        return Ok(());
    };
    let val: Value = serde_json::from_slice(&bytes)?;
    let name = val.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "typo3/cms" && name != "typo3/cms-core" {
        return Ok(());
    }
    let version = val
        .get("version")
        .and_then(Value::as_str)
        .or_else(|| {
            val.get("extra")
                .and_then(|e| e.get("branch-alias"))
                .and_then(|b| b.get("dev-main"))
                .and_then(Value::as_str)
        })
        .unwrap_or("13.x")
        .trim()
        .to_owned();
    let purl = build_composer_purl(name, &version)?;
    let digests = ArtifactDigests::from_bytes(&bytes);
    let licenses = extract_json_licenses(&val);
    let desc = val
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("TYPO3 CMS Core");
    let seed = format!("typo3-core|{name}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: name.to_owned(),
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier: Some("TYPO3 Association".to_owned()),
        description: Some(desc.to_owned()),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

fn parse_typo3_package_states(content: &str) -> BTreeMap<String, String> {
    let bytes = content.as_bytes();
    let mut states = BTreeMap::new();
    let mut current_ext: Option<(String, usize)> = None;
    let mut depth: usize = 0;
    let mut i: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            if let Some((key, after_key)) = read_php_quoted_at(bytes, i) {
                let ws1 = skip_ws_bytes(bytes, after_key);
                if ws1 + 1 < bytes.len() && bytes[ws1] == b'=' && bytes[ws1 + 1] == b'>' {
                    let ws2 = skip_ws_bytes(bytes, ws1 + 2);
                    if ws2 < bytes.len() {
                        if bytes[ws2] == b'[' {
                            depth += 1;
                            if key != "packages" {
                                current_ext = Some((key, depth));
                            }
                            i = ws2 + 1;
                            continue;
                        } else if bytes[ws2..].starts_with(b"array(") {
                            depth += 1;
                            if key != "packages" {
                                current_ext = Some((key, depth));
                            }
                            i = ws2 + 6;
                            continue;
                        } else if bytes[ws2] == b'\'' || bytes[ws2] == b'"' {
                            if let Some((val, after_val)) = read_php_quoted_at(bytes, ws2) {
                                if key == "state" {
                                    if let Some((ref ext, _)) = current_ext {
                                        states.insert(ext.clone(), val.to_ascii_lowercase());
                                    }
                                }
                                i = after_val;
                                continue;
                            }
                        }
                    }
                }
                i = after_key;
                continue;
            }
        } else if b == b'[' || b == b'(' {
            depth += 1;
        } else if b == b']' || b == b')' {
            depth = depth.saturating_sub(1);
            if current_ext.as_ref().is_some_and(|(_, d)| depth < *d) {
                current_ext = None;
            }
        }
        i += 1;
    }

    states
}

fn enrich_typo3_emconf(
    path: &Path,
    ext_key: &str,
    package_state: Option<&str>,
    bom: &mut InternalBom,
) -> SovecaResult<()> {
    let Some(bytes) = read_bounded_bytes(path)? else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut fields = BTreeMap::new();
    for (k, v) in extract_all_php_assoc_scalars(&text) {
        fields.entry(k).or_insert(v);
    }

    let digests = ArtifactDigests::from_bytes(&bytes);
    let version = fields
        .get("version")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let slug = slugify_component(ext_key);
    let purl = build_purl("generic", Some("typo3-extension"), &slug, &version)?;
    let inactive = matches!(package_state, Some("inactive"));
    let scope = if inactive {
        ComponentScope::Optional
    } else {
        ComponentScope::Runtime
    };
    let base_desc = fields
        .get("description")
        .or_else(|| fields.get("title"))
        .cloned()
        .unwrap_or_else(|| format!("TYPO3 extension {ext_key}"));
    let description = if inactive {
        format!("{base_desc} [cms-state:inactive]")
    } else {
        base_desc
    };
    let supplier = fields.get("author").cloned();
    let seed = format!("typo3-extension|{slug}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: slug,
        version,
        purl,
        scope,
        licenses: Vec::new(),
        supplier,
        description: Some(description),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

// ============================================================================
// 2. Magento 2 / Adobe Commerce Adapter
// ============================================================================

/// Tier-2 E-Commerce adapter for **Magento 2 / Adobe Commerce / Mage-OS**.
#[derive(Debug, Default, Clone, Copy)]
pub struct Magento2Adapter;

impl CmsAdapter for Magento2Adapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Magento2
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "composer.json" || name == "composer.lock" {
                return file_mentions_any(
                    project_root,
                    &[
                        "\"magento/product-community-edition\"",
                        "\"magento/product-enterprise-edition\"",
                        "\"magento/framework\"",
                        "\"mage-os/",
                        "\"magento2-module\"",
                    ],
                );
            }
            return name == "config.php"
                && file_mentions_any(project_root, &["'modules'", "\"modules\""]);
        }

        file_mentions_any(
            &project_root.join("composer.json"),
            &[
                "\"magento/product-community-edition\"",
                "\"magento/product-enterprise-edition\"",
                "\"magento/framework\"",
                "\"mage-os/",
                "\"magento2-module\"",
            ],
        ) || file_mentions_any(
            &project_root.join("composer.lock"),
            &[
                "\"magento/product-community-edition\"",
                "\"magento/product-enterprise-edition\"",
                "\"magento/framework\"",
                "\"mage-os/",
                "\"magento2-module\"",
            ],
        ) || file_mentions_any(
            &project_root.join("app/etc/config.php"),
            &["'modules'", "\"modules\""],
        ) || has_magento_app_code_module(&project_root.join("app/code"))
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            return Ok(());
        }

        // Parse module activation map (`'Vendor_Module' => 1` or `=> 0`).
        let mut active_map: BTreeMap<String, bool> = BTreeMap::new();
        if let Some(bytes) = read_bounded_bytes(&project_root.join("app/etc/config.php"))? {
            let text = String::from_utf8_lossy(&bytes);
            for (k, v) in extract_all_php_assoc_scalars(&text) {
                if k.contains('_') && (v == "0" || v == "1") {
                    active_map.insert(k, v == "1");
                }
            }
        }

        // Propagate inactive module state onto already-scanned composer components.
        for (mod_name, active) in &active_map {
            if !*active {
                let dashed = mod_name.to_ascii_lowercase().replace('_', "/module-");
                let underscored = mod_name.to_ascii_lowercase();
                for comp in &mut bom.components {
                    let lp = comp.purl.to_ascii_lowercase();
                    if lp.contains(&dashed) || lp.contains(&underscored) {
                        comp.scope = ComponentScope::Optional;
                        let existing = comp.description.take().unwrap_or_default();
                        if !existing.contains("[cms-state:inactive]") {
                            comp.description = Some(if existing.is_empty() {
                                format!("Magento 2 module {mod_name} [cms-state:inactive]")
                            } else {
                                format!("{existing} [cms-state:inactive]")
                            });
                        } else {
                            comp.description = Some(existing);
                        }
                    }
                }
            }
        }

        // Scan `app/code/<Vendor>/<Module>/etc/module.xml`.
        for vendor_dir in sorted_child_dirs(&project_root.join("app/code")) {
            for mod_dir in sorted_child_dirs(&vendor_dir) {
                let module_xml = mod_dir.join("etc/module.xml");
                if let Some(xml_bytes) = read_bounded_bytes(&module_xml)? {
                    let xml = String::from_utf8_lossy(&xml_bytes);
                    let digests = ArtifactDigests::from_bytes(&xml_bytes);
                    let fallback_name = format!(
                        "{}_{}",
                        vendor_dir
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("vendor"),
                        mod_dir
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("module")
                    );
                    let mod_name =
                        extract_xml_attr(&xml, "module", "name").unwrap_or(fallback_name);
                    let version = extract_xml_attr(&xml, "module", "setup_version")
                        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
                    let is_active = active_map.get(&mod_name).copied().unwrap_or(true);
                    let scope = if is_active {
                        ComponentScope::Runtime
                    } else {
                        ComponentScope::Optional
                    };

                    let mut desc = format!("Magento 2 local module ({mod_name})");
                    if !is_active {
                        desc.push_str(" [cms-state:inactive]");
                    }

                    let mod_composer = mod_dir.join("composer.json");
                    let (comp_name, purl, licenses) = if let Some(cb) =
                        read_bounded_bytes(&mod_composer)?
                    {
                        let val: Value = serde_json::from_slice(&cb)?;
                        if let Some(cname) = val.get("name").and_then(Value::as_str) {
                            let lic = extract_json_licenses(&val);
                            (cname.to_owned(), build_composer_purl(cname, &version)?, lic)
                        } else {
                            let slug = slugify_component(&mod_name);
                            (
                                mod_name.clone(),
                                build_purl("generic", Some("magento2-module"), &slug, &version)?,
                                Vec::new(),
                            )
                        }
                    } else {
                        let slug = slugify_component(&mod_name);
                        (
                            mod_name.clone(),
                            build_purl("generic", Some("magento2-module"), &slug, &version)?,
                            Vec::new(),
                        )
                    };

                    let seed = format!("magento2-module|{comp_name}|{version}|{}", digests.sha256);
                    bom.components.push(make_component(ComponentSpec {
                        name: comp_name,
                        version,
                        purl,
                        scope,
                        licenses,
                        supplier: None,
                        description: Some(desc),
                        explicit_sha256: Some(digests.sha256),
                        explicit_sha512: Some(digests.sha512),
                        digest_seed: &seed,
                    }));
                }
            }
        }

        // Scan `patches/*.patch` and `m2-hotfixes/*.patch` for CVE patch notes.
        let mut all_patch_notes = Vec::new();
        for patch_dir_rel in ["patches", "m2-hotfixes"] {
            let patch_dir = project_root.join(patch_dir_rel);
            let Ok(entries) = std::fs::read_dir(&patch_dir) else {
                continue;
            };
            let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            files.sort();
            for pfile in files {
                if !pfile.is_file()
                    || pfile
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_none_or(|e| !e.eq_ignore_ascii_case("patch"))
                {
                    continue;
                }
                let Some(pbytes) = read_bounded_bytes(&pfile)? else {
                    continue;
                };
                let ptext = String::from_utf8_lossy(&pbytes);
                let cves = extract_cve_ids(&ptext);
                if cves.is_empty() {
                    continue;
                }
                let pdigests = ArtifactDigests::from_bytes(&pbytes);
                let stem = pfile
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("hotfix");
                let cve_list = cves.join(", ");
                let note = format!("composer-patches: {cve_list} (sha256={})", pdigests.sha256);
                all_patch_notes.push(note.clone());

                let slug = slugify_component(stem);
                let ver = format!("sha256-{}", &pdigests.sha256[..12]);
                let purl = build_purl("generic", Some("magento2-hotfix"), &slug, &ver)?;
                let seed = format!("magento2-hotfix|{slug}|{}", pdigests.sha256);
                bom.components.push(make_component(ComponentSpec {
                    name: slug,
                    version: ver,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: Vec::new(),
                    supplier: None,
                    description: Some(note),
                    explicit_sha256: Some(pdigests.sha256),
                    explicit_sha512: Some(pdigests.sha512),
                    digest_seed: &seed,
                }));
            }
        }

        if !all_patch_notes.is_empty() {
            let combined = all_patch_notes.join("; ");
            for comp in &mut bom.components {
                if comp.purl.starts_with("pkg:composer/magento/")
                    || comp.purl.starts_with("pkg:generic/magento2-module/")
                {
                    let existing = comp.description.take().unwrap_or_default();
                    comp.description = Some(if existing.is_empty() {
                        combined.clone()
                    } else {
                        format!("{existing} | {combined}")
                    });
                }
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn has_magento_app_code_module(app_code: &Path) -> bool {
    for vendor in sorted_child_dirs(app_code) {
        for module in sorted_child_dirs(&vendor) {
            if module.join("etc/module.xml").is_file() {
                return true;
            }
        }
    }
    false
}

fn extract_xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let rest = &xml[start + open.len()..];
    let end = rest.find('>')?;
    let attrs_slice = &rest[..end];
    let needle_sq = format!("{attr}='");
    let needle_dq = format!("{attr}=\"");
    if let Some(pos) = attrs_slice.find(&needle_dq) {
        let val_rest = &attrs_slice[pos + needle_dq.len()..];
        let val_end = val_rest.find('"')?;
        let val = val_rest[..val_end].trim();
        return (!val.is_empty()).then(|| val.to_owned());
    }
    if let Some(pos) = attrs_slice.find(&needle_sq) {
        let val_rest = &attrs_slice[pos + needle_sq.len()..];
        let val_end = val_rest.find('\'')?;
        let val = val_rest[..val_end].trim();
        return (!val.is_empty()).then(|| val.to_owned());
    }
    None
}

// ============================================================================
// 3. Drupal (10/11) Adapter
// ============================================================================

/// Tier-2 CMS adapter for **Drupal 10/11** (`core/lib/Drupal.php`, `*.info.yml`, `recipe.yml`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DrupalAdapter;

impl CmsAdapter for DrupalAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Drupal
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "composer.json" || name == "composer.lock" {
                return file_mentions_any(
                    project_root,
                    &[
                        "\"drupal/core\"",
                        "\"drupal/core-recommended\"",
                        "\"drupal/recommended-project\"",
                        "\"drupal-module\"",
                        "\"drupal-theme\"",
                        "\"drupal-recipe\"",
                    ],
                );
            }
            return name == "Drupal.php" && file_mentions_any(project_root, &["const VERSION"]);
        }

        file_mentions_any(
            &project_root.join("composer.json"),
            &[
                "\"drupal/core\"",
                "\"drupal/core-recommended\"",
                "\"drupal/recommended-project\"",
                "\"drupal-module\"",
                "\"drupal-theme\"",
                "\"drupal-recipe\"",
            ],
        ) || file_mentions_any(
            &project_root.join("composer.lock"),
            &["\"drupal/core\"", "\"drupal/core-recommended\""],
        ) || project_root.join("core/lib/Drupal.php").is_file()
            || project_root.join("web/core/lib/Drupal.php").is_file()
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            if project_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "Drupal.php")
            {
                enrich_drupal_core_php(project_root, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        for core_rel in ["core/lib/Drupal.php", "web/core/lib/Drupal.php"] {
            let p = project_root.join(core_rel);
            if p.is_file() {
                enrich_drupal_core_php(&p, bom)?;
            }
        }

        for root_rel in [
            "modules",
            "web/modules",
            "themes",
            "web/themes",
            "recipes",
            "web/recipes",
        ] {
            let dir = project_root.join(root_rel);
            if dir.is_dir() {
                walk_drupal_yaml(&dir, 0, bom)?;
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn enrich_drupal_core_php(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Some(bytes) = read_bounded_bytes(path)? else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&bytes);
    if let Some(version) = extract_php_string_var(&text, "const VERSION")
        .or_else(|| extract_php_string_var(&text, "public const VERSION"))
    {
        let purl = build_composer_purl("drupal/core", &version)?;
        let digests = ArtifactDigests::from_bytes(&bytes);
        let seed = format!("drupal-core|{version}|{}", digests.sha256);
        bom.components.push(make_component(ComponentSpec {
            name: "drupal/core".to_owned(),
            version,
            purl,
            scope: ComponentScope::Runtime,
            licenses: vec!["GPL-2.0-or-later".to_owned()],
            supplier: Some("Drupal Association".to_owned()),
            description: Some("Drupal Core (detected from core/lib/Drupal.php)".to_owned()),
            explicit_sha256: Some(digests.sha256),
            explicit_sha512: Some(digests.sha512),
            digest_seed: &seed,
        }));
    }
    Ok(())
}

fn walk_drupal_yaml(dir: &Path, depth: usize, bom: &mut InternalBom) -> SovecaResult<()> {
    if depth > MAX_WALK_DEPTH || is_symlink(dir) {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if is_symlink(&path) {
            continue;
        }
        if path.is_dir() {
            walk_drupal_yaml(&path, depth + 1, bom)?;
        } else if path.is_file() {
            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname.ends_with(".info.yml") || fname == "recipe.yml" {
                let Some(bytes) = read_bounded_bytes(&path)? else {
                    continue;
                };
                let Ok(val) = serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&bytes) else {
                    continue;
                };
                let digests = ArtifactDigests::from_bytes(&bytes);
                let kind = val
                    .get("type")
                    .and_then(serde_yaml_ng::Value::as_str)
                    .map(|t| t.to_ascii_lowercase())
                    .unwrap_or_else(|| {
                        if fname == "recipe.yml" {
                            "recipe".to_owned()
                        } else {
                            "module".to_owned()
                        }
                    });
                let ns = match kind.as_str() {
                    "theme" => "drupal-theme",
                    "recipe" => "drupal-recipe",
                    _ => "drupal-module",
                };
                let fallback_slug = if fname == "recipe.yml" {
                    path.parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        .unwrap_or("recipe")
                } else {
                    fname.trim_end_matches(".info.yml")
                };
                let project = val
                    .get("project")
                    .and_then(serde_yaml_ng::Value::as_str)
                    .unwrap_or(fallback_slug);
                let slug = slugify_component(project);
                let display = val
                    .get("name")
                    .and_then(serde_yaml_ng::Value::as_str)
                    .unwrap_or(&slug)
                    .to_owned();
                let version = val
                    .get("version")
                    .and_then(serde_yaml_ng::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
                let purl = build_purl("generic", Some(ns), &slug, &version)?;
                let desc = val
                    .get("description")
                    .and_then(serde_yaml_ng::Value::as_str)
                    .map(ToOwned::to_owned)
                    .or_else(|| Some(format!("{display} ({ns})")));
                let seed = format!("{ns}|{slug}|{version}|{}", digests.sha256);

                bom.components.push(make_component(ComponentSpec {
                    name: display,
                    version,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: vec!["GPL-2.0-or-later".to_owned()],
                    supplier: None,
                    description: desc,
                    explicit_sha256: Some(digests.sha256),
                    explicit_sha512: Some(digests.sha512),
                    digest_seed: &seed,
                }));
            }
        }
    }
    Ok(())
}

// ============================================================================
// 4. Joomla CMS Adapter
// ============================================================================

/// Tier-2 CMS adapter for **Joomla CMS**.
#[derive(Debug, Default, Clone, Copy)]
pub struct JoomlaAdapter;

impl CmsAdapter for JoomlaAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Joomla
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            return project_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "joomla.xml");
        }
        project_root
            .join("administrator/manifests/files/joomla.xml")
            .is_file()
            || (project_root.join("libraries/src/Version.php").is_file()
                && file_mentions_any(
                    &project_root.join("libraries/src/Version.php"),
                    &["MAJOR_VERSION", "Joomla"],
                ))
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            return Ok(());
        }

        let joomla_xml = project_root.join("administrator/manifests/files/joomla.xml");
        if let Some(bytes) = read_bounded_bytes(&joomla_xml)? {
            let xml = String::from_utf8_lossy(&bytes);
            let digests = ArtifactDigests::from_bytes(&bytes);
            let version = extract_simple_xml_tag(&xml, "version")
                .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
            let author = extract_simple_xml_tag(&xml, "author")
                .or_else(|| Some("Open Source Matters, Inc.".to_owned()));
            let licenses = extract_simple_xml_tag(&xml, "license")
                .map(|l| vec![l])
                .unwrap_or_else(|| vec!["GPL-2.0-or-later".to_owned()]);
            let purl = build_purl("generic", Some("joomla"), "joomla-cms", &version)?;
            let seed = format!("joomla-cms|{version}|{}", digests.sha256);

            bom.components.push(make_component(ComponentSpec {
                name: "joomla-cms".to_owned(),
                version,
                purl,
                scope: ComponentScope::Runtime,
                licenses,
                supplier: author,
                description: Some("Joomla! CMS Core".to_owned()),
                explicit_sha256: Some(digests.sha256),
                explicit_sha512: Some(digests.sha512),
                digest_seed: &seed,
            }));
        } else if let Some(vbytes) =
            read_bounded_bytes(&project_root.join("libraries/src/Version.php"))?
        {
            let vtext = String::from_utf8_lossy(&vbytes);
            let digests = ArtifactDigests::from_bytes(&vbytes);
            let maj = extract_php_const_num(&vtext, "MAJOR_VERSION");
            let min = extract_php_const_num(&vtext, "MINOR_VERSION");
            let pat = extract_php_const_num(&vtext, "PATCH_VERSION");
            if let (Some(ma), Some(mi), Some(pa)) = (maj, min, pat) {
                let version = format!("{ma}.{mi}.{pa}");
                let purl = build_purl("generic", Some("joomla"), "joomla-cms", &version)?;
                let seed = format!("joomla-cms|{version}|{}", digests.sha256);
                bom.components.push(make_component(ComponentSpec {
                    name: "joomla-cms".to_owned(),
                    version,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: vec!["GPL-2.0-or-later".to_owned()],
                    supplier: Some("Open Source Matters, Inc.".to_owned()),
                    description: Some("Joomla! CMS Core (Version.php)".to_owned()),
                    explicit_sha256: Some(digests.sha256),
                    explicit_sha512: Some(digests.sha512),
                    digest_seed: &seed,
                }));
            }
        }

        // Scan `administrator/manifests/packages/*.xml` and `templates/*/templateDetails.xml`.
        if let Ok(entries) =
            std::fs::read_dir(project_root.join("administrator/manifests/packages"))
        {
            let mut xmls: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            xmls.sort();
            for xp in xmls {
                if xp
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
                {
                    enrich_joomla_extension_xml(&xp, "package", bom)?;
                }
            }
        }
        for tdir in sorted_child_dirs(&project_root.join("templates")) {
            let td = tdir.join("templateDetails.xml");
            if td.is_file() {
                enrich_joomla_extension_xml(&td, "template", bom)?;
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn extract_php_const_num(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find(name) {
            let after = trimmed[pos + name.len()..].trim_start();
            if let Some(rhs) = after.strip_prefix('=') {
                let val = rhs
                    .trim()
                    .trim_end_matches(';')
                    .trim()
                    .trim_matches(['\'', '"']);
                if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

fn enrich_joomla_extension_xml(path: &Path, kind: &str, bom: &mut InternalBom) -> SovecaResult<()> {
    let Some(bytes) = read_bounded_bytes(path)? else {
        return Ok(());
    };
    let xml = String::from_utf8_lossy(&bytes);
    let digests = ArtifactDigests::from_bytes(&bytes);
    let raw_name = extract_simple_xml_tag(&xml, "packagename")
        .or_else(|| extract_simple_xml_tag(&xml, "name"))
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("joomla-ext")
                .to_owned()
        });
    let slug = slugify_component(&raw_name);
    let version = extract_simple_xml_tag(&xml, "version")
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let purl = build_purl("generic", Some("joomla-extension"), &slug, &version)?;
    let author = extract_simple_xml_tag(&xml, "author");
    let licenses = extract_simple_xml_tag(&xml, "license")
        .map(|l| vec![l])
        .unwrap_or_default();
    let seed = format!("joomla-extension|{slug}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: raw_name,
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier: author,
        description: Some(format!("Joomla! {kind} extension")),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

// ============================================================================
// 5. PrestaShop Adapter
// ============================================================================

/// Tier-2 E-Commerce adapter for **PrestaShop**.
#[derive(Debug, Default, Clone, Copy)]
pub struct PrestaShopAdapter;

impl CmsAdapter for PrestaShopAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::PrestaShop
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            return file_mentions_any(project_root, &["_PS_VERSION_", "\"prestashop/"]);
        }
        file_mentions_any(
            &project_root.join("config/defines.inc.php"),
            &["_PS_VERSION_"],
        ) || file_mentions_any(
            &project_root.join("app/AppKernel.php"),
            &["_PS_VERSION_", "PrestaShop"],
        ) || file_mentions_any(&project_root.join("composer.json"), &["\"prestashop/"])
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            return Ok(());
        }

        for core_rel in ["config/defines.inc.php", "app/AppKernel.php"] {
            let path = project_root.join(core_rel);
            if let Some(bytes) = read_bounded_bytes(&path)? {
                let text = String::from_utf8_lossy(&bytes);
                if let Some(version) = extract_php_define(&text, "_PS_VERSION_")
                    .or_else(|| extract_php_string_var(&text, "const VERSION"))
                {
                    let digests = ArtifactDigests::from_bytes(&bytes);
                    let purl = build_purl("generic", Some("prestashop"), "prestashop", &version)?;
                    let seed = format!("prestashop|{version}|{}", digests.sha256);
                    bom.components.push(make_component(ComponentSpec {
                        name: "prestashop".to_owned(),
                        version,
                        purl,
                        scope: ComponentScope::Runtime,
                        licenses: vec!["OSL-3.0".to_owned()],
                        supplier: Some("PrestaShop SA".to_owned()),
                        description: Some("PrestaShop E-Commerce Core".to_owned()),
                        explicit_sha256: Some(digests.sha256),
                        explicit_sha512: Some(digests.sha512),
                        digest_seed: &seed,
                    }));
                    break;
                }
            }
        }

        for mdir in sorted_child_dirs(&project_root.join("modules")) {
            let cfg_xml = mdir.join("config.xml");
            if let Some(bytes) = read_bounded_bytes(&cfg_xml)? {
                let xml = String::from_utf8_lossy(&bytes);
                let digests = ArtifactDigests::from_bytes(&bytes);
                let mod_name = extract_simple_xml_tag(&xml, "name").unwrap_or_else(|| {
                    mdir.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("module")
                        .to_owned()
                });
                let slug = slugify_component(&mod_name);
                let version = extract_simple_xml_tag(&xml, "version")
                    .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
                let purl = build_purl("generic", Some("prestashop-module"), &slug, &version)?;
                let author = extract_simple_xml_tag(&xml, "author");
                let seed = format!("prestashop-module|{slug}|{version}|{}", digests.sha256);
                bom.components.push(make_component(ComponentSpec {
                    name: mod_name,
                    version,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: Vec::new(),
                    supplier: author,
                    description: Some("PrestaShop module (config.xml)".to_owned()),
                    explicit_sha256: Some(digests.sha256),
                    explicit_sha512: Some(digests.sha512),
                    digest_seed: &seed,
                }));
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

// ============================================================================
// 6. Nextcloud Adapter
// ============================================================================

/// Tier-2 Collaboration platform adapter for **Nextcloud**.
#[derive(Debug, Default, Clone, Copy)]
pub struct NextcloudAdapter;

impl CmsAdapter for NextcloudAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Nextcloud
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "version.php" {
                return file_mentions_any(project_root, &["$OC_VersionString"]);
            }
            if name == "composer.json" || name == "composer.lock" {
                return file_mentions_any(
                    project_root,
                    &["\"nextcloud\"", "\"christophwurst/nextcloud\""],
                );
            }
            return false;
        }

        file_mentions_any(&project_root.join("version.php"), &["$OC_VersionString"])
            || file_mentions_any(
                &project_root.join("composer.json"),
                &["\"nextcloud\"", "\"christophwurst/nextcloud\""],
            )
            || file_mentions_any(
                &project_root.join("composer.lock"),
                &["\"nextcloud\"", "\"christophwurst/nextcloud\""],
            )
            || sorted_child_dirs(&project_root.join("apps"))
                .into_iter()
                .any(|d| d.join("appinfo/info.xml").is_file())
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            if project_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "version.php")
            {
                enrich_nextcloud_version_php(project_root, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        if project_root.join("version.php").is_file() {
            enrich_nextcloud_version_php(&project_root.join("version.php"), bom)?;
        }

        for apps_rel in ["apps", "custom_apps"] {
            for app_dir in sorted_child_dirs(&project_root.join(apps_rel)) {
                let info_xml = app_dir.join("appinfo/info.xml");
                if let Some(bytes) = read_bounded_bytes(&info_xml)? {
                    let xml = String::from_utf8_lossy(&bytes);
                    let digests = ArtifactDigests::from_bytes(&bytes);
                    let id = extract_simple_xml_tag(&xml, "id").unwrap_or_else(|| {
                        app_dir
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("nextcloud-app")
                            .to_owned()
                    });
                    let slug = slugify_component(&id);
                    let version = extract_simple_xml_tag(&xml, "version")
                        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
                    let purl = build_purl("generic", Some("nextcloud-app"), &slug, &version)?;
                    let author = extract_simple_xml_tag(&xml, "author");
                    let licenses = extract_simple_xml_tag(&xml, "licence")
                        .or_else(|| extract_simple_xml_tag(&xml, "license"))
                        .map(|l| vec![l])
                        .unwrap_or_default();
                    let label =
                        extract_simple_xml_tag(&xml, "name").unwrap_or_else(|| slug.clone());
                    let seed = format!("nextcloud-app|{slug}|{version}|{}", digests.sha256);

                    bom.components.push(make_component(ComponentSpec {
                        name: label,
                        version,
                        purl,
                        scope: ComponentScope::Runtime,
                        licenses,
                        supplier: author,
                        description: Some(format!("Nextcloud app ({slug})")),
                        explicit_sha256: Some(digests.sha256),
                        explicit_sha512: Some(digests.sha512),
                        digest_seed: &seed,
                    }));
                }
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn enrich_nextcloud_version_php(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Some(bytes) = read_bounded_bytes(path)? else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&bytes);
    if let Some(version) = extract_php_string_var(&text, "$OC_VersionString") {
        let digests = ArtifactDigests::from_bytes(&bytes);
        let purl = build_purl("generic", Some("nextcloud"), "server", &version)?;
        let seed = format!("nextcloud-server|{version}|{}", digests.sha256);
        bom.components.push(make_component(ComponentSpec {
            name: "nextcloud-server".to_owned(),
            version,
            purl,
            scope: ComponentScope::Runtime,
            licenses: vec!["AGPL-3.0-only".to_owned()],
            supplier: Some("Nextcloud GmbH".to_owned()),
            description: Some("Nextcloud Server Core (version.php)".to_owned()),
            explicit_sha256: Some(digests.sha256),
            explicit_sha512: Some(digests.sha512),
            digest_seed: &seed,
        }));
    }
    Ok(())
}
