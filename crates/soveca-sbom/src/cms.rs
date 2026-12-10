// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Tier-1 CMS and E-Commerce stack adapters:
//! - **WordPress / WooCommerce** (Core `version.php`, Plugins, MU-Plugins, Themes, Drop-Ins, WooCommerce)
//! - **Shopware 6** (Core platform, `custom/plugins`, `custom/static-plugins`, `custom/apps/manifest.xml`, Storefront/Admin)

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;
use soveca_core::{ArtifactDigests, ComponentScope, InternalBom, SovecaResult};

use crate::scanners::JavaScriptScanner;
use crate::util::{build_composer_purl, build_purl, make_component, ComponentSpec};
use crate::{CmsAdapter, CmsStackKind};

/// Maximum header bytes inspected in WordPress plugin/theme PHP/CSS files (8 KiB per WP standard).
const WP_HEADER_SCAN_BYTES: usize = 8192;

/// Known WordPress drop-in filenames in `wp-content/`.
const WP_DROPIN_FILES: &[&str] = &[
    "advanced-cache.php",
    "db.php",
    "db-error.php",
    "install.php",
    "maintenance.php",
    "object-cache.php",
    "php-error.php",
    "fatal-error-handler.php",
    "sunrise.php",
    "blog-deleted.php",
    "blog-inactive.php",
    "blog-suspended.php",
];

/// Tier-1 CMS/Shop adapter for **WordPress & WooCommerce**.
#[derive(Debug, Default, Clone, Copy)]
pub struct WordPressAdapter;

impl CmsAdapter for WordPressAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::WordPress
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "version.php" {
                return std::fs::read_to_string(project_root)
                    .is_ok_and(|s| s.contains("$wp_version"));
            }
            if name == "composer.json" {
                return is_wordpress_composer_manifest(project_root);
            }
            return false;
        }

        project_root.join("wp-includes/version.php").is_file()
            || (project_root.join("version.php").is_file()
                && std::fs::read_to_string(project_root.join("version.php"))
                    .is_ok_and(|s| s.contains("$wp_version")))
            || project_root.join("wp-content/plugins").is_dir()
            || project_root.join("wp-content/themes").is_dir()
            || is_wordpress_composer_manifest(&project_root.join("composer.json"))
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "version.php" {
                enrich_from_wp_version_php(project_root, bom)?;
            } else if name == "composer.json" {
                enrich_from_wp_composer_json(project_root, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        let version_php = if project_root.join("wp-includes/version.php").is_file() {
            Some(project_root.join("wp-includes/version.php"))
        } else if project_root.join("version.php").is_file() {
            Some(project_root.join("version.php"))
        } else {
            None
        };

        if let Some(vp) = version_php {
            enrich_from_wp_version_php(&vp, bom)?;
        }

        if project_root.join("composer.json").is_file() {
            enrich_from_wp_composer_json(&project_root.join("composer.json"), bom)?;
        }

        let wp_content = project_root.join("wp-content");
        if wp_content.is_dir() {
            scan_wp_plugins(&wp_content.join("plugins"), bom)?;
            scan_wp_mu_plugins(&wp_content.join("mu-plugins"), bom)?;
            scan_wp_themes(&wp_content.join("themes"), bom)?;
            scan_wp_dropins(&wp_content, bom)?;
        }

        bom.canonicalize();
        Ok(())
    }
}

fn is_wordpress_composer_manifest(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let pkg_type = val.get("type").and_then(Value::as_str).unwrap_or("");
    let pkg_name = val.get("name").and_then(Value::as_str).unwrap_or("");
    matches!(
        pkg_type,
        "wordpress-plugin" | "wordpress-theme" | "wordpress-muplugin" | "wordpress-core"
    ) || pkg_name.eq_ignore_ascii_case("woocommerce/woocommerce")
}

fn enrich_from_wp_version_php(version_php: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let bytes = std::fs::read(version_php)?;
    let content = String::from_utf8_lossy(&bytes);
    let digests = ArtifactDigests::from_bytes(&bytes);

    if let Some(wp_ver) = extract_php_string_var(&content, "$wp_version") {
        let purl = build_purl("generic", Some("wordpress"), "wordpress", &wp_ver)?;
        let seed = format!("wordpress-core|{wp_ver}|{}", digests.sha256);
        bom.components.push(make_component(ComponentSpec {
            name: "wordpress".to_owned(),
            version: wp_ver,
            purl,
            scope: ComponentScope::Runtime,
            licenses: vec!["GPL-2.0-or-later".to_owned()],
            supplier: Some("WordPress.org".to_owned()),
            description: Some("WordPress Core CMS (detected from version.php)".to_owned()),
            explicit_sha256: Some(digests.sha256),
            explicit_sha512: Some(digests.sha512),
            digest_seed: &seed,
        }));
    }

    if let Some(tinymce_ver) = extract_php_string_var(&content, "$tinymce_version") {
        let purl = build_purl("generic", Some("wordpress"), "tinymce", &tinymce_ver)?;
        let seed = format!("wordpress-tinymce|{tinymce_ver}");
        bom.components.push(make_component(ComponentSpec {
            name: "tinymce".to_owned(),
            version: tinymce_ver,
            purl,
            scope: ComponentScope::Bundled,
            licenses: vec!["LGPL-2.1-or-later".to_owned()],
            supplier: Some("Tiny Technologies".to_owned()),
            description: Some("Bundled TinyMCE editor in WordPress Core".to_owned()),
            explicit_sha256: None,
            explicit_sha512: None,
            digest_seed: &seed,
        }));
    }

    for ext in extract_php_string_array(&content, "$required_php_extensions") {
        let ext_lower = ext.to_ascii_lowercase();
        let purl = build_purl("generic", Some("php-ext"), &ext_lower, "0.0.0-unspecified")?;
        let seed = format!("wp-php-ext|{ext_lower}");
        bom.components.push(make_component(ComponentSpec {
            name: format!("ext-{ext_lower}"),
            version: "0.0.0-unspecified".to_owned(),
            purl,
            scope: ComponentScope::Runtime,
            licenses: vec!["PHP-3.01".to_owned()],
            supplier: Some("The PHP Group".to_owned()),
            description: Some(
                "Required PHP extension declared by WordPress version.php".to_owned(),
            ),
            explicit_sha256: None,
            explicit_sha512: None,
            digest_seed: &seed,
        }));
    }

    Ok(())
}

fn enrich_from_wp_composer_json(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let bytes = std::fs::read(path)?;
    let val: Value = serde_json::from_slice(&bytes)?;
    let pkg_type = val.get("type").and_then(Value::as_str).unwrap_or("");
    let name = val.get("name").and_then(Value::as_str).unwrap_or("");
    if pkg_type != "wordpress-plugin"
        && pkg_type != "wordpress-theme"
        && !name.eq_ignore_ascii_case("woocommerce/woocommerce")
    {
        return Ok(());
    }

    let version = val
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0-unspecified")
        .trim()
        .to_owned();
    let slug = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let ns = if pkg_type == "wordpress-theme" {
        "wordpress-theme"
    } else {
        "wordpress-plugin"
    };
    let purl = build_purl("generic", Some(ns), &slug, &version)?;
    let digests = ArtifactDigests::from_bytes(&bytes);
    let licenses = extract_json_licenses(&val);
    let description = val
        .get("description")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let supplier = if slug == "woocommerce" {
        Some("Automattic".to_owned())
    } else {
        None
    };
    let seed = format!("{ns}|{slug}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: slug,
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier,
        description,
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

fn scan_wp_plugins(plugins_dir: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Ok(entries) = std::fs::read_dir(plugins_dir) else {
        return Ok(());
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for entry_path in paths {
        if entry_path.is_file()
            && entry_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("php"))
        {
            let slug = entry_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("plugin")
                .to_ascii_lowercase();
            inspect_wp_header_file(&entry_path, "wordpress-plugin", &slug, "Plugin Name", bom)?;
        } else if entry_path.is_dir() {
            let slug = entry_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("plugin")
                .to_ascii_lowercase();
            let Ok(sub) = std::fs::read_dir(&entry_path) else {
                continue;
            };
            let mut php_files: Vec<_> = sub
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("php"))
                })
                .collect();
            php_files.sort();
            for php_file in php_files {
                if inspect_wp_header_file(&php_file, "wordpress-plugin", &slug, "Plugin Name", bom)?
                {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn scan_wp_mu_plugins(mu_dir: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Ok(entries) = std::fs::read_dir(mu_dir) else {
        return Ok(());
    };
    let mut php_files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("php"))
        })
        .collect();
    php_files.sort();

    for php_file in php_files {
        let slug = php_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("mu-plugin")
            .to_ascii_lowercase();
        let matched =
            inspect_wp_header_file(&php_file, "wordpress-mu-plugin", &slug, "Plugin Name", bom)?;
        if !matched {
            let bytes = std::fs::read(&php_file)?;
            let digests = ArtifactDigests::from_bytes(&bytes);
            let version = format!("sha256-{}", &digests.sha256[..12]);
            let purl = build_purl("generic", Some("wordpress-mu-plugin"), &slug, &version)?;
            let seed = format!("wp-mu|{slug}|{}", digests.sha256);
            bom.components.push(make_component(ComponentSpec {
                name: slug,
                version,
                purl,
                scope: ComponentScope::Runtime,
                licenses: Vec::new(),
                supplier: None,
                description: Some("WordPress Must-Use Plugin (no Plugin Name header)".to_owned()),
                explicit_sha256: Some(digests.sha256),
                explicit_sha512: Some(digests.sha512),
                digest_seed: &seed,
            }));
        }
    }
    Ok(())
}

fn scan_wp_themes(themes_dir: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Ok(entries) = std::fs::read_dir(themes_dir) else {
        return Ok(());
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for theme_dir in dirs {
        let style_css = theme_dir.join("style.css");
        if !style_css.is_file() {
            continue;
        }
        let slug = theme_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("theme")
            .to_ascii_lowercase();
        let _ = inspect_wp_header_file(&style_css, "wordpress-theme", &slug, "Theme Name", bom)?;
    }
    Ok(())
}

fn scan_wp_dropins(wp_content: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    for dropin_name in WP_DROPIN_FILES {
        let path = wp_content.join(dropin_name);
        if !path.is_file() {
            continue;
        }
        let stem = dropin_name.trim_end_matches(".php");
        let matched = inspect_wp_header_file(&path, "wordpress-dropin", stem, "Plugin Name", bom)?;
        if !matched {
            let bytes = std::fs::read(&path)?;
            let digests = ArtifactDigests::from_bytes(&bytes);
            let version = format!("sha256-{}", &digests.sha256[..12]);
            let purl = build_purl("generic", Some("wordpress-dropin"), stem, &version)?;
            let seed = format!("wp-dropin|{stem}|{}", digests.sha256);
            bom.components.push(make_component(ComponentSpec {
                name: (*dropin_name).to_owned(),
                version,
                purl,
                scope: ComponentScope::Runtime,
                licenses: Vec::new(),
                supplier: None,
                description: Some("WordPress Drop-In extension".to_owned()),
                explicit_sha256: Some(digests.sha256),
                explicit_sha512: Some(digests.sha512),
                digest_seed: &seed,
            }));
        }
    }
    Ok(())
}

fn inspect_wp_header_file(
    path: &Path,
    namespace: &str,
    slug: &str,
    required_key: &str,
    bom: &mut InternalBom,
) -> SovecaResult<bool> {
    let bytes = std::fs::read(path)?;
    let prefix_len = bytes.len().min(WP_HEADER_SCAN_BYTES);
    let headers = parse_wp_headers(&String::from_utf8_lossy(&bytes[..prefix_len]));
    let Some(display_name) = headers.get(&required_key.to_ascii_lowercase()) else {
        return Ok(false);
    };

    let digests = ArtifactDigests::from_bytes(&bytes);
    let version = headers
        .get("version")
        .cloned()
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let effective_slug = headers
        .get("text domain")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| slug.to_owned());
    let purl = build_purl("generic", Some(namespace), &effective_slug, &version)?;
    let licenses = headers
        .get("license")
        .map(|l| vec![l.clone()])
        .unwrap_or_default();
    let supplier = headers.get("author").cloned();
    let description = headers
        .get("description")
        .cloned()
        .or_else(|| Some(format!("{display_name} ({namespace})")));
    let seed = format!("{namespace}|{effective_slug}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: display_name.clone(),
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier,
        description,
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(true)
}

fn parse_wp_headers(prefix: &str) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for line in prefix.lines() {
        let cleaned = line
            .trim()
            .trim_start_matches("/*")
            .trim_start_matches('*')
            .trim_end_matches("*/")
            .trim();
        let Some((k, v)) = cleaned.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "plugin name"
                | "theme name"
                | "version"
                | "author"
                | "license"
                | "description"
                | "text domain"
        ) {
            let val = v.trim();
            if !val.is_empty() {
                headers.entry(key).or_insert_with(|| val.to_owned());
            }
        }
    }
    headers
}

pub(crate) fn extract_php_string_var(content: &str, var_name: &str) -> Option<String> {
    for line in content.lines() {
        let mut search_from = 0usize;
        while let Some(rel_idx) = line[search_from..].find(var_name) {
            let idx = search_from + rel_idx;
            let boundary_ok =
                idx == 0 || matches!(line.as_bytes()[idx - 1], b' ' | b'\t' | b'{' | b';' | b'\r');
            if boundary_ok {
                let rest = &line[idx + var_name.len()..];
                let after_var = rest.trim_start();
                if let Some(rhs) = after_var.strip_prefix('=') {
                    let rhs_trim = rhs.trim();
                    let raw_val = rhs_trim.split([';', '}']).next().unwrap_or(rhs_trim).trim();
                    let cleaned = raw_val.trim_matches(['\'', '"']).trim();
                    if !cleaned.is_empty() {
                        return Some(cleaned.to_owned());
                    }
                }
            }
            search_from = idx + var_name.len();
            if search_from >= line.len() {
                break;
            }
        }
    }
    None
}

fn extract_php_string_array(content: &str, var_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(start) = content.find(var_name) else {
        return out;
    };
    let rest = &content[start..];
    let Some(open) = rest.find('(') else {
        return out;
    };
    let after_open = &rest[open + 1..];
    let Some(close) = after_open.find(')') else {
        return out;
    };
    let body = &after_open[..close];
    for item in body.split(',') {
        let cleaned = item.trim().trim_matches(['\'', '"', ' ', '\t', '\r', '\n']);
        if !cleaned.is_empty() {
            out.push(cleaned.to_owned());
        }
    }
    out
}

/// Tier-1 E-Commerce adapter for **Shopware 6** (Core platform, Store/Static Plugins, Apps, Storefront/Admin).
#[derive(Debug, Default, Clone, Copy)]
pub struct Shopware6Adapter;

impl CmsAdapter for Shopware6Adapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Shopware6
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "composer.json" || name == "composer.lock" {
                return file_mentions_shopware(project_root);
            }
            return false;
        }

        file_mentions_shopware(&project_root.join("composer.json"))
            || file_mentions_shopware(&project_root.join("composer.lock"))
            || project_root.join("custom/plugins").is_dir()
            || project_root.join("custom/static-plugins").is_dir()
            || project_root.join("custom/apps").is_dir()
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            if project_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "composer.json")
            {
                enrich_shopware_core_from_composer_json(project_root, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        let root_composer = project_root.join("composer.json");
        if root_composer.is_file() {
            enrich_shopware_core_from_composer_json(&root_composer, bom)?;
        }

        // Scan Shopware 6 Store & Static Plugins (`custom/plugins/*`, `custom/static-plugins/*`).
        for plugin_root in [
            project_root.join("custom/plugins"),
            project_root.join("custom/static-plugins"),
        ] {
            scan_shopware_plugins_dir(&plugin_root, bom)?;
        }

        // Scan Shopware 6 Apps (`custom/apps/*/manifest.xml`).
        scan_shopware_apps_dir(&project_root.join("custom/apps"), bom)?;

        // Scan Shopware Storefront & Administration JS manifests when present.
        let js_scanner = JavaScriptScanner;
        for frontend_dir in [
            project_root.join("src/Storefront/Resources/app/storefront"),
            project_root.join("src/Administration/Resources/app/administration"),
        ] {
            if JavaScriptScanner::can_scan(&frontend_dir) {
                let js_out = js_scanner.collect(&frontend_dir)?;
                bom.components.extend(js_out.components);
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn file_mentions_shopware(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    raw.contains("\"shopware/platform\"")
        || raw.contains("\"shopware/core\"")
        || raw.contains("\"shopware/production\"")
        || raw.contains("\"shopware-platform-plugin\"")
}

fn enrich_shopware_core_from_composer_json(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let bytes = std::fs::read(path)?;
    let val: Value = serde_json::from_slice(&bytes)?;
    let name = val.get("name").and_then(Value::as_str).unwrap_or("");
    if !matches!(
        name,
        "shopware/platform" | "shopware/core" | "shopware/production"
    ) {
        return Ok(());
    }

    let version = val
        .get("version")
        .and_then(Value::as_str)
        .or_else(|| {
            val.get("extra")
                .and_then(|e| e.get("branch-alias"))
                .and_then(|b| b.get("dev-main").or_else(|| b.get("dev-trunk")))
                .and_then(Value::as_str)
        })
        .unwrap_or("6.x")
        .trim()
        .to_owned();

    let purl = build_composer_purl(name, &version)?;
    let digests = ArtifactDigests::from_bytes(&bytes);
    let licenses = extract_json_licenses(&val);
    let desc = val
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("Shopware 6 E-Commerce Platform");
    let seed = format!("shopware-core|{name}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: name.to_owned(),
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier: Some("shopware AG".to_owned()),
        description: Some(desc.to_owned()),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

fn scan_shopware_plugins_dir(dir: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for plugin_dir in dirs {
        let manifest = plugin_dir.join("composer.json");
        if !manifest.is_file() {
            continue;
        }
        let bytes = std::fs::read(&manifest)?;
        let val: Value = serde_json::from_slice(&bytes)?;
        let name = val
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                let folder = plugin_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("plugin");
                format!("shopware-plugin/{}", folder.to_ascii_lowercase())
            });
        let version = val
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0-unspecified")
            .trim()
            .to_owned();
        let purl = build_composer_purl(&name, &version)?;
        let digests = ArtifactDigests::from_bytes(&bytes);
        let licenses = extract_json_licenses(&val);
        let supplier = val
            .get("authors")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|first| first.get("name"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let plugin_class = val
            .get("extra")
            .and_then(|e| e.get("shopware-plugin-class"))
            .and_then(Value::as_str);
        let description = Some(match plugin_class {
            Some(cls) => format!("Shopware 6 plugin ({cls})"),
            None => val
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Shopware 6 custom plugin")
                .to_owned(),
        });
        let seed = format!("shopware-plugin|{name}|{version}|{}", digests.sha256);

        bom.components.push(make_component(ComponentSpec {
            name,
            version,
            purl,
            scope: ComponentScope::Runtime,
            licenses,
            supplier,
            description,
            explicit_sha256: Some(digests.sha256),
            explicit_sha512: Some(digests.sha512),
            digest_seed: &seed,
        }));
    }
    Ok(())
}

fn scan_shopware_apps_dir(apps_dir: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Ok(entries) = std::fs::read_dir(apps_dir) else {
        return Ok(());
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for app_dir in dirs {
        let manifest = app_dir.join("manifest.xml");
        if !manifest.is_file() {
            continue;
        }
        let bytes = std::fs::read(&manifest)?;
        let raw = String::from_utf8_lossy(&bytes);
        let digests = ArtifactDigests::from_bytes(&bytes);

        let name = extract_simple_xml_tag(&raw, "name").unwrap_or_else(|| {
            app_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("shopware-app")
                .to_owned()
        });
        let version = extract_simple_xml_tag(&raw, "version")
            .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
        let author = extract_simple_xml_tag(&raw, "author");
        let licenses = extract_simple_xml_tag(&raw, "license")
            .map(|l| vec![l])
            .unwrap_or_default();
        let label = extract_simple_xml_tag(&raw, "label")
            .map(|l| format!("Shopware 6 App: {l}"))
            .or_else(|| Some("Shopware 6 App (manifest.xml)".to_owned()));

        let purl = build_purl(
            "generic",
            Some("shopware-app"),
            &name.to_ascii_lowercase(),
            &version,
        )?;
        let seed = format!("shopware-app|{name}|{version}|{}", digests.sha256);

        bom.components.push(make_component(ComponentSpec {
            name,
            version,
            purl,
            scope: ComponentScope::Runtime,
            licenses,
            supplier: author,
            description: label,
            explicit_sha256: Some(digests.sha256),
            explicit_sha512: Some(digests.sha512),
            digest_seed: &seed,
        }));
    }
    Ok(())
}

pub(crate) fn extract_json_licenses(val: &Value) -> Vec<String> {
    match val.get("license") {
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn extract_simple_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}
