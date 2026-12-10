// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Helpdesk and business stack adapters (`AP 4.1`):
//! - **FreeScout** (`config/app.php`, `Modules/*/module.json`, `composer.lock`)
//! - **Zammad** (`VERSION`, `package.json`, `Gemfile.lock` Ruby gems, `*.szpm` add-ons)
//! - **osTicket** (`bootstrap.php`/`main.inc.php`, `include/plugins/*/plugin.php`)
//! - **Odoo** (`odoo/release.py`, `*__manifest__.py` static dict parser with zero Python exec)

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use soveca_core::{ArtifactDigests, BomRelationship, ComponentScope, InternalBom, SovecaResult};

use crate::cms_tier2::{extract_all_php_assoc_scalars, extract_php_define, file_mentions_any};
use crate::util::{build_purl, deterministic_bom_ref, make_component, ComponentSpec};
use crate::{CmsAdapter, CmsStackKind};

fn has_szpm_file(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let p = e.path();
        p.is_file()
            && !is_symlink(&p)
            && p.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("szpm"))
    })
}

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
}

fn read_bounded(path: &Path) -> SovecaResult<Option<Vec<u8>>> {
    if !path.is_file() || is_symlink(path) {
        return Ok(None);
    }
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_MANIFEST_BYTES {
        return Ok(None);
    }
    Ok(Some(std::fs::read(path)?))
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

fn slugify(raw: &str) -> String {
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

// ============================================================================
// 1. FreeScout Helpdesk Adapter
// ============================================================================

/// Helpdesk adapter for **FreeScout**.
#[derive(Debug, Default, Clone, Copy)]
pub struct FreeScoutAdapter;

impl CmsAdapter for FreeScoutAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::FreeScout
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "composer.json" || name == "composer.lock" {
                return file_mentions_any(project_root, &["\"freescout"])
                    || (file_mentions_any(project_root, &["\"webklex/laravel-imap\""])
                        && file_mentions_any(project_root, &["\"laravel/framework\""]));
            }
            return name == "module.json"
                && file_mentions_any(project_root, &["\"alias\"", "\"version\""]);
        }

        file_mentions_any(
            &project_root.join("config/app.php"),
            &["FreeScout", "freescout"],
        ) || sorted_child_dirs(&project_root.join("Modules"))
            .into_iter()
            .any(|d| d.join("module.json").is_file())
            || file_mentions_any(&project_root.join("composer.json"), &["\"freescout"])
            || (file_mentions_any(
                &project_root.join("composer.lock"),
                &["\"webklex/laravel-imap\""],
            ) && file_mentions_any(
                &project_root.join("composer.lock"),
                &["\"laravel/framework\""],
            ))
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            if project_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "module.json")
            {
                enrich_freescout_module(project_root, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        if let Some(bytes) = read_bounded(&project_root.join("config/app.php"))? {
            let text = String::from_utf8_lossy(&bytes);
            let version = extract_all_php_assoc_scalars(&text)
                .into_iter()
                .find(|(k, v)| k == "version" && !v.is_empty())
                .map(|(_, v)| v);
            if let Some(ver) = version {
                let digests = ArtifactDigests::from_bytes(&bytes);
                let purl = build_purl("generic", Some("freescout"), "freescout", &ver)?;
                let seed = format!("freescout|{ver}|{}", digests.sha256);
                bom.components.push(make_component(ComponentSpec {
                    name: "freescout".to_owned(),
                    version: ver,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: vec!["AGPL-3.0-only".to_owned()],
                    supplier: Some("FreeScout".to_owned()),
                    description: Some("FreeScout Helpdesk Core (config/app.php)".to_owned()),
                    explicit_sha256: Some(digests.sha256),
                    explicit_sha512: Some(digests.sha512),
                    digest_seed: &seed,
                }));
            }
        }

        for mod_dir in sorted_child_dirs(&project_root.join("Modules")) {
            let mjson = mod_dir.join("module.json");
            if mjson.is_file() {
                enrich_freescout_module(&mjson, bom)?;
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn enrich_freescout_module(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Some(bytes) = read_bounded(path)? else {
        return Ok(());
    };
    let val: Value = serde_json::from_slice(&bytes)?;
    let digests = ArtifactDigests::from_bytes(&bytes);
    let alias = val
        .get("alias")
        .and_then(Value::as_str)
        .or_else(|| val.get("name").and_then(Value::as_str))
        .unwrap_or("freescout-module");
    let slug = slugify(alias);
    let display = val
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&slug)
        .to_owned();
    let version = val
        .get("version")
        .and_then(Value::as_str)
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_owned())
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let purl = build_purl("generic", Some("freescout-module"), &slug, &version)?;
    let desc = val
        .get("description")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| Some(format!("FreeScout module {display}")));
    let seed = format!("freescout-module|{slug}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: display,
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses: Vec::new(),
        supplier: None,
        description: desc,
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

// ============================================================================
// 2. Zammad Helpdesk Adapter (Core, Gemfile.lock Ruby gems, .szpm Add-ons)
// ============================================================================

/// Helpdesk adapter for **Zammad** (`VERSION`, `package.json`, `Gemfile.lock`, `*.szpm`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZammadAdapter;

impl CmsAdapter for ZammadAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Zammad
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "package.json" {
                return file_mentions_any(
                    project_root,
                    &["\"name\": \"zammad\"", "\"name\":\"zammad\""],
                );
            }
            return name.ends_with(".szpm");
        }

        file_mentions_any(
            &project_root.join("package.json"),
            &["\"name\": \"zammad\"", "\"name\":\"zammad\""],
        ) || (project_root.join("Gemfile.lock").is_file()
            && (file_mentions_any(&project_root.join("config/application.rb"), &["Zammad"])
                || project_root.join("app/models/ticket.rb").is_file()
                || has_szpm_file(project_root)
                || has_szpm_file(&project_root.join("addons"))))
            || has_szpm_file(project_root)
            || has_szpm_file(&project_root.join("addons"))
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            if project_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".szpm"))
            {
                enrich_zammad_szpm(project_root, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        // Core version from `VERSION` or `package.json`.
        let mut core_ver = None;
        let mut core_digests = None;
        if let Some(vbytes) = read_bounded(&project_root.join("VERSION"))? {
            let vtext = String::from_utf8_lossy(&vbytes).trim().to_owned();
            if !vtext.is_empty() && vtext.len() <= 64 {
                core_ver = Some(vtext);
                core_digests = Some(ArtifactDigests::from_bytes(&vbytes));
            }
        }
        if core_ver.is_none() {
            if let Some(pbytes) = read_bounded(&project_root.join("package.json"))? {
                if let Ok(val) = serde_json::from_slice::<Value>(&pbytes) {
                    if let Some(v) = val.get("version").and_then(Value::as_str) {
                        core_ver = Some(v.trim().to_owned());
                        core_digests = Some(ArtifactDigests::from_bytes(&pbytes));
                    }
                }
            }
        }
        if let (Some(ver), Some(digests)) = (core_ver, core_digests) {
            let purl = build_purl("generic", Some("zammad"), "zammad", &ver)?;
            let seed = format!("zammad|{ver}|{}", digests.sha256);
            bom.components.push(make_component(ComponentSpec {
                name: "zammad".to_owned(),
                version: ver,
                purl,
                scope: ComponentScope::Runtime,
                licenses: vec!["AGPL-3.0-only".to_owned()],
                supplier: Some("Zammad GmbH".to_owned()),
                description: Some("Zammad Helpdesk & Ticketing Core".to_owned()),
                explicit_sha256: Some(digests.sha256),
                explicit_sha512: Some(digests.sha512),
                digest_seed: &seed,
            }));
        }

        // Parse Ruby gems from `Gemfile.lock`.
        if let Some(gbytes) = read_bounded(&project_root.join("Gemfile.lock"))? {
            parse_gemfile_lock(&String::from_utf8_lossy(&gbytes), bom)?;
        }

        // Scan `*.szpm` add-ons in root and `addons/`.
        for search_dir in [project_root.to_path_buf(), project_root.join("addons")] {
            let Ok(entries) = std::fs::read_dir(&search_dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("szpm"))
                {
                    enrich_zammad_szpm(&p, bom)?;
                }
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn parse_gemfile_lock(text: &str, bom: &mut InternalBom) -> SovecaResult<()> {
    let mut in_gem = false;
    let mut in_specs = false;
    let mut gem_purls: BTreeMap<String, String> = BTreeMap::new();
    let mut raw_edges: Vec<(String, String)> = Vec::new();
    let mut current_gem: Option<String> = None;

    for raw_line in text.lines() {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            in_gem = false;
            in_specs = false;
            current_gem = None;
            continue;
        }
        if !raw_line.starts_with(' ') {
            in_gem = trimmed_end == "GEM" || trimmed_end == "PATH" || trimmed_end == "GIT";
            in_specs = false;
            current_gem = None;
            continue;
        }
        if !in_gem {
            continue;
        }
        if raw_line == "  specs:" {
            in_specs = true;
            current_gem = None;
            continue;
        }
        if !in_specs {
            continue;
        }

        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let entry = trimmed_end.trim_start();
        if indent == 4 {
            // Top-level gem specification: `    rack (2.2.9)` or `    nokogiri (1.16.0-x86_64-linux)`
            if let Some((name, ver_paren)) = entry.split_once(" (") {
                let gem_name = name.trim().to_ascii_lowercase();
                let raw_ver = ver_paren.trim_end_matches(')').trim();
                let ver_clean = raw_ver.split('-').next().unwrap_or(raw_ver).trim();
                let ver_use = if ver_clean.is_empty() {
                    raw_ver
                } else {
                    ver_clean
                };
                if let Ok(purl) = build_purl("gem", None, &gem_name, ver_use) {
                    gem_purls.insert(gem_name.clone(), purl.clone());
                    let seed = format!("gem|{gem_name}|{ver_use}");
                    bom.components.push(make_component(ComponentSpec {
                        name: gem_name.clone(),
                        version: ver_use.to_owned(),
                        purl,
                        scope: ComponentScope::Runtime,
                        licenses: Vec::new(),
                        supplier: None,
                        description: Some("RubyGem dependency parsed from Gemfile.lock".to_owned()),
                        explicit_sha256: None,
                        explicit_sha512: None,
                        digest_seed: &seed,
                    }));
                    current_gem = Some(gem_name);
                }
            }
        } else if indent >= 6 {
            if let Some(ref parent) = current_gem {
                let dep_name = entry
                    .split_once(' ')
                    .map_or(entry, |(n, _)| n)
                    .trim()
                    .to_ascii_lowercase();
                if !dep_name.is_empty() {
                    raw_edges.push((parent.clone(), dep_name));
                }
            }
        }
    }

    let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (parent, dep) in raw_edges {
        if let (Some(pp), Some(dp)) = (gem_purls.get(&parent), gem_purls.get(&dep)) {
            grouped
                .entry(deterministic_bom_ref(pp))
                .or_default()
                .insert(deterministic_bom_ref(dp));
        }
    }
    for (ref_id, deps) in grouped {
        bom.dependencies.push(BomRelationship {
            ref_id,
            depends_on: deps.into_iter().collect(),
        });
    }

    Ok(())
}

fn enrich_zammad_szpm(path: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
    let Some(bytes) = read_bounded(path)? else {
        return Ok(());
    };
    let val: Value = serde_json::from_slice(&bytes)?;
    let digests = ArtifactDigests::from_bytes(&bytes);
    let raw_name = val
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("zammad-addon");
    let slug = slugify(raw_name);
    let version = val
        .get("version")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let purl = build_purl("generic", Some("zammad-addon"), &slug, &version)?;
    let supplier = val
        .get("vendor")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let licenses = val
        .get("license")
        .and_then(Value::as_str)
        .map(|l| vec![l.to_owned()])
        .unwrap_or_default();
    let seed = format!("zammad-addon|{slug}|{version}|{}", digests.sha256);

    bom.components.push(make_component(ComponentSpec {
        name: raw_name.to_owned(),
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier,
        description: Some(format!("Zammad .szpm package ({})", path.display())),
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

// ============================================================================
// 3. osTicket Helpdesk Adapter
// ============================================================================

/// Helpdesk adapter for **osTicket**.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsTicketAdapter;

impl CmsAdapter for OsTicketAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::OsTicket
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            return file_mentions_any(project_root, &["THIS_VERSION"])
                && file_mentions_any(project_root, &["osTicket", "osticket"]);
        }
        (file_mentions_any(&project_root.join("bootstrap.php"), &["THIS_VERSION"])
            && file_mentions_any(
                &project_root.join("bootstrap.php"),
                &["osTicket", "osticket"],
            ))
            || (file_mentions_any(&project_root.join("main.inc.php"), &["THIS_VERSION"])
                && file_mentions_any(
                    &project_root.join("main.inc.php"),
                    &["osTicket", "osticket"],
                ))
            || project_root.join("include/ost-config.php").is_file()
            || sorted_child_dirs(&project_root.join("include/plugins"))
                .into_iter()
                .any(|d| d.join("plugin.php").is_file())
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            return Ok(());
        }

        for core_rel in ["bootstrap.php", "main.inc.php"] {
            if let Some(bytes) = read_bounded(&project_root.join(core_rel))? {
                let text = String::from_utf8_lossy(&bytes);
                if let Some(version) = extract_php_define(&text, "THIS_VERSION") {
                    let digests = ArtifactDigests::from_bytes(&bytes);
                    let clean_ver = version.trim_start_matches('v').to_owned();
                    let purl = build_purl("generic", Some("osticket"), "osticket", &clean_ver)?;
                    let seed = format!("osticket|{clean_ver}|{}", digests.sha256);
                    bom.components.push(make_component(ComponentSpec {
                        name: "osticket".to_owned(),
                        version: clean_ver,
                        purl,
                        scope: ComponentScope::Runtime,
                        licenses: vec!["GPL-2.0-only".to_owned()],
                        supplier: Some("Enhancesoft".to_owned()),
                        description: Some("osTicket Helpdesk Core".to_owned()),
                        explicit_sha256: Some(digests.sha256),
                        explicit_sha512: Some(digests.sha512),
                        digest_seed: &seed,
                    }));
                    break;
                }
            }
        }

        for pdir in sorted_child_dirs(&project_root.join("include/plugins")) {
            let plugin_php = pdir.join("plugin.php");
            if let Some(bytes) = read_bounded(&plugin_php)? {
                let text = String::from_utf8_lossy(&bytes);
                let digests = ArtifactDigests::from_bytes(&bytes);
                let mut fields = BTreeMap::new();
                for (k, v) in extract_all_php_assoc_scalars(&text) {
                    fields.entry(k).or_insert(v);
                }
                let raw_id = fields
                    .get("id")
                    .or_else(|| fields.get("name"))
                    .cloned()
                    .unwrap_or_else(|| {
                        pdir.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("plugin")
                            .to_owned()
                    });
                let slug = slugify(&raw_id);
                let version = fields
                    .get("version")
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
                let purl = build_purl("generic", Some("osticket-plugin"), &slug, &version)?;
                let supplier = fields.get("author").cloned();
                let name = fields.get("name").cloned().unwrap_or_else(|| slug.clone());
                let seed = format!("osticket-plugin|{slug}|{version}|{}", digests.sha256);

                bom.components.push(make_component(ComponentSpec {
                    name,
                    version,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: Vec::new(),
                    supplier,
                    description: Some("osTicket plugin (plugin.php)".to_owned()),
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
// 4. Odoo Business / ERP / Helpdesk Adapter
// ============================================================================

/// Business/ERP/Helpdesk adapter for **Odoo** (`odoo/release.py`, `*__manifest__.py`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OdooAdapter;

impl CmsAdapter for OdooAdapter {
    fn stack(&self) -> CmsStackKind {
        CmsStackKind::Odoo
    }

    fn detect(&self, project_root: &Path) -> bool {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "__manifest__.py" || name == "__openerp__.py" {
                return true;
            }
            return name == "release.py"
                && file_mentions_any(project_root, &["version_info", "serie"]);
        }

        file_mentions_any(
            &project_root.join("odoo/release.py"),
            &["version_info", "serie"],
        ) || !discover_odoo_manifests(project_root).is_empty()
    }

    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()> {
        if project_root.is_file() {
            let name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name == "__manifest__.py" || name == "__openerp__.py" {
                let mut addon_refs = BTreeMap::new();
                let mut pending_deps = Vec::new();
                enrich_odoo_manifest(project_root, &mut addon_refs, &mut pending_deps, bom)?;
            }
            bom.canonicalize();
            return Ok(());
        }

        if let Some(rbytes) = read_bounded(&project_root.join("odoo/release.py"))? {
            let rtext = String::from_utf8_lossy(&rbytes);
            if let Some(version) = extract_py_assignment(&rtext, "serie")
                .or_else(|| extract_py_assignment(&rtext, "version"))
            {
                let digests = ArtifactDigests::from_bytes(&rbytes);
                let purl = build_purl("generic", Some("odoo"), "odoo", &version)?;
                let seed = format!("odoo|{version}|{}", digests.sha256);
                bom.components.push(make_component(ComponentSpec {
                    name: "odoo".to_owned(),
                    version,
                    purl,
                    scope: ComponentScope::Runtime,
                    licenses: vec!["LGPL-3.0-only".to_owned()],
                    supplier: Some("Odoo S.A.".to_owned()),
                    description: Some(
                        "Odoo ERP/Business Platform Core (odoo/release.py)".to_owned(),
                    ),
                    explicit_sha256: Some(digests.sha256),
                    explicit_sha512: Some(digests.sha512),
                    digest_seed: &seed,
                }));
            }
        }

        let mut addon_refs: BTreeMap<String, String> = BTreeMap::new();
        let mut pending_deps: Vec<(String, Vec<String>)> = Vec::new();
        for manifest_path in discover_odoo_manifests(project_root) {
            enrich_odoo_manifest(&manifest_path, &mut addon_refs, &mut pending_deps, bom)?;
        }

        for (addon_ref, deps) in pending_deps {
            let mut dep_refs: Vec<String> = deps
                .into_iter()
                .filter_map(|d| addon_refs.get(&slugify(&d)).cloned())
                .collect();
            dep_refs.sort();
            dep_refs.dedup();
            if !dep_refs.is_empty() {
                bom.dependencies.push(BomRelationship {
                    ref_id: addon_ref,
                    depends_on: dep_refs,
                });
            }
        }

        bom.canonicalize();
        Ok(())
    }
}

fn discover_odoo_manifests(project_root: &Path) -> Vec<PathBuf> {
    let mut found = BTreeSet::new();
    let roots = [
        project_root.to_path_buf(),
        project_root.join("addons"),
        project_root.join("odoo/addons"),
        project_root.join("custom_addons"),
    ];
    for r in roots {
        for sub in sorted_child_dirs(&r) {
            let mp = sub.join("__manifest__.py");
            if mp.is_file() && !is_symlink(&mp) {
                found.insert(mp);
                continue;
            }
            let op = sub.join("__openerp__.py");
            if op.is_file() && !is_symlink(&op) {
                found.insert(op);
            }
        }
    }
    found.into_iter().collect()
}

fn extract_py_assignment(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let after = rest.trim_start();
            if let Some(rhs) = after.strip_prefix('=') {
                let raw = rhs.trim();
                if let Some(q) = raw.chars().next().filter(|c| *c == '\'' || *c == '"') {
                    if let Some(after_q) = raw.strip_prefix(q) {
                        if let Some(end) = after_q.find(q) {
                            let val = after_q[..end].trim();
                            if !val.is_empty() {
                                return Some(val.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn enrich_odoo_manifest(
    path: &Path,
    addon_refs: &mut BTreeMap<String, String>,
    pending_deps: &mut Vec<(String, Vec<String>)>,
    bom: &mut InternalBom,
) -> SovecaResult<()> {
    let Some(bytes) = read_bounded(path)? else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&bytes);
    let digests = ArtifactDigests::from_bytes(&bytes);
    let parsed = parse_python_manifest_dict(&text);

    let folder_slug = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("odoo-addon");
    let slug = slugify(folder_slug);
    let display = parsed
        .scalars
        .get("name")
        .cloned()
        .unwrap_or_else(|| slug.clone());
    let version = parsed
        .scalars
        .get("version")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("sha256-{}", &digests.sha256[..12]));
    let purl = build_purl("generic", Some("odoo-addon"), &slug, &version)?;
    let bom_ref = deterministic_bom_ref(&purl);
    let licenses = parsed
        .scalars
        .get("license")
        .filter(|l| !l.is_empty())
        .map(|l| vec![l.clone()])
        .unwrap_or_else(|| vec!["LGPL-3.0-only".to_owned()]);
    let supplier = parsed.scalars.get("author").cloned();
    let desc = parsed
        .scalars
        .get("summary")
        .cloned()
        .or_else(|| Some(format!("Odoo addon {display}")));
    let seed = format!("odoo-addon|{slug}|{version}|{}", digests.sha256);

    addon_refs.insert(slug.clone(), bom_ref.clone());
    if !parsed.depends.is_empty() {
        pending_deps.push((bom_ref, parsed.depends));
    }

    bom.components.push(make_component(ComponentSpec {
        name: display,
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier,
        description: desc,
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

#[derive(Default)]
struct ParsedPyManifest {
    scalars: BTreeMap<String, String>,
    depends: Vec<String>,
}

fn parse_python_manifest_dict(text: &str) -> ParsedPyManifest {
    let mut out = ParsedPyManifest::default();
    let mut collecting_depends = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if collecting_depends {
            extract_quoted_strings_into(trimmed, &mut out.depends);
            if trimmed.contains(']') {
                collecting_depends = false;
            }
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = unquote_py_str(lhs.trim());
        let Some(k) = key else {
            continue;
        };
        let rhs_trim = rhs.trim().trim_end_matches(',').trim();
        if k == "depends" {
            extract_quoted_strings_into(rhs_trim, &mut out.depends);
            if rhs_trim.contains('[') && !rhs_trim.contains(']') {
                collecting_depends = true;
            }
        } else if let Some(val) = unquote_py_str(rhs_trim) {
            out.scalars.entry(k).or_insert(val);
        }
    }
    out
}

fn unquote_py_str(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"')))
    {
        return Some(t[1..t.len() - 1].to_owned());
    }
    None
}

fn extract_quoted_strings_into(line: &str, out: &mut Vec<String>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                j += 1;
            }
            if j < bytes.len() {
                if let Ok(s) = std::str::from_utf8(&bytes[start..j]) {
                    let s = s.trim();
                    if !s.is_empty() {
                        out.push(s.to_owned());
                    }
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
}
