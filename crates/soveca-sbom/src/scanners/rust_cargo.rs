// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Deterministic native Rust Cargo scanner (`Cargo.lock` + workspace `Cargo.toml`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use soveca_core::{
    ArtifactDigests, BomComponent, BomRelationship, ComponentScope, InternalBom, SovecaConfig,
    SovecaError, SovecaResult,
};
use uuid::Uuid;

use crate::util::{
    build_purl, default_timestamp_utc, deterministic_bom_ref, is_valid_hex_digest, make_component,
    safe_join_within_root, ComponentSpec,
};
use crate::{EcosystemKind, EcosystemScanner};

const MAX_CARGO_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Output fragment produced by scanning `Cargo.lock` and `Cargo.toml`.
#[derive(Debug, Default)]
pub struct RustCargoScanOutput {
    pub components: Vec<BomComponent>,
    pub dependencies: Vec<BomRelationship>,
    pub seed_hashes: Vec<String>,
}

/// Deterministic Rust Cargo scanner (`Cargo.lock` v3/v4 & multi-crate workspaces).
#[derive(Debug, Default, Clone, Copy)]
pub struct RustCargoScanner;

impl RustCargoScanner {
    /// Returns `true` if `path` is a `Cargo.lock`/`Cargo.toml` file or directory containing one.
    #[must_use]
    pub fn can_scan(path: &Path) -> bool {
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            return matches!(name, "Cargo.lock" | "Cargo.toml");
        }
        path.join("Cargo.lock").is_file() || path.join("Cargo.toml").is_file()
    }

    /// Collects Rust crates (`pkg:cargo/<name>@<version>`) and dependency graph edges from `path`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if Cargo files are unreadable or exceed safety bounds.
    pub fn collect(&self, path: &Path) -> SovecaResult<RustCargoScanOutput> {
        let mut out = RustCargoScanOutput::default();
        if !path.exists() {
            return Ok(out);
        }

        let (root_dir, lock_path, toml_path) = if path.is_file() {
            let parent = path.parent().unwrap_or(path).to_path_buf();
            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname == "Cargo.lock" {
                let ct = parent.join("Cargo.toml");
                (parent, Some(path.to_path_buf()), ct.is_file().then_some(ct))
            } else {
                let cl = parent.join("Cargo.lock");
                (parent, cl.is_file().then_some(cl), Some(path.to_path_buf()))
            }
        } else {
            let cl = path.join("Cargo.lock");
            let ct = path.join("Cargo.toml");
            (
                path.to_path_buf(),
                cl.is_file().then_some(cl),
                ct.is_file().then_some(ct),
            )
        };

        let meta = match toml_path.as_deref() {
            Some(p) => collect_workspace_toml_metadata(&root_dir, p)?,
            None => WorkspaceCargoMeta::default(),
        };

        if let Some(ref lp) = lock_path {
            scan_cargo_lock(lp, &meta, &mut out)?;
        } else if !meta.has_toml {
            return Ok(out);
        } else {
            // Fallback when only Cargo.toml exists without Cargo.lock.
            scan_toml_only_fallback(&meta, &mut out)?;
        }

        Ok(out)
    }

    /// Scans `path` into a standalone [`InternalBom`] with explicit UTC timestamp.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if no Cargo files exist or parsing fails.
    pub fn scan_with_timestamp(
        &self,
        path: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        let out = self.collect(path)?;
        if out.components.is_empty() && out.seed_hashes.is_empty() {
            return Err(SovecaError::InvalidInput(format!(
                "no Cargo.lock or Cargo.toml found under '{}'",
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

impl EcosystemScanner for RustCargoScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::RustCargo
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        self.scan_with_timestamp(project_root, config, &default_timestamp_utc())
    }
}

#[derive(Debug, Default)]
struct WorkspaceCargoMeta {
    has_toml: bool,
    workspace_license: Option<String>,
    workspace_version: Option<String>,
    member_packages: BTreeSet<String>,
    runtime_dep_keys: BTreeSet<String>,
    dev_dep_keys: BTreeSet<String>,
    member_licenses: BTreeMap<String, String>,
    member_versions: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct SingleCargoToml {
    package_name: Option<String>,
    package_version: Option<String>,
    package_license: Option<String>,
    workspace_license: Option<String>,
    workspace_version: Option<String>,
    workspace_members: Vec<String>,
    runtime_deps: BTreeSet<String>,
    dev_deps: BTreeSet<String>,
}

fn read_bounded_utf8(path: &Path) -> SovecaResult<String> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_CARGO_FILE_BYTES {
        return Err(SovecaError::InvalidInput(format!(
            "Cargo file '{}' exceeds {} byte safety bound",
            path.display(),
            MAX_CARGO_FILE_BYTES
        )));
    }
    Ok(std::fs::read_to_string(path)?)
}

fn collect_workspace_toml_metadata(
    root_dir: &Path,
    root_toml_path: &Path,
) -> SovecaResult<WorkspaceCargoMeta> {
    let raw = read_bounded_utf8(root_toml_path)?;
    let parsed_root = parse_cargo_toml(&raw);

    let mut meta = WorkspaceCargoMeta {
        has_toml: true,
        workspace_license: parsed_root
            .workspace_license
            .clone()
            .or_else(|| parsed_root.package_license.clone()),
        workspace_version: parsed_root
            .workspace_version
            .clone()
            .or_else(|| parsed_root.package_version.clone()),
        ..Default::default()
    };

    if let Some(pkg_name) = parsed_root.package_name {
        let norm = normalize_crate_key(&pkg_name);
        meta.member_packages.insert(norm.clone());
        if let Some(lic) = parsed_root
            .package_license
            .or_else(|| meta.workspace_license.clone())
        {
            meta.member_licenses.insert(norm.clone(), lic);
        }
        if let Some(ver) = parsed_root
            .package_version
            .or_else(|| meta.workspace_version.clone())
        {
            meta.member_versions.insert(norm, ver);
        }
    }
    meta.runtime_dep_keys.extend(parsed_root.runtime_deps);
    meta.dev_dep_keys.extend(parsed_root.dev_deps);

    for member_pattern in parsed_root.workspace_members {
        for member_dir in resolve_member_dirs(root_dir, &member_pattern) {
            let member_toml = member_dir.join("Cargo.toml");
            if !member_toml.is_file() {
                continue;
            }
            let Ok(mraw) = read_bounded_utf8(&member_toml) else {
                continue;
            };
            let mp = parse_cargo_toml(&mraw);
            if let Some(pkg_name) = mp.package_name {
                let norm = normalize_crate_key(&pkg_name);
                meta.member_packages.insert(norm.clone());
                if let Some(lic) = mp
                    .package_license
                    .or_else(|| meta.workspace_license.clone())
                {
                    meta.member_licenses.insert(norm.clone(), lic);
                }
                if let Some(ver) = mp
                    .package_version
                    .or_else(|| meta.workspace_version.clone())
                {
                    meta.member_versions.insert(norm, ver);
                }
            }
            meta.runtime_dep_keys.extend(mp.runtime_deps);
            meta.dev_dep_keys.extend(mp.dev_deps);
        }
    }

    Ok(meta)
}

fn resolve_member_dirs(root_dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let cleaned = pattern.trim();
    if let Some(prefix) = cleaned.strip_suffix("/*") {
        let Ok(base) = safe_join_within_root(root_dir, prefix) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(base) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        dirs
    } else if let Ok(exact) = safe_join_within_root(root_dir, cleaned) {
        if exact.is_dir() {
            vec![exact]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    }
}

fn parse_cargo_toml(raw: &str) -> SingleCargoToml {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Package,
        WorkspacePackage,
        Workspace,
        RuntimeDeps,
        DevDeps,
    }

    let mut out = SingleCargoToml::default();
    let mut section = Section::Other;
    let mut collecting_members = false;

    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            collecting_members = false;
            let header = &line[1..line.len() - 1].trim();
            section = match *header {
                "package" => Section::Package,
                "workspace.package" => Section::WorkspacePackage,
                "workspace" => Section::Workspace,
                "dependencies" | "build-dependencies" => Section::RuntimeDeps,
                "dev-dependencies" => Section::DevDeps,
                other
                    if other.ends_with(".dependencies")
                        || other.ends_with(".build-dependencies") =>
                {
                    Section::RuntimeDeps
                }
                other if other.ends_with(".dev-dependencies") => Section::DevDeps,
                _ => Section::Other,
            };
            continue;
        }

        if collecting_members {
            extract_quoted_tokens(line, &mut out.workspace_members);
            if line.contains(']') {
                collecting_members = false;
            }
            continue;
        }

        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();

        match section {
            Section::Package => match key {
                "name" if out.package_name.is_none() => {
                    out.package_name = Some(unquote_toml(val));
                }
                "version" if out.package_version.is_none() && !val.starts_with('{') => {
                    out.package_version = Some(unquote_toml(val));
                }
                "license" if out.package_license.is_none() && !val.starts_with('{') => {
                    out.package_license = Some(unquote_toml(val));
                }
                _ => {}
            },
            Section::WorkspacePackage => match key {
                "version" if out.workspace_version.is_none() => {
                    out.workspace_version = Some(unquote_toml(val));
                }
                "license" if out.workspace_license.is_none() => {
                    out.workspace_license = Some(unquote_toml(val));
                }
                _ => {}
            },
            Section::Workspace if key == "members" => {
                extract_quoted_tokens(val, &mut out.workspace_members);
                if val.contains('[') && !val.contains(']') {
                    collecting_members = true;
                }
            }
            Section::RuntimeDeps => {
                let dep_name = extract_toml_dep_key(key);
                if !dep_name.is_empty() {
                    out.runtime_deps.insert(normalize_crate_key(&dep_name));
                }
            }
            Section::DevDeps => {
                let dep_name = extract_toml_dep_key(key);
                if !dep_name.is_empty() {
                    out.dev_deps.insert(normalize_crate_key(&dep_name));
                }
            }
            Section::Other | Section::Workspace => {}
        }
    }

    out
}

fn extract_toml_dep_key(raw_lhs: &str) -> String {
    let base = raw_lhs.split('.').next().unwrap_or(raw_lhs).trim();
    unquote_toml(base)
}

fn normalize_crate_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "-")
}

#[derive(Debug, Clone)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Vec<String>,
}

fn scan_cargo_lock(
    lock_path: &Path,
    meta: &WorkspaceCargoMeta,
    out: &mut RustCargoScanOutput,
) -> SovecaResult<()> {
    let raw = read_bounded_utf8(lock_path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(raw.as_bytes()).sha256);

    let packages = parse_cargo_lock_packages(&raw);
    if packages.is_empty() {
        return Ok(());
    }

    // Build lookup indexes `(name, version)` and `name -> Vec<idx>`.
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_name_ver: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (idx, pkg) in packages.iter().enumerate() {
        let norm = normalize_crate_key(&pkg.name);
        by_name.entry(norm.clone()).or_default().push(idx);
        by_name_ver.insert((norm, pkg.version.clone()), idx);
    }

    // Resolve `dependencies = [...]` string specs (`"foo"` or `"foo 1.2.3"`).
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); packages.len()];
    for (idx, pkg) in packages.iter().enumerate() {
        for dep_spec in &pkg.dependencies {
            let mut parts = dep_spec.split_whitespace();
            let Some(dep_name_raw) = parts.next() else {
                continue;
            };
            let dep_norm = normalize_crate_key(dep_name_raw);
            if let Some(dep_ver) = parts.next() {
                if let Some(&target_idx) = by_name_ver.get(&(dep_norm.clone(), dep_ver.to_owned()))
                {
                    adj[idx].push(target_idx);
                    continue;
                }
            }
            if let Some(candidates) = by_name.get(&dep_norm) {
                if let Some(&first) = candidates.first() {
                    adj[idx].push(first);
                }
            }
        }
    }

    // Determine Runtime vs Dev scopes via BFS from workspace members & declared runtime deps.
    let mut runtime_reachable = vec![false; packages.len()];
    if !meta.has_toml {
        runtime_reachable.fill(true);
    } else {
        let mut queue = VecDeque::new();
        for (idx, pkg) in packages.iter().enumerate() {
            let norm = normalize_crate_key(&pkg.name);
            let is_member = pkg.source.is_none() || meta.member_packages.contains(&norm);
            if is_member {
                runtime_reachable[idx] = true;
                for &neighbor in &adj[idx] {
                    let n_norm = normalize_crate_key(&packages[neighbor].name);
                    // Only follow edges that are not exclusively workspace dev-dependencies.
                    let is_dev_only_root = meta.dev_dep_keys.contains(&n_norm)
                        && !meta.runtime_dep_keys.contains(&n_norm);
                    if !is_dev_only_root && !runtime_reachable[neighbor] {
                        runtime_reachable[neighbor] = true;
                        queue.push_back(neighbor);
                    }
                }
            } else if meta.runtime_dep_keys.contains(&norm) && !runtime_reachable[idx] {
                runtime_reachable[idx] = true;
                queue.push_back(idx);
            }
        }

        while let Some(curr) = queue.pop_front() {
            for &neighbor in &adj[curr] {
                if !runtime_reachable[neighbor] {
                    runtime_reachable[neighbor] = true;
                    queue.push_back(neighbor);
                }
            }
        }
    }

    let mut bom_refs = Vec::with_capacity(packages.len());
    for (idx, pkg) in packages.iter().enumerate() {
        let norm = normalize_crate_key(&pkg.name);
        let scope = if runtime_reachable[idx] {
            ComponentScope::Runtime
        } else {
            ComponentScope::Dev
        };
        let purl = build_purl("cargo", None, &pkg.name, &pkg.version)?;
        let bom_ref = deterministic_bom_ref(&purl);
        bom_refs.push(bom_ref);

        let licenses = if let Some(lic) = meta.member_licenses.get(&norm) {
            vec![lic.clone()]
        } else {
            Vec::new()
        };
        let explicit_sha256 = pkg
            .checksum
            .as_deref()
            .filter(|h| is_valid_hex_digest(h, 64))
            .map(str::to_ascii_lowercase);
        let seed = format!("cargo|{}|{}", pkg.name, pkg.version);

        out.components.push(make_component(ComponentSpec {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            purl,
            scope,
            licenses,
            supplier: None,
            description: Some(if pkg.source.is_none() {
                "Rust workspace crate (Cargo.lock)".to_owned()
            } else {
                "Rust crate dependency (Cargo.lock)".to_owned()
            }),
            explicit_sha256,
            explicit_sha512: None,
            digest_seed: &seed,
        }));
    }

    for (idx, neighbors) in adj.into_iter().enumerate() {
        if neighbors.is_empty() {
            continue;
        }
        let deps: Vec<String> = neighbors.into_iter().map(|n| bom_refs[n].clone()).collect();
        out.dependencies.push(BomRelationship {
            ref_id: bom_refs[idx].clone(),
            depends_on: deps,
        });
    }

    Ok(())
}

fn scan_toml_only_fallback(
    meta: &WorkspaceCargoMeta,
    out: &mut RustCargoScanOutput,
) -> SovecaResult<()> {
    for member in &meta.member_packages {
        let version = meta
            .member_versions
            .get(member)
            .cloned()
            .unwrap_or_else(|| "0.0.0-unspecified".to_owned());
        let purl = build_purl("cargo", None, member, &version)?;
        let licenses = meta
            .member_licenses
            .get(member)
            .map(|l| vec![l.clone()])
            .unwrap_or_default();
        let seed = format!("cargo-toml|{member}|{version}");
        out.components.push(make_component(ComponentSpec {
            name: member.clone(),
            version,
            purl,
            scope: ComponentScope::Runtime,
            licenses,
            supplier: None,
            description: Some("Rust package declared in Cargo.toml".to_owned()),
            explicit_sha256: None,
            explicit_sha512: None,
            digest_seed: &seed,
        }));
    }
    Ok(())
}

fn parse_cargo_lock_packages(raw: &str) -> Vec<LockPackage> {
    let mut packages = Vec::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;
    let mut checksum: Option<String> = None;
    let mut dependencies: Vec<String> = Vec::new();
    let mut collecting_deps = false;

    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 source: &mut Option<String>,
                 checksum: &mut Option<String>,
                 dependencies: &mut Vec<String>,
                 out: &mut Vec<LockPackage>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            out.push(LockPackage {
                name: n,
                version: v,
                source: source.take(),
                checksum: checksum.take(),
                dependencies: std::mem::take(dependencies),
            });
        } else {
            *source = None;
            *checksum = None;
            dependencies.clear();
        }
    };

    for raw_line in raw.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[package]]" {
            collecting_deps = false;
            flush(
                &mut name,
                &mut version,
                &mut source,
                &mut checksum,
                &mut dependencies,
                &mut packages,
            );
            in_pkg = true;
            continue;
        }
        if trimmed.starts_with('[') {
            collecting_deps = false;
            flush(
                &mut name,
                &mut version,
                &mut source,
                &mut checksum,
                &mut dependencies,
                &mut packages,
            );
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }

        if collecting_deps {
            extract_quoted_tokens(trimmed, &mut dependencies);
            if trimmed.contains(']') {
                collecting_deps = false;
            }
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "name" if name.is_none() => name = Some(unquote_toml(val)),
                "version" if version.is_none() => version = Some(unquote_toml(val)),
                "source" if source.is_none() => source = Some(unquote_toml(val)),
                "checksum" if checksum.is_none() => checksum = Some(unquote_toml(val)),
                "dependencies" => {
                    extract_quoted_tokens(val, &mut dependencies);
                    if val.contains('[') && !val.contains(']') {
                        collecting_deps = true;
                    }
                }
                _ => {}
            }
        }
    }

    flush(
        &mut name,
        &mut version,
        &mut source,
        &mut checksum,
        &mut dependencies,
        &mut packages,
    );

    packages
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote_toml(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_owned()
    } else {
        t.to_owned()
    }
}

fn extract_quoted_tokens(line: &str, out: &mut Vec<String>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                j += 1;
            }
            if j < bytes.len() {
                if let Ok(tok) = std::str::from_utf8(&bytes[start..j]) {
                    let trimmed = tok.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
}
