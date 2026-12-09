// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Deterministic Python ecosystem scanners:
//! - `uv.lock` & `poetry.lock` (`[[package]]` blocks with hashes)
//! - `pyproject.toml` (PEP 621 `[project]`, optional-dependencies, PEP 735 groups, Poetry)
//! - `requirements.txt` (PEP 508 markers, `--hash=sha256:...`, safe `-r` includes)
//! - `*.dist-info/METADATA` (installed wheels)

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use soveca_core::{
    ArtifactDigests, BomComponent, BomRelationship, ComponentScope, InternalBom, SovecaConfig,
    SovecaError, SovecaResult,
};
use uuid::Uuid;

use crate::util::{
    build_pypi_purl, default_timestamp_utc, make_component, normalize_version_constraint,
    parse_prefixed_hex_digest, safe_join_within_root, ComponentSpec,
};
use crate::{EcosystemKind, EcosystemScanner};

/// Output fragment produced by scanning Python lockfiles, manifests, or wheel metadata.
#[derive(Debug, Default)]
pub struct PythonScanOutput {
    pub components: Vec<BomComponent>,
    pub dependencies: Vec<BomRelationship>,
    pub seed_hashes: Vec<String>,
}

/// Polyglot Python scanner (`uv.lock`, `poetry.lock`, `pyproject.toml`, `requirements.txt`, `dist-info`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonScanner;

impl PythonScanner {
    /// Returns `true` if `path` is a supported Python file or directory containing one.
    #[must_use]
    pub fn can_scan(path: &Path) -> bool {
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            return matches!(
                name,
                "uv.lock" | "poetry.lock" | "pyproject.toml" | "requirements.txt" | "METADATA"
            ) || (name.starts_with("requirements") && name.ends_with(".txt"));
        }
        path.join("uv.lock").is_file()
            || path.join("poetry.lock").is_file()
            || path.join("pyproject.toml").is_file()
            || path.join("requirements.txt").is_file()
            || !find_dist_info_metadata(path).is_empty()
    }

    /// Collects all Python components found at `path`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if a detected Python file is unreadable or includes a path traversal.
    pub fn collect(&self, path: &Path) -> SovecaResult<PythonScanOutput> {
        let mut out = PythonScanOutput::default();
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            match name {
                "uv.lock" | "poetry.lock" => scan_toml_lockfile(path, &mut out)?,
                "pyproject.toml" => scan_pyproject_toml(path, &mut out)?,
                "METADATA" => scan_dist_info_metadata(path, &mut out)?,
                other if other.ends_with(".txt") => {
                    let root = path.parent().unwrap_or(path);
                    let mut visited = BTreeSet::new();
                    scan_requirements_txt(root, path, &mut visited, 0, &mut out)?;
                }
                _ => {}
            }
            return Ok(out);
        }

        // Prefer exact lockfiles over manifest range declarations.
        if path.join("uv.lock").is_file() {
            scan_toml_lockfile(&path.join("uv.lock"), &mut out)?;
        } else if path.join("poetry.lock").is_file() {
            scan_toml_lockfile(&path.join("poetry.lock"), &mut out)?;
        } else if path.join("pyproject.toml").is_file() {
            scan_pyproject_toml(&path.join("pyproject.toml"), &mut out)?;
        }

        if path.join("requirements.txt").is_file()
            && !path.join("uv.lock").is_file()
            && !path.join("poetry.lock").is_file()
        {
            let mut visited = BTreeSet::new();
            scan_requirements_txt(
                path,
                &path.join("requirements.txt"),
                &mut visited,
                0,
                &mut out,
            )?;
        }

        for meta in find_dist_info_metadata(path) {
            scan_dist_info_metadata(&meta, &mut out)?;
        }

        Ok(out)
    }

    /// Scans `path` into a standalone [`InternalBom`] with an explicit deterministic timestamp.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if no Python manifests exist or parsing fails.
    pub fn scan_with_timestamp(
        &self,
        path: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        let out = self.collect(path)?;
        if out.components.is_empty() && out.seed_hashes.is_empty() {
            return Err(SovecaError::InvalidInput(format!(
                "no Python lockfile or manifest found under '{}'",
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

impl EcosystemScanner for PythonScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::PythonPypi
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        self.scan_with_timestamp(project_root, config, &default_timestamp_utc())
    }
}

/// Parses `uv.lock` and `poetry.lock` `[[package]]` tables deterministically.
fn scan_toml_lockfile(path: &Path, out: &mut PythonScanOutput) -> SovecaResult<()> {
    let raw = std::fs::read_to_string(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(raw.as_bytes()).sha256);

    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut scope = ComponentScope::Runtime;
    let mut sha256: Option<String> = None;
    let mut sha512: Option<String> = None;

    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 scope: &mut ComponentScope,
                 sha256: &mut Option<String>,
                 sha512: &mut Option<String>,
                 out: &mut PythonScanOutput|
     -> SovecaResult<()> {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            let purl = build_pypi_purl(&n, &v)?;
            let seed = format!("py-lock|{n}|{v}");
            out.components.push(make_component(ComponentSpec {
                name: n,
                version: v,
                purl,
                scope: *scope,
                licenses: Vec::new(),
                supplier: None,
                description: None,
                explicit_sha256: sha256.take(),
                explicit_sha512: sha512.take(),
                digest_seed: &seed,
            }));
        }
        *scope = ComponentScope::Runtime;
        *sha256 = None;
        *sha512 = None;
        Ok(())
    };

    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[package]]" {
            flush(
                &mut name,
                &mut version,
                &mut scope,
                &mut sha256,
                &mut sha512,
                out,
            )?;
            in_pkg = true;
            continue;
        }
        if trimmed.starts_with('[')
            && !trimmed.starts_with("[[package.")
            && !trimmed.starts_with("[package.")
        {
            flush(
                &mut name,
                &mut version,
                &mut scope,
                &mut sha256,
                &mut sha512,
                out,
            )?;
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "name" if name.is_none() => {
                    name = Some(unquote_toml(val));
                }
                "version" if version.is_none() => {
                    version = Some(unquote_toml(val));
                }
                "category" => {
                    if unquote_toml(val).eq_ignore_ascii_case("dev") {
                        scope = ComponentScope::Dev;
                    }
                }
                "groups" => {
                    let lower = val.to_ascii_lowercase();
                    if lower.contains("dev") && !lower.contains("main") {
                        scope = ComponentScope::Dev;
                    }
                }
                _ => {}
            }
        }

        // Extract `sha256:...` or `sha512:...` hashes from `sdist`, `wheels`, or `files` lines.
        if sha256.is_none() || sha512.is_none() {
            for token in extract_quoted_strings(trimmed) {
                let (h256, h512) = parse_prefixed_hex_digest(&token);
                if sha256.is_none() && h256.is_some() {
                    sha256 = h256;
                }
                if sha512.is_none() && h512.is_some() {
                    sha512 = h512;
                }
            }
        }
    }

    flush(
        &mut name,
        &mut version,
        &mut scope,
        &mut sha256,
        &mut sha512,
        out,
    )?;
    Ok(())
}

/// Parses `pyproject.toml` (PEP 621, optional-dependencies, PEP 735 dependency-groups, Poetry).
fn scan_pyproject_toml(path: &Path, out: &mut PythonScanOutput) -> SovecaResult<()> {
    let raw = std::fs::read_to_string(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(raw.as_bytes()).sha256);

    let mut current_section = String::new();
    let mut active_array_scope: Option<ComponentScope> = None;

    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(scope) = active_array_scope {
            for item in extract_quoted_strings(trimmed) {
                push_pep508_requirement(&item, scope, None, None, "pyproject.toml", out)?;
            }
            if trimmed.contains(']') {
                active_array_scope = None;
            }
            continue;
        }

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = trimmed
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_owned();
            continue;
        }

        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().trim_matches(['"', '\'']);
        let val = v.trim();

        match current_section.as_str() {
            "project" if key == "dependencies" => {
                for item in extract_quoted_strings(val) {
                    push_pep508_requirement(
                        &item,
                        ComponentScope::Runtime,
                        None,
                        None,
                        "pyproject.toml",
                        out,
                    )?;
                }
                if val.contains('[') && !val.contains(']') {
                    active_array_scope = Some(ComponentScope::Runtime);
                }
            }
            "project.optional-dependencies" => {
                let scope = if is_dev_group_name(key) {
                    ComponentScope::Dev
                } else {
                    ComponentScope::Optional
                };
                for item in extract_quoted_strings(val) {
                    push_pep508_requirement(&item, scope, None, None, "pyproject.toml", out)?;
                }
                if val.contains('[') && !val.contains(']') {
                    active_array_scope = Some(scope);
                }
            }
            "dependency-groups" => {
                for item in extract_quoted_strings(val) {
                    push_pep508_requirement(
                        &item,
                        ComponentScope::Dev,
                        None,
                        None,
                        "pyproject.toml",
                        out,
                    )?;
                }
                if val.contains('[') && !val.contains(']') {
                    active_array_scope = Some(ComponentScope::Dev);
                }
            }
            "tool.poetry.dependencies" | "tool.poetry.dev-dependencies" => {
                if key.eq_ignore_ascii_case("python") {
                    continue;
                }
                let scope = if current_section == "tool.poetry.dev-dependencies" {
                    ComponentScope::Dev
                } else {
                    ComponentScope::Runtime
                };
                let ver_raw = extract_poetry_dep_version(val);
                let norm_ver = normalize_version_constraint(&ver_raw);
                let purl = build_pypi_purl(key, &norm_ver)?;
                let seed = format!("pyproject-poetry|{key}|{ver_raw}");
                out.components.push(make_component(ComponentSpec {
                    name: key.to_owned(),
                    version: norm_ver,
                    purl,
                    scope,
                    licenses: Vec::new(),
                    supplier: None,
                    description: Some(format!("Declared in pyproject.toml ({ver_raw})")),
                    explicit_sha256: None,
                    explicit_sha512: None,
                    digest_seed: &seed,
                }));
            }
            sec if sec.starts_with("tool.poetry.group.") && sec.ends_with(".dependencies") => {
                if key.eq_ignore_ascii_case("python") {
                    continue;
                }
                let ver_raw = extract_poetry_dep_version(val);
                let norm_ver = normalize_version_constraint(&ver_raw);
                let purl = build_pypi_purl(key, &norm_ver)?;
                let seed = format!("pyproject-poetry-group|{key}|{ver_raw}");
                out.components.push(make_component(ComponentSpec {
                    name: key.to_owned(),
                    version: norm_ver,
                    purl,
                    scope: ComponentScope::Dev,
                    licenses: Vec::new(),
                    supplier: None,
                    description: Some(format!("Declared in pyproject.toml [{sec}] ({ver_raw})")),
                    explicit_sha256: None,
                    explicit_sha512: None,
                    digest_seed: &seed,
                }));
            }
            _ => {}
        }
    }

    Ok(())
}

fn scan_requirements_txt(
    root: &Path,
    file_path: &Path,
    visited: &mut BTreeSet<PathBuf>,
    depth: usize,
    out: &mut PythonScanOutput,
) -> SovecaResult<()> {
    if depth > 8 {
        return Err(SovecaError::InvalidInput(
            "requirements.txt include depth exceeded maximum limit of 8".to_owned(),
        ));
    }
    let canonical_key = file_path.to_path_buf();
    if !visited.insert(canonical_key) {
        return Ok(());
    }

    let raw = std::fs::read_to_string(file_path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(raw.as_bytes()).sha256);

    // Join backslash line continuations.
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in raw.lines() {
        let stripped_comment = strip_requirements_comment(line).trim_end();
        if let Some(without_slash) = stripped_comment.strip_suffix('\\') {
            current.push_str(without_slash);
            current.push(' ');
        } else {
            current.push_str(stripped_comment);
            let done = std::mem::take(&mut current);
            if !done.trim().is_empty() {
                logical_lines.push(done);
            }
        }
    }
    if !current.trim().is_empty() {
        logical_lines.push(current);
    }

    for line in logical_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Safe nested `-r <file>` / `--requirement <file>` handling.
        if let Some(inc) = trimmed
            .strip_prefix("-r ")
            .or_else(|| trimmed.strip_prefix("--requirement "))
            .or_else(|| trimmed.strip_prefix("--requirement="))
        {
            let nested = safe_join_within_root(root, inc.trim())?;
            if nested.is_file() {
                scan_requirements_txt(root, &nested, visited, depth + 1, out)?;
            }
            continue;
        }
        if trimmed.starts_with('-') {
            // Skip pip option lines (`--index-url`, `--extra-index-url`, `-e`, `-c`).
            continue;
        }

        // Extract optional `--hash=sha256:...` or `--hash=sha512:...` tokens.
        let mut sha256 = None;
        let mut sha512 = None;
        let mut req_part = trimmed;
        if let Some(hash_idx) = trimmed.find("--hash=") {
            req_part = trimmed[..hash_idx].trim();
            for token in trimmed[hash_idx..].split_whitespace() {
                if let Some(hval) = token.strip_prefix("--hash=") {
                    let (h256, h512) = parse_prefixed_hex_digest(hval);
                    if sha256.is_none() && h256.is_some() {
                        sha256 = h256;
                    }
                    if sha512.is_none() && h512.is_some() {
                        sha512 = h512;
                    }
                }
            }
        }

        push_pep508_requirement(
            req_part,
            ComponentScope::Runtime,
            sha256,
            sha512,
            "requirements.txt",
            out,
        )?;
    }

    Ok(())
}

fn push_pep508_requirement(
    raw: &str,
    scope: ComponentScope,
    sha256: Option<String>,
    sha512: Option<String>,
    source_label: &str,
    out: &mut PythonScanOutput,
) -> SovecaResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(());
    }
    // Split environment marker (`; python_version >= '3.12'`).
    let (spec_part, marker_opt) = match trimmed.split_once(';') {
        Some((lhs, rhs)) => (lhs.trim(), Some(rhs.trim())),
        None => (trimmed, None),
    };
    if spec_part.is_empty() {
        return Ok(());
    }

    // Separate package name (stop at `[`, `<`, `>`, `=`, `!`, `~`, `@`, whitespace).
    let name_end = spec_part
        .find(['[', '<', '>', '=', '!', '~', '@', ' ', '\t'])
        .unwrap_or(spec_part.len());
    let raw_name = spec_part[..name_end].trim();
    if raw_name.is_empty() {
        return Ok(());
    }

    // Skip extras `[heif]` if present before version specifier.
    let mut after_name = spec_part[name_end..].trim();
    if after_name.starts_with('[') {
        if let Some(close_idx) = after_name.find(']') {
            after_name = after_name[close_idx + 1..].trim();
        }
    }

    let version = if after_name.is_empty() {
        "0.0.0-unspecified".to_owned()
    } else {
        normalize_version_constraint(after_name)
    };
    let purl = build_pypi_purl(raw_name, &version)?;
    let desc = match marker_opt {
        Some(m) if !m.is_empty() => format!("Declared in {source_label} ({trimmed}) [marker: {m}]"),
        _ => format!("Declared in {source_label} ({spec_part})"),
    };
    let seed = format!("pypi|{source_label}|{raw_name}|{version}");

    out.components.push(make_component(ComponentSpec {
        name: raw_name.to_owned(),
        version,
        purl,
        scope,
        licenses: Vec::new(),
        supplier: None,
        description: Some(desc),
        explicit_sha256: sha256,
        explicit_sha512: sha512,
        digest_seed: &seed,
    }));
    Ok(())
}

fn find_dist_info_metadata(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let candidate_dirs = [
        root.to_path_buf(),
        root.join("site-packages"),
        root.join(".venv/lib/site-packages"),
    ];
    for dir in candidate_dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".dist-info"))
            {
                let meta = p.join("METADATA");
                if meta.is_file() {
                    found.push(meta);
                }
            }
        }
    }
    found.sort();
    found
}

fn scan_dist_info_metadata(meta_path: &Path, out: &mut PythonScanOutput) -> SovecaResult<()> {
    let raw = std::fs::read_to_string(meta_path)?;
    let digests = ArtifactDigests::from_bytes(raw.as_bytes());
    out.seed_hashes.push(digests.sha256.clone());

    let mut name = String::new();
    let mut version = String::new();
    let mut license = String::new();
    let mut author = None;
    let mut summary = None;

    for line in raw.lines() {
        if line.trim().is_empty() {
            break; // RFC 822 headers end at first blank line.
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let val = v.trim();
        match k.trim() {
            "Name" => name = val.to_owned(),
            "Version" => version = val.to_owned(),
            "License-Expression" | "License"
                if license.is_empty() && !val.is_empty() && val != "UNKNOWN" =>
            {
                license = val.to_owned();
            }
            "Author" if !val.is_empty() && val != "UNKNOWN" => author = Some(val.to_owned()),
            "Summary" if !val.is_empty() => summary = Some(val.to_owned()),
            _ => {}
        }
    }

    if name.is_empty() || version.is_empty() {
        return Ok(());
    }

    let purl = build_pypi_purl(&name, &version)?;
    let seed = format!("dist-info|{name}|{version}|{}", digests.sha256);
    let licenses = if license.is_empty() {
        Vec::new()
    } else {
        vec![license]
    };

    out.components.push(make_component(ComponentSpec {
        name,
        version,
        purl,
        scope: ComponentScope::Runtime,
        licenses,
        supplier: author,
        description: summary,
        explicit_sha256: Some(digests.sha256),
        explicit_sha512: Some(digests.sha512),
        digest_seed: &seed,
    }));
    Ok(())
}

fn is_dev_group_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "dev" | "test" | "testing" | "tests" | "lint" | "docs" | "doc" | "typing" | "ci"
    )
}

fn extract_poetry_dep_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        if let Some(pos) = trimmed.find("version") {
            if let Some((_, rhs)) = trimmed[pos..].split_once('=') {
                if let Some(first) = extract_quoted_strings(rhs).into_iter().next() {
                    return first;
                }
            }
        }
        return "*".to_owned();
    }
    unquote_toml(trimmed)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn strip_requirements_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return "";
    }
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_toml(val: &str) -> String {
    val.trim().trim_matches(['"', '\'']).to_owned()
}

fn extract_quoted_strings(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut buf = String::new();
            let mut escape = false;
            for c in chars.by_ref() {
                if quote == '"' && escape {
                    buf.push(c);
                    escape = false;
                } else if quote == '"' && c == '\\' {
                    escape = true;
                } else if c == quote {
                    break;
                } else {
                    buf.push(c);
                }
            }
            if !buf.is_empty() {
                out.push(buf);
            }
        }
    }
    out
}
