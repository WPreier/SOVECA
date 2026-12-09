// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Deterministic JavaScript / Node.js ecosystem scanners:
//! - `package-lock.json` (lockfileVersion 1, 2, 3 with SRI SHA-512 extraction)
//! - `pnpm-lock.yaml` (v6 & v9 via `serde_yaml_ng`)
//! - `yarn.lock` (Classic v1 & Berry YAML v2+)
//! - `bun.lock` (JSONC)
//! - `package.json` fallback (dependencies, devDependencies, optionalDependencies)

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;
use soveca_core::{
    ArtifactDigests, BomComponent, BomRelationship, ComponentScope, InternalBom, SovecaConfig,
    SovecaError, SovecaResult,
};
use uuid::Uuid;

use crate::util::{
    build_npm_purl, default_timestamp_utc, make_component, normalize_version_constraint,
    parse_sri_integrity, ComponentSpec,
};
use crate::{EcosystemKind, EcosystemScanner};

/// Output fragment produced by scanning JS/Node lockfiles and manifests.
#[derive(Debug, Default)]
pub struct JsScanOutput {
    pub components: Vec<BomComponent>,
    pub dependencies: Vec<BomRelationship>,
    pub seed_hashes: Vec<String>,
}

/// Polyglot JavaScript / Node.js scanner (`npm`, `pnpm`, `yarn`, `bun`, `package.json`).
#[derive(Debug, Default, Clone, Copy)]
pub struct JavaScriptScanner;

impl JavaScriptScanner {
    /// Returns `true` if `path` is a supported JS lockfile/manifest or a directory containing one.
    #[must_use]
    pub fn can_scan(path: &Path) -> bool {
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            return matches!(
                name,
                "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "package.json"
            );
        }
        path.join("package-lock.json").is_file()
            || path.join("pnpm-lock.yaml").is_file()
            || path.join("yarn.lock").is_file()
            || path.join("bun.lock").is_file()
            || path.join("package.json").is_file()
    }

    /// Collects all JS/Node components from the highest-fidelity lockfile or manifest at `path`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if a detected lockfile/manifest is malformed.
    pub fn collect(&self, path: &Path) -> SovecaResult<JsScanOutput> {
        let mut out = JsScanOutput::default();
        if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            match name {
                "package-lock.json" => scan_package_lock_json(path, &mut out)?,
                "pnpm-lock.yaml" => scan_pnpm_lock_yaml(path, &mut out)?,
                "yarn.lock" => scan_yarn_lock(path, &mut out)?,
                "bun.lock" => scan_bun_lock(path, &mut out)?,
                "package.json" => scan_package_json(path, &mut out)?,
                _ => {}
            }
            return Ok(out);
        }

        // Prefer exact lockfiles over manifest range declarations.
        if path.join("package-lock.json").is_file() {
            scan_package_lock_json(&path.join("package-lock.json"), &mut out)?;
        } else if path.join("pnpm-lock.yaml").is_file() {
            scan_pnpm_lock_yaml(&path.join("pnpm-lock.yaml"), &mut out)?;
        } else if path.join("yarn.lock").is_file() {
            scan_yarn_lock(&path.join("yarn.lock"), &mut out)?;
        } else if path.join("bun.lock").is_file() {
            scan_bun_lock(&path.join("bun.lock"), &mut out)?;
        } else if path.join("package.json").is_file() {
            scan_package_json(&path.join("package.json"), &mut out)?;
        }

        Ok(out)
    }

    /// Scans `path` into a standalone [`InternalBom`] with an explicit deterministic timestamp.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if no JS manifests/lockfiles exist or parsing fails.
    pub fn scan_with_timestamp(
        &self,
        path: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        let out = self.collect(path)?;
        if out.components.is_empty() && out.seed_hashes.is_empty() {
            return Err(SovecaError::InvalidInput(format!(
                "no JavaScript/Node.js lockfile or package.json found under '{}'",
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

impl EcosystemScanner for JavaScriptScanner {
    fn ecosystem(&self) -> EcosystemKind {
        EcosystemKind::JavaScriptNpm
    }

    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        self.scan_with_timestamp(project_root, config, &default_timestamp_utc())
    }
}

fn scan_package_lock_json(path: &Path, out: &mut JsScanOutput) -> SovecaResult<()> {
    let bytes = std::fs::read(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(&bytes).sha256);
    let val: Value = serde_json::from_slice(&bytes)?;

    // Lockfile v2 / v3: flattened `packages` map keyed by `node_modules/...`.
    if let Some(packages) = val.get("packages").and_then(Value::as_object) {
        for (pkg_path, entry) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            let Some(name) = extract_npm_name_from_node_modules(pkg_path) else {
                continue;
            };
            let version = entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if version.is_empty() {
                continue;
            }
            let scope = if entry.get("dev").and_then(Value::as_bool).unwrap_or(false) {
                ComponentScope::Dev
            } else if entry
                .get("optional")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                ComponentScope::Optional
            } else {
                ComponentScope::Runtime
            };
            let integrity = entry.get("integrity").and_then(Value::as_str).unwrap_or("");
            let (sha256, sha512) = parse_sri_integrity(integrity);
            let licenses = entry
                .get("license")
                .and_then(Value::as_str)
                .map(|l| vec![l.to_owned()])
                .unwrap_or_default();

            let purl = build_npm_purl(name, version)?;
            let seed = format!("npm-lock|{name}|{version}|{integrity}");
            out.components.push(make_component(ComponentSpec {
                name: name.to_owned(),
                version: version.to_owned(),
                purl,
                scope,
                licenses,
                supplier: None,
                description: None,
                explicit_sha256: sha256,
                explicit_sha512: sha512,
                digest_seed: &seed,
            }));
        }
        return Ok(());
    }

    // Lockfile v1 fallback: nested `dependencies` object.
    if let Some(deps) = val.get("dependencies").and_then(Value::as_object) {
        walk_npm_v1_deps(deps, out, 0)?;
    }
    Ok(())
}

fn walk_npm_v1_deps(
    deps: &serde_json::Map<String, Value>,
    out: &mut JsScanOutput,
    depth: usize,
) -> SovecaResult<()> {
    if depth > 32 {
        return Ok(());
    }
    for (name, entry) in deps {
        let version = entry
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if !version.is_empty() {
            let scope = if entry.get("dev").and_then(Value::as_bool).unwrap_or(false) {
                ComponentScope::Dev
            } else if entry
                .get("optional")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                ComponentScope::Optional
            } else {
                ComponentScope::Runtime
            };
            let integrity = entry.get("integrity").and_then(Value::as_str).unwrap_or("");
            let (sha256, sha512) = parse_sri_integrity(integrity);
            let purl = build_npm_purl(name, version)?;
            let seed = format!("npm-lock-v1|{name}|{version}|{integrity}");
            out.components.push(make_component(ComponentSpec {
                name: name.clone(),
                version: version.to_owned(),
                purl,
                scope,
                licenses: Vec::new(),
                supplier: None,
                description: None,
                explicit_sha256: sha256,
                explicit_sha512: sha512,
                digest_seed: &seed,
            }));
        }
        if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
            walk_npm_v1_deps(nested, out, depth + 1)?;
        }
    }
    Ok(())
}

fn extract_npm_name_from_node_modules(pkg_path: &str) -> Option<&str> {
    let idx = pkg_path.rfind("node_modules/")?;
    let name = &pkg_path[idx + "node_modules/".len()..];
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn scan_pnpm_lock_yaml(path: &Path, out: &mut JsScanOutput) -> SovecaResult<()> {
    let bytes = std::fs::read(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(&bytes).sha256);
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&bytes)
        .map_err(|e| SovecaError::InvalidInput(format!("invalid pnpm-lock.yaml: {e}")))?;

    let Some(packages) = doc
        .get("packages")
        .and_then(serde_yaml_ng::Value::as_mapping)
    else {
        return Ok(());
    };

    for (key_val, entry) in packages {
        let Some(raw_key) = key_val.as_str() else {
            continue;
        };
        let Some((name, version)) = parse_pnpm_package_key(raw_key) else {
            continue;
        };
        let scope = if entry
            .get("dev")
            .and_then(serde_yaml_ng::Value::as_bool)
            .unwrap_or(false)
        {
            ComponentScope::Dev
        } else if entry
            .get("optional")
            .and_then(serde_yaml_ng::Value::as_bool)
            .unwrap_or(false)
        {
            ComponentScope::Optional
        } else {
            ComponentScope::Runtime
        };
        let integrity = entry
            .get("resolution")
            .and_then(|r| r.get("integrity"))
            .and_then(serde_yaml_ng::Value::as_str)
            .unwrap_or("");
        let (sha256, sha512) = parse_sri_integrity(integrity);
        let purl = build_npm_purl(&name, &version)?;
        let seed = format!("pnpm-lock|{name}|{version}|{integrity}");
        out.components.push(make_component(ComponentSpec {
            name,
            version,
            purl,
            scope,
            licenses: Vec::new(),
            supplier: None,
            description: None,
            explicit_sha256: sha256,
            explicit_sha512: sha512,
            digest_seed: &seed,
        }));
    }

    Ok(())
}

fn parse_pnpm_package_key(raw: &str) -> Option<(String, String)> {
    // Strip leading `/` (pnpm v6) and peer-dependency suffix `(...)`.
    let trimmed = raw.trim().trim_start_matches('/');
    let without_peers = trimmed.split('(').next().unwrap_or(trimmed);
    let without_peers = without_peers.split('_').next().unwrap_or(without_peers);

    // Format `name@version` or `@scope/name@version` (pnpm v6 & v9).
    if let Some(at_pos) = without_peers.rfind('@') {
        if at_pos > 0 {
            let name = &without_peers[..at_pos];
            let version = &without_peers[at_pos + 1..];
            if !name.is_empty() && !version.is_empty() {
                return Some((name.to_owned(), version.to_owned()));
            }
        }
    }

    // Legacy pnpm v5 format `name/version` or `@scope/name/version`.
    if let Some(slash_pos) = without_peers.rfind('/') {
        let name = &without_peers[..slash_pos];
        let version = &without_peers[slash_pos + 1..];
        if !name.is_empty() && !version.is_empty() {
            return Some((name.to_owned(), version.to_owned()));
        }
    }
    None
}

fn scan_yarn_lock(path: &Path, out: &mut JsScanOutput) -> SovecaResult<()> {
    let raw = std::fs::read_to_string(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(raw.as_bytes()).sha256);

    if raw.contains("__metadata:") {
        // Yarn Berry (v2+) YAML format.
        let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&raw)
            .map_err(|e| SovecaError::InvalidInput(format!("invalid yarn.lock (Berry): {e}")))?;
        let Some(map) = doc.as_mapping() else {
            return Ok(());
        };
        for (k, v) in map {
            let Some(key_str) = k.as_str() else {
                continue;
            };
            if key_str == "__metadata" {
                continue;
            }
            let Some(name) = extract_yarn_pkg_name(key_str) else {
                continue;
            };
            let version = v
                .get("version")
                .and_then(serde_yaml_ng::Value::as_str)
                .unwrap_or("")
                .trim();
            if version.is_empty() {
                continue;
            }
            let checksum = v
                .get("checksum")
                .and_then(serde_yaml_ng::Value::as_str)
                .unwrap_or("");
            let purl = build_npm_purl(&name, version)?;
            let seed = format!("yarn-berry|{name}|{version}|{checksum}");
            out.components.push(make_component(ComponentSpec {
                name,
                version: version.to_owned(),
                purl,
                scope: ComponentScope::Runtime,
                licenses: Vec::new(),
                supplier: None,
                description: None,
                explicit_sha256: None,
                explicit_sha512: None,
                digest_seed: &seed,
            }));
        }
        return Ok(());
    }

    // Yarn Classic v1 deterministic line parser.
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut current_integrity = String::new();

    let flush = |name_opt: &mut Option<String>,
                 ver_opt: &mut Option<String>,
                 integrity: &mut String,
                 out: &mut JsScanOutput|
     -> SovecaResult<()> {
        if let (Some(name), Some(version)) = (name_opt.take(), ver_opt.take()) {
            let (sha256, sha512) = parse_sri_integrity(integrity);
            let purl = build_npm_purl(&name, &version)?;
            let seed = format!("yarn-v1|{name}|{version}|{integrity}");
            out.components.push(make_component(ComponentSpec {
                name,
                version,
                purl,
                scope: ComponentScope::Runtime,
                licenses: Vec::new(),
                supplier: None,
                description: None,
                explicit_sha256: sha256,
                explicit_sha512: sha512,
                digest_seed: &seed,
            }));
        }
        integrity.clear();
        Ok(())
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            flush(
                &mut current_name,
                &mut current_version,
                &mut current_integrity,
                out,
            )?;
            let header = trimmed.trim_end_matches(':');
            current_name = extract_yarn_pkg_name(header);
        } else if let Some(rest) = trimmed.strip_prefix("version ") {
            current_version = Some(rest.trim().trim_matches('"').to_owned());
        } else if let Some(rest) = trimmed.strip_prefix("integrity ") {
            current_integrity = rest.trim().trim_matches('"').to_owned();
        }
    }
    flush(
        &mut current_name,
        &mut current_version,
        &mut current_integrity,
        out,
    )?;
    Ok(())
}

fn extract_yarn_pkg_name(header: &str) -> Option<String> {
    // Take first specifier from comma-separated header like `"@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0"`.
    let first = header.split(',').next()?.trim().trim_matches('"');
    let search_start = usize::from(first.starts_with('@'));
    let rel_at = first[search_start..].find('@')?;
    let name = &first[..search_start + rel_at];
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

fn scan_bun_lock(path: &Path, out: &mut JsScanOutput) -> SovecaResult<()> {
    let raw = std::fs::read_to_string(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(raw.as_bytes()).sha256);

    let cleaned = strip_jsonc_comments_and_trailing_commas(&raw);
    let val: Value = serde_json::from_str(&cleaned)
        .map_err(|e| SovecaError::InvalidInput(format!("invalid bun.lock JSONC: {e}")))?;

    let Some(packages) = val.get("packages").and_then(Value::as_object) else {
        return Ok(());
    };
    for (_key, tuple) in packages {
        let Some(arr) = tuple.as_array() else {
            continue;
        };
        let Some(spec) = arr.first().and_then(Value::as_str) else {
            continue;
        };
        let Some((name, version)) = parse_pnpm_package_key(spec) else {
            continue;
        };
        let integrity = arr.get(3).and_then(Value::as_str).unwrap_or("");
        let (sha256, sha512) = parse_sri_integrity(integrity);
        let purl = build_npm_purl(&name, &version)?;
        let seed = format!("bun-lock|{name}|{version}|{integrity}");
        out.components.push(make_component(ComponentSpec {
            name,
            version,
            purl,
            scope: ComponentScope::Runtime,
            licenses: Vec::new(),
            supplier: None,
            description: None,
            explicit_sha256: sha256,
            explicit_sha512: sha512,
            digest_seed: &seed,
        }));
    }
    Ok(())
}

fn scan_package_json(path: &Path, out: &mut JsScanOutput) -> SovecaResult<()> {
    let bytes = std::fs::read(path)?;
    out.seed_hashes
        .push(ArtifactDigests::from_bytes(&bytes).sha256);
    let val: Value = serde_json::from_slice(&bytes)?;

    let sections = [
        ("dependencies", ComponentScope::Runtime),
        ("optionalDependencies", ComponentScope::Optional),
        ("devDependencies", ComponentScope::Dev),
    ];

    for (section, scope) in sections {
        let Some(map) = val.get(section).and_then(Value::as_object) else {
            continue;
        };
        // Sort deterministically via BTreeMap.
        let ordered: BTreeMap<&String, &Value> = map.iter().collect();
        for (raw_name, raw_ver) in ordered {
            let ver_spec = raw_ver.as_str().unwrap_or("*").trim();
            // Handle npm alias syntax such as `"prettier": "npm:wp-prettier@3.0.3"`.
            let (effective_name, effective_ver) = if let Some(alias) = ver_spec.strip_prefix("npm:")
            {
                if let Some((alias_name, alias_ver)) = parse_pnpm_package_key(alias) {
                    (alias_name, normalize_version_constraint(&alias_ver))
                } else {
                    (raw_name.clone(), normalize_version_constraint(ver_spec))
                }
            } else {
                (raw_name.clone(), normalize_version_constraint(ver_spec))
            };

            let purl = build_npm_purl(&effective_name, &effective_ver)?;
            let seed = format!("package-json|{effective_name}|{ver_spec}");
            out.components.push(make_component(ComponentSpec {
                name: effective_name,
                version: effective_ver,
                purl,
                scope,
                licenses: Vec::new(),
                supplier: None,
                description: Some(format!("Declared in package.json {section} ({ver_spec})")),
                explicit_sha256: None,
                explicit_sha512: None,
                digest_seed: &seed,
            }));
        }
    }

    Ok(())
}

/// Strips `//` comments and trailing commas outside string literals so JSONC (`bun.lock`) parses as JSON.
fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let mut no_comments = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escape = false;

    while let Some(ch) = chars.next() {
        if in_string {
            no_comments.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
        } else if ch == '/' && chars.peek() == Some(&'/') {
            for c in chars.by_ref() {
                if c == '\n' {
                    no_comments.push('\n');
                    break;
                }
            }
        } else {
            no_comments.push(ch);
        }
    }

    // Remove trailing commas before `]` or `}`.
    let bytes = no_comments.as_bytes();
    let mut result = String::with_capacity(no_comments.len());
    let mut i = 0;
    in_string = false;
    escape = false;
    while i < bytes.len() {
        let ch = no_comments[i..].chars().next().unwrap_or('\0');
        let step = ch.len_utf8();
        if in_string {
            result.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += step;
            continue;
        }
        if ch == '"' {
            in_string = true;
            result.push(ch);
            i += step;
            continue;
        }
        if ch == ',' {
            let mut lookahead = i + step;
            while lookahead < bytes.len() && bytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < bytes.len() && (bytes[lookahead] == b']' || bytes[lookahead] == b'}') {
                i += step;
                continue;
            }
        }
        result.push(ch);
        i += step;
    }
    result
}
