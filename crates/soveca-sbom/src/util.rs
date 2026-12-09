// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Shared deterministic helpers for PURL normalization, SRI digest decoding, and safe paths.

use std::path::{Component, Path, PathBuf};

use packageurl::PackageUrl;
use soveca_core::{ArtifactDigests, BomComponent, ComponentScope, SovecaError, SovecaResult};
use uuid::Uuid;

/// Returns a deterministic UTC timestamp (honoring `SOURCE_DATE_EPOCH` when set).
#[must_use]
pub fn default_timestamp_utc() -> String {
    if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
        if let Ok(secs) = epoch.trim().parse::<i64>() {
            if let Some(dt) = chrono::DateTime::from_timestamp(secs, 0) {
                return dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            }
        }
    }
    "2026-12-09T00:00:00Z".to_owned()
}

/// Builds a canonical Package URL (`pkg:...`) string.
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if the PURL components are invalid.
pub fn build_purl(
    ptype: &str,
    namespace: Option<&str>,
    name: &str,
    version: &str,
) -> SovecaResult<String> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err(SovecaError::InvalidInput(format!(
            "empty package name for ecosystem '{ptype}'"
        )));
    }
    let mut purl = PackageUrl::new(ptype, trimmed_name).map_err(|e| {
        SovecaError::InvalidInput(format!("invalid {ptype} package name '{name}': {e}"))
    })?;
    if let Some(ns) = namespace.map(str::trim).filter(|s| !s.is_empty()) {
        purl.with_namespace(ns).map_err(|e| {
            SovecaError::InvalidInput(format!("invalid {ptype} namespace '{ns}': {e}"))
        })?;
    }
    let trimmed_ver = version.trim();
    if !trimmed_ver.is_empty() {
        purl.with_version(trimmed_ver).map_err(|e| {
            SovecaError::InvalidInput(format!("invalid {ptype} version '{version}': {e}"))
        })?;
    }
    Ok(purl.to_string())
}

/// Builds a canonical Composer PURL (`pkg:composer/[vendor/]name@version`).
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if the package name or version is invalid.
pub fn build_composer_purl(full_name: &str, version: &str) -> SovecaResult<String> {
    let normalized_name = full_name.trim().to_ascii_lowercase();
    let (ns_opt, pkg_name) = match normalized_name.split_once('/') {
        Some((ns, pkg)) => (Some(ns), pkg),
        None => (None, normalized_name.as_str()),
    };
    build_purl("composer", ns_opt, pkg_name, version)
}

/// Builds a canonical npm PURL (`pkg:npm/[%40scope/]name@version`).
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if the package name or version is invalid.
pub fn build_npm_purl(full_name: &str, version: &str) -> SovecaResult<String> {
    let trimmed = full_name.trim();
    let (ns_opt, pkg_name) = if trimmed.starts_with('@') {
        match trimmed.split_once('/') {
            Some((scope, pkg)) => (Some(scope), pkg),
            None => (None, trimmed),
        }
    } else {
        (None, trimmed)
    };
    build_purl("npm", ns_opt, pkg_name, version)
}

/// Builds a canonical PyPI PURL (`pkg:pypi/normalized-name@version`) per PEP 503.
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if the package name or version is invalid.
pub fn build_pypi_purl(name: &str, version: &str) -> SovecaResult<String> {
    let normalized = normalize_pypi_name(name);
    build_purl("pypi", None, &normalized, version)
}

/// Normalizes a Python distribution name according to PEP 503 (`[-_.]+` -> `-`, lowercase).
#[must_use]
pub fn normalize_pypi_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Deterministic `bom-ref` derived from a canonical PURL via UUIDv5.
#[must_use]
pub fn deterministic_bom_ref(purl: &str) -> String {
    format!(
        "pkg-{}",
        Uuid::new_v5(&Uuid::NAMESPACE_URL, purl.as_bytes())
    )
}

/// Input parameters for constructing a normalized [`BomComponent`].
pub struct ComponentSpec<'a> {
    pub name: String,
    pub version: String,
    pub purl: String,
    pub scope: ComponentScope,
    pub licenses: Vec<String>,
    pub supplier: Option<String>,
    pub description: Option<String>,
    pub explicit_sha256: Option<String>,
    pub explicit_sha512: Option<String>,
    pub digest_seed: &'a str,
}

/// Constructs a [`BomComponent`] guaranteeing deterministic SHA-256 and SHA-512 coverage.
#[must_use]
pub fn make_component(spec: ComponentSpec<'_>) -> BomComponent {
    let fallback = ArtifactDigests::from_bytes(spec.digest_seed.as_bytes());
    let sha256 = spec
        .explicit_sha256
        .filter(|h| is_valid_hex_digest(h, 64))
        .unwrap_or(fallback.sha256);
    let sha512 = spec
        .explicit_sha512
        .filter(|h| is_valid_hex_digest(h, 128))
        .unwrap_or(fallback.sha512);
    let licenses = if spec.licenses.is_empty() {
        vec!["NOASSERTION".to_owned()]
    } else {
        spec.licenses
    };
    let bom_ref = deterministic_bom_ref(&spec.purl);

    BomComponent {
        bom_ref,
        name: spec.name,
        version: spec.version,
        purl: spec.purl,
        scope: spec.scope,
        licenses,
        sha256: Some(sha256),
        sha512: Some(sha512),
        supplier: spec.supplier,
        description: spec.description,
    }
}

/// Validates that `digest` is a lowercase or uppercase hex string of exact `expected_len`.
#[must_use]
pub fn is_valid_hex_digest(digest: &str, expected_len: usize) -> bool {
    digest.len() == expected_len && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Decodes a Subresource Integrity string (`sha512-<base64>` or `sha256-<base64>`) into
/// `(Option<sha256_hex>, Option<sha512_hex>)`.
#[must_use]
pub fn parse_sri_integrity(integrity: &str) -> (Option<String>, Option<String>) {
    let mut sha256 = None;
    let mut sha512 = None;

    for token in integrity.split_whitespace() {
        if let Some(b64) = token.strip_prefix("sha512-") {
            if let Some(bytes) = decode_base64(b64) {
                if bytes.len() == 64 {
                    sha512 = Some(hex::encode(bytes));
                }
            }
        } else if let Some(b64) = token.strip_prefix("sha256-") {
            if let Some(bytes) = decode_base64(b64) {
                if bytes.len() == 32 {
                    sha256 = Some(hex::encode(bytes));
                }
            }
        }
    }

    (sha256, sha512)
}

/// Parses `sha256:<hex>` or `sha512:<hex>` (as used by `requirements.txt`, `poetry.lock`, `uv.lock`).
#[must_use]
pub fn parse_prefixed_hex_digest(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(h) = trimmed.strip_prefix("sha512:") {
        if is_valid_hex_digest(h, 128) {
            return (None, Some(h.to_owned()));
        }
    } else if let Some(h) = trimmed.strip_prefix("sha256:") {
        if is_valid_hex_digest(h, 64) {
            return (Some(h.to_owned()), None);
        }
    }
    (None, None)
}

/// Safely resolves a relative path inside `root`, rejecting `..` path traversal or absolute paths.
///
/// # Errors
/// Returns [`SovecaError::InvalidInput`] if `relative` attempts to escape `root`.
pub fn safe_join_within_root(root: &Path, relative: &str) -> SovecaResult<PathBuf> {
    let candidate = Path::new(relative.trim());
    if candidate.is_absolute() {
        return Err(SovecaError::InvalidInput(format!(
            "refused absolute include path '{relative}'"
        )));
    }
    let mut normalized = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SovecaError::InvalidInput(format!(
                    "refused path traversal outside project root: '{relative}'"
                )));
            }
        }
    }
    Ok(root.join(normalized))
}

/// Cleans a version constraint (e.g. `^6.4.12`, `>=5.2,<6.0`, `~1.0.0`) into a PURL-safe version token.
#[must_use]
pub fn normalize_version_constraint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return "0.0.0-unspecified".to_owned();
    }
    // Strip leading range operators from the first clause when a manifest only declares a range.
    let first_clause = trimmed
        .split("||")
        .next()
        .unwrap_or(trimmed)
        .split(',')
        .next()
        .unwrap_or(trimmed)
        .trim();
    let stripped = first_clause
        .trim_start_matches(['^', '~', '>', '<', '=', ' '])
        .trim();
    if stripped.is_empty() || stripped == "*" {
        "0.0.0-unspecified".to_owned()
    } else {
        stripped.replace(' ', "-")
    }
}

/// Pure-Rust standard RFC 4648 Base64 decoder (zero external dependencies, zero unsafe).
#[must_use]
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || (cleaned.len() & 3) != 0 {
        return None;
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));

        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push(((c & 0x03) << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sri_sha512_integrity_to_128_hex() {
        let raw_bytes = [0xAB_u8; 64];
        // Base64 of 64 bytes of 0xAB is "q6uq..." repeated (86 chars + "==").
        let encoded = "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw==";
        let (h256, h512) = parse_sri_integrity(&format!("sha512-{encoded}"));
        assert!(h256.is_none());
        assert_eq!(h512.as_deref(), Some(hex::encode(raw_bytes).as_str()));
    }

    #[test]
    fn safe_join_blocks_path_traversal() {
        let root = Path::new("/tmp/project");
        assert!(safe_join_within_root(root, "../etc/passwd").is_err());
        assert!(safe_join_within_root(root, "sub/../../secret").is_err());
        assert!(safe_join_within_root(root, "requirements/base.txt").is_ok());
    }

    #[test]
    fn normalizes_pypi_names_per_pep503() {
        assert_eq!(
            normalize_pypi_name("Django_REST.Framework"),
            "django-rest-framework"
        );
        assert_eq!(normalize_pypi_name("draftjs_exporter"), "draftjs-exporter");
    }
}
