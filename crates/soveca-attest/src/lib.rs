// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Dual-mode attestation envelopes (`in-toto` v1 + DSSE) and hardened subject-digest verification.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use soveca_core::{ArtifactDigests, SovecaError, SovecaResult};

/// Dual-mode cryptographic signing strategy (`ADR-003 Accepted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningMode {
    /// Local / air-gapped Ed25519 or ECDSA P-256 keypair inside `.sigstore.json` bundles.
    LocalKey,
    /// Ephemeral Fulcio OIDC + Rekor transparency log mode.
    KeylessOidc,
}

/// Subject entry inside an `in-toto` Statement v1 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectDigestEntry {
    /// Target filename or logical subject identifier.
    pub name: String,
    /// Lowercase hex digest map (e.g., `"sha256"`, `"sha512"`).
    pub digest: BTreeMap<String, String>,
}

/// Standard `in-toto` v1 Statement binding predicate to target subjects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoStatementV1 {
    /// Statement schema URI (`https://in-toto.io/Statement/v1`).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Subject artifacts bound by this attestation.
    pub subject: Vec<SubjectDigestEntry>,
    /// Predicate type URI (e.g., `https://openvex.dev/ns/v0.2.0`).
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Embedded JSON predicate body.
    pub predicate: serde_json::Value,
}

/// Dead Simple Signing Envelope (DSSE) signature entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Optional key fingerprint or Fulcio certificate identifier.
    pub keyid: String,
    /// Base64-encoded cryptographic signature.
    pub sig: String,
}

/// Dead Simple Signing Envelope container inside `.sigstore.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// Payload MIME type (e.g., `application/vnd.in-toto+json`).
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Base64-encoded `in-toto` statement bytes.
    pub payload: String,
    /// Attached signatures (must be non-empty).
    pub signatures: Vec<DsseSignature>,
}

/// Stage 4 hardened subject-digest binding verification (mitigates subject-spoofing flaws
/// analogous to `CVE-2026-31830`).
///
/// Recomputes both SHA-256 and SHA-512 over `artifact_bytes` and rejects:
/// - empty `subject` arrays,
/// - missing target subject entry,
/// - empty digests or unknown digest algorithms,
/// - any byte-level mismatch against actual `artifact_bytes`.
///
/// # Errors
/// Always returns [`SovecaError::CryptoVerification`] (Exit Code `3`) on any discrepancy.
pub fn verify_statement_subjects(
    target_name: &str,
    artifact_bytes: &[u8],
    statement: &InTotoStatementV1,
) -> SovecaResult<ArtifactDigests> {
    if statement.statement_type != "https://in-toto.io/Statement/v1" {
        return Err(SovecaError::CryptoVerification(format!(
            "unsupported in-toto statement type '{}'",
            statement.statement_type
        )));
    }
    if statement.subject.is_empty() {
        return Err(SovecaError::CryptoVerification(
            "attestation statement contains zero subjects".to_owned(),
        ));
    }

    let subject = statement
        .subject
        .iter()
        .find(|s| s.name == target_name)
        .ok_or_else(|| {
            SovecaError::CryptoVerification(format!(
                "attestation does not list subject '{target_name}'"
            ))
        })?;

    if subject.digest.is_empty() {
        return Err(SovecaError::CryptoVerification(format!(
            "subject '{target_name}' has no cryptographic digests"
        )));
    }

    let computed = ArtifactDigests::from_bytes(artifact_bytes);
    let mut verified_strong_digest = false;

    for (alg, value) in &subject.digest {
        let trimmed = value.trim().to_ascii_lowercase();
        match alg.as_str() {
            "sha256" => {
                if trimmed != computed.sha256 {
                    return Err(SovecaError::CryptoVerification(format!(
                        "SHA-256 subject digest mismatch for '{target_name}': expected {}, actual {}",
                        computed.sha256, trimmed
                    )));
                }
                verified_strong_digest = true;
            }
            "sha512" => {
                if trimmed != computed.sha512 {
                    return Err(SovecaError::CryptoVerification(format!(
                        "SHA-512 subject digest mismatch for '{target_name}': expected {}, actual {}",
                        computed.sha512, trimmed
                    )));
                }
                verified_strong_digest = true;
            }
            unknown => {
                return Err(SovecaError::CryptoVerification(format!(
                    "unsupported or weak subject digest algorithm '{unknown}' for '{target_name}'"
                )));
            }
        }
    }

    if !verified_strong_digest {
        return Err(SovecaError::CryptoVerification(format!(
            "no recognized strong digest (sha256/sha512) verified for '{target_name}'"
        )));
    }

    Ok(computed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    fn sample_statement(target: &str, bytes: &[u8]) -> InTotoStatementV1 {
        let digests = ArtifactDigests::from_bytes(bytes);
        let mut map = BTreeMap::new();
        map.insert("sha256".to_owned(), digests.sha256);
        map.insert("sha512".to_owned(), digests.sha512);

        InTotoStatementV1 {
            statement_type: "https://in-toto.io/Statement/v1".to_owned(),
            subject: vec![SubjectDigestEntry {
                name: target.to_owned(),
                digest: map,
            }],
            predicate_type: "https://openvex.dev/ns/v0.2.0".to_owned(),
            predicate: serde_json::json!({"ok": true}),
        }
    }

    #[test]
    fn accepts_exact_subject_digests() -> Result<(), Box<dyn std::error::Error>> {
        let payload = br#"{"bomFormat":"CycloneDX"}"#;
        let stmt = sample_statement("sbom.cdx.json", payload);
        let res = verify_statement_subjects("sbom.cdx.json", payload, &stmt)?;
        assert_eq!(res, ArtifactDigests::from_bytes(payload));
        Ok(())
    }

    #[test]
    fn rejects_tampered_artifact_bytes_with_exit_code_3() {
        let stmt = sample_statement("sbom.cdx.json", br#"{"bomFormat":"CycloneDX"}"#);
        let err = verify_statement_subjects("sbom.cdx.json", br#"{"tampered":true}"#, &stmt);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.exit_code(), ExitCode::CryptoVerificationError);
        }
    }

    #[test]
    fn rejects_swapped_subject_name_or_unknown_alg() {
        let payload = br#"{"bomFormat":"CycloneDX"}"#;
        let stmt = sample_statement("other.json", payload);
        let err = verify_statement_subjects("sbom.cdx.json", payload, &stmt);
        assert!(err.is_err());

        let mut weak_map = BTreeMap::new();
        weak_map.insert(
            "md5".to_owned(),
            "d41d8cd98f00b204e9800998ecf8427e".to_owned(),
        );
        let weak_stmt = InTotoStatementV1 {
            statement_type: "https://in-toto.io/Statement/v1".to_owned(),
            subject: vec![SubjectDigestEntry {
                name: "sbom.cdx.json".to_owned(),
                digest: weak_map,
            }],
            predicate_type: "https://openvex.dev/ns/v0.2.0".to_owned(),
            predicate: serde_json::json!({}),
        };
        let err2 = verify_statement_subjects("sbom.cdx.json", payload, &weak_stmt);
        assert!(err2.is_err());
    }
}
