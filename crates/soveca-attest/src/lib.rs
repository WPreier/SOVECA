// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Dual-mode attestation envelopes (`Sigstore Bundle v0.3` + `in-toto` v1 + DSSE PAE),
//! offline `Ed25519` / `ECDSA P-256` signing & verification, and hardened 4-stage
//! subject-digest binding verification (mitigating subject-spoofing flaws such as `CVE-2026-31830`).

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use ed25519_dalek::pkcs8::{
    spki::der::pem::LineEnding, DecodePrivateKey, DecodePublicKey, EncodePrivateKey,
    EncodePublicKey,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use p256::ecdsa::{
    DerSignature as P256DerSignature, SigningKey as P256SigningKey,
    VerifyingKey as P256VerifyingKey,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soveca_core::{ArtifactDigests, SovecaError, SovecaResult};

/// Canonical `in-toto` Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";
/// Canonical DSSE payload MIME type for `in-toto` statements.
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// Standard Sigstore Bundle v0.3 media type.
pub const SIGSTORE_BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// Dual-mode cryptographic signing strategy (`ADR-003 Accepted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningMode {
    /// Local / air-gapped Ed25519 or ECDSA P-256 keypair inside `.sigstore.json` bundles.
    LocalKey,
    /// Ephemeral Fulcio OIDC + Rekor transparency log mode.
    KeylessOidc,
}

/// Supported asymmetric signing key algorithms for local-key Sigstore bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgorithm {
    /// RFC 8032 Ed25519 (recommended default for local/air-gapped signing).
    Ed25519,
    /// NIST P-256 ECDSA with SHA-256.
    EcdsaP256,
}

/// Generated PKCS#8 PEM keypair with deterministic SHA-256 SPKI key fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedKeypair {
    pub algorithm: KeyAlgorithm,
    pub key_id: String,
    pub private_key_pem: String,
    pub public_key_pem: String,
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

/// Public key hint inside a Sigstore Bundle `verificationMaterial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePublicKeyHint {
    pub hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<KeyAlgorithm>,
}

/// Verification material section of a `.sigstore.json` Sigstore Bundle v0.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigstoreVerificationMaterial {
    #[serde(rename = "publicKey", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<BundlePublicKeyHint>,
    #[serde(
        rename = "x509CertificateChain",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub x509_certificate_chain: Option<serde_json::Value>,
    #[serde(rename = "tlogEntries", default)]
    pub tlog_entries: Vec<serde_json::Value>,
}

/// Standard `.sigstore.json` bundle encapsulating verification material and a DSSE envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigstoreBundle {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub mode: SigningMode,
    #[serde(rename = "signedAtUtc")]
    pub signed_at_utc: String,
    #[serde(rename = "verificationMaterial")]
    pub verification_material: SigstoreVerificationMaterial,
    #[serde(rename = "dsseEnvelope")]
    pub dsse_envelope: DsseEnvelope,
}

/// Result returned by [`verify_sigstore_bundle`] when all 4 verification stages succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerificationReport {
    pub verified: bool,
    pub mode: SigningMode,
    pub algorithm: KeyAlgorithm,
    pub key_id: String,
    pub target_name: String,
    pub predicate_type: String,
    pub sha256: String,
    pub sha512: String,
}

/// Computes the canonical DSSE v1 Pre-Authentication Encoding (PAE):
/// `PAE(type, body) = "DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body`.
#[must_use]
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Computes the deterministic lowercase SHA-256 fingerprint of a PEM-encoded public key.
#[must_use]
pub fn public_key_fingerprint(public_key_pem: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(public_key_pem.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Generates a fresh cryptographic signing keypair in PKCS#8 PEM format (`Ed25519` or `EcdsaP256`).
///
/// # Errors
/// Returns [`SovecaError::CryptoVerification`] if PEM serialization fails.
pub fn generate_keypair_pem(algorithm: KeyAlgorithm) -> SovecaResult<GeneratedKeypair> {
    match algorithm {
        KeyAlgorithm::Ed25519 => {
            let signing_key = SigningKey::generate(&mut OsRng);
            let verifying_key = signing_key.verifying_key();
            let private_key_pem = signing_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| {
                    SovecaError::CryptoVerification(format!("ed25519 PEM export failed: {e}"))
                })?
                .to_string();
            let public_key_pem = verifying_key
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| {
                    SovecaError::CryptoVerification(format!("ed25519 pubkey PEM failed: {e}"))
                })?;
            let key_id = public_key_fingerprint(&public_key_pem);
            Ok(GeneratedKeypair {
                algorithm,
                key_id,
                private_key_pem,
                public_key_pem,
            })
        }
        KeyAlgorithm::EcdsaP256 => {
            let signing_key = P256SigningKey::random(&mut OsRng);
            let verifying_key = P256VerifyingKey::from(&signing_key);
            let private_key_pem = signing_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| {
                    SovecaError::CryptoVerification(format!("p256 PEM export failed: {e}"))
                })?
                .to_string();
            let public_key_pem = verifying_key
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| {
                    SovecaError::CryptoVerification(format!("p256 pubkey PEM failed: {e}"))
                })?;
            let key_id = public_key_fingerprint(&public_key_pem);
            Ok(GeneratedKeypair {
                algorithm,
                key_id,
                private_key_pem,
                public_key_pem,
            })
        }
    }
}

/// Builds an `in-toto` v1 Statement binding `target_name` with BOTH SHA-256 and SHA-512 digests
/// computed from `artifact_bytes`.
#[must_use]
pub fn build_in_toto_statement(
    target_name: &str,
    artifact_bytes: &[u8],
    predicate_type: &str,
    predicate: serde_json::Value,
) -> InTotoStatementV1 {
    let digests = ArtifactDigests::from_bytes(artifact_bytes);
    let mut map = BTreeMap::new();
    map.insert("sha256".to_owned(), digests.sha256);
    map.insert("sha512".to_owned(), digests.sha512);

    InTotoStatementV1 {
        statement_type: IN_TOTO_STATEMENT_V1_TYPE.to_owned(),
        subject: vec![SubjectDigestEntry {
            name: target_name.to_owned(),
            digest: map,
        }],
        predicate_type: predicate_type.to_owned(),
        predicate,
    }
}

/// Signs `artifact_bytes` into a local-key `.sigstore.json` [`SigstoreBundle`] (`in-toto` v1 + DSSE PAE)
/// using either an `Ed25519` or `ECDSA P-256` PKCS#8 PEM private key (auto-detected).
///
/// # Errors
/// Returns [`SovecaError::CryptoVerification`] if key decoding or signing fails.
pub fn sign_artifact_bundle(
    target_name: &str,
    artifact_bytes: &[u8],
    predicate_type: &str,
    predicate: serde_json::Value,
    private_key_pem: &str,
    signed_at_utc: &str,
) -> SovecaResult<SigstoreBundle> {
    let statement = build_in_toto_statement(target_name, artifact_bytes, predicate_type, predicate);
    let payload_bytes = serde_json::to_vec(&statement)?;
    let pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, &payload_bytes);

    let (alg, pub_pem, sig_bytes): (KeyAlgorithm, String, Vec<u8>) =
        if let Ok(ed_key) = SigningKey::from_pkcs8_pem(private_key_pem) {
            let pub_pem = ed_key
                .verifying_key()
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| SovecaError::CryptoVerification(e.to_string()))?;
            let sig: Ed25519Signature = ed_key.sign(&pae);
            (KeyAlgorithm::Ed25519, pub_pem, sig.to_bytes().to_vec())
        } else if let Ok(p256_key) = P256SigningKey::from_pkcs8_pem(private_key_pem) {
            let pub_pem = P256VerifyingKey::from(&p256_key)
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| SovecaError::CryptoVerification(e.to_string()))?;
            let sig: P256DerSignature = p256_key.sign(&pae);
            (KeyAlgorithm::EcdsaP256, pub_pem, sig.as_bytes().to_vec())
        } else {
            return Err(SovecaError::CryptoVerification(
                "private key PEM is neither valid Ed25519 nor ECDSA P-256 PKCS#8".to_owned(),
            ));
        };

    let key_id = public_key_fingerprint(&pub_pem);
    let envelope = DsseEnvelope {
        payload_type: IN_TOTO_PAYLOAD_TYPE.to_owned(),
        payload: BASE64_STD.encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: key_id.clone(),
            sig: BASE64_STD.encode(&sig_bytes),
        }],
    };

    Ok(SigstoreBundle {
        media_type: SIGSTORE_BUNDLE_MEDIA_TYPE.to_owned(),
        mode: SigningMode::LocalKey,
        signed_at_utc: signed_at_utc.to_owned(),
        verification_material: SigstoreVerificationMaterial {
            public_key: Some(BundlePublicKeyHint {
                hint: key_id,
                algorithm: Some(alg),
            }),
            x509_certificate_chain: None,
            tlog_entries: Vec::new(),
        },
        dsse_envelope: envelope,
    })
}

/// Hardened 4-stage verification of a `.sigstore.json` [`SigstoreBundle`] against a trusted
/// public key PEM and physical `artifact_bytes`:
///
/// 1. Validates bundle `mediaType`, DSSE `payloadType`, and non-empty signatures.
/// 2. Verifies key fingerprint / verification material policy (rejects unsigned or `keyless-oidc`
///    bundles lacking certificate chain & Rekor transparency log entry).
/// 3. Cryptographically verifies the DSSE v1 PAE signature using the caller-pinned `Ed25519`
///    or `ECDSA P-256` public key PEM.
/// 4. Decodes the verified `in-toto` v1 statement and enforces [`verify_statement_subjects`]
///    against `artifact_bytes` (SHA-256 & SHA-512).
///
/// # Errors
/// Always returns [`SovecaError::CryptoVerification`] (Exit Code `3`) on any integrity or
/// signature failure.
pub fn verify_sigstore_bundle(
    target_name: &str,
    artifact_bytes: &[u8],
    bundle: &SigstoreBundle,
    trusted_public_key_pem: &str,
) -> SovecaResult<BundleVerificationReport> {
    // Stage 1: Bundle & DSSE envelope structural checks.
    if bundle.media_type != SIGSTORE_BUNDLE_MEDIA_TYPE {
        return Err(SovecaError::CryptoVerification(format!(
            "unsupported Sigstore bundle mediaType '{}'",
            bundle.media_type
        )));
    }
    if bundle.dsse_envelope.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(SovecaError::CryptoVerification(format!(
            "unsupported DSSE payloadType '{}'",
            bundle.dsse_envelope.payload_type
        )));
    }
    if bundle.dsse_envelope.signatures.is_empty() {
        return Err(SovecaError::CryptoVerification(
            "DSSE envelope contains zero signatures".to_owned(),
        ));
    }

    // Stage 2: Verification material & Keyless OIDC guard.
    if bundle.mode == SigningMode::KeylessOidc
        && (bundle
            .verification_material
            .x509_certificate_chain
            .is_none()
            || bundle.verification_material.tlog_entries.is_empty())
    {
        return Err(SovecaError::CryptoVerification(
            "keyless-oidc Sigstore bundle missing mandatory Fulcio certificate chain or Rekor tlog entry"
                .to_owned(),
        ));
    }

    let expected_key_id = public_key_fingerprint(trusted_public_key_pem);
    if let Some(pk_hint) = &bundle.verification_material.public_key {
        if !pk_hint.hint.is_empty() && pk_hint.hint != expected_key_id {
            return Err(SovecaError::CryptoVerification(format!(
                "bundle publicKey hint '{}' does not match trusted public key fingerprint '{}'",
                pk_hint.hint, expected_key_id
            )));
        }
    }

    // Stage 3: Cryptographic DSSE PAE signature verification.
    let payload_bytes = BASE64_STD
        .decode(bundle.dsse_envelope.payload.trim())
        .map_err(|e| {
            SovecaError::CryptoVerification(format!("invalid base64 DSSE payload: {e}"))
        })?;
    let pae = dsse_pae(&bundle.dsse_envelope.payload_type, &payload_bytes);

    let (alg, verified_sig) = verify_any_dsse_signature(
        &pae,
        &bundle.dsse_envelope.signatures,
        trusted_public_key_pem,
    )?;
    if !verified_sig {
        return Err(SovecaError::CryptoVerification(
            "cryptographic DSSE PAE signature verification failed".to_owned(),
        ));
    }

    // Stage 4: Hardened in-toto v1 subject-digest binding against physical artifact bytes.
    let statement: InTotoStatementV1 = serde_json::from_slice(&payload_bytes).map_err(|e| {
        SovecaError::CryptoVerification(format!(
            "verified DSSE payload is not valid in-toto v1 JSON: {e}"
        ))
    })?;
    let digests = verify_statement_subjects(target_name, artifact_bytes, &statement)?;

    Ok(BundleVerificationReport {
        verified: true,
        mode: bundle.mode,
        algorithm: alg,
        key_id: expected_key_id,
        target_name: target_name.to_owned(),
        predicate_type: statement.predicate_type,
        sha256: digests.sha256,
        sha512: digests.sha512,
    })
}

fn verify_any_dsse_signature(
    pae: &[u8],
    signatures: &[DsseSignature],
    public_key_pem: &str,
) -> SovecaResult<(KeyAlgorithm, bool)> {
    if let Ok(ed_pub) = VerifyingKey::from_public_key_pem(public_key_pem) {
        for entry in signatures {
            let sig_bytes = BASE64_STD.decode(entry.sig.trim()).map_err(|e| {
                SovecaError::CryptoVerification(format!("invalid base64 signature: {e}"))
            })?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                SovecaError::CryptoVerification("Ed25519 signature must be 64 bytes".to_owned())
            })?;
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            if ed_pub.verify(pae, &sig).is_ok() {
                return Ok((KeyAlgorithm::Ed25519, true));
            }
        }
        return Ok((KeyAlgorithm::Ed25519, false));
    }

    if let Ok(p256_pub) = P256VerifyingKey::from_public_key_pem(public_key_pem) {
        for entry in signatures {
            let sig_bytes = BASE64_STD.decode(entry.sig.trim()).map_err(|e| {
                SovecaError::CryptoVerification(format!("invalid base64 signature: {e}"))
            })?;
            let sig = P256DerSignature::from_bytes(&sig_bytes).map_err(|e| {
                SovecaError::CryptoVerification(format!("invalid ECDSA P-256 DER signature: {e}"))
            })?;
            if p256_pub.verify(pae, &sig).is_ok() {
                return Ok((KeyAlgorithm::EcdsaP256, true));
            }
        }
        return Ok((KeyAlgorithm::EcdsaP256, false));
    }

    Err(SovecaError::CryptoVerification(
        "trusted public key PEM is neither valid Ed25519 nor ECDSA P-256 SPKI".to_owned(),
    ))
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
    if statement.statement_type != IN_TOTO_STATEMENT_V1_TYPE {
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
        build_in_toto_statement(
            target,
            bytes,
            "https://openvex.dev/ns/v0.2.0",
            serde_json::json!({"ok": true}),
        )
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
        assert!(verify_statement_subjects("sbom.cdx.json", payload, &stmt).is_err());

        let mut weak_map = BTreeMap::new();
        weak_map.insert(
            "md5".to_owned(),
            "d41d8cd98f00b204e9800998ecf8427e".to_owned(),
        );
        let weak_stmt = InTotoStatementV1 {
            statement_type: IN_TOTO_STATEMENT_V1_TYPE.to_owned(),
            subject: vec![SubjectDigestEntry {
                name: "sbom.cdx.json".to_owned(),
                digest: weak_map,
            }],
            predicate_type: "https://openvex.dev/ns/v0.2.0".to_owned(),
            predicate: serde_json::json!({}),
        };
        assert!(verify_statement_subjects("sbom.cdx.json", payload, &weak_stmt).is_err());
    }

    #[test]
    fn ed25519_and_ecdsa_p256_sign_and_verify_roundtrip_and_reject_tampering(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let artifact = br#"{"bomFormat":"CycloneDX","specVersion":"1.7"}"#;

        for alg in [KeyAlgorithm::Ed25519, KeyAlgorithm::EcdsaP256] {
            let kp = generate_keypair_pem(alg)?;
            let other_kp = generate_keypair_pem(alg)?;

            let bundle = sign_artifact_bundle(
                "sbom.cdx.json",
                artifact,
                "https://cyclonedx.org/bom/1.7",
                serde_json::json!({"tool": "soveca"}),
                &kp.private_key_pem,
                "2026-12-09T18:00:00Z",
            )?;

            // Valid verification passes all 4 stages
            let rep =
                verify_sigstore_bundle("sbom.cdx.json", artifact, &bundle, &kp.public_key_pem)?;
            assert!(rep.verified);
            assert_eq!(rep.algorithm, alg);

            // Wrong public key fails with ExitCode::CryptoVerificationError (3)
            let err_key = verify_sigstore_bundle(
                "sbom.cdx.json",
                artifact,
                &bundle,
                &other_kp.public_key_pem,
            );
            assert!(err_key.is_err());
            if let Err(e) = err_key {
                assert_eq!(e.exit_code(), ExitCode::CryptoVerificationError);
            }

            // Tampered artifact bytes fail Stage 4 subject-digest binding (Exit Code 3)
            let err_art = verify_sigstore_bundle(
                "sbom.cdx.json",
                br#"{"bomFormat":"CycloneDX","specVersion":"1.7","tampered":true}"#,
                &bundle,
                &kp.public_key_pem,
            );
            assert!(err_art.is_err());
            if let Err(e) = err_art {
                assert_eq!(e.exit_code(), ExitCode::CryptoVerificationError);
            }

            // Tampered DSSE payload fails Stage 3 signature verification (Exit Code 3)
            let mut tampered_bundle = bundle.clone();
            tampered_bundle.dsse_envelope.payload =
                BASE64_STD.encode(br#"{"_type":"https://in-toto.io/Statement/v1","subject":[]}"#);
            let err_sig = verify_sigstore_bundle(
                "sbom.cdx.json",
                artifact,
                &tampered_bundle,
                &kp.public_key_pem,
            );
            assert!(err_sig.is_err());
            if let Err(e) = err_sig {
                assert_eq!(e.exit_code(), ExitCode::CryptoVerificationError);
            }
        }
        Ok(())
    }
}
