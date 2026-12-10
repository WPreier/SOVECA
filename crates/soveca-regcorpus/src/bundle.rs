// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Signed runtime regulatory bundles (`soveca reg export/verify/import/sync`),
//! local active-state tracking, and canonical 4-tier conflict resolution records.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use soveca_attest::{
    sign_artifact_bundle, verify_sigstore_bundle, BundleVerificationReport, SigstoreBundle,
};
use soveca_core::{ArtifactDigests, SovecaError, SovecaResult};

use crate::{
    baseline_corpus, LegalInstrument, LegalRank, NormativeRule, PrecedenceDecision,
    PrecedenceResolver, CANONICAL_HIERARCHY,
};

/// Wire schema version for SOVECA signed runtime regulatory bundles.
pub const REG_BUNDLE_SCHEMA: &str = "soveca-regbundle/1";
/// Predicate URI used inside `in-toto` v1 / DSSE `.sigstore.json` regulatory attestations.
pub const REG_BUNDLE_PREDICATE_TYPE: &str = "https://soveca.ppc.at/regulatory-bundle/v1";
/// Canonical logical subject name bound by `in-toto` subject digests.
pub const REG_BUNDLE_SUBJECT_NAME: &str = "regulatory-bundle.json";
/// Maximum uncompressed size allowed when importing `.json.gz` regulatory bundles (32 MiB guard).
const MAX_REG_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;

/// Canonical 4-tier Lex-Superior conflict resolution matrix across EU CRA, GDPR, NIS2, and BSI TR-03183.
#[must_use]
pub fn default_conflict_resolutions() -> Vec<PrecedenceDecision> {
    vec![
        PrecedenceResolver::resolve(
            NormativeRule {
                doc_id: "EU-CRA-DELVO-2026-881".to_owned(),
                rank: LegalRank::Rank1EuRegulation,
                summary:
                    "Delay public disclosure while an actively exploited 0-day lacks a remediation patch."
                        .to_owned(),
            },
            NormativeRule {
                doc_id: "BSI-TR-03183-3-v1.0.0".to_owned(),
                rank: LegalRank::Rank4TechnicalGuidelineBsi,
                summary: "Publish public CSAF advisory upon vulnerability identification.".to_owned(),
            },
        ),
        PrecedenceResolver::resolve(
            NormativeRule {
                doc_id: "EU-DSGVO-2016-679".to_owned(),
                rank: LegalRank::Rank1EuRegulation,
                summary:
                    "Enforce Art. 5 data minimization: redact developer host paths, PII, and tokens from SBOM/VEX outputs."
                        .to_owned(),
            },
            NormativeRule {
                doc_id: "BSI-TR-03183-2-v2.2.0-EN".to_owned(),
                rank: LegalRank::Rank4TechnicalGuidelineBsi,
                summary: "Include creator and build-tool metadata fields inside SBOMs.".to_owned(),
            },
        ),
        PrecedenceResolver::resolve(
            NormativeRule {
                doc_id: "EU-CRA-2024-2847".to_owned(),
                rank: LegalRank::Rank1EuRegulation,
                summary:
                    "Require a documented support period (minimum 60 months standard) and 10-year Annex VII technical documentation retention."
                        .to_owned(),
            },
            NormativeRule {
                doc_id: "AT-PHG".to_owned(),
                rank: LegalRank::Rank2EuDirectiveOrNationalLaw,
                summary:
                    "Strict national software defect liability regime aligned with Directive (EU) 2024/2853."
                        .to_owned(),
            },
        ),
    ]
}

/// Deterministic payload describing the active statutory and normative rule corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegulatoryBundle {
    /// Bundle schema identifier (`soveca-regbundle/1`).
    pub schema_version: String,
    /// Human-readable semantic or date-stamped bundle version.
    pub bundle_version: String,
    /// Snapshot synchronization timestamp (RFC 3339 UTC).
    pub synced_at_utc: String,
    /// 4-tier Lex-Superior legal precedence summary.
    pub hierarchy: String,
    /// Tracked legal and technical instruments (14 core baseline documents).
    pub instruments: Vec<LegalInstrument>,
    /// Pre-computed canonical Lex-Superior conflict resolution records.
    pub conflict_resolutions: Vec<PrecedenceDecision>,
}

impl RegulatoryBundle {
    /// Builds a deterministic baseline regulatory bundle from the embedded 14-document corpus.
    #[must_use]
    pub fn baseline(bundle_version: &str, synced_at_utc: &str) -> Self {
        Self {
            schema_version: REG_BUNDLE_SCHEMA.to_owned(),
            bundle_version: bundle_version.to_owned(),
            synced_at_utc: synced_at_utc.to_owned(),
            hierarchy: CANONICAL_HIERARCHY.to_owned(),
            instruments: baseline_corpus(),
            conflict_resolutions: default_conflict_resolutions(),
        }
    }

    /// Serializes the bundle payload deterministically into canonical pretty JSON.
    ///
    /// # Errors
    /// Returns [`SovecaError::Json`] if serialization fails.
    pub fn to_canonical_json(&self) -> SovecaResult<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Cryptographically signed runtime regulatory bundle (`AP 3.6`).
///
/// The canonical JSON payload (`bundle_json`) is bound by SHA-256 & SHA-512 inside a standard
/// `.sigstore.json` [`SigstoreBundle`] (`in-toto` v1 + DSSE PAE) so both integrity and signer
/// authenticity can be verified completely offline before activating new legal rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRegulatoryBundle {
    /// Schema marker matching [`REG_BUNDLE_SCHEMA`].
    pub schema_version: String,
    /// Exact canonical JSON payload covered by `digests` and `sigstore_bundle`.
    pub bundle_json: String,
    /// SHA-256 and SHA-512 digests over `bundle_json.as_bytes()`.
    pub digests: ArtifactDigests,
    /// Dual-Mode `.sigstore.json` attestation envelope binding [`REG_BUNDLE_SUBJECT_NAME`].
    pub sigstore_bundle: SigstoreBundle,
}

/// Signs a [`RegulatoryBundle`] with a PKCS#8 PEM key (`Ed25519` or `ECDSA P-256`).
///
/// # Errors
/// Returns [`SovecaError`] if serialization or signing fails.
pub fn sign_regulatory_bundle(
    bundle: &RegulatoryBundle,
    private_key_pem: &str,
    signed_at_utc: &str,
) -> SovecaResult<SignedRegulatoryBundle> {
    let bundle_json = bundle.to_canonical_json()?;
    let payload_bytes = bundle_json.as_bytes();
    let digests = ArtifactDigests::from_bytes(payload_bytes);
    let predicate = serde_json::json!({
        "schema_version": bundle.schema_version,
        "bundle_version": bundle.bundle_version,
        "synced_at_utc": bundle.synced_at_utc,
        "instrument_count": bundle.instruments.len(),
        "hierarchy": bundle.hierarchy,
    });
    let sigstore_bundle = sign_artifact_bundle(
        REG_BUNDLE_SUBJECT_NAME,
        payload_bytes,
        REG_BUNDLE_PREDICATE_TYPE,
        predicate,
        private_key_pem,
        signed_at_utc,
    )?;

    Ok(SignedRegulatoryBundle {
        schema_version: REG_BUNDLE_SCHEMA.to_owned(),
        bundle_json,
        digests,
        sigstore_bundle,
    })
}

/// Writes a [`SignedRegulatoryBundle`] to `out_path` (gzipped if filename ends with `.gz`).
///
/// # Errors
/// Returns [`SovecaError::Io`] or [`SovecaError::Json`] on serialization/write failures.
pub fn export_signed_bundle_file(
    signed: &SignedRegulatoryBundle,
    out_path: &Path,
) -> SovecaResult<()> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json_bytes = serde_json::to_vec_pretty(signed)?;
    let is_gz = out_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"));

    if is_gz {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&json_bytes)?;
        let gz_bytes = encoder.finish()?;
        std::fs::write(out_path, gz_bytes)?;
    } else {
        std::fs::write(out_path, json_bytes)?;
    }
    Ok(())
}

/// Reads and cryptographically verifies a signed regulatory bundle from disk (supports `.json` and `.gz`).
///
/// Verifies schema, SHA-256/SHA-512 payload digests, DSSE PAE signature against `trusted_public_key_pem`,
/// `in-toto` v1 subject digest binding, and parses the verified [`RegulatoryBundle`].
///
/// # Errors
/// Always returns [`SovecaError::CryptoVerification`] (Exit Code `3`) if digests or signatures fail.
pub fn verify_signed_bundle_bytes(
    raw_bytes: &[u8],
    trusted_public_key_pem: &str,
) -> SovecaResult<(RegulatoryBundle, BundleVerificationReport)> {
    let signed: SignedRegulatoryBundle = serde_json::from_slice(raw_bytes).map_err(|e| {
        SovecaError::CryptoVerification(format!("invalid signed regulatory bundle JSON: {e}"))
    })?;

    if signed.schema_version != REG_BUNDLE_SCHEMA {
        return Err(SovecaError::CryptoVerification(format!(
            "unsupported regulatory bundle schema '{}'",
            signed.schema_version
        )));
    }

    let payload_bytes = signed.bundle_json.as_bytes();
    let computed = ArtifactDigests::from_bytes(payload_bytes);
    if computed != signed.digests {
        return Err(SovecaError::CryptoVerification(format!(
            "regulatory bundle digest mismatch: expected {}, actual {}",
            signed.digests.sha256, computed.sha256
        )));
    }

    let report = verify_sigstore_bundle(
        REG_BUNDLE_SUBJECT_NAME,
        payload_bytes,
        &signed.sigstore_bundle,
        trusted_public_key_pem,
    )?;

    let bundle: RegulatoryBundle = serde_json::from_slice(payload_bytes).map_err(|e| {
        SovecaError::CryptoVerification(format!(
            "verified regulatory bundle payload is malformed JSON: {e}"
        ))
    })?;

    if bundle.schema_version != REG_BUNDLE_SCHEMA {
        return Err(SovecaError::CryptoVerification(format!(
            "inner regulatory bundle schema mismatch: '{}'",
            bundle.schema_version
        )));
    }

    Ok((bundle, report))
}

/// Reads and verifies a signed regulatory bundle file (`.json` or `.json.gz`) with 32 MiB decompression guard.
///
/// # Errors
/// Returns [`SovecaError::CryptoVerification`] (Exit Code `3`) on any integrity or signature error,
/// or [`SovecaError::Io`] on unreadable input paths.
pub fn verify_signed_bundle_file(
    path: &Path,
    trusted_public_key_pem: &str,
) -> SovecaResult<(RegulatoryBundle, BundleVerificationReport)> {
    let raw = std::fs::read(path)?;
    let decoded = if raw.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = GzDecoder::new(raw.as_slice()).take(MAX_REG_BUNDLE_BYTES + 1);
        let mut buf = Vec::new();
        decoder.read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_REG_BUNDLE_BYTES {
            return Err(SovecaError::CryptoVerification(format!(
                "compressed regulatory bundle exceeds {} byte safety guard",
                MAX_REG_BUNDLE_BYTES
            )));
        }
        buf
    } else {
        raw
    };

    verify_signed_bundle_bytes(&decoded, trusted_public_key_pem)
}

/// Persistent active runtime regulatory state stored locally (default `.soveca/regulatory-active.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRegulatoryState {
    /// Active regulatory bundle payload.
    pub bundle: RegulatoryBundle,
    /// SHA-256 of the verified canonical bundle JSON (`None` for built-in baseline).
    pub verified_sha256: Option<String>,
    /// Public key fingerprint that signed the imported bundle (`None` for built-in baseline).
    pub signer_key_id: Option<String>,
    /// Timestamp when this state was activated (RFC 3339 UTC).
    pub activated_at_utc: String,
    /// Provenance source (`embedded-baseline`, `offline-bundle`, or HTTPS URL).
    pub source: String,
}

impl ActiveRegulatoryState {
    /// Canonical default storage path relative to workspace root.
    #[must_use]
    pub fn default_path() -> PathBuf {
        PathBuf::from(".soveca").join("regulatory-active.json")
    }

    /// Loads active state from disk, or returns the embedded 14-document baseline if absent.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if an existing file is corrupt.
    pub fn load_or_baseline(path: &Path, default_ts_utc: &str) -> SovecaResult<Self> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            let state: Self = serde_json::from_str(&raw)?;
            Ok(state)
        } else {
            let bundle = RegulatoryBundle::baseline("0.4.0-baseline", default_ts_utc);
            Ok(Self {
                bundle,
                verified_sha256: None,
                signer_key_id: None,
                activated_at_utc: default_ts_utc.to_owned(),
                source: "embedded-baseline".to_owned(),
            })
        }
    }

    /// Writes active state deterministically to `path`.
    ///
    /// # Errors
    /// Returns [`SovecaError::Io`] or [`SovecaError::Json`] if writing fails.
    pub fn save(&self, path: &Path) -> SovecaResult<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    /// Verifies an offline signed regulatory bundle file and activates it inside `state_path`.
    ///
    /// # Errors
    /// Returns [`SovecaError::CryptoVerification`] (Exit Code `3`) if signature/digests fail.
    pub fn import_signed_file(
        bundle_path: &Path,
        trusted_public_key_pem: &str,
        state_path: &Path,
        activated_at_utc: &str,
    ) -> SovecaResult<(Self, BundleVerificationReport)> {
        let (bundle, report) = verify_signed_bundle_file(bundle_path, trusted_public_key_pem)?;
        let state = Self {
            bundle,
            verified_sha256: Some(report.sha256.clone()),
            signer_key_id: Some(report.key_id.clone()),
            activated_at_utc: activated_at_utc.to_owned(),
            source: format!("offline-bundle:{}", bundle_path.display()),
        };
        state.save(state_path)?;
        Ok((state, report))
    }
}

/// Synchronizes the active runtime regulatory state either from an HTTPS signed-bundle endpoint
/// or (when `url` is omitted) by refreshing the local verified embedded 14-document baseline.
///
/// # Errors
/// Returns [`SovecaError::CryptoVerification`] on signature failure or [`SovecaError`] on HTTP/IO errors.
pub async fn sync_regulatory_state(
    url: Option<&str>,
    trusted_public_key_pem: Option<&str>,
    state_path: &Path,
    now_utc: &str,
) -> SovecaResult<ActiveRegulatoryState> {
    match url {
        Some(remote_url) => {
            let pub_pem = trusted_public_key_pem.ok_or_else(|| {
                SovecaError::InvalidInput(
                    "a trusted public key PEM is required when synchronizing a remote regulatory bundle URL"
                        .to_owned(),
                )
            })?;
            let client = Client::builder()
                .user_agent("soveca-regcorpus/0.4.0")
                .build()
                .map_err(|e| SovecaError::Other(format!("failed to build HTTP client: {e}")))?;
            let resp =
                client.get(remote_url).send().await.map_err(|e| {
                    SovecaError::Other(format!("regulatory sync request failed: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(SovecaError::Other(format!(
                    "regulatory sync HTTP {} from {remote_url}",
                    resp.status()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| SovecaError::Other(format!("failed to read HTTP body: {e}")))?;
            let (bundle, report) = verify_signed_bundle_bytes(&bytes, pub_pem)?;
            let state = ActiveRegulatoryState {
                bundle,
                verified_sha256: Some(report.sha256),
                signer_key_id: Some(report.key_id),
                activated_at_utc: now_utc.to_owned(),
                source: remote_url.to_owned(),
            };
            state.save(state_path)?;
            Ok(state)
        }
        None => {
            let bundle = RegulatoryBundle::baseline("0.4.0-baseline", now_utc);
            let digest = ArtifactDigests::from_bytes(bundle.to_canonical_json()?.as_bytes()).sha256;
            let state = ActiveRegulatoryState {
                bundle,
                verified_sha256: Some(digest),
                signer_key_id: None,
                activated_at_utc: now_utc.to_owned(),
                source: "embedded-baseline-refreshed".to_owned(),
            };
            state.save(state_path)?;
            Ok(state)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_attest::{generate_keypair_pem, KeyAlgorithm};
    use soveca_core::ExitCode;

    #[test]
    fn signs_exports_imports_and_verifies_gzipped_bundle() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let kp = generate_keypair_pem(KeyAlgorithm::Ed25519)?;
        let bundle = RegulatoryBundle::baseline("2026.12.1", "2026-12-09T12:00:00Z");
        let signed = sign_regulatory_bundle(&bundle, &kp.private_key_pem, "2026-12-09T12:00:00Z")?;

        let gz_path = tmp.path().join("reg-bundle.json.gz");
        export_signed_bundle_file(&signed, &gz_path)?;

        let state_path = tmp.path().join("regulatory-active.json");
        let (state, report) = ActiveRegulatoryState::import_signed_file(
            &gz_path,
            &kp.public_key_pem,
            &state_path,
            "2026-12-09T12:05:00Z",
        )?;
        assert!(report.verified);
        assert_eq!(state.bundle.instruments.len(), 14);
        assert_eq!(state.signer_key_id.as_deref(), Some(kp.key_id.as_str()));

        let reloaded =
            ActiveRegulatoryState::load_or_baseline(&state_path, "2026-12-09T12:05:00Z")?;
        assert_eq!(reloaded.bundle.bundle_version, "2026.12.1");
        Ok(())
    }

    #[test]
    fn tampered_bundle_or_wrong_key_is_rejected_with_exit_code_3(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let kp1 = generate_keypair_pem(KeyAlgorithm::Ed25519)?;
        let kp2 = generate_keypair_pem(KeyAlgorithm::Ed25519)?;
        let bundle = RegulatoryBundle::baseline("2026.12.1", "2026-12-09T12:00:00Z");
        let mut signed =
            sign_regulatory_bundle(&bundle, &kp1.private_key_pem, "2026-12-09T12:00:00Z")?;

        // Wrong public key
        let json_path = tmp.path().join("bundle.json");
        export_signed_bundle_file(&signed, &json_path)?;
        let wrong_res = verify_signed_bundle_file(&json_path, &kp2.public_key_pem);
        assert!(wrong_res.is_err());
        if let Err(err) = wrong_res {
            assert_eq!(err.exit_code(), ExitCode::CryptoVerificationError);
        }

        // Tampered inner bundle JSON
        signed.bundle_json = signed.bundle_json.replace("2026.12.1", "2099.01.0");
        export_signed_bundle_file(&signed, &json_path)?;
        let tamper_res = verify_signed_bundle_file(&json_path, &kp1.public_key_pem);
        assert!(tamper_res.is_err());
        if let Err(err) = tamper_res {
            assert_eq!(err.exit_code(), ExitCode::CryptoVerificationError);
        }
        Ok(())
    }
}
