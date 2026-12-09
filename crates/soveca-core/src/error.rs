// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Error types and standardized CI/CD exit codes for SOVECA.

use std::fmt;

/// Deterministic process exit codes mandated across CLI workflows and CI/CD gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    /// Everything passed: SBOM compliant, no blocking CVEs, signatures and legal baseline valid.
    Compliant = 0,
    /// Compliance or security policy violation (e.g., reachable exploited CVE above threshold).
    PolicyViolation = 1,
    /// SBOM quality defect (missing mandatory fields, missing SHA-512, BSI TR-03183-2 violation).
    SbomQualityError = 2,
    /// Cryptographic failure or tampering (invalid DSSE signature or subject digest mismatch).
    CryptoVerificationError = 3,
    /// Runtime, I/O, network, freshness, or configuration error.
    RuntimeIoError = 4,
}

impl ExitCode {
    /// Numeric exit code value (`0`–`4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(code: ExitCode) -> Self {
        Self::from(code.as_u8())
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u8())
    }
}

/// Central error enum shared by all SOVECA crates.
#[derive(Debug, thiserror::Error)]
pub enum SovecaError {
    /// Security or compliance policy threshold exceeded.
    #[error("Compliance policy violation: {0}")]
    PolicyViolation(String),

    /// SBOM schema or BSI TR-03183-2 validation error.
    #[error("SBOM quality violation: {0}")]
    SbomQuality(String),

    /// Signature or subject digest binding verification error.
    #[error("Cryptographic verification error: {0}")]
    CryptoVerification(String),

    /// Malformed user argument, config file, or input format.
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Underlying filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// YAML deserialization error.
    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    /// Generic runtime error.
    #[error("{0}")]
    Other(String),
}

impl SovecaError {
    /// Maps any error to its canonical CI/CD exit code.
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::PolicyViolation(_) => ExitCode::PolicyViolation,
            Self::SbomQuality(_) => ExitCode::SbomQualityError,
            Self::CryptoVerification(_) => ExitCode::CryptoVerificationError,
            Self::InvalidInput(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::Yaml(_)
            | Self::Other(_) => ExitCode::RuntimeIoError,
        }
    }
}

/// Convenience `Result` alias using [`SovecaError`].
pub type SovecaResult<T> = Result<T, SovecaError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_specification() {
        assert_eq!(ExitCode::Compliant.as_u8(), 0);
        assert_eq!(ExitCode::PolicyViolation.as_u8(), 1);
        assert_eq!(ExitCode::SbomQualityError.as_u8(), 2);
        assert_eq!(ExitCode::CryptoVerificationError.as_u8(), 3);
        assert_eq!(ExitCode::RuntimeIoError.as_u8(), 4);

        assert_eq!(
            SovecaError::SbomQuality("missing sha512".into()).exit_code(),
            ExitCode::SbomQualityError
        );
        assert_eq!(
            SovecaError::CryptoVerification("digest mismatch".into()).exit_code(),
            ExitCode::CryptoVerificationError
        );
    }
}
