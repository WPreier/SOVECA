// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Core canonical data models, configuration loader, and CI/CD exit codes for SOVECA.

pub mod config;
pub mod error;
pub mod model;

pub use config::{
    AttestationConfig, FailOnConfig, ProductConfig, ReachabilityConfig, RegulatoryConfig,
    SbomConfig, SovecaConfig, VexConfig,
};
pub use error::{ExitCode, SovecaError, SovecaResult};
pub use model::{
    ArtifactDigests, BomComponent, BomRelationship, ComponentScope, CraCategory, InternalBom,
    InternalVex, ManufacturerInfo, ReportLanguage, VexJustification, VexStatement, VexStatus,
};
