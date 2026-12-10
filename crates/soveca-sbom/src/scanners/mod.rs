// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Polyglot language ecosystem scanners (PHP, JavaScript/Node.js, Python, Rust Cargo, Vendored Assets).

pub mod javascript;
pub mod php;
pub mod python;
pub mod rust_cargo;
pub mod vendored;

pub use javascript::JavaScriptScanner;
pub use php::{ComposerLockScanner, PhpScanner};
pub use python::PythonScanner;
pub use rust_cargo::RustCargoScanner;
pub use vendored::VendoredAssetScanner;
