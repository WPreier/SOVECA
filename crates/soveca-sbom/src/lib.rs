// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Polyglot SBOM & Dependency Engine:
//! - Deterministic exporters for **CycloneDX 1.7 (JSON & XML)** and **SPDX 3.0.1 (JSON-LD)**
//! - Strict **BSI TR-03183-2 (v2.1.0/v2.2.0)** & **CISA 2026 Minimum Elements** validator
//! - Language scanners for **PHP**, **JavaScript/Node.js**, **Python**, **Rust Cargo**, and **Vendored Assets**
//! - Tier-1/Tier-2 CMS, Shop & Helpdesk adapters (WordPress, WooCommerce, Shopware 6, TYPO3,
//!   Magento 2, Drupal, Joomla, PrestaShop, Nextcloud, FreeScout, Zammad, osTicket, Odoo)

pub mod cms;
pub mod cms_helpdesk;
pub mod cms_tier2;
pub mod exporter;
pub mod scanners;
pub mod util;
pub mod validator;

use std::path::Path;

use serde::{Deserialize, Serialize};
use soveca_core::{
    BomRelationship, ComponentScope, InternalBom, SovecaConfig, SovecaError, SovecaResult,
};
use uuid::Uuid;

pub use cms::{Shopware6Adapter, WordPressAdapter};
pub use cms_helpdesk::{FreeScoutAdapter, OdooAdapter, OsTicketAdapter, ZammadAdapter};
pub use cms_tier2::{
    DrupalAdapter, JoomlaAdapter, Magento2Adapter, NextcloudAdapter, PrestaShopAdapter,
    Typo3Adapter,
};
pub use exporter::{
    export_cyclonedx_1_7_json, export_cyclonedx_1_7_xml, export_sbom, export_spdx_3_0_1_jsonld,
    SbomFormat,
};
pub use scanners::{
    ComposerLockScanner, JavaScriptScanner, PhpScanner, PythonScanner, RustCargoScanner,
    VendoredAssetScanner,
};
pub use validator::{
    validate_cyclonedx_json, validate_cyclonedx_strict_or_err, validate_cyclonedx_xml,
    validate_sbom, validate_sbom_strict_or_err, validate_spdx_3_0_1_jsonld, ValidationReport,
};

/// Supported language package ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EcosystemKind {
    /// PHP (`composer.json`, `composer.lock`, `installed.json`, PHAR, `ext-*`).
    PhpComposer,
    /// JavaScript / TypeScript (`npm`, `pnpm`, `yarn`, `bun`).
    JavaScriptNpm,
    /// Python (`pyproject.toml`, `uv.lock`, `poetry.lock`, `requirements.txt`, `dist-info`).
    PythonPypi,
    /// Rust (`Cargo.lock`, `Cargo.toml`).
    RustCargo,
    /// Embedded / vendored frontend libraries detected via hashes, headers, or signatures.
    VendoredAsset,
}

/// Supported CMS, E-Commerce, and Helpdesk stack adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmsStackKind {
    WordPress,
    WooCommerce,
    Shopware6,
    Typo3,
    Magento2,
    Drupal,
    Joomla,
    PrestaShop,
    FreeScout,
    Zammad,
    OsTicket,
    Odoo,
    Nextcloud,
}

/// Scanner interface implemented by language package-manager parsers.
pub trait EcosystemScanner {
    /// Ecosystem handled by this scanner.
    fn ecosystem(&self) -> EcosystemKind;

    /// Scans `project_root` into a canonical [`InternalBom`].
    ///
    /// # Errors
    /// Returns [`SovecaError`] if lockfiles are missing, unreadable, or malformed.
    fn scan(&self, project_root: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom>;
}

/// Stack adapter interface for CMS, e-commerce, and helpdesk systems.
pub trait CmsAdapter {
    /// Target stack handled by this adapter.
    fn stack(&self) -> CmsStackKind;

    /// Detects whether `project_root` matches this stack.
    fn detect(&self, project_root: &Path) -> bool;

    /// Collects stack-specific components into `bom`.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if metadata parsing fails.
    fn enrich(&self, project_root: &Path, bom: &mut InternalBom) -> SovecaResult<()>;
}

/// Unified polyglot project scanner combining PHP, JS/Node, Python, and Tier-1 CMS/Shop adapters.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProjectScanner;

impl ProjectScanner {
    /// Auto-detects and scans all supported ecosystems and CMS/Shop stacks under `path`
    /// (directory or single manifest/lockfile) using an explicit deterministic timestamp.
    ///
    /// # Errors
    /// Returns [`SovecaError`] if `path` does not exist, contains no supported files, or fails parsing.
    pub fn scan_with_timestamp(
        &self,
        path: &Path,
        config: &SovecaConfig,
        created_at_utc: &str,
    ) -> SovecaResult<InternalBom> {
        if !path.exists() {
            return Err(SovecaError::InvalidInput(format!(
                "scan target '{}' does not exist",
                path.display()
            )));
        }

        let mut components = Vec::new();
        let mut dependencies = Vec::new();
        let mut seed_hashes = Vec::new();
        let mut matched_any = false;

        if PhpScanner::can_scan(path) {
            matched_any = true;
            let php = PhpScanner.collect(path)?;
            components.extend(php.components);
            dependencies.extend(php.dependencies);
            seed_hashes.extend(php.seed_hashes);
        }

        if JavaScriptScanner::can_scan(path) {
            matched_any = true;
            let js = JavaScriptScanner.collect(path)?;
            components.extend(js.components);
            dependencies.extend(js.dependencies);
            seed_hashes.extend(js.seed_hashes);
        }

        if PythonScanner::can_scan(path) {
            matched_any = true;
            let py = PythonScanner.collect(path)?;
            components.extend(py.components);
            dependencies.extend(py.dependencies);
            seed_hashes.extend(py.seed_hashes);
        }

        if RustCargoScanner::can_scan(path) {
            let cargo_out = RustCargoScanner.collect(path)?;
            if !cargo_out.components.is_empty() || !cargo_out.seed_hashes.is_empty() {
                matched_any = true;
                components.extend(cargo_out.components);
                dependencies.extend(cargo_out.dependencies);
                seed_hashes.extend(cargo_out.seed_hashes);
            }
        }

        if VendoredAssetScanner::can_scan(path) {
            let vendored = VendoredAssetScanner.collect(path)?;
            if !vendored.components.is_empty() {
                matched_any = true;
                components.extend(vendored.components);
                dependencies.extend(vendored.dependencies);
                seed_hashes.extend(vendored.seed_hashes);
            }
        }

        let adapters: [&dyn CmsAdapter; 12] = [
            &WordPressAdapter,
            &Shopware6Adapter,
            &Typo3Adapter,
            &Magento2Adapter,
            &DrupalAdapter,
            &JoomlaAdapter,
            &PrestaShopAdapter,
            &NextcloudAdapter,
            &FreeScoutAdapter,
            &ZammadAdapter,
            &OsTicketAdapter,
            &OdooAdapter,
        ];
        let detected_adapters: Vec<&dyn CmsAdapter> =
            adapters.into_iter().filter(|a| a.detect(path)).collect();
        if !detected_adapters.is_empty() {
            matched_any = true;
        }

        if !matched_any {
            return Err(SovecaError::InvalidInput(format!(
                "no supported PHP, JS/Node, Python, Rust Cargo, vendored asset, or CMS/Shop/Helpdesk artifacts found under '{}'",
                path.display()
            )));
        }

        let mut bom = InternalBom {
            serial_number: String::new(),
            spec_version: "1.7".to_owned(),
            created_at_utc: created_at_utc.to_owned(),
            tool_name: "soveca".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            manufacturer: config.product.manufacturer.clone(),
            authors: config.product.authors.clone(),
            components,
            dependencies,
        };

        for adapter in detected_adapters {
            adapter.enrich(path, &mut bom)?;
        }

        bom.canonicalize();

        // Derive a deterministic UUIDv5 serialNumber from product metadata + all input digests + PURLs.
        let mut serial_seed = format!("{}|{}", config.product.name, config.product.version);
        seed_hashes.sort();
        for h in &seed_hashes {
            serial_seed.push('|');
            serial_seed.push_str(h);
        }
        for c in &bom.components {
            serial_seed.push('|');
            serial_seed.push_str(&c.purl);
        }
        let serial_uuid = Uuid::new_v5(&Uuid::NAMESPACE_URL, serial_seed.as_bytes());
        bom.serial_number = format!("urn:uuid:{serial_uuid}");

        let root_deps: Vec<String> = bom
            .components
            .iter()
            .filter(|c| c.scope != ComponentScope::Dev)
            .map(|c| c.bom_ref.clone())
            .collect();
        bom.dependencies.push(BomRelationship {
            ref_id: format!("root-{}", config.product.name),
            depends_on: root_deps,
        });
        bom.canonicalize();

        Ok(bom)
    }

    /// Scans `path` with [`util::default_timestamp_utc`].
    ///
    /// # Errors
    /// Returns [`SovecaError`] if scanning fails.
    pub fn scan(&self, path: &Path, config: &SovecaConfig) -> SovecaResult<InternalBom> {
        self.scan_with_timestamp(path, config, &util::default_timestamp_utc())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soveca_core::ExitCode;

    const SAMPLE_LOCK: &str = r#"{
        "packages": [
            {
                "name": "symfony/http-foundation",
                "version": "v6.4.12",
                "license": ["MIT"],
                "description": "Symfony HTTP Foundation",
                "dist": {
                    "reference": "abc1234",
                    "shasum": ""
                },
                "authors": [{"name": "Fabien Potencier"}],
                "require": {
                    "psr/log": "^3.0"
                }
            },
            {
                "name": "psr/log",
                "version": "3.0.2",
                "license": ["MIT"]
            }
        ],
        "packages-dev": [
            {
                "name": "phpunit/phpunit",
                "version": "10.5.0",
                "license": ["BSD-3-Clause"]
            }
        ]
    }"#;

    #[test]
    fn scans_composer_lock_and_exports_deterministic_bsi_valid_all_formats(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("composer.lock"), SAMPLE_LOCK)?;

        let scanner = ComposerLockScanner;
        let cfg = SovecaConfig::default();
        let bom_a = scanner.scan_with_timestamp(dir.path(), &cfg, "2026-12-09T09:00:00Z")?;
        let bom_b = scanner.scan_with_timestamp(dir.path(), &cfg, "2026-12-09T09:00:00Z")?;

        // CycloneDX 1.7 JSON determinism + strict validation
        let cdx_json_a = export_sbom(&bom_a, SbomFormat::CycloneDx17Json, false)?;
        let cdx_json_b = export_sbom(&bom_b, SbomFormat::CycloneDx17Json, false)?;
        assert_eq!(cdx_json_a, cdx_json_b);
        let cdx_report = validate_sbom_strict_or_err(&cdx_json_a, true)?;
        assert!(cdx_report.valid);
        assert_eq!(cdx_report.component_count, 2);
        assert_eq!(cdx_report.spec_version, "1.7");

        // CycloneDX 1.7 XML determinism + strict validation
        let cdx_xml_a = export_sbom(&bom_a, SbomFormat::CycloneDx17Xml, false)?;
        let cdx_xml_b = export_sbom(&bom_b, SbomFormat::CycloneDx17Xml, false)?;
        assert_eq!(cdx_xml_a, cdx_xml_b);
        let xml_report = validate_sbom_strict_or_err(&cdx_xml_a, true)?;
        assert!(xml_report.valid);
        assert_eq!(xml_report.bom_format, "CycloneDX-XML");
        assert_eq!(xml_report.component_count, 2);

        // SPDX 3.0.1 JSON-LD determinism + strict validation
        let spdx_a = export_sbom(&bom_a, SbomFormat::Spdx301JsonLd, false)?;
        let spdx_b = export_sbom(&bom_b, SbomFormat::Spdx301JsonLd, false)?;
        assert_eq!(spdx_a, spdx_b);
        let spdx_report = validate_sbom_strict_or_err(&spdx_a, true)?;
        assert!(spdx_report.valid);
        assert_eq!(spdx_report.bom_format, "SPDX");
        assert_eq!(spdx_report.spec_version, "3.0.1");
        assert_eq!(spdx_report.component_count, 2);
        Ok(())
    }

    #[test]
    fn bsi_strict_rejects_embedded_vulnerabilities_with_exit_code_2() {
        let invalid = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "metadata": {
                "timestamp": "2026-12-09T09:00:00Z",
                "tools": { "components": [{"name": "legacy-scanner"}] }
            },
            "components": [],
            "vulnerabilities": [{"id": "CVE-2026-0001"}]
        }"#;

        let res = validate_cyclonedx_strict_or_err(invalid, true);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.exit_code(), ExitCode::SbomQualityError);
        }
    }

    #[test]
    fn scans_php_installed_json_patches_and_phar() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join("vendor/composer"))?;
        std::fs::create_dir_all(dir.path().join("bin"))?;

        std::fs::write(
            dir.path().join("composer.json"),
            r#"{
                "require": {
                    "php": ">=8.2",
                    "ext-sodium": "*"
                },
                "extra": {
                    "patches": {
                        "monolog/monolog": {
                            "CVE fix": "patches/monolog-fix.patch"
                        }
                    }
                }
            }"#,
        )?;
        std::fs::write(
            dir.path().join("vendor/composer/installed.json"),
            r#"{
                "packages": [
                    {"name": "monolog/monolog", "version": "3.8.0", "license": ["MIT"]},
                    {"name": "phpunit/phpunit", "version": "11.0.0", "license": ["BSD-3-Clause"]}
                ],
                "dev-package-names": ["phpunit/phpunit"]
            }"#,
        )?;
        std::fs::write(
            dir.path().join("bin/wp-cli.phar"),
            b"<?php\n// @version 2.11.0\nconst VERSION = '2.11.0';\n__HALT_COMPILER(); ?>",
        )?;

        let bom = ProjectScanner.scan_with_timestamp(
            dir.path(),
            &SovecaConfig::default(),
            "2026-12-09T12:00:00Z",
        )?;
        assert!(bom.components.iter().any(|c| c.name == "monolog/monolog"
            && c.description
                .as_deref()
                .is_some_and(|d| d.contains("composer-patches"))));
        assert!(bom.components.iter().any(|c| c.name == "ext-sodium"));
        assert!(bom
            .components
            .iter()
            .any(|c| c.name == "wp-cli.phar" && c.version == "2.11.0"));
        assert!(bom
            .components
            .iter()
            .any(|c| c.name == "phpunit/phpunit" && c.scope == ComponentScope::Dev));

        let cdx = export_cyclonedx_1_7_json(&bom, false)?;
        let report = validate_sbom_strict_or_err(&cdx, true)?;
        assert!(report.valid);
        assert_eq!(report.component_count, 3);
        Ok(())
    }

    #[test]
    fn scans_js_package_lock_pnpm_yarn_and_bun() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SovecaConfig::default();

        // package-lock.json v3
        let npm_dir = tempfile::tempdir()?;
        std::fs::write(
            npm_dir.path().join("package-lock.json"),
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1.0.0"},
                    "node_modules/@types/node": {"version": "22.10.0", "dev": true},
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "license": "MIT",
                        "integrity": "sha512-q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw=="
                    }
                }
            }"#,
        )?;
        let npm_bom =
            ProjectScanner.scan_with_timestamp(npm_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(npm_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:npm/lodash@4.17.21"
                && c.sha512.as_deref() == Some(&"ab".repeat(64))));
        assert!(npm_bom
            .components
            .iter()
            .any(|c| c.name == "@types/node" && c.scope == ComponentScope::Dev));

        // pnpm-lock.yaml v9
        let pnpm_dir = tempfile::tempdir()?;
        std::fs::write(
            pnpm_dir.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\npackages:\n  '@vue/reactivity@3.5.0':\n    resolution: {integrity: sha512-q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw==}\n  'vitest@2.1.0':\n    dev: true\n",
        )?;
        let pnpm_bom =
            ProjectScanner.scan_with_timestamp(pnpm_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(pnpm_bom
            .components
            .iter()
            .any(|c| c.name == "@vue/reactivity" && c.version == "3.5.0"));

        // yarn.lock v1
        let yarn_dir = tempfile::tempdir()?;
        std::fs::write(
            yarn_dir.path().join("yarn.lock"),
            "# yarn lockfile v1\n\n\"@babel/core@^7.24.0\":\n  version \"7.26.0\"\n  integrity sha512-q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw==\n",
        )?;
        let yarn_bom =
            ProjectScanner.scan_with_timestamp(yarn_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(yarn_bom
            .components
            .iter()
            .any(|c| c.name == "@babel/core" && c.version == "7.26.0"));

        // bun.lock JSONC
        let bun_dir = tempfile::tempdir()?;
        std::fs::write(
            bun_dir.path().join("bun.lock"),
            "{\n  // bun lockfile\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"zod\": [\"zod@3.24.2\", \"\", {}, \"sha512-q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw==\"],\n  },\n}\n",
        )?;
        let bun_bom =
            ProjectScanner.scan_with_timestamp(bun_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(bun_bom
            .components
            .iter()
            .any(|c| c.name == "zod" && c.version == "3.24.2"));
        Ok(())
    }

    #[test]
    fn scans_python_uv_poetry_requirements_and_dist_info() -> Result<(), Box<dyn std::error::Error>>
    {
        let cfg = SovecaConfig::default();

        // uv.lock
        let uv_dir = tempfile::tempdir()?;
        std::fs::write(
            uv_dir.path().join("uv.lock"),
            "version = 1\n\n[[package]]\nname = \"Django\"\nversion = \"5.2.1\"\nsdist = { hash = \"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\" }\n",
        )?;
        let uv_bom =
            ProjectScanner.scan_with_timestamp(uv_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(uv_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:pypi/django@5.2.1"));

        // requirements.txt traversal guard
        let req_dir = tempfile::tempdir()?;
        std::fs::write(
            req_dir.path().join("requirements.txt"),
            "-r ../../etc/passwd\n",
        )?;
        let traversal_res =
            ProjectScanner.scan_with_timestamp(req_dir.path(), &cfg, "2026-12-09T12:00:00Z");
        assert!(traversal_res.is_err());

        // dist-info METADATA
        let wheel_dir = tempfile::tempdir()?;
        let dist = wheel_dir
            .path()
            .join("site-packages/requests-2.32.3.dist-info");
        std::fs::create_dir_all(&dist)?;
        std::fs::write(
            dist.join("METADATA"),
            "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\nLicense: Apache-2.0\nAuthor: Kenneth Reitz\nSummary: Python HTTP for Humans.\n\nBody\n",
        )?;
        let wheel_bom =
            ProjectScanner.scan_with_timestamp(wheel_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(wheel_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:pypi/requests@2.32.3" && c.licenses == vec!["Apache-2.0"]));
        Ok(())
    }

    #[test]
    fn scans_wordpress_woocommerce_and_shopware6_trees() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SovecaConfig::default();

        // Full WordPress + WooCommerce tree
        let wp_dir = tempfile::tempdir()?;
        std::fs::create_dir_all(wp_dir.path().join("wp-includes"))?;
        std::fs::create_dir_all(wp_dir.path().join("wp-content/plugins/woocommerce"))?;
        std::fs::create_dir_all(wp_dir.path().join("wp-content/mu-plugins"))?;
        std::fs::create_dir_all(wp_dir.path().join("wp-content/themes/ppc-theme"))?;
        std::fs::write(
            wp_dir.path().join("wp-includes/version.php"),
            "<?php\n$wp_version = '6.8.1';\n$tinymce_version = '49110-20250317';\n$required_php_extensions = array('json', 'hash');\n",
        )?;
        std::fs::write(
            wp_dir.path().join("wp-content/plugins/woocommerce/woocommerce.php"),
            "<?php\n/**\n * Plugin Name: WooCommerce\n * Version: 10.2.0\n * Author: Automattic\n * License: GPL-3.0-or-later\n * Text Domain: woocommerce\n */\n",
        )?;
        std::fs::write(
            wp_dir
                .path()
                .join("wp-content/mu-plugins/security-hardening.php"),
            "<?php\n/* Plugin Name: PPC Hardening\n * Version: 1.0.0\n */\n",
        )?;
        std::fs::write(
            wp_dir.path().join("wp-content/themes/ppc-theme/style.css"),
            "/*\nTheme Name: PPC Theme\nVersion: 2.3.0\nAuthor: Wolfgang Preier\nLicense: GPL-2.0-or-later\n*/\n",
        )?;
        std::fs::write(
            wp_dir.path().join("wp-content/object-cache.php"),
            "<?php // Redis Object Cache Drop-In\n",
        )?;

        let wp_bom =
            ProjectScanner.scan_with_timestamp(wp_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(wp_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:generic/wordpress/wordpress@6.8.1"));
        assert!(wp_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:generic/wordpress-plugin/woocommerce@10.2.0"));
        assert!(wp_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:generic/wordpress-mu-plugin/security-hardening@1.0.0"));
        assert!(wp_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:generic/wordpress-theme/ppc-theme@2.3.0"));
        assert!(wp_bom.components.iter().any(|c| c
            .purl
            .starts_with("pkg:generic/wordpress-dropin/object-cache@")));

        let wp_spdx = export_spdx_3_0_1_jsonld(&wp_bom, false)?;
        let spdx_report = validate_sbom_strict_or_err(&wp_spdx, true)?;
        assert!(spdx_report.valid);

        // Full Shopware 6 tree (core + plugin + app + storefront JS)
        let sw_dir = tempfile::tempdir()?;
        std::fs::create_dir_all(sw_dir.path().join("custom/plugins/PpcCraBadge"))?;
        std::fs::create_dir_all(sw_dir.path().join("custom/apps/SwagDemoApp"))?;
        std::fs::create_dir_all(
            sw_dir
                .path()
                .join("src/Storefront/Resources/app/storefront"),
        )?;
        std::fs::write(
            sw_dir.path().join("composer.json"),
            r#"{"name": "shopware/platform", "version": "6.7.1.0", "license": "MIT", "require": {"php": ">=8.2", "ext-intl": "*"}}"#,
        )?;
        std::fs::write(
            sw_dir
                .path()
                .join("custom/plugins/PpcCraBadge/composer.json"),
            r#"{"name": "ppc/cra-badge", "version": "1.2.0", "type": "shopware-platform-plugin", "license": "Apache-2.0", "extra": {"shopware-plugin-class": "Ppc\\CraBadge\\PpcCraBadge"}}"#,
        )?;
        std::fs::write(
            sw_dir.path().join("custom/apps/SwagDemoApp/manifest.xml"),
            r#"<?xml version="1.0" encoding="UTF-8"?><manifest><meta><name>SwagDemoApp</name><label>Demo App</label><author>shopware AG</author><version>3.0.1</version><license>MIT</license></meta></manifest>"#,
        )?;
        std::fs::write(
            sw_dir
                .path()
                .join("src/Storefront/Resources/app/storefront/package.json"),
            r#"{"dependencies": {"bootstrap": "5.3.3"}}"#,
        )?;

        let sw_bom =
            ProjectScanner.scan_with_timestamp(sw_dir.path(), &cfg, "2026-12-09T12:00:00Z")?;
        assert!(sw_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:composer/shopware/platform@6.7.1.0"));
        assert!(sw_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:composer/ppc/cra-badge@1.2.0"));
        assert!(sw_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:generic/shopware-app/swagdemoapp@3.0.1"));
        assert!(sw_bom
            .components
            .iter()
            .any(|c| c.purl == "pkg:npm/bootstrap@5.3.3"));

        let sw_cdx = export_cyclonedx_1_7_json(&sw_bom, false)?;
        let sw_report = validate_sbom_strict_or_err(&sw_cdx, true)?;
        assert!(sw_report.valid);
        Ok(())
    }
}
