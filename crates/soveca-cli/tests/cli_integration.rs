// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

use assert_cmd::Command;
use predicates::prelude::*;
use soveca_core::ArtifactDigests;

fn soveca_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soveca"))
}

#[test]
fn cli_reports_version_and_regulatory_status_json() -> Result<(), Box<dyn std::error::Error>> {
    soveca_cmd()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("0.2.0"));

    soveca_cmd()
        .args(["reg", "status", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("EU-CRA-2024-2847"))
        .stdout(predicate::str::contains("\"document_count\": 14"));

    Ok(())
}

#[test]
fn cli_generates_and_validates_all_formats_deterministically(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let lock_path = tmp.path().join("composer.lock");

    std::fs::write(
        &lock_path,
        r#"{
            "packages": [
                {
                    "name": "monolog/monolog",
                    "version": "3.8.0",
                    "license": ["MIT"]
                }
            ],
            "packages-dev": []
        }"#,
    )?;

    for (fmt, ext, expected_format) in [
        ("cdx-json", "cdx.json", "CycloneDX"),
        ("cdx-xml", "cdx.xml", "CycloneDX-XML"),
        ("spdx-json", "spdx.json", "SPDX"),
    ] {
        let out1 = tmp.path().join(format!("run1.{ext}"));
        let out2 = tmp.path().join(format!("run2.{ext}"));

        for out in [&out1, &out2] {
            soveca_cmd()
                .env("SOURCE_DATE_EPOCH", "1765270800")
                .arg("sbom")
                .arg("generate")
                .arg(tmp.path())
                .arg("--format")
                .arg(fmt)
                .arg("--out")
                .arg(out)
                .assert()
                .success();
        }

        let h1 = ArtifactDigests::from_bytes(&std::fs::read(&out1)?).sha256;
        let h2 = ArtifactDigests::from_bytes(&std::fs::read(&out2)?).sha256;
        assert_eq!(h1, h2, "format {fmt} must be bit-for-bit deterministic");

        soveca_cmd()
            .arg("sbom")
            .arg("validate")
            .arg(&out1)
            .arg("--bsi-strict")
            .assert()
            .success()
            .stdout(predicate::str::contains("\"valid\": true"))
            .stdout(predicate::str::contains(format!(
                "\"bom_format\": \"{expected_format}\""
            )))
            .stdout(predicate::str::contains("\"component_count\": 1"));
    }

    Ok(())
}

#[test]
fn cli_scans_polyglot_wordpress_shopware_project_and_validates(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;

    // WordPress core version.php + plugin
    let wp_inc = tmp.path().join("wp-includes");
    std::fs::create_dir_all(&wp_inc)?;
    std::fs::write(
        wp_inc.join("version.php"),
        "<?php\n$wp_version = '6.9.4';\n$tinymce_version = '49110-20250317';\n$required_php_extensions = array( 'json', 'hash' );\n",
    )?;
    let wp_plugin = tmp.path().join("wp-content/plugins/akismet");
    std::fs::create_dir_all(&wp_plugin)?;
    std::fs::write(
        wp_plugin.join("akismet.php"),
        "<?php\n/*\nPlugin Name: Akismet Anti-spam\nVersion: 5.3.5\nLicense: GPLv2 or later\n*/\n",
    )?;

    // JavaScript package-lock.json (v3)
    std::fs::write(
        tmp.path().join("package-lock.json"),
        r#"{
            "name": "demo-site",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "demo-site", "version": "1.0.0" },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "license": "MIT"
                }
            }
        }"#,
    )?;

    // Python requirements.txt
    std::fs::write(tmp.path().join("requirements.txt"), "requests==2.32.3\n")?;

    let spdx_out = tmp.path().join("polyglot.spdx.json");
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .arg("sbom")
        .arg("generate")
        .arg(tmp.path())
        .arg("--format")
        .arg("spdx-json")
        .arg("--out")
        .arg(&spdx_out)
        .assert()
        .success();

    let spdx_text = std::fs::read_to_string(&spdx_out)?;
    assert!(spdx_text.contains("pkg:generic/wordpress/wordpress@6.9.4"));
    assert!(spdx_text.contains("pkg:generic/wordpress-plugin/akismet@5.3.5"));
    assert!(spdx_text.contains("pkg:npm/lodash@4.17.21"));
    assert!(spdx_text.contains("pkg:pypi/requests@2.32.3"));

    soveca_cmd()
        .arg("sbom")
        .arg("validate")
        .arg(&spdx_out)
        .arg("--bsi-strict")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"valid\": true"))
        .stdout(predicate::str::contains("\"bom_format\": \"SPDX\""));

    Ok(())
}

#[test]
fn cli_rejects_embedded_vulnerabilities_under_bsi_strict_with_exit_code_2(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bad_sbom = tmp.path().join("bad.cdx.json");
    std::fs::write(
        &bad_sbom,
        r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "metadata": {
                "timestamp": "2026-12-09T00:00:00Z",
                "tools": { "components": [{"name": "test"}] }
            },
            "components": [],
            "vulnerabilities": [{"id": "CVE-2026-0001"}]
        }"#,
    )?;

    soveca_cmd()
        .arg("sbom")
        .arg("validate")
        .arg(&bad_sbom)
        .arg("--bsi-strict")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("BSI TR-03183-2"));

    Ok(())
}

#[test]
fn cli_renders_bilingual_cra_dossier_de_and_en() -> Result<(), Box<dyn std::error::Error>> {
    soveca_cmd()
        .args(["cra", "dossier", "--lang", "de"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Technische Dokumentation (Anhang VII)",
        ))
        .stdout(predicate::str::contains("Wolfgang Preier"));

    soveca_cmd()
        .args(["cra", "dossier", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Technical Documentation (Annex VII)",
        ))
        .stdout(predicate::str::contains("https://www.ppc.at"));

    Ok(())
}
