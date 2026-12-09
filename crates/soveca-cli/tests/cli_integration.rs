// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

use assert_cmd::Command;
use predicates::prelude::*;

fn soveca_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soveca"))
}

#[test]
fn cli_reports_version_and_regulatory_status_json() -> Result<(), Box<dyn std::error::Error>> {
    soveca_cmd()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("0.1.0"));

    soveca_cmd()
        .args(["reg", "status", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("EU-CRA-2024-2847"))
        .stdout(predicate::str::contains("\"document_count\": 14"));

    Ok(())
}

#[test]
fn cli_generates_and_validates_bsi_strict_sbom_end_to_end() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempfile::tempdir()?;
    let lock_path = tmp.path().join("composer.lock");
    let sbom_path = tmp.path().join("sbom.cdx.json");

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

    soveca_cmd()
        .arg("sbom")
        .arg("generate")
        .arg(tmp.path())
        .arg("--out")
        .arg(&sbom_path)
        .assert()
        .success();

    soveca_cmd()
        .arg("sbom")
        .arg("validate")
        .arg(&sbom_path)
        .arg("--bsi-strict")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"valid\": true"))
        .stdout(predicate::str::contains("\"component_count\": 1"));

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
