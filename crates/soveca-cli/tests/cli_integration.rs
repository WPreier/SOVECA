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
        .stdout(predicate::str::contains("0.4.0"));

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

#[test]
fn cli_runs_full_phase2_pipeline_db_vex_reachability_and_sigstore_attest(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let proj_dir = tmp.path().join("project");
    std::fs::create_dir_all(&proj_dir)?;

    // Project with two PHP runtime components + application source calling only vendor/mailer
    std::fs::write(
        proj_dir.join("composer.lock"),
        r#"{
            "packages": [
                { "name": "vendor/mailer", "version": "1.2.3", "license": ["MIT"] },
                { "name": "vendor/unused", "version": "2.0.0", "license": ["MIT"] }
            ],
            "packages-dev": []
        }"#,
    )?;
    std::fs::write(
        proj_dir.join("index.php"),
        "<?php\nuse Vendor\\Mailer\\SmtpClient;\nfunction main() { SmtpClient::send(); }\n",
    )?;

    // 1. Generate SBOM
    let sbom_path = tmp.path().join("sbom.cdx.json");
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["sbom", "generate"])
        .arg(&proj_dir)
        .arg("--out")
        .arg(&sbom_path)
        .assert()
        .success();

    // 2. Seed DB #1, export offline snapshot, import into air-gapped DB #2
    let db1_path = tmp.path().join("seed.redb");
    let snapshot_path = tmp.path().join("vulndb-snapshot.json.gz");
    let db2_path = tmp.path().join("airgap.redb");
    {
        let mut db1 = soveca_vulndb::LocalVulnDb::open(&db1_path)?;
        db1.upsert_batch(&[
            soveca_vulndb::VulnerabilityAdvisory {
                id: "CVE-2026-55555".to_owned(),
                aliases: vec!["EUVD-2026-55555".to_owned()],
                source: soveca_vulndb::FeedSource::Osv,
                purl_prefix: "pkg:composer/vendor/mailer".to_owned(),
                affected_range: "<1.2.4".to_owned(),
                fixed_version: Some("1.2.4".to_owned()),
                cvss_score: Some(8.6),
                epss_score: Some(0.55),
                actively_exploited: true,
                summary: "SMTP header injection".to_owned(),
            },
            soveca_vulndb::VulnerabilityAdvisory {
                id: "CVE-2026-66666".to_owned(),
                aliases: vec![],
                source: soveca_vulndb::FeedSource::EnisaEuvd,
                purl_prefix: "pkg:composer/vendor/unused".to_owned(),
                affected_range: "<2.1.0".to_owned(),
                fixed_version: Some("2.1.0".to_owned()),
                cvss_score: Some(7.5),
                epss_score: Some(0.10),
                actively_exploited: false,
                summary: "Unused helper XSS".to_owned(),
            },
        ])?;
    }

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["db", "export", "--db"])
        .arg(&db1_path)
        .arg("--out")
        .arg(&snapshot_path)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"advisory_count\": 2"));

    soveca_cmd()
        .args(["db", "import"])
        .arg(&snapshot_path)
        .arg("--db")
        .arg(&db2_path)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"imported_count\": 2"));

    soveca_cmd()
        .args(["db", "status", "--db"])
        .arg(&db2_path)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"total_advisories\": 2"))
        .stdout(predicate::str::contains("\"actively_exploited_count\": 1"));

    // 3. Evaluate VEX across OpenVEX, CycloneDX 1.7 VEX & OASIS CSAF 2.0 VEX
    let openvex_path = tmp.path().join("vex.openvex.json");
    let cdxvex_path = tmp.path().join("vex.cdx.json");
    let csafvex_path = tmp.path().join("vex.csaf.json");

    // --fail-on-affected triggers Exit Code 1 because vendor/mailer is reachable!
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["vex", "evaluate", "--sbom"])
        .arg(&sbom_path)
        .arg("--db")
        .arg(&db2_path)
        .arg("--src")
        .arg(&proj_dir)
        .args(["--format", "openvex", "--fail-on-affected", "--out"])
        .arg(&openvex_path)
        .assert()
        .code(1);

    let ov_text = std::fs::read_to_string(&openvex_path)?;
    assert!(ov_text.contains("\"status\": \"affected\""));
    assert!(ov_text.contains("\"status\": \"not_affected\""));
    assert!(ov_text.contains("vulnerable_code_not_in_execute_path"));

    // Export CycloneDX 1.7 VEX & OASIS CSAF 2.0 VEX
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["vex", "evaluate", "--sbom"])
        .arg(&sbom_path)
        .arg("--db")
        .arg(&db2_path)
        .arg("--src")
        .arg(&proj_dir)
        .args(["--format", "cdx-vex", "--out"])
        .arg(&cdxvex_path)
        .assert()
        .success();
    let cdx_text = std::fs::read_to_string(&cdxvex_path)?;
    assert!(cdx_text.contains("\"specVersion\": \"1.7\""));
    assert!(cdx_text.contains("\"state\": \"exploitable\""));

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["vex", "evaluate", "--sbom"])
        .arg(&sbom_path)
        .arg("--db")
        .arg(&db2_path)
        .arg("--src")
        .arg(&proj_dir)
        .args(["--format", "csaf-vex", "--out"])
        .arg(&csafvex_path)
        .assert()
        .success();
    let csaf_text = std::fs::read_to_string(&csafvex_path)?;
    assert!(csaf_text.contains("\"category\": \"csaf_vex\""));
    assert!(csaf_text.contains("\"csaf_version\": \"2.0\""));

    // 4. Keygen, Sign into .sigstore.json, Verify (Exit 0) and Tamper Test (Exit 3)
    let keys_dir = tmp.path().join("keys");
    let bundle_path = tmp.path().join("vex.openvex.json.sigstore.json");

    soveca_cmd()
        .args(["attest", "keygen", "--alg", "ed25519", "--out-dir"])
        .arg(&keys_dir)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"algorithm\": \"ed25519\""));

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["attest", "sign", "--target"])
        .arg(&openvex_path)
        .arg("--key")
        .arg(keys_dir.join("soveca.key.pem"))
        .args(["--predicate-type", "https://openvex.dev/ns/v0.2.0", "--out"])
        .arg(&bundle_path)
        .assert()
        .success();

    soveca_cmd()
        .args(["attest", "verify", "--target"])
        .arg(&openvex_path)
        .arg("--bundle")
        .arg(&bundle_path)
        .arg("--pubkey")
        .arg(keys_dir.join("soveca.pub.pem"))
        .assert()
        .success()
        .stdout(predicate::str::contains("\"verified\": true"));

    // Tamper with OpenVEX file -> must fail with Exit Code 3
    std::fs::write(&openvex_path, format!("{ov_text}\n// tampered"))?;
    soveca_cmd()
        .args(["attest", "verify", "--target"])
        .arg(&openvex_path)
        .arg("--bundle")
        .arg(&bundle_path)
        .arg("--pubkey")
        .arg(keys_dir.join("soveca.pub.pem"))
        .assert()
        .code(3);

    Ok(())
}

#[test]
fn cli_exports_verifies_and_imports_signed_regulatory_bundles(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let keys1 = tmp.path().join("keys1");
    let keys2 = tmp.path().join("keys2");

    soveca_cmd()
        .args(["attest", "keygen", "--alg", "ed25519", "--out-dir"])
        .arg(&keys1)
        .assert()
        .success();
    soveca_cmd()
        .args(["attest", "keygen", "--alg", "ed25519", "--out-dir"])
        .arg(&keys2)
        .assert()
        .success();

    let reg_bundle = tmp.path().join("reg-bundle.json.gz");
    let state_file = tmp.path().join("regulatory-active.json");

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["reg", "export", "--key"])
        .arg(keys1.join("soveca.key.pem"))
        .arg("--out")
        .arg(&reg_bundle)
        .args(["--bundle-version", "2026.12.9"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"instrument_count\": 14"));

    // Correct public key succeeds
    soveca_cmd()
        .arg("reg")
        .arg("verify")
        .arg(&reg_bundle)
        .arg("--pubkey")
        .arg(keys1.join("soveca.pub.pem"))
        .assert()
        .success()
        .stdout(predicate::str::contains("\"verified\": true"));

    // Wrong public key fails with Exit Code 3
    soveca_cmd()
        .arg("reg")
        .arg("verify")
        .arg(&reg_bundle)
        .arg("--pubkey")
        .arg(keys2.join("soveca.pub.pem"))
        .assert()
        .code(3);

    // Import activates state & strict freshness check succeeds
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .arg("reg")
        .arg("import")
        .arg(&reg_bundle)
        .arg("--pubkey")
        .arg(keys1.join("soveca.pub.pem"))
        .arg("--state")
        .arg(&state_file)
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "\"bundle_version\": \"2026.12.9\"",
        ));

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args(["reg", "status", "--json", "--strict-freshness", "--state"])
        .arg(&state_file)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"is_fresh\": true"))
        .stdout(predicate::str::contains(
            "\"bundle_version\": \"2026.12.9\"",
        ));

    Ok(())
}

#[test]
fn cli_compiles_full_dossier_article14_journal_srp_and_well_known(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let sbom_path = tmp.path().join("sbom.cdx.json");
    let vex_path = tmp.path().join("vex.openvex.json");
    std::fs::write(
        &sbom_path,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"name":"pkg/a","version":"1.0.0"}]}"#,
    )?;
    std::fs::write(&vex_path, r#"{"statements":[{"status":"not_affected"}]}"#)?;

    // Dossier JSON & HTML with SBOM + VEX evidence
    let dossier_html = tmp.path().join("dossier.html");
    let dossier_json = tmp.path().join("dossier.json");
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args([
            "cra", "dossier", "--lang", "de", "--format", "html", "--sbom",
        ])
        .arg(&sbom_path)
        .arg("--vex")
        .arg(&vex_path)
        .arg("--out")
        .arg(&dossier_html)
        .assert()
        .success();
    let html_text = std::fs::read_to_string(&dossier_html)?;
    assert!(html_text.contains("<!DOCTYPE html>"));
    assert!(html_text.contains("<html lang=\"de\">"));
    assert!(html_text.contains("Annex I Part II"));

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args([
            "cra", "dossier", "--lang", "en", "--format", "json", "--sbom",
        ])
        .arg(&sbom_path)
        .arg("--vex")
        .arg(&vex_path)
        .arg("--out")
        .arg(&dossier_json)
        .assert()
        .success();
    let json_text = std::fs::read_to_string(&dossier_json)?;
    assert!(json_text.contains("\"schema_version\": \"soveca-cra-dossier/1\""));

    // Article 14 persistent salted hash-chain + tamper detection
    let journal = tmp.path().join("article14-journal.jsonl");
    soveca_cmd()
        .args([
            "cra",
            "article14",
            "log",
            "--cve",
            "CVE-2026-88001",
            "--awareness-utc",
            "2026-12-09T10:00:00Z",
            "--actively-exploited",
            "--salt",
            "--journal",
        ])
        .arg(&journal)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"salted_anchor_sha256\""));

    soveca_cmd()
        .args([
            "cra",
            "article14",
            "log",
            "--cve",
            "CVE-2026-88002",
            "--awareness-utc",
            "2026-12-09T12:00:00Z",
            "--journal",
        ])
        .arg(&journal)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"entry_index\": 1"));

    soveca_cmd()
        .args(["cra", "article14", "verify", "--journal"])
        .arg(&journal)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"entry_count\": 2"));

    let raw_j = std::fs::read_to_string(&journal)?;
    std::fs::write(&journal, raw_j.replace("CVE-2026-88001", "CVE-2026-99999"))?;
    soveca_cmd()
        .args(["cra", "article14", "verify", "--journal"])
        .arg(&journal)
        .assert()
        .code(3);

    // Article 14 ENISA SRP Draft
    soveca_cmd()
        .args([
            "cra",
            "article14",
            "draft",
            "--cve",
            "CVE-2026-88001",
            "--awareness-utc",
            "2026-12-09T10:00:00Z",
            "--actively-exploited",
            "--lang",
            "de",
            "--stage",
            "all",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"public_embargo_active\": true"))
        .stdout(predicate::str::contains("AMBER+STRICT"));

    // publish-files Embargo Gate blocks unpatched 0-day (Exit Code 1), succeeds with patch
    let webroot = tmp.path().join("webroot");
    soveca_cmd()
        .args(["cra", "publish-files", "--actively-exploited", "--out"])
        .arg(&webroot)
        .assert()
        .code(1);

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765270800")
        .args([
            "cra",
            "publish-files",
            "--actively-exploited",
            "--patch-available",
            "--out",
        ])
        .arg(&webroot)
        .assert()
        .success();
    assert!(webroot.join(".well-known/cle.json").is_file());
    assert!(webroot.join(".well-known/security.txt").is_file());
    assert!(webroot
        .join(".well-known/csaf/provider-metadata.json")
        .is_file());
    assert!(webroot.join(".well-known/csaf/index.txt").is_file());
    assert!(webroot.join(".well-known/csaf/changes.csv").is_file());

    Ok(())
}

#[test]
fn cli_runs_deterministic_full_phase3_check_gate() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let proj = tmp.path().join("shop");
    std::fs::create_dir_all(&proj)?;
    std::fs::write(
        proj.join("composer.lock"),
        r#"{
            "packages": [{ "name": "symfony/http-foundation", "version": "6.4.12", "license": ["MIT"] }],
            "packages-dev": []
        }"#,
    )?;

    let keys_dir = tmp.path().join("keys");
    soveca_cmd()
        .args(["attest", "keygen", "--alg", "ed25519", "--out-dir"])
        .arg(&keys_dir)
        .assert()
        .success();

    let out1 = tmp.path().join("dist1");
    let out2 = tmp.path().join("dist2");

    for out in [&out1, &out2] {
        soveca_cmd()
            .env("SOURCE_DATE_EPOCH", "1765270800")
            .args(["check", "--path"])
            .arg(&proj)
            .args(["--lang", "de", "--publish-well-known", "--sign-key"])
            .arg(keys_dir.join("soveca.key.pem"))
            .arg("--out")
            .arg(out)
            .assert()
            .success();
    }

    for rel in [
        "sbom.cdx.json",
        "sbom.cdx.json.sigstore.json",
        "cra-annex-vii.md",
        "cra-annex-vii.json",
        "cra-annex-vii.html",
        ".well-known/cle.json",
    ] {
        let h1 = ArtifactDigests::from_bytes(&std::fs::read(out1.join(rel))?).sha256;
        let h2 = ArtifactDigests::from_bytes(&std::fs::read(out2.join(rel))?).sha256;
        assert_eq!(
            h1, h2,
            "{rel} must be deterministic under SOURCE_DATE_EPOCH"
        );
    }

    // Verify signed SBOM bundle generated by `check --sign-key`
    soveca_cmd()
        .args(["attest", "verify", "--target"])
        .arg(out1.join("sbom.cdx.json"))
        .arg("--bundle")
        .arg(out1.join("sbom.cdx.json.sigstore.json"))
        .arg("--pubkey")
        .arg(keys_dir.join("soveca.pub.pem"))
        .assert()
        .success()
        .stdout(predicate::str::contains("\"verified\": true"));

    Ok(())
}
