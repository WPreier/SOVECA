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
        .stdout(predicate::str::contains("1.0.0"));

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

#[test]
fn cli_scans_tier2_helpdesk_vendored_and_filters_inactive_modules(
) -> Result<(), Box<dyn std::error::Error>> {
    use soveca_core::ArtifactDigests;
    use soveca_vulndb::{FeedSource, LocalVulnDb, VulnerabilityAdvisory, VulnerabilityStore};

    let tmp = tempfile::tempdir()?;
    let proj = tmp.path().join("polyglot-cms");
    std::fs::create_dir_all(proj.join("typo3conf/ext/news"))?;
    std::fs::create_dir_all(proj.join("typo3conf/ext/legacy_ext"))?;
    std::fs::create_dir_all(proj.join("app/etc"))?;
    std::fs::create_dir_all(proj.join("app/code/Acme/Core/etc"))?;
    std::fs::create_dir_all(proj.join("app/code/Acme/Pay/etc"))?;
    std::fs::create_dir_all(proj.join("patches"))?;
    std::fs::create_dir_all(proj.join("core/lib"))?;
    std::fs::create_dir_all(proj.join("modules/custom/shop_bridge"))?;
    std::fs::create_dir_all(proj.join("odoo/addons/helpdesk_ticket"))?;
    std::fs::create_dir_all(proj.join("addons"))?;
    std::fs::create_dir_all(proj.join("public/vendor"))?;
    std::fs::create_dir_all(proj.join("assets/js"))?;
    std::fs::create_dir_all(proj.join(".soveca"))?;

    // 1. TYPO3 active & inactive extensions
    std::fs::write(
        proj.join("typo3conf/PackageStates.php"),
        "<?php return ['packages' => ['news' => ['state' => 'active'], 'legacy_ext' => ['state' => 'inactive']]];",
    )?;
    std::fs::write(
        proj.join("typo3conf/ext/news/ext_emconf.php"),
        "<?php $EM_CONF['news'] = ['title' => 'News', 'version' => '12.1.0'];",
    )?;
    std::fs::write(
        proj.join("typo3conf/ext/legacy_ext/ext_emconf.php"),
        "<?php $EM_CONF['legacy_ext'] = ['title' => 'Legacy', 'version' => '0.9.0'];",
    )?;

    // 2. Magento 2 local modules + inactive state + hotfix patch
    std::fs::write(
        proj.join("app/etc/config.php"),
        "<?php return ['modules' => ['Acme_Core' => 1, 'Acme_Pay' => 0]];",
    )?;
    std::fs::write(
        proj.join("app/code/Acme/Core/etc/module.xml"),
        "<config><module name=\"Acme_Core\" setup_version=\"2.1.0\"/></config>",
    )?;
    std::fs::write(
        proj.join("app/code/Acme/Pay/etc/module.xml"),
        "<config><module name=\"Acme_Pay\" setup_version=\"1.4.0\"/></config>",
    )?;
    std::fs::write(
        proj.join("patches/CVE-2026-8888.patch"),
        "--- a/vendor/magento/module/File.php\n+++ b/vendor/magento/module/File.php\n+ // Fixes CVE-2026-8888\n",
    )?;

    // 3. Drupal 11 core & custom module
    std::fs::write(
        proj.join("core/lib/Drupal.php"),
        "<?php class Drupal { const VERSION = '11.1.2'; }",
    )?;
    std::fs::write(
        proj.join("modules/custom/shop_bridge/shop_bridge.info.yml"),
        "name: Shop Bridge\ntype: module\nversion: 1.2.3\n",
    )?;

    // 4. Odoo core & addon manifest (static parsing without Python exec)
    std::fs::write(proj.join("odoo/release.py"), "serie = '18.0'\n")?;
    std::fs::write(
        proj.join("odoo/addons/helpdesk_ticket/__manifest__.py"),
        "{\n  'name': 'Helpdesk Ticket',\n  'version': '18.0.1.0',\n  'license': 'LGPL-3',\n  'depends': ['mail'],\n}\n",
    )?;

    // 5. Zammad Gemfile.lock + .szpm addon
    std::fs::write(proj.join("VERSION"), "6.5.0\n")?;
    std::fs::write(
        proj.join("Gemfile.lock"),
        "GEM\n  specs:\n    rack (2.2.9)\n    rails (7.1.3)\n      rack (>= 2.2.0)\n",
    )?;
    std::fs::write(
        proj.join("addons/custom_mailer.szpm"),
        "{\"name\": \"Custom Mailer\", \"version\": \"1.0.5\", \"vendor\": \"PPC\"}\n",
    )?;

    // 6. Vendored assets: (a) minified jQuery without banner, (b) Bootstrap CSS banner, (c) hash DB hit
    std::fs::write(
        proj.join("public/vendor/jquery.min.js"),
        "!function(){var n={jquery:\"3.7.1\"};window.jQuery=n}();",
    )?;
    std::fs::write(
        proj.join("assets/js/bootstrap.min.css"),
        "/*!\n * Bootstrap v5.3.3 (https://getbootstrap.com/)\n * SPDX-License-Identifier: MIT\n */",
    )?;
    let custom_js = b"/*! Internal widget */ function w(){return 42;}";
    let custom_sha = ArtifactDigests::from_bytes(custom_js).sha256;
    std::fs::write(proj.join("assets/js/widget.js"), custom_js)?;
    std::fs::write(
        proj.join(".soveca/vendored-hashes.json"),
        serde_json::to_string_pretty(&serde_json::json!([
            { "sha256": custom_sha, "name": "ppc-widget", "version": "2.4.0", "license": "Apache-2.0" }
        ]))?,
    )?;

    let sbom_out = tmp.path().join("sbom.cdx.json");
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765324800")
        .args(["sbom", "generate"])
        .arg(&proj)
        .args(["--format", "cdx-json", "--out"])
        .arg(&sbom_out)
        .assert()
        .success();

    soveca_cmd()
        .args(["sbom", "validate"])
        .arg(&sbom_out)
        .arg("--bsi-strict")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"valid\": true"));

    let sbom_raw = std::fs::read_to_string(&sbom_out)?;
    for expected in [
        "pkg:generic/typo3-extension/news@12.1.0",
        "pkg:composer/drupal/core@11.1.2",
        "pkg:generic/odoo-addon/helpdesk_ticket@18.0.1.0",
        "pkg:gem/rack@2.2.9",
        "pkg:npm/jquery@3.7.1",
        "pkg:npm/bootstrap@5.3.3",
        "pkg:npm/ppc-widget@2.4.0",
    ] {
        assert!(
            sbom_raw.contains(expected),
            "SBOM output must contain expected component {expected}"
        );
    }

    // Seed VulnDB for inactive TYPO3 extension & confirm Stage 1 marks it `not_affected`
    let db_path = tmp.path().join("vulndb.redb");
    {
        let mut db = LocalVulnDb::open(&db_path)?;
        db.upsert(VulnerabilityAdvisory {
            id: "CVE-2026-4444".to_owned(),
            aliases: Vec::new(),
            source: FeedSource::EnisaEuvd,
            purl_prefix: "pkg:generic/typo3-extension/legacy_ext".to_owned(),
            affected_range: "<1.0.0".to_owned(),
            fixed_version: Some("1.0.0".to_owned()),
            cvss_score: Some(8.0),
            epss_score: Some(0.3),
            actively_exploited: false,
            summary: "Legacy inactive TYPO3 extension test flaw".to_owned(),
        })?;
    }

    let vex_out = tmp.path().join("vex.openvex.json");
    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765324800")
        .args(["vex", "evaluate", "--sbom"])
        .arg(&sbom_out)
        .arg("--src")
        .arg(&proj)
        .arg("--db")
        .arg(&db_path)
        .args(["--format", "openvex", "--out"])
        .arg(&vex_out)
        .assert()
        .success();

    let vex_raw = std::fs::read_to_string(&vex_out)?;
    assert!(vex_raw.contains("not_affected"));
    assert!(vex_raw.contains("[cms-state:inactive]"));

    Ok(())
}

#[test]
fn cli_runs_self_compliance_dogfooding_against_soveca_workspace(
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("failed to resolve SOVECA workspace root")?;
    let tmp = tempfile::tempdir()?;
    let out_dir = tmp.path().join("self-dist");

    soveca_cmd()
        .env("SOURCE_DATE_EPOCH", "1765324800")
        .args(["check", "--path"])
        .arg(workspace_root)
        .arg("--config")
        .arg(workspace_root.join("soveca.yaml"))
        .args(["--lang", "en", "--publish-well-known", "--out"])
        .arg(&out_dir)
        .assert()
        .success();

    let sbom_raw = std::fs::read_to_string(out_dir.join("sbom.cdx.json"))?;
    assert!(sbom_raw.contains("pkg:cargo/soveca-core@1.0.0"));
    assert!(out_dir.join("cra-annex-vii.md").is_file());
    assert!(out_dir.join("cra-annex-vii.json").is_file());
    assert!(out_dir.join("cra-annex-vii.html").is_file());
    assert!(out_dir.join(".well-known/cle.json").is_file());

    Ok(())
}
