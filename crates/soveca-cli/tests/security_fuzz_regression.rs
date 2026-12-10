// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Adversarial security, ReDoS immunity, decompression-bomb, and cryptographic negative tests
//! complementing the `fuzz/` LibFuzzer harness (`AP 4.4`).

use std::io::Write;
use std::time::Instant;

use flate2::write::GzEncoder;
use flate2::Compression;
use soveca_attest::{
    build_in_toto_statement, generate_keypair_pem, sign_artifact_bundle, verify_sigstore_bundle,
    verify_statement_subjects, KeyAlgorithm,
};
use soveca_core::{ExitCode, SovecaConfig, SovecaError};
use soveca_cra::AwarenessJournal;
use soveca_regcorpus::{
    export_signed_bundle_file, sign_regulatory_bundle, verify_signed_bundle_file, RegulatoryBundle,
};
use soveca_sbom::{
    validate_sbom, CmsAdapter, DrupalAdapter, JavaScriptScanner, Magento2Adapter, OdooAdapter,
    PhpScanner, PythonScanner, RustCargoScanner, Typo3Adapter, VendoredAssetScanner, ZammadAdapter,
};
use soveca_vex::VexPolicyFile;
use soveca_vulndb::LocalVulnDb;

#[test]
fn adversarial_corpus_parsers_and_validators_never_panic() -> Result<(), Box<dyn std::error::Error>>
{
    let corpus: &[&[u8]] = &[
        b"",
        b"\x00\xff\xfe\xfd\x89PNG\r\n\x1a\n",
        b"[[[{{{(((",
        b"{\"packages\": null, \"packages-dev\": 123}",
        b"<bom xmlns=\"http://cyclonedx.org/schema/bom/1.7\"><components><component",
        b"version: 1\noverrides: [unclosed",
        b"-r ../../etc/passwd\n-r /etc/shadow\nflask==3.0.0\n",
        b"__PHP_HALT_COMPILER(); \x1f\x8b\x08\x00\x00\x00",
        b"$EM_CONF['bad'] = [ 'version' => '1.0",
        b"{\"name\": \"broken\", ",
        b"[[package]]\nname = \"x\"\ndependencies = [\"unclosed",
        b"{'name': 'broken', 'depends': ['a', ",
    ];

    let tmp = tempfile::tempdir()?;

    for (idx, payload) in corpus.iter().enumerate() {
        let dir = tmp.path().join(format!("case_{idx}"));
        std::fs::create_dir_all(dir.join("typo3conf/ext/demo"))?;
        std::fs::create_dir_all(dir.join("app/code/V/M/etc"))?;
        std::fs::create_dir_all(dir.join("addons/mod"))?;

        std::fs::write(dir.join("composer.lock"), payload)?;
        std::fs::write(dir.join("composer.json"), payload)?;
        std::fs::write(dir.join("tool.phar"), payload)?;
        std::fs::write(dir.join("package-lock.json"), payload)?;
        std::fs::write(dir.join("pnpm-lock.yaml"), payload)?;
        std::fs::write(dir.join("yarn.lock"), payload)?;
        std::fs::write(dir.join("bun.lock"), payload)?;
        std::fs::write(dir.join("vendor.min.js"), payload)?;
        std::fs::write(dir.join("pyproject.toml"), payload)?;
        std::fs::write(dir.join("requirements.txt"), payload)?;
        std::fs::write(dir.join("Cargo.lock"), payload)?;
        std::fs::write(dir.join("typo3conf/PackageStates.php"), payload)?;
        std::fs::write(dir.join("typo3conf/ext/demo/ext_emconf.php"), payload)?;
        std::fs::write(dir.join("app/code/V/M/etc/module.xml"), payload)?;
        std::fs::write(dir.join("addons/mod/__manifest__.py"), payload)?;
        std::fs::write(dir.join("Gemfile.lock"), payload)?;
        std::fs::write(dir.join("soveca.yaml"), payload)?;

        let _ = PhpScanner.collect(&dir.join("composer.lock"));
        let _ = PhpScanner.collect(&dir.join("tool.phar"));
        let _ = JavaScriptScanner.collect(&dir.join("package-lock.json"));
        let _ = VendoredAssetScanner.collect(&dir.join("vendor.min.js"));
        let _ = PythonScanner.collect(&dir.join("requirements.txt"));
        let _ = RustCargoScanner.collect(&dir.join("Cargo.lock"));
        let _ = SovecaConfig::from_yaml_file(&dir.join("soveca.yaml"));
        let _ = VexPolicyFile::from_yaml_file(&dir.join("soveca.yaml"));

        let text = String::from_utf8_lossy(payload);
        let _ = validate_sbom(&text, false);
        let _ = validate_sbom(&text, true);

        let _ = Typo3Adapter.detect(&dir);
        let _ = Magento2Adapter.detect(&dir);
        let _ = DrupalAdapter.detect(&dir);
        let _ = OdooAdapter.detect(&dir);
        let _ = ZammadAdapter.detect(&dir);
    }

    // Explicitly verify PythonScanner rejects both path traversal and cyclic `-r` includes cleanly.
    let trav_dir = tmp.path().join("trav");
    std::fs::create_dir_all(&trav_dir)?;
    std::fs::write(trav_dir.join("requirements.txt"), "-r ../../etc/passwd\n")?;
    assert!(PythonScanner.collect(&trav_dir).is_err());

    let cyc_dir = tmp.path().join("cycle");
    std::fs::create_dir_all(&cyc_dir)?;
    std::fs::write(cyc_dir.join("a.txt"), "-r b.txt\ndjango==5.1.4\n")?;
    std::fs::write(cyc_dir.join("b.txt"), "-r a.txt\nrequests==2.32.3\n")?;
    let cyc_out = PythonScanner.collect(&cyc_dir.join("a.txt"))?;
    assert_eq!(cyc_out.components.len(), 2);

    Ok(())
}

#[test]
fn redos_immunity_linear_time_on_pathological_js_buffers() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempfile::tempdir()?;
    let mut pathological = String::with_capacity(1024 * 1024 + 128);
    pathological.push_str("/*! jQuery ");
    for _ in 0..(1024 * 100) {
        pathological.push_str("a=b:v1 ");
    }
    pathological.push_str("*/");
    let js_path = tmp.path().join("huge.min.js");
    std::fs::write(&js_path, &pathological)?;

    let started = Instant::now();
    let _ = VendoredAssetScanner.collect(&js_path)?;
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "VendoredAssetScanner must finish 1 MiB pathological input in linear time (< 2s), took {elapsed:?}"
    );
    Ok(())
}

fn write_zero_gzip(path: &std::path::Path, size_bytes: usize) -> std::io::Result<()> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    let chunk = vec![0u8; 64 * 1024];
    let mut written = 0usize;
    while written < size_bytes {
        let step = (size_bytes - written).min(chunk.len());
        enc.write_all(&chunk[..step])?;
        written += step;
    }
    let gz = enc.finish()?;
    std::fs::write(path, gz)
}

#[test]
fn gzip_decompression_bomb_guards_reject_oversized_archives(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;

    // 1. Regulatory bundle 32 MiB guard (`soveca-regcorpus`).
    let reg_bomb = tmp.path().join("reg-bomb.json.gz");
    write_zero_gzip(&reg_bomb, 33 * 1024 * 1024)?;
    let reg_err = verify_signed_bundle_file(&reg_bomb, "")
        .err()
        .ok_or("33 MiB regulatory gzip bomb must be rejected")?;
    assert_eq!(reg_err.exit_code(), ExitCode::CryptoVerificationError);

    // 2. Vulnerability DB snapshot 128 MiB guard (`soveca-vulndb`).
    let db_bomb = tmp.path().join("vuln-bomb.json.gz");
    write_zero_gzip(&db_bomb, 130 * 1024 * 1024)?;
    let mut db = LocalVulnDb::open(&tmp.path().join("vulndb.redb"))?;
    let db_err = db
        .import_snapshot(&db_bomb)
        .err()
        .ok_or("130 MiB snapshot gzip bomb must be rejected")?;
    assert!(matches!(db_err, SovecaError::InvalidInput(_)));

    Ok(())
}

#[test]
fn cryptographic_negative_matrix_enforces_exit_code_3() -> Result<(), Box<dyn std::error::Error>> {
    let payload = b"{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\"}";
    let kp_ed = generate_keypair_pem(KeyAlgorithm::Ed25519)?;
    let kp_ed_other = generate_keypair_pem(KeyAlgorithm::Ed25519)?;
    let kp_p256 = generate_keypair_pem(KeyAlgorithm::EcdsaP256)?;
    let kp_p256_other = generate_keypair_pem(KeyAlgorithm::EcdsaP256)?;

    let bundle_ed = sign_artifact_bundle(
        "sbom.cdx.json",
        payload,
        "https://cyclonedx.org/bom",
        serde_json::json!({"ok": true}),
        &kp_ed.private_key_pem,
        "2026-12-10T00:00:00Z",
    )?;
    let bundle_p256 = sign_artifact_bundle(
        "sbom.cdx.json",
        payload,
        "https://cyclonedx.org/bom",
        serde_json::json!({"ok": true}),
        &kp_p256.private_key_pem,
        "2026-12-10T00:00:00Z",
    )?;

    // 1. Tampered physical artifact byte
    let mut tampered_bytes = payload.to_vec();
    tampered_bytes[2] ^= 0x01;
    assert_eq!(
        verify_sigstore_bundle(
            "sbom.cdx.json",
            &tampered_bytes,
            &bundle_ed,
            &kp_ed.public_key_pem
        )
        .err()
        .ok_or("tampered artifact must fail")?
        .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 2. Swapped logical subject name
    assert_eq!(
        verify_sigstore_bundle("evil.cdx.json", payload, &bundle_ed, &kp_ed.public_key_pem)
            .err()
            .ok_or("swapped subject name must fail")?
            .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 3. Wrong Ed25519 public key
    assert_eq!(
        verify_sigstore_bundle(
            "sbom.cdx.json",
            payload,
            &bundle_ed,
            &kp_ed_other.public_key_pem
        )
        .err()
        .ok_or("wrong ed25519 key must fail")?
        .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 4. Wrong ECDSA P-256 public key
    assert_eq!(
        verify_sigstore_bundle(
            "sbom.cdx.json",
            payload,
            &bundle_p256,
            &kp_p256_other.public_key_pem
        )
        .err()
        .ok_or("wrong p256 key must fail")?
        .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 5. Cross-algorithm public key & malformed PEM
    assert_eq!(
        verify_sigstore_bundle(
            "sbom.cdx.json",
            payload,
            &bundle_ed,
            &kp_p256.public_key_pem
        )
        .err()
        .ok_or("cross-alg key must fail")?
        .exit_code(),
        ExitCode::CryptoVerificationError
    );
    assert_eq!(
        verify_sigstore_bundle(
            "sbom.cdx.json",
            payload,
            &bundle_ed,
            "-----BEGIN PUBLIC KEY-----\nINVALID\n-----END PUBLIC KEY-----"
        )
        .err()
        .ok_or("malformed PEM must fail")?
        .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 6. Tampered Article 14 journal chain must fail with ExitCode 3
    let tmp = tempfile::tempdir()?;
    let journal = tmp.path().join("article14.jsonl");
    AwarenessJournal::append_entry(
        &journal,
        "CVE-2026-1001",
        "2026-12-10T01:00:00Z",
        true,
        true,
    )?;
    AwarenessJournal::append_entry(
        &journal,
        "CVE-2026-1002",
        "2026-12-10T02:00:00Z",
        false,
        false,
    )?;
    let tampered_journal =
        std::fs::read_to_string(&journal)?.replace("CVE-2026-1001", "CVE-2026-9999");
    std::fs::write(&journal, tampered_journal)?;
    assert_eq!(
        AwarenessJournal::verify_journal(&journal)
            .err()
            .ok_or("tampered journal must fail")?
            .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 7. Tampered signed regulatory bundle must fail with ExitCode 3
    let reg = RegulatoryBundle::baseline("2026.12.10", "2026-12-10T00:00:00Z");
    let signed_reg = sign_regulatory_bundle(&reg, &kp_ed.private_key_pem, "2026-12-10T00:00:00Z")?;
    let reg_file = tmp.path().join("reg.json");
    export_signed_bundle_file(&signed_reg, &reg_file)?;
    let corrupted_reg = std::fs::read_to_string(&reg_file)?.replace("2026.12.10", "2099.01.01");
    std::fs::write(&reg_file, corrupted_reg)?;
    assert_eq!(
        verify_signed_bundle_file(&reg_file, &kp_ed.public_key_pem)
            .err()
            .ok_or("tampered reg bundle must fail")?
            .exit_code(),
        ExitCode::CryptoVerificationError
    );

    // 8. 1-bit flipped SHA-256 (with intact SHA-512) and 1-bit flipped SHA-512 (with intact SHA-256)
    let mut flip256 = build_in_toto_statement(
        "sbom.cdx.json",
        payload,
        "https://cyclonedx.org/bom",
        serde_json::json!({"ok": true}),
    );
    if let Some(d256) = flip256.subject[0].digest.get_mut("sha256") {
        let flipped = if d256.starts_with('0') { '1' } else { '0' };
        d256.replace_range(0..1, &flipped.to_string());
    }
    assert_eq!(
        verify_statement_subjects("sbom.cdx.json", payload, &flip256)
            .err()
            .ok_or("1-bit flipped sha256 must fail")?
            .exit_code(),
        ExitCode::CryptoVerificationError
    );

    let mut flip512 = build_in_toto_statement(
        "sbom.cdx.json",
        payload,
        "https://cyclonedx.org/bom",
        serde_json::json!({"ok": true}),
    );
    if let Some(d512) = flip512.subject[0].digest.get_mut("sha512") {
        let flipped = if d512.starts_with('0') { '1' } else { '0' };
        d512.replace_range(0..1, &flipped.to_string());
    }
    assert_eq!(
        verify_statement_subjects("sbom.cdx.json", payload, &flip512)
            .err()
            .ok_or("1-bit flipped sha512 must fail")?
            .exit_code(),
        ExitCode::CryptoVerificationError
    );

    Ok(())
}
