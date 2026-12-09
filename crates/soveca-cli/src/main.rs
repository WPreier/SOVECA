// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! SOVECA CLI entrypoint (`soveca`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode as StdExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use soveca_api::ServeOptions;
use soveca_attest::{
    generate_keypair_pem, sign_artifact_bundle, verify_sigstore_bundle, verify_statement_subjects,
    KeyAlgorithm, SigstoreBundle,
};
use soveca_core::{
    ArtifactDigests, BomComponent, ComponentScope, ExitCode, InternalBom, ReportLanguage,
    SovecaConfig, SovecaError, SovecaResult,
};
use soveca_cra::{
    render_csaf_provider_metadata, render_security_txt, AnnexViiDossierSummary, AwarenessLogEntry,
    EmbargoGate,
};
use soveca_regcorpus::baseline_corpus;
use soveca_sbom::{
    export_cyclonedx_1_7_json, export_sbom, validate_sbom_strict_or_err, ProjectScanner, SbomFormat,
};
use soveca_vex::{
    evaluate_bom_against_store, export_vex, VexExportContext, VexFormat, VexPolicyFile,
};
use soveca_vulndb::{sync_default_feeds, LocalVulnDb};

#[derive(Debug, Parser)]
#[command(
    name = "soveca",
    version,
    about = "SOVECA — Open CRA & VEX Compliance Engine (OCVCE)",
    long_about = "Decentralized, local-first toolkit for automated SBOM, VEX, and EU Cyber Resilience Act (CRA) compliance."
)]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Generate and validate BSI TR-03183-2 / CISA 2026 compliant SBOMs
    Sbom {
        #[command(subcommand)]
        action: SbomCommand,
    },
    /// Manage the local federated vulnerability cache (OSV, EUVD, GCVE, KEV, EPSS)
    Db {
        #[command(subcommand)]
        action: DbCommand,
    },
    /// Manage signed runtime regulatory bundles and 4-tier legal precedence status
    Reg {
        #[command(subcommand)]
        action: RegCommand,
    },
    /// Run 4-stage automated VEX reachability & triage evaluation
    Vex {
        #[command(subcommand)]
        action: VexCommand,
    },
    /// Sign and verify Dual-Mode Sigstore DSSE / in-toto attestation bundles
    Attest {
        #[command(subcommand)]
        action: AttestCommand,
    },
    /// Generate CRA Annex VII dossiers, Article 14 logs, and .well-known web compliance files
    Cra {
        #[command(subcommand)]
        action: CraCommand,
    },
    /// Start the decentralized local REST API daemon (default 127.0.0.1:8443)
    Serve(ServeArgs),
    /// Run end-to-end compliance gate (reg -> sbom generate -> sbom validate -> cra dossier)
    Check(CheckArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSbomFormat {
    /// OWASP CycloneDX 1.7 JSON (BSI TR-03183-2 default)
    CdxJson,
    /// OWASP CycloneDX 1.7 XML
    CdxXml,
    /// ISO/IEC SPDX 3.0.1 JSON-LD
    SpdxJson,
}

impl From<CliSbomFormat> for SbomFormat {
    fn from(value: CliSbomFormat) -> Self {
        match value {
            CliSbomFormat::CdxJson => Self::CycloneDx17Json,
            CliSbomFormat::CdxXml => Self::CycloneDx17Xml,
            CliSbomFormat::SpdxJson => Self::Spdx301JsonLd,
        }
    }
}

#[derive(Debug, Subcommand)]
enum SbomCommand {
    /// Generate a deterministic CycloneDX 1.7 (JSON/XML) or SPDX 3.0.1 (JSON-LD) SBOM
    Generate {
        /// Project root directory or lockfile/manifest path
        path: PathBuf,
        /// Output SBOM format (`cdx-json`, `cdx-xml`, or `spdx-json`)
        #[arg(long, value_enum, default_value = "cdx-json")]
        format: CliSbomFormat,
        /// Write SBOM output to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Include development/test dependencies (`require-dev`, `devDependencies`)
        #[arg(long)]
        include_dev: bool,
        /// Optional path to soveca.yaml configuration
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Validate an existing CycloneDX (JSON/XML) or SPDX 3.0.1 (JSON-LD) SBOM against BSI TR-03183-2 & CISA 2026 rules
    Validate {
        /// Path to SBOM file
        sbom_file: PathBuf,
        /// Enforce strict BSI TR-03183-2 separation & SHA-512 requirements (exit code 2 on violation)
        #[arg(long)]
        bsi_strict: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliVexFormat {
    /// OpenVEX v0.2.0 JSON
    Openvex,
    /// Separate OWASP CycloneDX 1.7 VEX JSON (linked to SBOM via urn:cdx:)
    CdxVex,
    /// OASIS CSAF 2.0 VEX JSON (profile csaf_vex)
    CsafVex,
}

impl From<CliVexFormat> for VexFormat {
    fn from(value: CliVexFormat) -> Self {
        match value {
            CliVexFormat::Openvex => Self::OpenVex020,
            CliVexFormat::CdxVex => Self::CycloneDx17Vex,
            CliVexFormat::CsafVex => Self::Csaf20Vex,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliKeyAlg {
    /// RFC 8032 Ed25519 (recommended default)
    Ed25519,
    /// NIST P-256 ECDSA
    EcdsaP256,
}

impl From<CliKeyAlg> for KeyAlgorithm {
    fn from(value: CliKeyAlg) -> Self {
        match value {
            CliKeyAlg::Ed25519 => Self::Ed25519,
            CliKeyAlg::EcdsaP256 => Self::EcdsaP256,
        }
    }
}

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// Synchronize local vulnerability cache from OSV, ENISA EUVD, CISA KEV & FIRST EPSS
    Sync {
        /// Optional path to local vulnerability database (defaults to .soveca/vulndb.redb)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional CycloneDX JSON SBOM whose component PURLs are queried against OSV.dev
        #[arg(long)]
        sbom: Option<PathBuf>,
    },
    /// Show statistics for the local vulnerability cache
    Status {
        /// Optional path to local vulnerability database
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Export integrity-verified gzipped offline vulnerability snapshot archive
    Export {
        /// Output snapshot archive path (e.g., vulndb-snapshot.json.gz)
        #[arg(long)]
        out: PathBuf,
        /// Optional path to local vulnerability database
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Import and verify offline vulnerability snapshot archive (air-gapped mode)
    Import {
        /// Path to exported snapshot archive (.json.gz or .json)
        archive: PathBuf,
        /// Optional path to local vulnerability database
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum RegCommand {
    /// Display embedded legal baseline & 4-tier Lex-Superior precedence hierarchy
    Status {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Synchronize signed runtime regulatory bundle
    Sync,
    /// Verify cryptographic signature of active regulatory bundle
    Verify,
    /// Import offline signed regulatory bundle
    Import { bundle: PathBuf },
}

#[derive(Debug, Subcommand)]
enum VexCommand {
    /// Evaluate advisories against a generated SBOM using the 4-stage VEX reachability pipeline
    Evaluate {
        /// Path to CycloneDX JSON SBOM file
        #[arg(long)]
        sbom: PathBuf,
        /// Optional path to local vulnerability database (defaults to .soveca/vulndb.redb)
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional project source directory for Stage 2 static call-graph reachability analysis
        #[arg(long)]
        src: Option<PathBuf>,
        /// Optional audited .soveca/vex-policy.yaml file for Stage 4 overrides
        #[arg(long)]
        policy: Option<PathBuf>,
        /// VEX output format (`openvex`, `cdx-vex`, or `csaf-vex`)
        #[arg(long, value_enum, default_value = "openvex")]
        format: CliVexFormat,
        /// Write VEX document to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Treat dev dependencies as deployed in release
        #[arg(long)]
        include_dev: bool,
        /// Return Exit Code 1 if any evaluated finding remains `affected`
        #[arg(long)]
        fail_on_affected: bool,
        /// Optional path to soveca.yaml configuration
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AttestCommand {
    /// Generate a local PKCS#8 PEM signing keypair (Ed25519 or ECDSA P-256)
    Keygen {
        /// Key algorithm (`ed25519` or `ecdsa-p256`)
        #[arg(long, value_enum, default_value = "ed25519")]
        alg: CliKeyAlg,
        /// Output directory where `soveca.key.pem` and `soveca.pub.pem` will be created
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Sign an SBOM/VEX artifact into a Dual-Mode `.sigstore.json` bundle (in-toto v1 + DSSE PAE)
    Sign {
        /// Target artifact file to bind via SHA-256 & SHA-512 subjects
        #[arg(long)]
        target: PathBuf,
        /// Path to PKCS#8 PEM private signing key (Ed25519 or ECDSA P-256)
        #[arg(long)]
        key: PathBuf,
        /// Optional JSON file to embed as the in-toto predicate body
        #[arg(long)]
        predicate: Option<PathBuf>,
        /// in-toto predicateType URI
        #[arg(long, default_value = "https://soveca.ppc.at/attestation/v1")]
        predicate_type: String,
        /// Logical subject name (defaults to target filename)
        #[arg(long)]
        subject_name: Option<String>,
        /// Output path for `.sigstore.json` bundle (stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a `.sigstore.json` bundle (full 4-stage crypto + subject verification) or standalone in-toto v1 statement
    Verify {
        /// Path to target artifact file (e.g., sbom.cdx.json)
        #[arg(long)]
        target: PathBuf,
        /// Path to `.sigstore.json` Sigstore Bundle v0.3 file
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Path to trusted SPKI PEM public key (required when verifying `--bundle`)
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Path to standalone in-toto Statement v1 JSON file (legacy/subject-only mode)
        #[arg(long)]
        statement: Option<PathBuf>,
        /// Logical subject name expected in statement.subject[] (defaults to target filename)
        #[arg(long)]
        subject_name: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliLang {
    De,
    En,
}

impl From<CliLang> for ReportLanguage {
    fn from(value: CliLang) -> Self {
        match value {
            CliLang::De => Self::De,
            CliLang::En => Self::En,
        }
    }
}

#[derive(Debug, Subcommand)]
enum CraCommand {
    /// Render EU CRA Annex VII Technical Documentation summary (DE or EN)
    Dossier {
        /// Optional path to soveca.yaml configuration
        #[arg(long)]
        config: Option<PathBuf>,
        /// Report output language (`de` or `en`)
        #[arg(long, value_enum, default_value = "en")]
        lang: CliLang,
        /// Optional SBOM file whose SHA-512 hash is embedded in the dossier
        #[arg(long)]
        sbom: Option<PathBuf>,
        /// Write dossier Markdown to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Manage EU CRA Article 14 awareness timestamps and ENISA SRP report drafts
    Article14 {
        #[command(subcommand)]
        action: Article14Action,
    },
    /// Generate .well-known/security.txt & .well-known/csaf/provider-metadata.json (gated by DelVO 2026/881)
    PublishFiles {
        /// Output webroot directory
        #[arg(long)]
        out: PathBuf,
        /// Optional path to soveca.yaml configuration
        #[arg(long)]
        config: Option<PathBuf>,
        /// Set if an actively exploited 0-day is involved in this release cycle
        #[arg(long)]
        actively_exploited: bool,
        /// Set if remediation patch is already published
        #[arg(long)]
        patch_available: bool,
        /// Explicit embargo clearance flag per DelVO (EU) 2026/881
        #[arg(long)]
        embargo_cleared: bool,
    },
}

#[derive(Debug, Subcommand)]
enum Article14Action {
    /// Record an awareness timestamp in the hash-chained log and compute 24h/72h/14d SRP deadlines
    Log {
        /// Vulnerability or CVE identifier
        #[arg(long)]
        cve: String,
        /// Awareness timestamp in RFC 3339 UTC (defaults to current UTC time)
        #[arg(long)]
        awareness_utc: Option<String>,
        /// Flag active exploitation confirmation
        #[arg(long)]
        actively_exploited: bool,
        /// Previous entry SHA-256 hash to chain against (optional)
        #[arg(long)]
        prev_sha256: Option<String>,
    },
    /// Draft ENISA SRP 24h / 72h / 14d submission package
    Draft {
        #[arg(long)]
        cve: String,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Socket bind address (loopback strictly recommended)
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind: SocketAddr,
    /// Enable optional embedded web UI (available from Phase 3)
    #[arg(long)]
    ui: bool,
    /// Explicit opt-in required to bind non-loopback addresses
    #[arg(long)]
    allow_non_loopback: bool,
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Project directory to inspect
    #[arg(long)]
    path: PathBuf,
    /// Optional path to soveca.yaml configuration
    #[arg(long)]
    config: Option<PathBuf>,
    /// Dossier output language (`de` or `en`)
    #[arg(long, value_enum, default_value = "en")]
    lang: CliLang,
    /// Output directory for generated compliance artifacts
    #[arg(long)]
    out: PathBuf,
    /// Include dev dependencies in SBOM
    #[arg(long)]
    include_dev: bool,
}

fn load_config(config_path: Option<&PathBuf>) -> SovecaResult<SovecaConfig> {
    match config_path {
        Some(p) => SovecaConfig::from_yaml_file(p),
        None => Ok(SovecaConfig::default()),
    }
}

fn resolve_timestamp_utc() -> String {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn load_bom_from_cdx_json(sbom_path: &PathBuf, cfg: &SovecaConfig) -> SovecaResult<InternalBom> {
    let raw = std::fs::read_to_string(sbom_path)?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let serial_number = val
        .get("serialNumber")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("urn:uuid:00000000-0000-0000-0000-000000000000")
        .to_owned();
    let created_at_utc = val
        .pointer("/metadata/timestamp")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("2026-12-09T00:00:00Z")
        .to_owned();

    let mut components = Vec::new();
    if let Some(arr) = val.get("components").and_then(serde_json::Value::as_array) {
        for item in arr {
            let purl = item
                .get("purl")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if purl.is_empty() {
                continue;
            }
            let scope = match item.get("scope").and_then(serde_json::Value::as_str) {
                Some("excluded") => ComponentScope::Dev,
                Some("optional") => ComponentScope::Optional,
                _ => ComponentScope::Runtime,
            };
            components.push(BomComponent {
                bom_ref: item
                    .get("bom-ref")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                name: item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                version: item
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                purl,
                scope,
                licenses: Vec::new(),
                sha256: None,
                sha512: None,
                supplier: item
                    .pointer("/supplier/name")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                description: item
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
    }

    Ok(InternalBom {
        serial_number,
        spec_version: "1.7".to_owned(),
        created_at_utc,
        tool_name: "soveca".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        manufacturer: cfg.product.manufacturer.clone(),
        authors: cfg.product.authors.clone(),
        components,
        dependencies: Vec::new(),
    })
}

fn write_or_print(out: Option<&PathBuf>, content: &str) -> SovecaResult<()> {
    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, content)?;
        }
        None => println!("{content}"),
    }
    Ok(())
}

fn run(cli: Cli) -> SovecaResult<()> {
    match cli.command {
        TopCommand::Reg { action } => match action {
            RegCommand::Status { json } => {
                let docs = baseline_corpus();
                if json {
                    let payload = serde_json::json!({
                        "hierarchy": "Rank 1 (EU Reg) > Rank 2 (EU Dir & AT Law) > Rank 3 (Harmonized Std) > Rank 4 (BSI TR-03183)",
                        "document_count": docs.len(),
                        "documents": docs,
                    });
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!(
                        "SOVECA Regulatory Baseline: {} instruments loaded (4-tier Lex-Superior hierarchy active)",
                        docs.len()
                    );
                    for d in &docs {
                        println!(
                            "- [Rank {} | {}] {}: {} ({})",
                            d.rank.as_u8(),
                            d.jurisdiction,
                            d.doc_id,
                            d.title,
                            d.official_ref
                        );
                    }
                }
                Ok(())
            }
            RegCommand::Sync | RegCommand::Verify | RegCommand::Import { .. } => {
                Err(SovecaError::Other(
                    "signed runtime regulatory bundle sync/import will be activated in Phase 3 (AP 3.6); baseline 14-document corpus is embedded and active via 'soveca reg status'".to_owned(),
                ))
            }
        },
        TopCommand::Sbom { action } => match action {
            SbomCommand::Generate {
                path,
                format,
                out,
                include_dev,
                config,
            } => {
                let cfg = load_config(config.as_ref())?;
                let now_utc = std::env::var("SOURCE_DATE_EPOCH")
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
                    .unwrap_or_else(chrono::Utc::now)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

                let bom = ProjectScanner.scan_with_timestamp(&path, &cfg, &now_utc)?;
                let rendered = export_sbom(&bom, format.into(), include_dev)?;
                write_or_print(out.as_ref(), &rendered)?;
                Ok(())
            }
            SbomCommand::Validate {
                sbom_file,
                bsi_strict,
            } => {
                let raw = std::fs::read_to_string(&sbom_file)?;
                let report = validate_sbom_strict_or_err(&raw, bsi_strict)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
        },
        TopCommand::Db { action } => match action {
            DbCommand::Sync { db, sbom } => {
                let db_path = db.unwrap_or_else(LocalVulnDb::default_path);
                let mut store = LocalVulnDb::open(&db_path)?;
                let purls: Vec<String> = match sbom {
                    Some(sbom_path) => {
                        let bom = load_bom_from_cdx_json(&sbom_path, &SovecaConfig::default())?;
                        bom.components.into_iter().map(|c| c.purl).collect()
                    }
                    None => Vec::new(),
                };
                let rt = tokio::runtime::Runtime::new()?;
                let report = rt.block_on(sync_default_feeds(&mut store, &purls))?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
            DbCommand::Status { db } => {
                let db_path = db.unwrap_or_else(LocalVulnDb::default_path);
                let store = LocalVulnDb::open(&db_path)?;
                let stats = store.stats()?;
                println!("{}", serde_json::to_string_pretty(&stats)?);
                Ok(())
            }
            DbCommand::Export { out, db } => {
                let db_path = db.unwrap_or_else(LocalVulnDb::default_path);
                let store = LocalVulnDb::open(&db_path)?;
                let ts = resolve_timestamp_utc();
                let report = store.export_snapshot(&out, &ts)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
            DbCommand::Import { archive, db } => {
                let db_path = db.unwrap_or_else(LocalVulnDb::default_path);
                let mut store = LocalVulnDb::open(&db_path)?;
                let report = store.import_snapshot(&archive)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
        },
        TopCommand::Vex { action } => match action {
            VexCommand::Evaluate {
                sbom,
                db,
                src,
                policy,
                format,
                out,
                include_dev,
                fail_on_affected,
                config,
            } => {
                let cfg = load_config(config.as_ref())?;
                let bom = load_bom_from_cdx_json(&sbom, &cfg)?;
                let db_path = db.unwrap_or_else(LocalVulnDb::default_path);
                let store = LocalVulnDb::open(&db_path)?;
                let policy_file = match policy {
                    Some(p) => Some(VexPolicyFile::from_yaml_file(&p)?),
                    None => None,
                };
                let now_utc = resolve_timestamp_utc();
                let author = format!(
                    "{} <{}>",
                    cfg.product.manufacturer.name, cfg.product.manufacturer.email
                );
                let summary = evaluate_bom_against_store(
                    &bom,
                    &store,
                    src.as_deref(),
                    policy_file.as_ref(),
                    include_dev,
                    &author,
                    &now_utc,
                )?;
                let ctx = VexExportContext {
                    linked_sbom_serial: Some(bom.serial_number.clone()),
                    publisher_name: cfg.product.manufacturer.name.clone(),
                    publisher_namespace: cfg.product.manufacturer.website.clone(),
                    document_title: format!("SOVECA VEX Assessment — {}", cfg.product.name),
                };
                let rendered = export_vex(&summary.vex, format.into(), &ctx)?;
                write_or_print(out.as_ref(), &rendered)?;
                if fail_on_affected && summary.affected_count > 0 {
                    return Err(SovecaError::PolicyViolation(format!(
                        "{} affected vulnerability finding(s) remain after 4-stage VEX evaluation",
                        summary.affected_count
                    )));
                }
                Ok(())
            }
        },
        TopCommand::Attest { action } => match action {
            AttestCommand::Keygen { alg, out_dir } => {
                let kp = generate_keypair_pem(alg.into())?;
                std::fs::create_dir_all(&out_dir)?;
                let priv_path = out_dir.join("soveca.key.pem");
                let pub_path = out_dir.join("soveca.pub.pem");
                std::fs::write(&priv_path, &kp.private_key_pem)?;
                std::fs::write(&pub_path, &kp.public_key_pem)?;
                let info = serde_json::json!({
                    "algorithm": kp.algorithm,
                    "key_id": kp.key_id,
                    "private_key": priv_path.display().to_string(),
                    "public_key": pub_path.display().to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&info)?);
                Ok(())
            }
            AttestCommand::Sign {
                target,
                key,
                predicate,
                predicate_type,
                subject_name,
                out,
            } => {
                let artifact_bytes = std::fs::read(&target)?;
                let key_pem = std::fs::read_to_string(&key)?;
                let logical_name = match subject_name {
                    Some(n) => n,
                    None => target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| {
                            SovecaError::InvalidInput("cannot determine target file name".to_owned())
                        })?
                        .to_owned(),
                };
                let pred_value = match predicate {
                    Some(p) => serde_json::from_str(&std::fs::read_to_string(p)?)?,
                    None => serde_json::json!({
                        "tool": "soveca",
                        "version": env!("CARGO_PKG_VERSION"),
                        "target": logical_name,
                    }),
                };
                let ts = resolve_timestamp_utc();
                let bundle = sign_artifact_bundle(
                    &logical_name,
                    &artifact_bytes,
                    &predicate_type,
                    pred_value,
                    &key_pem,
                    &ts,
                )?;
                let json = serde_json::to_string_pretty(&bundle)?;
                write_or_print(out.as_ref(), &json)?;
                Ok(())
            }
            AttestCommand::Verify {
                target,
                bundle,
                pubkey,
                statement,
                subject_name,
            } => {
                let artifact_bytes = std::fs::read(&target)?;
                let logical_name = match subject_name {
                    Some(n) => n,
                    None => target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| {
                            SovecaError::InvalidInput("cannot determine target file name".to_owned())
                        })?
                        .to_owned(),
                };
                if let Some(bundle_path) = bundle {
                    let pubkey_path = pubkey.ok_or_else(|| {
                        SovecaError::InvalidInput(
                            "--pubkey <public.pem> is required when verifying --bundle".to_owned(),
                        )
                    })?;
                    let bundle_raw = std::fs::read_to_string(&bundle_path)?;
                    let parsed_bundle: SigstoreBundle = serde_json::from_str(&bundle_raw)?;
                    let pub_pem = std::fs::read_to_string(&pubkey_path)?;
                    let report = verify_sigstore_bundle(
                        &logical_name,
                        &artifact_bytes,
                        &parsed_bundle,
                        &pub_pem,
                    )?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    Ok(())
                } else if let Some(stmt_path) = statement {
                    let stmt_raw = std::fs::read_to_string(&stmt_path)?;
                    let stmt: soveca_attest::InTotoStatementV1 = serde_json::from_str(&stmt_raw)?;
                    let digests = verify_statement_subjects(&logical_name, &artifact_bytes, &stmt)?;
                    println!("{}", serde_json::to_string_pretty(&digests)?);
                    Ok(())
                } else {
                    Err(SovecaError::InvalidInput(
                        "provide either --bundle <file> --pubkey <pem> or --statement <in-toto.json>"
                            .to_owned(),
                    ))
                }
            }
        },
        TopCommand::Cra { action } => match action {
            CraCommand::Dossier {
                config,
                lang,
                sbom,
                out,
            } => {
                let cfg = load_config(config.as_ref())?;
                let sbom_sha512 = match sbom {
                    Some(path) => {
                        let bytes = std::fs::read(path)?;
                        Some(ArtifactDigests::from_bytes(&bytes).sha512)
                    }
                    None => None,
                };
                let summary = AnnexViiDossierSummary::from_config(&cfg, sbom_sha512);
                let md = summary.render_markdown(lang.into());
                write_or_print(out.as_ref(), &md)?;
                Ok(())
            }
            CraCommand::Article14 { action } => match action {
                Article14Action::Log {
                    cve,
                    awareness_utc,
                    actively_exploited,
                    prev_sha256,
                } => {
                    let ts = awareness_utc.unwrap_or_else(|| {
                        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    });
                    let entry = AwarenessLogEntry::create(
                        &cve,
                        &ts,
                        actively_exploited,
                        prev_sha256.as_deref(),
                    )?;
                    println!("{}", serde_json::to_string_pretty(&entry)?);
                    Ok(())
                }
                Article14Action::Draft { .. } => Err(SovecaError::Other(
                    "ENISA SRP submission package drafting is scheduled for Phase 3 (AP 3.3); use 'soveca cra article14 log' for hash-chained awareness logging".to_owned(),
                )),
            },
            CraCommand::PublishFiles {
                out,
                config,
                actively_exploited,
                patch_available,
                embargo_cleared,
            } => {
                EmbargoGate::check_public_release(
                    actively_exploited,
                    patch_available,
                    embargo_cleared,
                )?;
                let cfg = load_config(config.as_ref())?;
                let well_known = out.join(".well-known");
                let csaf_dir = well_known.join("csaf");
                std::fs::create_dir_all(&csaf_dir)?;

                let sec_txt = render_security_txt(&cfg.product.manufacturer, "2027-12-31T23:59:59Z");
                let now_utc =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let csaf_meta = render_csaf_provider_metadata(&cfg.product.manufacturer, &now_utc)?;

                std::fs::write(well_known.join("security.txt"), sec_txt)?;
                std::fs::write(csaf_dir.join("provider-metadata.json"), csaf_meta)?;
                println!(
                    "Published compliance files in '{}' (Embargo Gate passed)",
                    well_known.display()
                );
                Ok(())
            }
        },
        TopCommand::Serve(args) => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(soveca_api::serve(ServeOptions {
                bind_addr: args.bind,
                ui_enabled: args.ui,
                allow_non_loopback: args.allow_non_loopback,
            }))
        }
        TopCommand::Check(args) => {
            let cfg = load_config(args.config.as_ref())?;
            let now_utc =
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let bom = ProjectScanner.scan_with_timestamp(&args.path, &cfg, &now_utc)?;
            let sbom_json = export_cyclonedx_1_7_json(&bom, args.include_dev)?;
            let report = validate_sbom_strict_or_err(&sbom_json, true)?;

            std::fs::create_dir_all(&args.out)?;
            let sbom_path = args.out.join("sbom.cdx.json");
            std::fs::write(&sbom_path, &sbom_json)?;

            let sbom_sha512 = ArtifactDigests::from_bytes(sbom_json.as_bytes()).sha512;
            let summary = AnnexViiDossierSummary::from_config(&cfg, Some(sbom_sha512));
            let dossier_path = args.out.join("cra-annex-vii.md");
            std::fs::write(&dossier_path, summary.render_markdown(args.lang.into()))?;

            println!(
                "SOVECA check passed: {} components validated (BSI TR-03183-2 strict) -> {}",
                report.component_count,
                args.out.display()
            );
            Ok(())
        }
    }
}

fn main() -> StdExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::Compliant.into(),
        Err(err) => {
            eprintln!("error: {err}");
            err.exit_code().into()
        }
    }
}
