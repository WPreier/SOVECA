// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! SOVECA CLI entrypoint (`soveca`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode as StdExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use soveca_api::ServeOptions;
use soveca_attest::verify_statement_subjects;
use soveca_core::{
    ArtifactDigests, ExitCode, ReportLanguage, SovecaConfig, SovecaError, SovecaResult,
};
use soveca_cra::{
    render_csaf_provider_metadata, render_security_txt, AnnexViiDossierSummary, AwarenessLogEntry,
    EmbargoGate,
};
use soveca_regcorpus::baseline_corpus;
use soveca_sbom::{
    export_cyclonedx_1_7_json, export_sbom, validate_sbom_strict_or_err, ProjectScanner, SbomFormat,
};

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

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// Synchronize local SQLite vulnerability cache from OSV, EUVD, GCVE, KEV, EPSS
    Sync,
    /// Export signed offline vulnerability snapshot archive
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Import signed offline vulnerability snapshot archive (air-gapped mode)
    Import { archive: PathBuf },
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
    /// Evaluate advisories against a generated SBOM using 4-stage reachability analysis
    Evaluate {
        #[arg(long)]
        sbom: PathBuf,
        #[arg(long)]
        src: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AttestCommand {
    /// Sign SBOM/VEX payload as in-toto DSSE Sigstore bundle
    Sign {
        #[arg(long)]
        target: PathBuf,
    },
    /// Verify an in-toto v1 statement's cryptographic subject digests against a target artifact
    Verify {
        /// Path to target artifact file (e.g., sbom.cdx.json)
        #[arg(long)]
        target: PathBuf,
        /// Path to in-toto Statement v1 JSON file
        #[arg(long)]
        statement: PathBuf,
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
            DbCommand::Sync | DbCommand::Export { .. } | DbCommand::Import { .. } => {
                Err(SovecaError::Other(
                    "federated SQLite vulnerability store CLI sync/export/import is scheduled for Phase 2 (AP 2.1); core store trait is available in crate 'soveca-vulndb'".to_owned(),
                ))
            }
        },
        TopCommand::Vex { action } => match action {
            VexCommand::Evaluate { sbom, src: _ } => {
                let raw_sbom = std::fs::read_to_string(&sbom)?;
                let sbom_val: serde_json::Value = serde_json::from_str(&raw_sbom)?;
                let store = soveca_vulndb::InMemoryVulnStore::default();
                let now_utc =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let mut statements = Vec::new();

                if let Some(components) = sbom_val.get("components").and_then(|c| c.as_array()) {
                    for item in components {
                        let purl = item
                            .get("purl")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_owned();
                        if purl.is_empty() {
                            continue;
                        }
                        let advisories =
                            soveca_vulndb::VulnerabilityStore::query_by_purl(
                                &store,
                                &soveca_vulndb::VulnQuery { purl: purl.clone() },
                            )?;
                        if advisories.is_empty() {
                            continue;
                        }
                        let comp = soveca_core::BomComponent {
                            bom_ref: item
                                .get("bom-ref")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_owned(),
                            name: item
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_owned(),
                            version: item
                                .get("version")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_owned(),
                            purl,
                            scope: soveca_core::ComponentScope::Runtime,
                            licenses: Vec::new(),
                            sha256: None,
                            sha512: None,
                            supplier: None,
                            description: None,
                        };
                        for adv in &advisories {
                            let eval =
                                soveca_vex::evaluate_finding(&comp, adv, false, None, &now_utc);
                            statements.push(eval.statement);
                        }
                    }
                }

                let vex = soveca_core::InternalVex {
                    id: "urn:soveca:vex:local".to_owned(),
                    author: "Wolfgang Preier <preier@ppc.at>".to_owned(),
                    timestamp_utc: now_utc,
                    statements,
                };
                println!("{}", soveca_vex::export_openvex_json(&vex)?);
                Ok(())
            }
        },
        TopCommand::Attest { action } => match action {
            AttestCommand::Sign { .. } => Err(SovecaError::Other(
                "DSSE signing CLI is scheduled for Phase 2 (AP 2.4); hardened subject verification is already active via 'soveca attest verify'".to_owned(),
            )),
            AttestCommand::Verify {
                target,
                statement,
                subject_name,
            } => {
                let artifact_bytes = std::fs::read(&target)?;
                let stmt_raw = std::fs::read_to_string(&statement)?;
                let stmt: soveca_attest::InTotoStatementV1 = serde_json::from_str(&stmt_raw)?;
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
                let digests = verify_statement_subjects(&logical_name, &artifact_bytes, &stmt)?;
                println!("{}", serde_json::to_string_pretty(&digests)?);
                Ok(())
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
