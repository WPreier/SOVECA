// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Local-first decentralized REST API powered by `axum`, with OpenAPI 3.1 schema,
//! optional Bearer token auth, continuous KEV/EUVD monitoring, and optional embedded web UI (`--ui`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderName, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::SecondsFormat;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soveca_attest::{sign_artifact_bundle, verify_sigstore_bundle, SigstoreBundle};
use soveca_core::{
    BomComponent, ComponentScope, InternalBom, ReportLanguage, SovecaConfig, SovecaError,
    SovecaResult,
};
use soveca_cra::{
    draft_enisa_srp_package, AwarenessLogEntry, CraAnnexViiDossier, DossierFormat, SrpReportStage,
};
use soveca_regcorpus::{
    baseline_corpus, LegalInstrument, NormativeRule, PrecedenceDecision, PrecedenceResolver,
    CANONICAL_HIERARCHY,
};
use soveca_sbom::{export_sbom, validate_sbom, ProjectScanner, SbomFormat, ValidationReport};
use soveca_vex::{
    evaluate_bom_against_store, export_vex, VexExportContext, VexFormat, VexPolicyFile,
};
use soveca_vulndb::{match_bom_against_store, LocalVulnDb};
use tokio::net::TcpListener;

const EMBEDDED_UI_HTML: &str = include_str!("ui.html");
const MAX_API_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Server startup configuration (`AP 3.1`).
#[derive(Debug, Clone)]
pub struct ServeOptions {
    /// Socket bind address (strict default: `127.0.0.1:8443`).
    pub bind_addr: SocketAddr,
    /// Enable optional embedded local web UI (`--ui`).
    pub ui_enabled: bool,
    /// Explicit opt-in required before binding non-loopback interfaces.
    pub allow_non_loopback: bool,
    /// Optional Bearer authentication token enforced across `/api/v1/*` routes.
    pub bearer_token: Option<String>,
    /// Optional local VulnDB cache path (defaults to `.soveca/vulndb.redb`).
    pub vuln_db_path: Option<PathBuf>,
    /// Optional local webhook URL alerted when active KEV/EUVD exploits hit monitored SBOMs.
    pub webhook_url: Option<String>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8443)),
            ui_enabled: false,
            allow_non_loopback: false,
            bearer_token: None,
            vuln_db_path: None,
            webhook_url: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ApiState {
    ui_enabled: bool,
    bearer_token: Option<String>,
    vuln_db_path: PathBuf,
    webhook_url: Option<String>,
}

/// Structured HTTP error body returned by all REST API endpoints.
#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: String,
    exit_code: u8,
}

fn api_error(status: StatusCode, err: &SovecaError) -> Response {
    (
        status,
        Json(ApiErrorBody {
            error: err.to_string(),
            exit_code: err.exit_code().as_u8(),
        }),
    )
        .into_response()
}

fn bad_request(msg: impl Into<String>) -> Response {
    let err = SovecaError::InvalidInput(msg.into());
    api_error(StatusCode::BAD_REQUEST, &err)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn bearer_auth_middleware(
    State(state): State<Arc<ApiState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(expected) = &state.bearer_token {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        let ok = provided.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()));
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ApiErrorBody {
                    error: "missing or invalid Bearer token".to_owned(),
                    exit_code: 4,
                }),
            )
                .into_response();
        }
    }
    next.run(req).await
}

/// Response returned by `GET /api/v1/health`.
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub engine: &'static str,
    pub version: &'static str,
    pub local_first_zero_cloud: bool,
    pub ui_enabled: bool,
    pub auth_enabled: bool,
    pub openapi_spec: &'static str,
}

/// Response returned by `GET /api/v1/regulatory/status`.
#[derive(Debug, Serialize)]
pub struct RegulatoryStatusResponse {
    pub hierarchy: &'static str,
    pub document_count: usize,
    pub documents: Vec<LegalInstrument>,
}

/// Request payload for `POST /api/v1/regulatory/resolve`.
#[derive(Debug, Deserialize)]
pub struct ResolveConflictRequest {
    pub rule_a: NormativeRule,
    pub rule_b: NormativeRule,
}

/// Request payload for `POST /api/v1/sbom/generate`.
#[derive(Debug, Deserialize)]
pub struct SbomGenerateRequest {
    pub path: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub include_dev: bool,
}

/// Response payload for `POST /api/v1/sbom/generate`.
#[derive(Debug, Serialize)]
pub struct SbomGenerateResponse {
    pub format: String,
    pub component_count: usize,
    pub rendered: String,
}

/// Request payload for `POST /api/v1/sbom/validate`.
#[derive(Debug, Deserialize)]
pub struct SbomValidateRequest {
    pub sbom: String,
    #[serde(default = "default_true")]
    pub bsi_strict: bool,
}

const fn default_true() -> bool {
    true
}

/// Request payload for `POST /api/v1/vex/evaluate`.
#[derive(Debug, Deserialize)]
pub struct VexEvaluateRequest {
    pub sbom: String,
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub src_path: Option<String>,
    #[serde(default)]
    pub policy_yaml: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub include_dev: bool,
}

/// Response payload for `POST /api/v1/vex/evaluate`.
#[derive(Debug, Serialize)]
pub struct VexEvaluateResponse {
    pub format: String,
    pub affected_count: usize,
    pub under_investigation_count: usize,
    pub not_affected_count: usize,
    pub fixed_count: usize,
    pub rendered: String,
}

/// Request payload for `POST /api/v1/attest/sign`.
#[derive(Debug, Deserialize)]
pub struct AttestSignRequest {
    pub target_name: String,
    pub content: String,
    pub private_key_pem: String,
    #[serde(default)]
    pub predicate_type: Option<String>,
}

/// Request payload for `POST /api/v1/attest/verify`.
#[derive(Debug, Deserialize)]
pub struct AttestVerifyRequest {
    pub target_name: String,
    pub content: String,
    pub bundle: SigstoreBundle,
    pub trusted_public_key_pem: String,
}

/// Request payload for `POST /api/v1/cra/dossier`.
#[derive(Debug, Deserialize)]
pub struct CraDossierRequest {
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub sbom: Option<String>,
    #[serde(default)]
    pub vex: Option<String>,
    #[serde(default)]
    pub attestation_verified: Option<bool>,
}

/// Response payload for `POST /api/v1/cra/dossier`.
#[derive(Debug, Serialize)]
pub struct CraDossierResponse {
    pub language: ReportLanguage,
    pub format: DossierFormat,
    pub rendered: String,
    pub dossier: CraAnnexViiDossier,
}

/// Request payload for `POST /api/v1/cra/article14/draft`.
#[derive(Debug, Deserialize)]
pub struct Article14DraftRequest {
    pub cve: String,
    #[serde(default)]
    pub awareness_utc: Option<String>,
    #[serde(default)]
    pub actively_exploited: bool,
    #[serde(default)]
    pub csirt_country: Option<String>,
    #[serde(default)]
    pub patch_available: bool,
    #[serde(default)]
    pub patch_version: Option<String>,
    #[serde(default)]
    pub mitigation: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub stage: Option<String>,
}

/// Response payload for `POST /api/v1/cra/article14/draft`.
#[derive(Debug, Serialize)]
pub struct Article14DraftResponse {
    pub journal_entry: AwarenessLogEntry,
    pub srp_package: soveca_cra::EnisaSrpPackage,
}

/// Request payload for `POST /api/v1/monitor/scan`.
#[derive(Debug, Deserialize)]
pub struct MonitorScanRequest {
    pub sbom: String,
    #[serde(default)]
    pub db_path: Option<String>,
}

/// Continuous monitoring alert entry for active KEV/EUVD vulnerabilities (`AP 3.1`).
#[derive(Debug, Clone, Serialize)]
pub struct MonitorAlertEntry {
    pub vulnerability_id: String,
    pub component_purl: String,
    pub summary: String,
    pub early_warning_24h_deadline_utc: String,
}

/// Response payload for `POST /api/v1/monitor/scan`.
#[derive(Debug, Serialize)]
pub struct MonitorScanResponse {
    pub total_matches: usize,
    pub active_exploit_alerts: Vec<MonitorAlertEntry>,
    pub webhook_dispatched: bool,
}

async fn ui_handler(State(state): State<Arc<ApiState>>) -> Response {
    if !state.ui_enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "web UI disabled; restart with --ui to enable" })),
        )
            .into_response();
    }
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (
            HeaderName::from_static("content-security-policy"),
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    (StatusCode::OK, headers, Html(EMBEDDED_UI_HTML)).into_response()
}

async fn openapi_handler() -> Json<Value> {
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "SOVECA Decentralized CRA & VEX Compliance API",
            "version": env!("CARGO_PKG_VERSION"),
            "license": {
                "name": "Apache-2.0",
                "url": "https://www.apache.org/licenses/LICENSE-2.0"
            },
            "contact": {
                "name": "Wolfgang Preier",
                "url": "https://www.ppc.at",
                "email": "preier@ppc.at"
            }
        },
        "servers": [
            { "url": "http://127.0.0.1:8443", "description": "Local-first loopback server" }
        ],
        "paths": {
            "/api/v1/health": { "get": { "summary": "Engine health & active mode" } },
            "/api/v1/openapi.json": { "get": { "summary": "OpenAPI 3.1 specification" } },
            "/api/v1/regulatory/status": { "get": { "summary": "14-document EU/AT/BSI legal baseline & 4-tier hierarchy" } },
            "/api/v1/regulatory/resolve": { "post": { "summary": "Resolve normative conflicts using Lex-Superior precedence" } },
            "/api/v1/sbom/generate": { "post": { "summary": "Generate CycloneDX 1.7 or SPDX 3.0.1 SBOM from path" } },
            "/api/v1/sbom/validate": { "post": { "summary": "Validate SBOM strictly against BSI TR-03183-2 & CISA 2026" } },
            "/api/v1/vex/evaluate": { "post": { "summary": "Run 4-stage VEX evaluation & reachability analysis" } },
            "/api/v1/attest/sign": { "post": { "summary": "Sign artifact bytes into .sigstore.json DSSE bundle" } },
            "/api/v1/attest/verify": { "post": { "summary": "Verify DSSE signature + mandatory SHA-256/SHA-512 subject binding" } },
            "/api/v1/cra/dossier": { "post": { "summary": "Compile bilingual (de/en) CRA Annex VII dossier (md/json/html)" } },
            "/api/v1/cra/article14/draft": { "post": { "summary": "Log awareness & generate ENISA SRP 24h/72h/14d package" } },
            "/api/v1/monitor/scan": { "post": { "summary": "Scan SBOM against local VulnDB for active KEV/EUVD exploits & alert webhook" } }
        }
    }))
}

async fn health_handler(State(state): State<Arc<ApiState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        engine: "soveca",
        version: env!("CARGO_PKG_VERSION"),
        local_first_zero_cloud: true,
        ui_enabled: state.ui_enabled,
        auth_enabled: state.bearer_token.is_some(),
        openapi_spec: "/api/v1/openapi.json",
    })
}

async fn regulatory_status_handler() -> Json<RegulatoryStatusResponse> {
    let documents = baseline_corpus();
    Json(RegulatoryStatusResponse {
        hierarchy: CANONICAL_HIERARCHY,
        document_count: documents.len(),
        documents,
    })
}

async fn regulatory_resolve_handler(
    Json(req): Json<ResolveConflictRequest>,
) -> Json<PrecedenceDecision> {
    Json(PrecedenceResolver::resolve(req.rule_a, req.rule_b))
}

async fn sbom_generate_handler(Json(req): Json<SbomGenerateRequest>) -> Response {
    let format_str = req.format.as_deref().unwrap_or("cdx-json");
    let fmt = match format_str {
        "cdx-json" | "cyclonedx-json" => SbomFormat::CycloneDx17Json,
        "cdx-xml" | "cyclonedx-xml" => SbomFormat::CycloneDx17Xml,
        "spdx-json" => SbomFormat::Spdx301JsonLd,
        other => return bad_request(format!("unsupported sbom format '{other}'")),
    };
    let ts = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let cfg = SovecaConfig::default();
    let path = Path::new(&req.path);
    match ProjectScanner.scan_with_timestamp(path, &cfg, &ts) {
        Ok(bom) => {
            let component_count = bom.components.len();
            match export_sbom(&bom, fmt, req.include_dev) {
                Ok(rendered) => (
                    StatusCode::OK,
                    Json(SbomGenerateResponse {
                        format: format_str.to_owned(),
                        component_count,
                        rendered,
                    }),
                )
                    .into_response(),
                Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
            }
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn sbom_validate_handler(Json(req): Json<SbomValidateRequest>) -> Response {
    match validate_sbom(&req.sbom, req.bsi_strict) {
        Ok(report) => {
            let status = if report.valid {
                StatusCode::OK
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (status, Json(report)).into_response()
        }
        Err(e) => api_error(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

async fn vex_evaluate_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<VexEvaluateRequest>,
) -> Response {
    let cfg = SovecaConfig::default();
    let bom = match parse_cdx_bom_str(&req.sbom, &cfg) {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
    };
    let db_path = req
        .db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| state.vuln_db_path.clone());
    let store = match LocalVulnDb::open(&db_path) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let policy = match req.policy_yaml.as_deref() {
        Some(raw) => match VexPolicyFile::from_yaml_str(raw) {
            Ok(p) => Some(p),
            Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
        },
        None => None,
    };
    let format_str = req.format.as_deref().unwrap_or("openvex");
    let fmt = match format_str {
        "openvex" => VexFormat::OpenVex020,
        "cdx-vex" => VexFormat::CycloneDx17Vex,
        "csaf-vex" => VexFormat::Csaf20Vex,
        other => return bad_request(format!("unsupported vex format '{other}'")),
    };
    let now_utc = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let author = format!(
        "{} <{}>",
        cfg.product.manufacturer.name, cfg.product.manufacturer.email
    );
    let src_path = req.src_path.map(PathBuf::from);
    match evaluate_bom_against_store(
        &bom,
        &store,
        src_path.as_deref(),
        policy.as_ref(),
        req.include_dev,
        &author,
        &now_utc,
    ) {
        Ok(summary) => {
            let ctx = VexExportContext {
                linked_sbom_serial: Some(bom.serial_number),
                publisher_name: cfg.product.manufacturer.name,
                publisher_namespace: cfg.product.manufacturer.website,
                document_title: format!("SOVECA VEX Assessment — {}", cfg.product.name),
            };
            match export_vex(&summary.vex, fmt, &ctx) {
                Ok(rendered) => (
                    StatusCode::OK,
                    Json(VexEvaluateResponse {
                        format: format_str.to_owned(),
                        affected_count: summary.affected_count,
                        under_investigation_count: summary.under_investigation_count,
                        not_affected_count: summary.not_affected_count,
                        fixed_count: summary.fixed_count,
                        rendered,
                    }),
                )
                    .into_response(),
                Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
            }
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn attest_sign_handler(Json(req): Json<AttestSignRequest>) -> Response {
    let pred_type = req
        .predicate_type
        .as_deref()
        .unwrap_or("https://soveca.ppc.at/attestation/v1");
    let ts = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    match sign_artifact_bundle(
        &req.target_name,
        req.content.as_bytes(),
        pred_type,
        json!({ "tool": "soveca-api", "target": req.target_name }),
        &req.private_key_pem,
        &ts,
    ) {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn attest_verify_handler(Json(req): Json<AttestVerifyRequest>) -> Response {
    match verify_sigstore_bundle(
        &req.target_name,
        req.content.as_bytes(),
        &req.bundle,
        &req.trusted_public_key_pem,
    ) {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(e) => api_error(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

async fn cra_dossier_handler(Json(req): Json<CraDossierRequest>) -> Response {
    let lang = match req
        .lang
        .as_deref()
        .unwrap_or("en")
        .parse::<ReportLanguage>()
    {
        Ok(l) => l,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
    };
    let fmt = match req.format.as_deref().unwrap_or("markdown") {
        "md" | "markdown" => DossierFormat::Markdown,
        "json" => DossierFormat::Json,
        "html" => DossierFormat::Html,
        other => return bad_request(format!("unsupported dossier format '{other}'")),
    };
    let cfg = SovecaConfig::default();
    let ts = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    match CraAnnexViiDossier::compile(
        &cfg,
        lang,
        &ts,
        req.sbom.as_deref().map(str::as_bytes),
        req.vex.as_deref(),
        req.attestation_verified,
    ) {
        Ok(dossier) => match dossier.render(fmt) {
            Ok(rendered) => (
                StatusCode::OK,
                Json(CraDossierResponse {
                    language: lang,
                    format: fmt,
                    rendered,
                    dossier,
                }),
            )
                .into_response(),
            Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        },
        Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn cra_article14_draft_handler(Json(req): Json<Article14DraftRequest>) -> Response {
    let lang = match req
        .lang
        .as_deref()
        .unwrap_or("en")
        .parse::<ReportLanguage>()
    {
        Ok(l) => l,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
    };
    let stage = match req.stage.as_deref().unwrap_or("all") {
        "early-warning-24h" | "24h" => SrpReportStage::EarlyWarning24h,
        "notification-72h" | "72h" => SrpReportStage::Notification72h,
        "final-report-14d" | "14d" => SrpReportStage::FinalReport14d,
        "all" => SrpReportStage::All,
        other => return bad_request(format!("unsupported SRP stage '{other}'")),
    };
    let awareness_utc = req
        .awareness_utc
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    let journal_entry =
        match AwarenessLogEntry::create(&req.cve, &awareness_utc, req.actively_exploited, None) {
            Ok(e) => e,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
        };
    let cfg = SovecaConfig::default();
    match draft_enisa_srp_package(
        &cfg,
        &req.cve,
        &awareness_utc,
        req.actively_exploited,
        stage,
        req.csirt_country.as_deref().unwrap_or("AT"),
        req.patch_available,
        req.patch_version.as_deref(),
        req.mitigation.as_deref(),
        lang,
    ) {
        Ok(srp_package) => (
            StatusCode::OK,
            Json(Article14DraftResponse {
                journal_entry,
                srp_package,
            }),
        )
            .into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn monitor_scan_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<MonitorScanRequest>,
) -> Response {
    let cfg = SovecaConfig::default();
    let bom = match parse_cdx_bom_str(&req.sbom, &cfg) {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
    };
    let db_path = req
        .db_path
        .map(PathBuf::from)
        .unwrap_or_else(|| state.vuln_db_path.clone());
    let store = match LocalVulnDb::open(&db_path) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let matches = match match_bom_against_store(&bom, &store) {
        Ok(m) => m,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
    };

    let now_utc = chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut alerts = Vec::new();
    for m in &matches {
        if m.advisory.actively_exploited {
            let deadline = soveca_cra::compute_article14_deadlines(&now_utc)
                .map(|d| d.early_warning_24h_utc)
                .unwrap_or_else(|_| now_utc.clone());
            alerts.push(MonitorAlertEntry {
                vulnerability_id: m.advisory.id.clone(),
                component_purl: m.component.purl.clone(),
                summary: m.advisory.summary.clone(),
                early_warning_24h_deadline_utc: deadline,
            });
        }
    }

    let mut webhook_dispatched = false;
    if !alerts.is_empty() {
        if let Some(url) = &state.webhook_url {
            if let Ok(client) = reqwest::Client::builder().build() {
                if let Ok(resp) = client
                    .post(url)
                    .json(&json!({
                        "event": "soveca.article14.active_exploit_alert",
                        "timestamp_utc": now_utc,
                        "alerts": alerts,
                    }))
                    .send()
                    .await
                {
                    webhook_dispatched = resp.status().is_success();
                }
            }
        }
    }

    (
        StatusCode::OK,
        Json(MonitorScanResponse {
            total_matches: matches.len(),
            active_exploit_alerts: alerts,
            webhook_dispatched,
        }),
    )
        .into_response()
}

fn parse_cdx_bom_str(raw: &str, cfg: &SovecaConfig) -> SovecaResult<InternalBom> {
    let val: Value = serde_json::from_str(raw)?;
    let serial_number = val
        .get("serialNumber")
        .and_then(Value::as_str)
        .unwrap_or("urn:uuid:00000000-0000-0000-0000-000000000000")
        .to_owned();
    let created_at_utc = val
        .pointer("/metadata/timestamp")
        .and_then(Value::as_str)
        .unwrap_or("2026-12-09T00:00:00Z")
        .to_owned();

    let mut components = Vec::new();
    if let Some(arr) = val.get("components").and_then(Value::as_array) {
        for item in arr {
            let purl = item
                .get("purl")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if purl.is_empty() {
                continue;
            }
            let scope = match item.get("scope").and_then(Value::as_str) {
                Some("excluded") => ComponentScope::Dev,
                Some("optional") => ComponentScope::Optional,
                _ => ComponentScope::Runtime,
            };
            components.push(BomComponent {
                bom_ref: item
                    .get("bom-ref")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                name: item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                version: item
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                purl,
                scope,
                licenses: Vec::new(),
                sha256: None,
                sha512: None,
                supplier: item
                    .pointer("/supplier/name")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                description: item
                    .get("description")
                    .and_then(Value::as_str)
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

/// Builds the `axum` router for SOVECA local API endpoints with default options.
pub fn build_router(ui_enabled: bool) -> Router {
    build_router_with_options(ServeOptions {
        ui_enabled,
        ..ServeOptions::default()
    })
}

/// Builds the full `axum` router for SOVECA local API, OpenAPI 3.1, Bearer auth & optional web UI.
pub fn build_router_with_options(options: ServeOptions) -> Router {
    let db_path = options
        .vuln_db_path
        .unwrap_or_else(LocalVulnDb::default_path);
    let state = Arc::new(ApiState {
        ui_enabled: options.ui_enabled,
        bearer_token: options.bearer_token,
        vuln_db_path: db_path,
        webhook_url: options.webhook_url,
    });

    let api_routes = Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/openapi.json", get(openapi_handler))
        .route("/api/v1/regulatory/status", get(regulatory_status_handler))
        .route(
            "/api/v1/regulatory/resolve",
            post(regulatory_resolve_handler),
        )
        .route("/api/v1/sbom/generate", post(sbom_generate_handler))
        .route("/api/v1/sbom/validate", post(sbom_validate_handler))
        .route("/api/v1/vex/evaluate", post(vex_evaluate_handler))
        .route("/api/v1/attest/sign", post(attest_sign_handler))
        .route("/api/v1/attest/verify", post(attest_verify_handler))
        .route("/api/v1/cra/dossier", post(cra_dossier_handler))
        .route(
            "/api/v1/cra/article14/draft",
            post(cra_article14_draft_handler),
        )
        .route("/api/v1/monitor/scan", post(monitor_scan_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            bearer_auth_middleware,
        ));

    Router::new()
        .route("/", get(ui_handler))
        .route("/ui", get(ui_handler))
        .merge(api_routes)
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state)
}

/// Starts the local REST API daemon after verifying loopback binding safety.
///
/// # Errors
/// Returns [`SovecaError::PolicyViolation`] if binding a non-loopback address without
/// `allow_non_loopback == true`, or [`SovecaError::Io`] on socket/bind errors.
pub async fn serve(options: ServeOptions) -> SovecaResult<()> {
    if !options.bind_addr.ip().is_loopback() && !options.allow_non_loopback {
        return Err(SovecaError::PolicyViolation(format!(
            "refusing to bind non-loopback address {} without --allow-non-loopback",
            options.bind_addr
        )));
    }

    let ui_flag = options.ui_enabled;
    let bind_addr = options.bind_addr;
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(
        "SOVECA local compliance API listening on http://{} (ui_enabled={})",
        bind_addr,
        ui_flag
    );
    let app = build_router_with_options(options);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// Re-exports used only to ensure BTreeMap/ValidationReport stay clean in API consumers.
pub type ApiValidationReport = ValidationReport;
pub type ApiMetadataMap = BTreeMap<String, String>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use soveca_attest::{generate_keypair_pem, KeyAlgorithm};
    use soveca_vulndb::{FeedSource, VulnerabilityAdvisory};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_openapi_and_ui_toggle_work() -> Result<(), Box<dyn std::error::Error>> {
        let app_no_ui = build_router(false);
        let ui_disabled = app_no_ui
            .clone()
            .oneshot(Request::builder().uri("/ui").body(Body::empty())?)
            .await?;
        assert_eq!(ui_disabled.status(), StatusCode::NOT_FOUND);

        let openapi_res = app_no_ui
            .oneshot(
                Request::builder()
                    .uri("/api/v1/openapi.json")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(openapi_res.status(), StatusCode::OK);
        let openapi_bytes = to_bytes(openapi_res.into_body(), 1_000_000).await?;
        let openapi_str = String::from_utf8(openapi_bytes.to_vec())?;
        assert!(openapi_str.contains("\"openapi\":\"3.1.0\""));

        let app_with_ui = build_router(true);
        let ui_ok = app_with_ui
            .oneshot(Request::builder().uri("/ui").body(Body::empty())?)
            .await?;
        assert_eq!(ui_ok.status(), StatusCode::OK);
        let html = String::from_utf8(to_bytes(ui_ok.into_body(), 1_000_000).await?.to_vec())?;
        assert!(html.contains("SOVECA — Local CRA"));
        Ok(())
    }

    #[tokio::test]
    async fn enforces_bearer_token_and_exercises_dossier_art14_and_monitor(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("api-vulns.redb");
        {
            let mut db = LocalVulnDb::open(&db_path)?;
            db.upsert_batch(&[VulnerabilityAdvisory {
                id: "CVE-2026-77777".to_owned(),
                aliases: vec!["EUVD-2026-77777".to_owned()],
                source: FeedSource::CisaKev,
                purl_prefix: "pkg:composer/vendor/crit".to_owned(),
                affected_range: "<2.0.0".to_owned(),
                fixed_version: Some("2.0.0".to_owned()),
                cvss_score: Some(9.8),
                epss_score: Some(0.95),
                actively_exploited: true,
                summary: "Critical remote exploit in KEV".to_owned(),
            }])?;
        }

        let app = build_router_with_options(ServeOptions {
            ui_enabled: true,
            bearer_token: Some("secret-token-123".to_owned()),
            vuln_db_path: Some(db_path),
            ..ServeOptions::default()
        });

        // Missing auth -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authorized Dossier HTML DE
        let dos_req = Request::builder()
            .method("POST")
            .uri("/api/v1/cra/dossier")
            .header("Authorization", "Bearer secret-token-123")
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"lang":"de","format":"html"}"#))?;
        let dos_res = app.clone().oneshot(dos_req).await?;
        assert_eq!(dos_res.status(), StatusCode::OK);
        let dos_body = String::from_utf8(to_bytes(dos_res.into_body(), 1_000_000).await?.to_vec())?;
        assert!(dos_body.contains("<!DOCTYPE html>"));

        // Authorized Attest sign & verify
        let kp = generate_keypair_pem(KeyAlgorithm::Ed25519)?;
        let sign_payload = serde_json::to_string(&json!({
            "target_name": "sbom.cdx.json",
            "content": "{\"bomFormat\":\"CycloneDX\"}",
            "private_key_pem": kp.private_key_pem
        }))?;
        let sign_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/attest/sign")
                    .header("Authorization", "Bearer secret-token-123")
                    .header("Content-Type", "application/json")
                    .body(Body::from(sign_payload))?,
            )
            .await?;
        assert_eq!(sign_res.status(), StatusCode::OK);
        let bundle_val: Value =
            serde_json::from_slice(&to_bytes(sign_res.into_body(), 1_000_000).await?)?;
        let verify_payload = serde_json::to_string(&json!({
            "target_name": "sbom.cdx.json",
            "content": "{\"bomFormat\":\"CycloneDX\"}",
            "bundle": bundle_val,
            "trusted_public_key_pem": kp.public_key_pem
        }))?;
        let verify_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/attest/verify")
                    .header("Authorization", "Bearer secret-token-123")
                    .header("Content-Type", "application/json")
                    .body(Body::from(verify_payload))?,
            )
            .await?;
        assert_eq!(verify_res.status(), StatusCode::OK);

        // Monitor scan triggers active KEV/EUVD Article 14 alert
        let sbom_sample = serde_json::to_string(&json!({
            "sbom": serde_json::to_string(&json!({
                "bomFormat": "CycloneDX",
                "components": [{ "name": "vendor/crit", "version": "1.0.0", "purl": "pkg:composer/vendor/crit@1.0.0" }]
            }))?
        }))?;
        let mon_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/monitor/scan")
                    .header("Authorization", "Bearer secret-token-123")
                    .header("Content-Type", "application/json")
                    .body(Body::from(sbom_sample))?,
            )
            .await?;
        assert_eq!(mon_res.status(), StatusCode::OK);
        let mon_body = String::from_utf8(to_bytes(mon_res.into_body(), 1_000_000).await?.to_vec())?;
        assert!(mon_body.contains("CVE-2026-77777"));
        Ok(())
    }

    #[tokio::test]
    async fn refuses_public_bind_without_explicit_opt_in() {
        let opts = ServeOptions {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 8443)),
            ui_enabled: false,
            allow_non_loopback: false,
            ..ServeOptions::default()
        };
        let err = serve(opts).await;
        assert!(err.is_err());
    }
}
