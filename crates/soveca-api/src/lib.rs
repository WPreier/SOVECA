// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier (https://www.ppc.at)
// Co-Author: Antigravity

//! Local-first decentralized REST API powered by `axum`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use soveca_core::{SovecaError, SovecaResult};
use soveca_regcorpus::{baseline_corpus, LegalInstrument};
use tokio::net::TcpListener;

/// Server startup configuration.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    /// Socket bind address (strict default: `127.0.0.1:8443`).
    pub bind_addr: SocketAddr,
    /// Enable optional embedded local web UI (slated for Phase 3).
    pub ui_enabled: bool,
    /// Explicit opt-in required before binding non-loopback interfaces.
    pub allow_non_loopback: bool,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8443)),
            ui_enabled: false,
            allow_non_loopback: false,
        }
    }
}

#[derive(Debug, Clone)]
struct ApiState {
    ui_enabled: bool,
}

/// Response returned by `GET /api/v1/health`.
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub engine: &'static str,
    pub version: &'static str,
    pub local_first_zero_cloud: bool,
    pub ui_enabled: bool,
}

/// Response returned by `GET /api/v1/regulatory/status`.
#[derive(Debug, Serialize)]
pub struct RegulatoryStatusResponse {
    pub hierarchy: &'static str,
    pub document_count: usize,
    pub documents: Vec<LegalInstrument>,
}

async fn health_handler(State(state): State<Arc<ApiState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        engine: "soveca",
        version: env!("CARGO_PKG_VERSION"),
        local_first_zero_cloud: true,
        ui_enabled: state.ui_enabled,
    })
}

async fn regulatory_status_handler() -> Json<RegulatoryStatusResponse> {
    let documents = baseline_corpus();
    Json(RegulatoryStatusResponse {
        hierarchy: "Rank 1 (EU Reg) > Rank 2 (EU Dir & AT Law) > Rank 3 (Harmonized EU Std) > Rank 4 (BSI TR-03183)",
        document_count: documents.len(),
        documents,
    })
}

/// Builds the `axum` router for SOVECA local API endpoints.
pub fn build_router(ui_enabled: bool) -> Router {
    let state = Arc::new(ApiState { ui_enabled });
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/regulatory/status", get(regulatory_status_handler))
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

    let listener = TcpListener::bind(options.bind_addr).await?;
    tracing::info!(
        "SOVECA local compliance API listening on http://{} (ui_enabled={})",
        options.bind_addr,
        options.ui_enabled
    );
    let app = build_router(options.ui_enabled);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_and_regulatory_endpoints_respond_ok() -> Result<(), Box<dyn std::error::Error>>
    {
        let app = build_router(false);

        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(health_res.status(), StatusCode::OK);

        let reg_res = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/regulatory/status")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(reg_res.status(), StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn refuses_public_bind_without_explicit_opt_in() {
        let opts = ServeOptions {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 8443)),
            ui_enabled: false,
            allow_non_loopback: false,
        };
        let err = serve(opts).await;
        assert!(err.is_err());
    }
}
