// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;

/// Build of the serving process, fixed at compile time.
#[derive(Serialize, ToSchema)]
pub struct BuildInfo {
    /// Release version from the workspace `Cargo.toml`.
    version: &'static str,
    /// Git commit the binary was built from; `null` when the build did not set
    /// `DUB_GIT_COMMIT`.
    #[schema(required = true)]
    commit: Option<&'static str>,
    /// People runtime the build targets: `testnet` or `polkadot`.
    network: &'static str,
}

/// `GET /api/v1/version`, to merge at the root of a service's router.
pub fn router() -> Router {
    Router::new().route("/api/v1/version", get(version))
}

/// The build this process runs.
#[utoipa::path(
    get,
    path = "/api/v1/version",
    tag = "Liveness & Readiness",
    responses(
        (status = 200, description = "Build of the serving process.", body = BuildInfo,
         example = json!({
             "version": "0.9.0",
             "commit": "7ae2f64d0c3e4b5a8f9e1d2c3b4a5f6e7d8c9b0a",
             "network": "testnet"
         }))
    )
)]
async fn version() -> Json<BuildInfo> {
    Json(BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        commit: option_env!("DUB_GIT_COMMIT").filter(|commit| !commit.is_empty()),
        network: env!("DUB_NETWORK"),
    })
}
