// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! `GET /api/v1/version`. It lives in the binary crate because the commit is a
//! compile-time input: read in a library, every new commit would recompile that
//! library and every service built on it.

use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};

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

/// The API reference entry for `GET /api/v1/version`.
#[derive(OpenApi)]
#[openapi(paths(version), components(schemas(BuildInfo)))]
pub struct ApiDoc;

/// `GET /api/v1/version` without middleware, for a router that applies the
/// standard stack itself.
pub fn router() -> Router {
    Router::new().route("/api/v1/version", get(version))
}

/// `app` plus `GET /api/v1/version` under the standard middleware stack.
pub fn merge(app: Router) -> Router {
    app.merge(http_common::layers::standard_layers(router()))
}

/// The build this process runs.
#[utoipa::path(
    get,
    path = "/api/v1/version",
    tag = "Liveness & Readiness",
    responses(
        (status = 200, description = "Build of the serving process.", body = BuildInfo,
         example = json!({
             "version": "0.10.0",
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

#[cfg(test)]
mod tests {
    use axum::Router;
    use serde_json::{json, Value};

    #[tokio::test]
    async fn version_route_response() {
        let app = super::merge(Router::new().fallback(http_common::error::not_found));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let response = reqwest::get(format!("http://{addr}/api/v1/version"))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().contains_key("x-request-id"));
        let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "commit": option_env!("DUB_GIT_COMMIT").filter(|commit| !commit.is_empty()),
                "network": env!("DUB_NETWORK"),
            })
        );
    }
}
