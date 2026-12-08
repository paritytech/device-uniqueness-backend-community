// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! `GET /api/v1/version`. It lives in the binary crate because the commit is a
//! compile-time input: read in a library, every new commit would recompile that
//! library and every service built on it.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chain_types::PeopleConfig;
use serde::Serialize;
use subxt::OnlineClient;
use utoipa::{OpenApi, ToSchema};

/// The People Chain a role is connected to, if it is connected to one: where
/// `network` in the version response comes from.
pub type People = Option<OnlineClient<PeopleConfig>>;

/// Build of the serving process, and the People runtime it serves.
#[derive(Serialize, ToSchema)]
pub struct BuildInfo {
    /// Release version from the workspace `Cargo.toml`.
    version: &'static str,
    /// Git commit the binary was built from; `null` when the build did not set
    /// `DUB_GIT_COMMIT`.
    #[schema(required = true)]
    commit: Option<&'static str>,
    /// `spec_name` of the People runtime this process is connected to, read
    /// from the chain on each request: `next-people-paseo` or
    /// `people-polkadot` today. `null` for a role with no People connection,
    /// or while the chain cannot be read.
    #[schema(required = true)]
    network: Option<String>,
}

/// The API reference entry for `GET /api/v1/version`.
#[derive(OpenApi)]
#[openapi(paths(version), components(schemas(BuildInfo)))]
pub struct ApiDoc;

/// `GET /api/v1/version` without middleware, for a router that applies the
/// standard stack itself.
pub fn router(people: People) -> Router {
    Router::new()
        .route("/api/v1/version", get(version))
        .with_state(people)
}

/// `app` plus `GET /api/v1/version` under the standard middleware stack.
pub fn merge(app: Router, people: People) -> Router {
    app.merge(http_common::layers::standard_layers(router(people)))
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
             "network": "next-people-paseo"
         }))
    )
)]
async fn version(State(people): State<People>) -> Json<BuildInfo> {
    let network = match &people {
        Some(client) => chain_client::spec_name(client).await,
        None => None,
    };
    Json(BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        commit: option_env!("DUB_GIT_COMMIT").filter(|commit| !commit.is_empty()),
        network,
    })
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use chain_fixtures::People;
    use chain_types::PeopleConfig;
    use serde_json::{json, Value};

    async fn get_version(people: super::People) -> Value {
        let app = super::merge(
            Router::new().fallback(http_common::error::not_found),
            people,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let response = reqwest::get(format!("http://{addr}/api/v1/version"))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().contains_key("x-request-id"));
        serde_json::from_str(&response.text().await.unwrap()).unwrap()
    }

    fn expected(network: Option<&str>) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "commit": option_env!("DUB_GIT_COMMIT").filter(|commit| !commit.is_empty()),
            "network": network,
        })
    }

    #[tokio::test]
    async fn a_role_without_people_reports_no_network() {
        assert_eq!(get_version(None).await, expected(None));
    }

    #[tokio::test]
    async fn a_connected_role_reports_the_live_spec_name() {
        for fixture in People::ALL {
            let (client, _) =
                chain_fixtures::mock::client::<PeopleConfig>(fixture.bytes(), |builder| builder)
                    .await;
            assert_eq!(
                get_version(Some(client)).await,
                expected(Some(fixture.spec_name())),
                "{fixture:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_unreadable_chain_reports_no_network() {
        let fixture = People::NextPeoplePaseo3006000;
        let (client, _) = chain_fixtures::mock::unreachable::<PeopleConfig>(fixture.bytes()).await;
        assert_eq!(get_version(Some(client)).await, expected(None));
    }
}
