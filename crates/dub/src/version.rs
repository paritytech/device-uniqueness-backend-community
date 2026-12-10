// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! `GET /api/v1/version`. It lives in the binary crate because the commit is a
//! compile-time input: read in a library, every new commit would recompile that
//! library and every service built on it.

use std::time::Duration;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chain_types::PeopleConfig;
use serde::Serialize;
use subxt::OnlineClient;
use utoipa::{OpenApi, ToSchema};

/// The `spec_name` of the People runtime a role is connected to, read once at
/// boot by [`network`]; `None` for a role that does not report one. A runtime
/// upgrade keeps its `spec_name`, so there is nothing to refresh.
pub type Network = Option<String>;

/// How long [`network`] waits for the chain before reporting `None`.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The `spec_name` of the People runtime `client` is connected to, for
/// [`router`]. Read once, at boot: the endpoint is public, so a read per request
/// would turn every hit into a People RPC round trip. `None` when the chain
/// cannot be read within [`READ_TIMEOUT`]; the role boots regardless, since the
/// value only labels the response.
pub async fn network(client: &OnlineClient<PeopleConfig>) -> Network {
    let network = tokio::time::timeout(READ_TIMEOUT, chain_client::spec_name(client))
        .await
        .ok()
        .flatten();
    if network.is_none() {
        tracing::warn!("could not read the People spec_name; /api/v1/version reports no network");
    }
    network
}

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
    /// once when it boots: `next-people-paseo` or `people-polkadot` today.
    /// Reported by `device-attestation-api`, `invite-tickets-api` and
    /// `all-in-one`; `null` on every other role, and when the chain could not be
    /// read at boot.
    #[schema(required = true)]
    network: Option<String>,
}

/// The API reference entry for `GET /api/v1/version`.
#[derive(OpenApi)]
#[openapi(paths(version), components(schemas(BuildInfo)))]
pub struct ApiDoc;

/// `GET /api/v1/version` without middleware, for a router that applies the
/// standard stack itself.
pub fn router(network: Network) -> Router {
    Router::new()
        .route("/api/v1/version", get(version))
        .with_state(network)
}

/// `app` plus `GET /api/v1/version` under the standard middleware stack.
pub fn merge(app: Router, network: Network) -> Router {
    app.merge(http_common::layers::standard_layers(router(network)))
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
async fn version(State(network): State<Network>) -> Json<BuildInfo> {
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

    async fn get_version(network: super::Network) -> Value {
        let app = super::merge(
            Router::new().fallback(http_common::error::not_found),
            network,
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
    async fn a_connected_role_reports_the_spec_name_read_at_boot() {
        for fixture in People::ALL {
            let (client, _) =
                chain_fixtures::mock::client::<PeopleConfig>(fixture.bytes(), |builder| builder)
                    .await;
            let network = super::network(&client).await;
            assert_eq!(
                get_version(network).await,
                expected(Some(fixture.spec_name())),
                "{fixture:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_chain_unreadable_at_boot_reports_no_network() {
        let fixture = People::NextPeoplePaseo3006000;
        let (client, _) = chain_fixtures::mock::unreachable::<PeopleConfig>(fixture.bytes()).await;
        assert_eq!(super::network(&client).await, None);
    }
}
