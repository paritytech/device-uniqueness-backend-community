// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;

use anyhow::Context as _;

use invite_tickets::chain::ApiCheckError;
use invite_tickets::{db, routes, AppState, Config};

/// How long boot waits for the People runtime before starting without it.
const PEOPLE_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run() -> anyhow::Result<()> {
    http_common::telemetry::init("invite-tickets-api");
    http_common::metrics::spawn("invite-tickets-api");

    let config = Config::from_env().context("invalid configuration")?;
    tracing::info!(
        bind = %config.bind_addr,
        network = config.network.as_str(),
        people_rpc = %config.people_rpc_url,
        "starting invite-tickets-api"
    );

    let network = read_people(&config.people_rpc_url).await?;

    let pool = db::connect(&config.database_url).await?;

    let bind_addr = config.bind_addr;
    let state = AppState::new(pool, config);
    http_common::metrics::spawn_readiness_probe(
        "invite-tickets-api",
        state.clone(),
        invite_tickets::http::readiness,
    );
    let app = crate::version::merge(routes(state), network);

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("binding {bind_addr}"))?;
    tracing::info!(addr = %bind_addr, "invite-tickets-api listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(crate::shutdown::drain())
        .await
        .context("server error")?;

    Ok(())
}

/// Read the People runtime once at boot and drop the connection: the claim path
/// never touches the chain. A runtime that answers without ProofOfInk cannot
/// redeem a ticket, so the role refuses to serve one. A chain that cannot be
/// reached is not a reason to stop: claims are served from the database alone,
/// so a restart during an RPC outage starts with a warning and no `network`.
async fn read_people(url: &str) -> anyhow::Result<crate::version::Network> {
    let read = async {
        let people = chain_client::connect(url).await?;
        match invite_tickets::chain::check_api(&people).await {
            Ok(()) => Ok(Ok(crate::version::network(&people).await)),
            Err(ApiCheckError::Contract(refused)) => Ok(Err(refused)),
            Err(unreadable) => Err(anyhow::Error::new(unreadable)),
        }
    };
    match tokio::time::timeout(PEOPLE_READ_TIMEOUT, read).await {
        Ok(Ok(Ok(network))) => {
            tracing::info!("People runtime serves ProofOfInk");
            Ok(network)
        }
        Ok(Ok(Err(refused))) => Err(refused).with_context(|| format!("People at {url}")),
        Ok(Err(error)) => {
            tracing::warn!(
                people_rpc = url,
                error = format!("{error:#}"),
                "People runtime unreachable; starting without the ProofOfInk check"
            );
            Ok(None)
        }
        Err(_) => {
            tracing::warn!(
                people_rpc = url,
                timeout_secs = PEOPLE_READ_TIMEOUT.as_secs(),
                "People runtime unreachable; starting without the ProofOfInk check"
            );
            Ok(None)
        }
    }
}
