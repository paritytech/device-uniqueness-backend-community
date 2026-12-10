// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Context as _;

use invite_tickets::{db, routes, AppState, Config};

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

    // Read once and dropped: the claim path never touches the chain, but a
    // runtime without ProofOfInk cannot redeem a ticket, so refuse to serve one.
    let people = chain_client::connect(&config.people_rpc_url).await?;
    invite_tickets::chain::check_api(&people)
        .await
        .with_context(|| format!("People at {}", config.people_rpc_url))?;
    let network = crate::version::network(&people).await;
    drop(people);
    tracing::info!("People runtime serves ProofOfInk");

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
