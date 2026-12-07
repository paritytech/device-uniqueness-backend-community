// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::Arc;

use chain_types::{AssetHubConfig, PeopleConfig};
use subxt::backend::CombinedBackend;
use subxt::error::OnlineClientError;
use subxt::ext::futures::StreamExt as _;
use subxt::OnlineClient;
use subxt_rpcs::client::{ReconnectingRpcClient, RpcClient};
use tokio::task::AbortHandle;

#[derive(Debug, thiserror::Error)]
/// A chain that could not be reached, or whose metadata would not load.
pub enum ConnectError {
    /// The websocket never came up.
    #[error("connecting to {chain} at {url}")]
    Transport {
        /// Which chain, for the message.
        chain: &'static str,
        /// The endpoint dialled.
        url: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The connection came up but the runtime metadata would not load.
    #[error("building the {chain} client at {url}")]
    Client {
        /// Which chain, for the message.
        chain: &'static str,
        /// The endpoint dialled.
        url: String,
        #[source]
        source: subxt::error::OnlineClientError,
    },
}

/// The task that drives a client's `chainHead_v1_follow` subscription.
#[derive(Clone)]
pub struct BackendDriver(#[allow(dead_code)] Arc<DriverTask>);

impl std::fmt::Debug for BackendDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendDriver").finish_non_exhaustive()
    }
}

/// Aborts the driver task on drop, unless [`DriverTask::detach`]ed.
struct DriverTask(Option<AbortHandle>);

impl DriverTask {
    fn detach(mut self) {
        self.0 = None;
    }
}

impl Drop for DriverTask {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

/// A connected chain client.
pub struct Connection<T: subxt::Config> {
    pub client: OnlineClient<T>,
    pub rpc: RpcClient,
    pub driver: BackendDriver,
}

/// Connect to a People Chain RPC and load its metadata.
pub async fn connect(url: &str) -> Result<OnlineClient<PeopleConfig>, ConnectError> {
    let (client, _, driver) = connect_as::<PeopleConfig>(
        url,
        "People Chain",
        Some(chain_types::vendored_spec_version()),
    )
    .await?;
    driver.detach();
    Ok(client)
}

/// [`connect`], also handing back the RPC client the online client was built
/// on and the [`BackendDriver`] that owns the connection.
pub async fn connect_with_rpc(url: &str) -> Result<Connection<PeopleConfig>, ConnectError> {
    Ok(connection(
        connect_as::<PeopleConfig>(
            url,
            "People Chain",
            Some(chain_types::vendored_spec_version()),
        )
        .await?,
    ))
}

/// Connect to an Asset Hub RPC and load its metadata.
pub async fn connect_asset_hub(url: &str) -> Result<OnlineClient<AssetHubConfig>, ConnectError> {
    let (client, _, driver) = connect_as::<AssetHubConfig>(url, "Asset Hub", None).await?;
    driver.detach();
    Ok(client)
}

/// [`connect_asset_hub`], also handing back the RPC client and the
/// [`BackendDriver`] that owns the connection.
pub async fn connect_asset_hub_with_rpc(
    url: &str,
) -> Result<Connection<AssetHubConfig>, ConnectError> {
    Ok(connection(
        connect_as::<AssetHubConfig>(url, "Asset Hub", None).await?,
    ))
}

fn connection<T: subxt::Config>(
    (client, rpc, driver): (OnlineClient<T>, RpcClient, DriverTask),
) -> Connection<T> {
    Connection {
        client,
        rpc,
        driver: BackendDriver(Arc::new(driver)),
    }
}

async fn connect_as<T: subxt::Config + Default>(
    url: &str,
    chain: &'static str,
    vendored_spec_version: Option<u32>,
) -> Result<(OnlineClient<T>, RpcClient, DriverTask), ConnectError> {
    let client_error = |source| ConnectError::Client {
        chain,
        url: url.to_string(),
        source,
    };
    let rpc = reconnecting_rpc_client(url, chain).await?;
    let (backend, mut driver) = CombinedBackend::<T>::builder()
        .build(rpc.clone())
        .await
        .map_err(|e| client_error(OnlineClientError::CannotBuildCombinedBackend(e)))?;
    let task = DriverTask(Some(
        tokio::spawn(async move {
            while let Some(res) = driver.next().await {
                if let Err(error) = res {
                    tracing::debug!(chain, %error, "chain backend driver error");
                }
            }
        })
        .abort_handle(),
    ));
    let client = OnlineClient::<T>::from_backend(Arc::new(backend))
        .await
        .map_err(client_error)?;
    report_runtime_version(&client, chain, url, vendored_spec_version).await;
    Ok((client, rpc, task))
}

/// Log what the live runtime is at connect. Warn when it has
/// moved past the metadata the codegen was built from.
async fn report_runtime_version<T: subxt::Config>(
    client: &OnlineClient<T>,
    chain: &'static str,
    url: &str,
    vendored_spec_version: Option<u32>,
) {
    let at_block = match client.at_current_block().await {
        Ok(at_block) => at_block,
        Err(error) => {
            tracing::warn!(
                chain,
                url,
                ?error,
                "could not read the live runtime version"
            );
            return;
        }
    };
    let spec_version = at_block.spec_version();
    let transaction_version = at_block.transaction_version();
    let opt_spec_name = live_spec_name(at_block.metadata_ref());
    let spec_name = opt_spec_name.as_deref().unwrap_or("unknown");

    match vendored_spec_version {
        Some(vendored) if vendored != spec_version => tracing::warn!(
            chain,
            url,
            spec_name,
            spec_version,
            transaction_version,
            vendored_spec_version = vendored,
            network = chain_types::NETWORK,
            vendored_metadata = chain_types::METADATA_FILE,
            "live runtime and the vendored metadata disagree; refresh \
             vendored_metadata, or check this build's DUB_NETWORK names the \
             network this node belongs to — until then any signed call \
             whose types changed is rejected as not compatible with the live \
             chain"
        ),
        _ => tracing::info!(
            chain,
            url,
            spec_name,
            spec_version,
            transaction_version,
            "connected to the chain"
        ),
    }
}

/// The runtime's `spec_name`, from the `System::Version` constant of the live
/// metadata. `None` when the runtime does not expose it in that shape: it only
/// labels the connect log, so a miss is not an error.
fn live_spec_name(metadata: &subxt::Metadata) -> Option<String> {
    use subxt::dynamic::At as _;
    use subxt::ext::scale_decode::DecodeAsType as _;

    let version = metadata
        .pallet_by_name("System")?
        .constant_by_name("Version")?;
    let value =
        subxt::dynamic::Value::decode_as_type(&mut version.value(), version.ty(), metadata.types())
            .ok()?;
    // `spec_name` is a newtype around a string (`RuntimeString`, `Cow<str>`),
    // which decodes as a one-field composite: unwrap until the string.
    let mut name = value.at("spec_name")?;
    loop {
        if let Some(name) = name.as_str() {
            return Some(name.to_owned());
        }
        match &name.value {
            subxt::ext::scale_value::ValueDef::Composite(inner) if inner.len() == 1 => {
                name = inner.values().next()?;
            }
            _ => return None,
        }
    }
}

async fn reconnecting_rpc_client(
    url: &str,
    chain: &'static str,
) -> Result<RpcClient, ConnectError> {
    let rpc_client = ReconnectingRpcClient::builder()
        .build(url)
        .await
        .map_err(|source| ConnectError::Transport {
            chain,
            url: url.to_string(),
            source: Box::new(source),
        })?;
    Ok(RpcClient::new(rpc_client))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::Duration;

    use anyhow::Context as _;
    use jsonrpsee_core::server::RpcModule;
    use jsonrpsee_server::{ServerBuilder, ServerHandle};
    use subxt_rpcs::rpc_params;

    use super::*;

    #[test]
    fn the_spec_name_is_read_from_the_metadata() {
        for fixture in chain_fixtures::People::ALL {
            assert_eq!(
                live_spec_name(&fixture.metadata()).as_deref(),
                Some(fixture.spec_name()),
                "{fixture:?}"
            );
        }
        for fixture in chain_fixtures::AssetHub::ALL {
            assert_eq!(
                live_spec_name(&fixture.metadata()).as_deref(),
                Some(fixture.spec_name()),
                "{fixture:?}"
            );
        }
    }

    #[tokio::test]
    async fn reconnecting_rpc_client_recovers_after_server_restart() -> anyhow::Result<()> {
        let (server, url) = TestRpcServer::start(None).await?;
        let rpc = reconnecting_rpc_client(&url, "test RPC").await?;

        let first: String = rpc.request("ping", rpc_params![]).await?;
        assert_eq!(first, "pong");

        server.stop().await?;
        let addr = url
            .strip_prefix("ws://")
            .context("test RPC URL should be ws://")?
            .parse::<SocketAddr>()?;
        let (_server, _) = TestRpcServer::start(Some(addr)).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let second = tokio::time::timeout(
            Duration::from_secs(5),
            rpc.request::<String>("ping", rpc_params![]),
        )
        .await??;
        assert_eq!(second, "pong");

        Ok(())
    }

    #[tokio::test]
    async fn failed_client_build_closes_its_connection() -> anyhow::Result<()> {
        let server = ServerBuilder::default()
            .max_connections(1)
            .build(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await?;
        let url = format!("ws://{}", server.local_addr()?);
        let mut module = RpcModule::new(());
        module.register_method(
            "rpc_methods",
            |_, _, _| serde_json::json!({ "methods": ["chainHead_v1_follow"] }),
        )?;
        module.register_subscription(
            "chainHead_v1_follow",
            "chainHead_v1_followEvent",
            "chainHead_v1_unfollow",
            |_, pending, _, _| async move {
                if let Ok(sink) = pending.accept().await {
                    sink.closed().await;
                }
            },
        )?;
        let _handle = server.start(module);

        for attempt in 0..3 {
            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                connect_as::<PeopleConfig>(&url, "test chain", None),
            )
            .await
            .with_context(|| {
                format!("dial {attempt} never got a connection: the earlier one leaked")
            })?;
            assert!(
                matches!(outcome, Err(ConnectError::Client { .. })),
                "dial {attempt} should reach the server and fail building the client",
            );
        }
        Ok(())
    }

    struct TestRpcServer {
        handle: ServerHandle,
    }

    impl TestRpcServer {
        async fn start(addr: Option<SocketAddr>) -> anyhow::Result<(Self, String)> {
            let addr = addr.unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into());
            let server = ServerBuilder::default().build(addr).await?;
            let addr = server.local_addr()?;
            let mut module = RpcModule::new(());
            module.register_async_method("ping", |_, _, _| async { "pong" })?;
            let handle = server.start(module);

            Ok((Self { handle }, format!("ws://{addr}")))
        }

        async fn stop(self) -> anyhow::Result<()> {
            self.handle.stop()?;
            self.handle.stopped().await;
            Ok(())
        }
    }
}
