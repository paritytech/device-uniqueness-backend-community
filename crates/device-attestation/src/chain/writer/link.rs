// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::chain::asset_hub::{reserve_name_batch_cap, AssetHub, GatewayLimits, ValidityWindow};
use chain_types::contract::Contract;

use crate::chain::attest::AttestShape;
use crate::chain::contract;
use crate::chain::people::PeopleChain;
use crate::signature::{account_signature_form, AccountSignatureForm, DOTNS_PALLET, PEOPLE_PALLET};

pub(super) trait Link {
    type Chain;
    type Ctx: Copy;

    /// The chain this lane runs against, dialling if a retry is due. `None`
    /// while the lane is parked.
    async fn up(&mut self) -> Option<Self::Chain>;

    /// The lane's context for one pass with rows due. Read per pass, because
    /// the runtime can upgrade while the lane is connected.
    async fn ctx(&self, chain: &Self::Chain) -> anyhow::Result<Self::Ctx>;

    /// `ctx` failed with `reason`. A lane that parks on an unreadable runtime
    /// at dial time parks here too, so a runtime that turns unreadable while
    /// connected is not retried every pass behind a lane that still reads as
    /// connected.
    fn ctx_failed(&mut self, _reason: &str) {}

    /// The most calls the chain accepts in one of this lane's extrinsics, as
    /// `ctx` read it. `None` where only the configured maximum applies.
    fn batch_cap(_ctx: &Self::Ctx) -> Option<u16> {
        None
    }
}

/// The People lane's link: the chain, and the attester authority
/// (`ATTESTER_ACCOUNT`) that is `attest`'s origin, which the consumer
/// registration signature covers.
pub(super) struct PeopleLink(pub PeopleChain, pub [u8; 32]);

/// What the People runtime accepts at one pass.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct PeopleRuntime {
    /// The form the runtime accepts for the candidate signature.
    pub signature_form: AccountSignatureForm,
    /// The shape of `attest`'s consumer registration, which decides the
    /// payload version a row must carry to be submitted.
    pub attest_shape: AttestShape,
    /// The attester authority, the `verifier` the consumer registration
    /// signature covers.
    pub attester: [u8; 32],
}

impl Link for PeopleLink {
    type Chain = PeopleChain;
    type Ctx = PeopleRuntime;

    async fn up(&mut self) -> Option<PeopleChain> {
        Some(self.0.clone())
    }

    async fn ctx(&self, chain: &PeopleChain) -> anyhow::Result<PeopleRuntime> {
        let at = chain.online().at_current_block().await?;
        Ok(PeopleRuntime {
            signature_form: account_signature_form(at.metadata_ref(), PEOPLE_PALLET),
            attest_shape: AttestShape::try_from(at.metadata_ref())?,
            attester: self.1,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Window {
    pub window: ValidityWindow,
    pub attester: [u8; 32],
    /// The form the Asset Hub runtime accepts for the reservation signature.
    pub signature_form: AccountSignatureForm,
    /// How many `reserve_name` calls fit in one extrinsic at this pass.
    pub batch_cap: u16,
}

const DOTNS_RECONNECT_INTERVAL: Duration = Duration::from_secs(30);

/// The Asset Hub link. Parks and redials on its own schedule when the chain is
/// unreachable.
pub(super) struct DotnsLink {
    rpc_url: String,
    attester: [u8; 32],
    /// What the lane relies on in the Asset Hub runtime, checked at each dial.
    contracts: Vec<Contract>,
    connected: Option<AssetHub>,
    published: watch::Sender<Option<AssetHub>>,
    last_error: Option<String>,
    retry_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DotnsDial {
    Ready,
    Dial,
    Skip,
}

impl DotnsLink {
    fn dial_state(&self, now: Instant) -> DotnsDial {
        if self.connected.is_some() {
            return DotnsDial::Ready;
        }
        match self.retry_at {
            Some(at) if now < at => DotnsDial::Skip,
            _ => DotnsDial::Dial,
        }
    }

    fn record_dial_failure(&mut self, reason: String, now: Instant) -> bool {
        self.retry_at = Some(now + DOTNS_RECONNECT_INTERVAL);
        let is_new = self.last_error.as_deref() != Some(reason.as_str());
        if is_new {
            self.last_error = Some(reason);
        }
        is_new
    }

    fn record_dial_success(&mut self, chain: AssetHub) {
        self.published.send_replace(Some(chain.clone()));
        self.connected = Some(chain);
        self.last_error = None;
        self.retry_at = None;
    }
}

/// Dial Asset Hub, check `contracts`, and read the gateway limits and block
/// weights once, so a runtime this backend cannot use parks the lane with that
/// reason instead of failing every pass. The limits and weights are read again
/// on each pass.
async fn connect_asset_hub(
    url: &str,
    contracts: &[Contract],
) -> anyhow::Result<(AssetHub, GatewayLimits)> {
    let client = AssetHub::connect(url, contracts).await?;
    let limits = client.gateway_limits().await?;
    client.max_extrinsic_weight().await?;
    Ok((client, limits))
}

impl DotnsLink {
    /// `settle` adds what dotNS claim settlement relies on to the contract
    /// checked at each dial.
    pub(super) fn new(rpc_url: String, attester: [u8; 32], settle: bool) -> Self {
        let mut contracts = vec![contract::WRITER_ASSET_HUB];
        if settle {
            contracts.push(contract::WRITER_ASSET_HUB_SETTLE);
        }
        Self {
            rpc_url,
            attester,
            contracts,
            connected: None,
            published: watch::Sender::new(None),
            last_error: None,
            retry_at: None,
        }
    }

    /// Follow the connected Asset Hub client: `None` until the lane's first
    /// successful dial, then the latest client it connected.
    pub(super) fn subscribe(&self) -> watch::Receiver<Option<AssetHub>> {
        self.published.subscribe()
    }
}

impl Link for DotnsLink {
    type Chain = AssetHub;
    type Ctx = Window;

    async fn up(&mut self) -> Option<AssetHub> {
        let now = Instant::now();
        match self.dial_state(now) {
            DotnsDial::Skip => return None,
            DotnsDial::Ready => return self.connected.clone(),
            DotnsDial::Dial => {}
        }
        let rpc_url = self.rpc_url.clone();
        match connect_asset_hub(&rpc_url, &self.contracts).await {
            Ok((chain, limits)) => {
                tracing::info!(
                    asset_hub_rpc = %rpc_url,
                    max_validity_secs = limits.window.max_validity_secs,
                    max_future_skew_secs = limits.window.max_future_skew_secs,
                    "dotns lane connected"
                );
                metrics::gauge!("dub_dotns_lane_connected").set(1.0);
                self.record_dial_success(chain.clone());
                Some(chain)
            }
            Err(e) => {
                let reason = format!("{e:#}");
                if self.record_dial_failure(reason.clone(), now) {
                    tracing::warn!(
                        asset_hub_rpc = %rpc_url,
                        error = %reason,
                        retry_secs = DOTNS_RECONNECT_INTERVAL.as_secs(),
                        "dotns lane parked; People registration is unaffected"
                    );
                }
                metrics::gauge!("dub_dotns_lane_connected").set(0.0);
                None
            }
        }
    }

    async fn ctx(&self, chain: &AssetHub) -> anyhow::Result<Window> {
        // One block for the whole context, so a runtime upgrade enacted
        // mid-read cannot mix two runtimes' limits, weights and signature form.
        let at = chain.online().at_current_block().await?;
        let limits = AssetHub::gateway_limits_at(&at).await?;
        let max_extrinsic = AssetHub::max_extrinsic_weight_at(&at)?;
        let batch_cap = reserve_name_batch_cap(max_extrinsic, limits.contract_call_weight);
        record_limits(&limits, batch_cap);
        Ok(Window {
            window: limits.window,
            attester: self.attester,
            signature_form: account_signature_form(at.metadata_ref(), DOTNS_PALLET),
            batch_cap,
        })
    }

    fn batch_cap(ctx: &Window) -> Option<u16> {
        Some(ctx.batch_cap)
    }

    fn ctx_failed(&mut self, reason: &str) {
        let now = Instant::now();
        self.connected = None;
        if self.record_dial_failure(reason.to_string(), now) {
            tracing::warn!(
                asset_hub_rpc = %self.rpc_url,
                error = %reason,
                retry_secs = DOTNS_RECONNECT_INTERVAL.as_secs(),
                "dotns lane parked: its runtime context is unreadable; People registration is unaffected"
            );
        }
        metrics::gauge!("dub_dotns_lane_connected").set(0.0);
    }
}

/// Export the limits a pass read, so an alert can compare the age of the
/// oldest pending row with the signature window it has to land in.
fn record_limits(limits: &GatewayLimits, batch_cap: u16) {
    metrics::gauge!("dub_dotns_signature_validity_seconds")
        .set(limits.window.max_validity_secs as f64);
    metrics::gauge!("dub_dotns_future_skew_seconds").set(limits.window.max_future_skew_secs as f64);
    metrics::gauge!("dub_dotns_batch_cap").set(f64::from(batch_cap));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parked_dotns_lane_backs_off_and_logs_each_cause_once() {
        let t0 = Instant::now();
        let mut lane = DotnsLink::new("wss://example.invalid".to_string(), [0u8; 32], false);

        assert_eq!(lane.dial_state(t0), DotnsDial::Dial);

        assert!(lane.record_dial_failure("unreachable".to_string(), t0));
        assert_eq!(lane.dial_state(t0), DotnsDial::Skip);
        assert_eq!(
            lane.dial_state(t0 + DOTNS_RECONNECT_INTERVAL - Duration::from_secs(1)),
            DotnsDial::Skip
        );
        let t1 = t0 + DOTNS_RECONNECT_INTERVAL;
        assert_eq!(lane.dial_state(t1), DotnsDial::Dial);

        assert!(!lane.record_dial_failure("unreachable".to_string(), t1));
        assert_eq!(lane.dial_state(t1), DotnsDial::Skip);

        let t2 = t1 + DOTNS_RECONNECT_INTERVAL;
        assert!(lane.record_dial_failure("reserve_name shape mismatch".to_string(), t2));
        let t3 = t2 + DOTNS_RECONNECT_INTERVAL;
        assert!(lane.record_dial_failure("unreachable".to_string(), t3));
    }

    #[test]
    fn an_unreadable_context_parks_a_connected_lane() {
        let mut lane = DotnsLink::new("wss://example.invalid".to_string(), [0u8; 32], false);

        lane.ctx_failed("decoding DotnsGateway::Limits");

        assert!(lane.connected.is_none());
        let retry_at = lane.retry_at.expect("a parked lane has a redial time");
        assert_eq!(
            lane.dial_state(retry_at - Duration::from_secs(1)),
            DotnsDial::Skip
        );
        assert_eq!(lane.dial_state(retry_at), DotnsDial::Dial);
    }
}
