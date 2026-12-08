// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Every role's chain contract against a live deployment.
//!
//! The nightly `chain-contract` workflow runs this once per reference
//! deployment; run it by hand with `just chain-contract`. It reads:
//!
//! - `PEOPLE_RPC_URL` and `ASSET_HUB_RPC_URL`, the deployment's two chains;
//! - `CHAIN_CONTRACT_DEPLOYMENT`, a label for the report (optional);
//! - `CHAIN_CONTRACT_SKIP_ROLES`, comma-separated roles the deployment does not
//!   run, such as `invite-tickets-api` and `invite-tickets-pool` where People
//!   has no `ProofOfInk`.
//!
//! It fails naming every item any role relies on that a chain lacks, with the
//! runtime's `spec_name` and `spec_version`. With `GITHUB_STEP_SUMMARY` set it
//! also writes the result there.

use std::fmt::Write as _;

use chain_types::contract::{self, Contract};
use dub::chain_contracts::{every_role, RoleContracts};
use subxt::OnlineClient;

/// One chain as the check saw it.
struct Runtime {
    chain: &'static str,
    spec_name: String,
    spec_version: u32,
    metadata: subxt::ArcMetadata,
}

async fn runtime<T: subxt::Config>(chain: &'static str, client: &OnlineClient<T>) -> Runtime {
    let at = client
        .at_current_block()
        .await
        .unwrap_or_else(|error| panic!("reading {chain}'s current block: {error}"));
    Runtime {
        chain,
        spec_name: chain_client::spec_name(client)
            .await
            .unwrap_or_else(|| "unknown".to_owned()),
        spec_version: at.spec_version(),
        metadata: at.metadata(),
    }
}

fn required(key: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("set {key} to the deployment's endpoint"))
}

/// The roles to check: every role, less the ones the deployment does not run.
fn roles(skip: &str) -> Vec<RoleContracts> {
    let skip: Vec<&str> = skip
        .split(',')
        .map(str::trim)
        .filter(|role| !role.is_empty())
        .collect();
    let roles = every_role();
    for role in &skip {
        assert!(
            roles.iter().any(|checked| checked.role == *role),
            "CHAIN_CONTRACT_SKIP_ROLES names {role}, which has no chain contract"
        );
    }
    roles
        .into_iter()
        .filter(|role| !skip.contains(&role.role))
        .collect()
}

/// One line per failed item, each naming the role and the runtime.
fn failures(role: &str, runtime: &Runtime, contracts: &[Contract]) -> Vec<String> {
    if contracts.is_empty() {
        return vec![];
    }
    match contract::check_all(&runtime.metadata, contracts) {
        Ok(()) => vec![],
        Err(error) => error
            .failures
            .into_iter()
            .map(|failure| {
                format!(
                    "{role} on {} ({} {}): {failure}",
                    runtime.chain, runtime.spec_name, runtime.spec_version
                )
            })
            .collect(),
    }
}

#[tokio::test]
#[ignore = "needs the deployment's People and Asset Hub RPC endpoints"]
async fn every_role_meets_its_chain_contract() {
    let deployment =
        std::env::var("CHAIN_CONTRACT_DEPLOYMENT").unwrap_or_else(|_| "this deployment".into());
    let roles = roles(&std::env::var("CHAIN_CONTRACT_SKIP_ROLES").unwrap_or_default());

    let people_url = required("PEOPLE_RPC_URL");
    let asset_hub_url = required("ASSET_HUB_RPC_URL");
    let people = chain_client::connect(&people_url)
        .await
        .unwrap_or_else(|error| panic!("connecting to People at {people_url}: {error}"));
    let asset_hub = chain_client::connect_asset_hub(&asset_hub_url)
        .await
        .unwrap_or_else(|error| panic!("connecting to Asset Hub at {asset_hub_url}: {error}"));
    let people = runtime("People", &people).await;
    let asset_hub = runtime("Asset Hub", &asset_hub).await;

    let mut all = Vec::new();
    let mut table = String::from("| role | result |\n| --- | --- |\n");
    for role in &roles {
        let mut failed = failures(role.role, &people, &role.people);
        failed.extend(failures(role.role, &asset_hub, &role.asset_hub));
        let result = if failed.is_empty() {
            "ok".to_owned()
        } else {
            format!("{} item(s) failed", failed.len())
        };
        let _ = writeln!(table, "| `{}` | {result} |", role.role);
        all.extend(failed);
    }

    let mut report = format!(
        "## Chain contract: {deployment}\n\n\
         People `{}` {} · Asset Hub `{}` {}\n\n{table}",
        people.spec_name, people.spec_version, asset_hub.spec_name, asset_hub.spec_version
    );
    if !all.is_empty() {
        report.push_str("\n```\n");
        for failure in &all {
            report.push_str(failure);
            report.push('\n');
        }
        report.push_str("```\n");
    }
    println!("{report}");
    if let Ok(path) = std::env::var("GITHUB_STEP_SUMMARY") {
        use std::io::Write as _;
        if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(path) {
            let _ = file.write_all(report.as_bytes());
        }
    }

    assert!(
        all.is_empty(),
        "{deployment}: {} item(s) the roles rely on are missing or changed shape:\n{}",
        all.len(),
        all.join("\n")
    );
}
