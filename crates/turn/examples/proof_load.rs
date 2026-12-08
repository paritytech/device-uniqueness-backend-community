// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Load-test `POST /api/v1/turn/issue-with-proof` with many players at once.
//!
//! Two halves, run as separate processes so the server can be held to the CPU
//! a pod gets while the players are not:
//!
//! ```sh
//! cargo build --release -p turn --example proof_load
//! B=./target/release/examples/proof_load
//! # one "pod": 20% of a core, as `turn-api` is deployed with 0.2 CPU
//! systemd-run --user --scope -p CPUQuota=20% $B serve --port 18080 &
//! systemd-run --user --scope -p CPUQuota=20% $B serve --port 18081 &
//! $B fire --targets http://127.0.0.1:18080,http://127.0.0.1:18081 \
//!     --players 10000 --spread-ms 0
//! ```
//!
//! `serve` runs the real `turn` routes (coturn provider, so no network) with
//! the proof route on and its root cache seeded with a ring built from fixed
//! seeds; `fire` builds the same ring, so its proofs verify there. Every
//! player starts within `--spread-ms` and redeems a proof the way the shipping
//! app does: up to 3 tries, retrying a timeout or a 5xx after 1 s and then 2 s
//! (each ×0.75–1.25), a 5 s timeout per try and a 15 s budget overall. The
//! report counts players left without credentials.
//!
//! Players share `--proofs` distinct provers, since making a ring proof costs
//! far more than verifying one. Verification cost does not depend on which
//! member proved, so the server's CPU load is the same as with one prover per
//! player; `serve` lifts the per-person rate limit so the sharing does not
//! turn into 429s.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context as _};
use turn::config::{Config, ProofConfig, ProviderConfig, PROOF_MAX_SKEW_SECS};
use turn::proof::message::Freshness;
use turn::proof::roots::{AcceptedRoot, PersonhoodCollection, Snapshot};
use verifiable::ring::ark_vrf::ring::SrsLookup as _;
use verifiable::ring::bandersnatch::{BandersnatchProverCache, BandersnatchVrfVerifiable};
use verifiable::ring::{ProverCache as _, RingDomainSize, StaticChunk};
use verifiable::GenerateVerifiable as _;

type Vrf = BandersnatchVrfVerifiable;
type Secret = <Vrf as verifiable::GenerateVerifiable>::Secret;
type Member = <Vrf as verifiable::GenerateVerifiable>::Member;
type Members = <Vrf as verifiable::GenerateVerifiable>::Members;

const DOMAIN: RingDomainSize = RingDomainSize::Domain11;
const PRODUCT: &str = "load.dot";
const PEOPLE_LITE_COLLECTION: &str =
    "0x706f703a706f6c6b61646f742e6e6574776f726b2f70656f706c652d6c697465";
const RING_INDEX: u32 = 0;
const REVISION: u32 = 1;

/// The shipping app's retry policy for this route.
const MAX_TRIES: usize = 3;
const BACKOFF_MS: [u64; 2] = [1_000, 2_000];
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_BUDGET: Duration = Duration::from_secs(15);

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let runtime = tokio::runtime::Runtime::new()?;
    match args.get(1).map(String::as_str) {
        Some("serve") => runtime.block_on(serve(&args)),
        Some("fire") => runtime.block_on(fire(&args)),
        _ => bail!("usage: proof_load serve [--port P] … | proof_load fire --targets URL,… …"),
    }
}

async fn serve(args: &[String]) -> anyhow::Result<()> {
    let port: u16 = parse(args, "--port", 18080)?;
    let provers: usize = parse(args, "--proofs", 128)?;
    let concurrency: usize = match arg(args, "--concurrency") {
        Some(raw) => raw.parse().context("--concurrency")?,
        None => std::thread::available_parallelism()
            .map(|cpus| cpus.get().saturating_sub(1).max(1))
            .unwrap_or(1),
    };
    let max_wait = Duration::from_millis(parse(args, "--max-wait-ms", 3000)?);
    let max_waiters: usize = parse(args, "--max-waiters", 1024)?;

    let (_, members) = ring_members(provers);
    let commitment = build_ring(&members);
    let key = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
    let config = Config {
        bind_addr: format!("127.0.0.1:{port}").parse()?,
        ttl_secs: 1800,
        provider: ProviderConfig::Coturn {
            secret: b"load-test-relay-secret".to_vec(),
            algorithm: turn::credentials::Algorithm::Sha1,
            realm: "example.org".to_string(),
            ice_servers: vec!["turn:turn.example.org:3478?transport=udp".to_string()],
        },
        jwt_verifier: jwt_verify::Verifier::from_public_key(None, key.verifying_key().as_bytes()),
        rate_limit: 1_000_000,
        rate_window: Duration::from_secs(60),
        proof: Some(ProofConfig {
            rpc_url: "ws://unused.invalid".to_string(),
            genesis: [7u8; 32],
            contexts: [(PRODUCT.to_string(), context())].into_iter().collect(),
            concurrency,
            max_wait,
            max_waiters,
        }),
    };
    let state = turn::AppState::new(config);
    state
        .proof
        .as_ref()
        .expect("proof enabled")
        .roots
        .get(PersonhoodCollection::PeopleLite)
        .set(Snapshot {
            domain: DOMAIN,
            roots: Arc::new(vec![AcceptedRoot {
                ring_index: RING_INDEX,
                revision: REVISION,
                members: commitment,
            }]),
        });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    eprintln!(
        "serving on {port}: concurrency {concurrency}, max wait {} ms, max waiters {max_waiters}",
        max_wait.as_millis()
    );
    axum::serve(listener, turn::routes(state)).await?;
    Ok(())
}

/// What happened to one player.
struct Outcome {
    /// Status of every try, `None` for a timeout or a connection error.
    tries: Vec<(Option<u16>, Duration)>,
    /// From the player's start until credentials arrived.
    served_after: Option<Duration>,
}

async fn fire(args: &[String]) -> anyhow::Result<()> {
    let targets: Vec<String> = arg(args, "--targets")
        .context("--targets URL[,URL…]")?
        .split(',')
        .map(|t| format!("{}/api/v1/turn/issue-with-proof", t.trim_end_matches('/')))
        .collect();
    let players: usize = parse(args, "--players", 10_000)?;
    let spread = Duration::from_millis(parse(args, "--spread-ms", 0)?);
    let provers: usize = parse(args, "--proofs", 128)?;

    eprintln!("building {provers} proofs…");
    let (secrets, members) = ring_members(provers);
    // Proofs stay valid while the timestamp is within the skew; stamp them
    // ahead so the whole run fits inside the window.
    let timestamp = now_unix() + PROOF_MAX_SKEW_SECS / 2;
    let message = Freshness::new(PROOF_MAX_SKEW_SECS).message(timestamp);
    let bodies: Vec<String> = std::thread::scope(|scope| {
        let chunks: Vec<_> = (0..provers)
            .collect::<Vec<_>>()
            .chunks(provers.div_ceil(16))
            .map(|chunk| chunk.to_vec())
            .map(|chunk| {
                let (secrets, members, message) = (&secrets, &members, &message);
                scope.spawn(move || {
                    chunk
                        .into_iter()
                        .map(|i| {
                            let opening = Vrf::open(DOMAIN, &members[i], members.iter().cloned())
                                .expect("member in ring");
                            let (proof, _) = Vrf::create(opening, &secrets[i], &context(), message)
                                .expect("proof");
                            body(&proof, timestamp)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        chunks
            .into_iter()
            .flat_map(|handle| handle.join().expect("prover thread"))
            .collect()
    });
    let bodies = Arc::new(bodies);
    let targets = Arc::new(targets);
    let client = reqwest::Client::builder().timeout(FETCH_TIMEOUT).build()?;

    eprintln!(
        "firing {players} players at {} target(s) within {} ms…",
        targets.len(),
        spread.as_millis()
    );
    let started = Instant::now();
    let tasks: Vec<_> = (0..players)
        .map(|player| {
            let (client, bodies, targets) = (client.clone(), bodies.clone(), targets.clone());
            let offset = if spread.is_zero() {
                Duration::ZERO
            } else {
                spread.mul_f64(rand::random::<f64>())
            };
            tokio::spawn(async move {
                tokio::time::sleep(offset).await;
                play(&client, &targets, &bodies[player % bodies.len()]).await
            })
        })
        .collect();
    let mut outcomes = Vec::with_capacity(players);
    for task in tasks {
        outcomes.push(task.await?);
    }
    let wall = started.elapsed();
    report(&outcomes, wall);
    Ok(())
}

/// One player: the app's retry loop around a single proof.
async fn play(client: &reqwest::Client, targets: &[String], body: &str) -> Outcome {
    let started = Instant::now();
    let mut tries = Vec::new();
    for attempt in 0..MAX_TRIES {
        let target = &targets[rand::random::<usize>() % targets.len()];
        let sent = Instant::now();
        let status = client
            .post(target)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .ok()
            .map(|response| response.status().as_u16());
        tries.push((status, sent.elapsed()));
        if status == Some(201) {
            return Outcome {
                tries,
                served_after: Some(started.elapsed()),
            };
        }
        let retryable = status.is_none_or(|code| code >= 500);
        let Some(&wait) = BACKOFF_MS.get(attempt) else {
            break;
        };
        let wait = Duration::from_millis(wait).mul_f64(0.75 + rand::random::<f64>() * 0.5);
        if !retryable || started.elapsed() + wait > RETRY_BUDGET {
            break;
        }
        tokio::time::sleep(wait).await;
    }
    Outcome {
        tries,
        served_after: None,
    }
}

fn report(outcomes: &[Outcome], wall: Duration) {
    let players = outcomes.len();
    let served: Vec<Duration> = outcomes.iter().filter_map(|o| o.served_after).collect();
    let mut by_status = std::collections::BTreeMap::<String, usize>::new();
    for (status, _) in outcomes.iter().flat_map(|o| &o.tries) {
        let key = status.map_or_else(|| "timeout/error".to_string(), |code| code.to_string());
        *by_status.entry(key).or_default() += 1;
    }
    let mut by_tries = [0usize; MAX_TRIES];
    for outcome in outcomes.iter().filter(|o| o.served_after.is_some()) {
        by_tries[outcome.tries.len() - 1] += 1;
    }
    let mut first_try: Vec<Duration> = outcomes
        .iter()
        .filter_map(|o| o.tries.first())
        .filter(|(status, _)| *status == Some(201))
        .map(|(_, latency)| *latency)
        .collect();

    println!("players                 {players}");
    println!("wall                    {:.1} s", wall.as_secs_f64());
    println!(
        "served                  {} ({:.1}%)",
        served.len(),
        100.0 * served.len() as f64 / players as f64
    );
    println!(
        "WITHOUT credentials     {} ({:.1}%)",
        players - served.len(),
        100.0 * (players - served.len()) as f64 / players as f64
    );
    for (i, count) in by_tries.iter().enumerate() {
        println!("  served on try {}       {count}", i + 1);
    }
    println!("requests by answer");
    for (status, count) in &by_status {
        println!("  {status:<21} {count}");
    }
    let mut served = served;
    println!("time to credentials     {}", percentiles(&mut served));
    println!("201 latency, first try  {}", percentiles(&mut first_try));
}

fn percentiles(samples: &mut [Duration]) -> String {
    if samples.is_empty() {
        return "-".to_string();
    }
    samples.sort();
    let at = |q: f64| samples[((samples.len() - 1) as f64 * q) as usize].as_secs_f64();
    format!(
        "p50 {:.2} s, p90 {:.2} s, p99 {:.2} s, max {:.2} s",
        at(0.5),
        at(0.9),
        at(0.99),
        at(1.0)
    )
}

fn ring_members(count: usize) -> (Vec<Secret>, Vec<Member>) {
    let secrets: Vec<Secret> = (0..count)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Vrf::new_secret(seed)
        })
        .collect();
    let members = secrets.iter().map(Vrf::member_from_secret).collect();
    (secrets, members)
}

fn build_ring(members: &[Member]) -> Members {
    let setup = BandersnatchProverCache::ring_setup(DOMAIN);
    let (_, pcs_params) = setup.verifier_key_builder();
    let mut intermediate = Vrf::start_members(DOMAIN);
    Vrf::push_members(&mut intermediate, members.iter().cloned(), |range| {
        (&pcs_params)
            .lookup(range)
            .map(|points| points.into_iter().map(StaticChunk).collect())
            .ok_or(())
    })
    .expect("members fit the ring");
    Vrf::finish_members(intermediate)
}

fn context() -> [u8; 32] {
    turn::proof::context::product_context(PRODUCT, 0)
}

fn body(proof: &[u8], timestamp: u64) -> String {
    serde_json::json!({
        "productId": PRODUCT,
        "collection": PEOPLE_LITE_COLLECTION,
        "proof": format!("0x{}", hex::encode(proof)),
        "ringIndex": RING_INDEX,
        "ringRevision": REVISION,
        "timestamp": timestamp,
    })
    .to_string()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn parse<T: std::str::FromStr>(args: &[String], flag: &str, default: T) -> anyhow::Result<T> {
    match arg(args, flag) {
        Some(raw) => raw
            .parse()
            .map_err(|_| anyhow::anyhow!("{flag} is not a valid value: {raw}")),
        None => Ok(default),
    }
}
