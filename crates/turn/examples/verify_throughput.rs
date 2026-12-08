// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Measure ring-VRF verification throughput, for sizing `turn-api`.
//!
//! Every `POST /api/v1/turn/issue-with-proof` costs one
//! `BandersnatchVrfVerifiable::validate`, and that call is the route's CPU
//! cost. This builds a ring, makes one proof, then verifies it repeatedly on
//! `--threads` OS threads, the way the route runs verifications on
//! `TURN_PROOF_CONCURRENCY` blocking threads.
//!
//! ```sh
//! cargo run --release -p turn --example verify_throughput -- \
//!     --domain 11 --threads 1 --iterations 200 [--members 8]
//! ```
//!
//! Run it under the CPU quota the pods get (for example
//! `docker run --cpus 0.2 …`) to read the number that deployment can serve.
//! Required cores for a burst = `requests / seconds / per_core_per_sec`.

use std::time::{Duration, Instant};

use anyhow::{bail, Context as _};
use verifiable::ring::ark_vrf::ring::SrsLookup as _;
use verifiable::ring::bandersnatch::{BandersnatchProverCache, BandersnatchVrfVerifiable};
use verifiable::ring::{ProverCache as _, RingDomainSize, StaticChunk};
use verifiable::GenerateVerifiable as _;

type Vrf = BandersnatchVrfVerifiable;
type Member = <Vrf as verifiable::GenerateVerifiable>::Member;
type Members = <Vrf as verifiable::GenerateVerifiable>::Members;

/// Default members in the test ring (`--members`). Verification cost
/// depends on the domain size, not on how many members the ring holds.
const RING_MEMBERS: usize = 8;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let domain = match arg(&args, "--domain").as_deref().unwrap_or("11") {
        "11" => RingDomainSize::Domain11,
        "12" => RingDomainSize::Domain12,
        "16" => RingDomainSize::Domain16,
        other => bail!("--domain must be 11, 12, or 16 (got {other})"),
    };
    let threads: usize = parse(&args, "--threads", 1)?;
    let iterations: usize = parse(&args, "--iterations", 200)?;
    let ring_members: usize = parse(&args, "--members", RING_MEMBERS)?;
    if threads == 0 || iterations == 0 || ring_members == 0 {
        bail!("--threads, --iterations and --members must be at least 1");
    }

    let secrets: Vec<_> = (0..ring_members)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Vrf::new_secret(seed)
        })
        .collect();
    let members: Vec<Member> = secrets.iter().map(Vrf::member_from_secret).collect();
    let commitment = build_ring(domain, &members);
    let context = turn::proof::context::product_context("bench.dot", 0);
    let message = [0u8; 32];
    let opening = Vrf::open(domain, &members[0], members.iter().cloned())
        .map_err(|_| anyhow::anyhow!("member not in ring"))?;
    let (proof, _alias) = Vrf::create(opening, &secrets[0], &context, &message)
        .map_err(|_| anyhow::anyhow!("proving failed"))?;

    // One untimed verification: the first call builds the verifier key.
    Vrf::validate(domain, &proof, &commitment, &context, &message)
        .map_err(|_| anyhow::anyhow!("the proof does not verify"))?;

    let started = Instant::now();
    let per_thread: Vec<Duration> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let started = Instant::now();
                    for _ in 0..iterations {
                        Vrf::validate(domain, &proof, &commitment, &context, &message)
                            .expect("verified once already");
                    }
                    started.elapsed()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("verification thread"))
            .collect()
    });
    let wall = started.elapsed();

    let total = threads * iterations;
    let mean = per_thread.iter().sum::<Duration>() / u32::try_from(total)?;
    println!("domain           {domain:?}");
    println!("ring members     {ring_members}");
    println!("threads          {threads}");
    println!("verifications    {total}");
    println!("wall             {:.3} s", wall.as_secs_f64());
    println!("per verification {:.2} ms", mean.as_secs_f64() * 1000.0);
    println!(
        "throughput       {:.1} /s",
        total as f64 / wall.as_secs_f64()
    );
    println!("per thread       {:.1} /s", 1.0 / mean.as_secs_f64());
    Ok(())
}

fn build_ring(domain: RingDomainSize, members: &[Member]) -> Members {
    let setup = BandersnatchProverCache::ring_setup(domain);
    let (_, pcs_params) = setup.verifier_key_builder();
    let mut intermediate = Vrf::start_members(domain);
    Vrf::push_members(&mut intermediate, members.iter().cloned(), |range| {
        (&pcs_params)
            .lookup(range)
            .map(|points| points.into_iter().map(StaticChunk).collect())
            .ok_or(())
    })
    .expect("members fit the ring");
    Vrf::finish_members(intermediate)
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn parse(args: &[String], flag: &str, default: usize) -> anyhow::Result<usize> {
    arg(args, flag).map_or(Ok(default), |raw| {
        raw.parse()
            .with_context(|| format!("{flag} must be a non-negative integer"))
    })
}
