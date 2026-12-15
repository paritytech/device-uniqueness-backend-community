default: check

# Fast offline gate — the same set check.yml's `offline` job runs, so a green
# `just check` means the same thing locally as in CI. (It drifted once: the
# deployment gates were added to CI only, and nothing here noticed.)
check: fmt-check lint test verify-config

# The deployment invariants: compose secret boundaries and one-service-one-image.
# Both offline.
verify-config:
    scripts/verify_compose_boundaries.sh
    scripts/verify_role_split.sh

# Write a fresh JWT seed and its public key into `.env` (created from
# `.env.example` if missing). No signing secret ships with a default, and
# published dev values are refused at boot. `just dev-secrets --force` rotates.
dev-secrets *ARGS:
    scripts/dev_secrets.sh {{ARGS}}

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

# Canonical deterministic live gate: 13 suites / 47 ignored tests against three
# per-run scratch Postgres containers. CI invokes the same script directly.
test-live: test-live-db

test-live-db:
    scripts/run_live_suites.sh db cargo test

# Optional external smokes, deliberately outside the merge/release gate.
test-live-chain:
    scripts/run_live_suites.sh chain cargo test

test-live-providers:
    scripts/run_live_suites.sh providers cargo test

# Every role's chain contract against the chains PEOPLE_RPC_URL and
# ASSET_HUB_RPC_URL name (what the nightly `chain-contract` workflow runs per
# deployment). CHAIN_CONTRACT_SKIP_ROLES=invite-tickets-api,invite-tickets-pool
# where People has no ProofOfInk.
chain-contract:
    cargo test -p dub --test chain_contract_live -- --ignored --nocapture

# Line coverage of the offline suite only (what `just check` runs). Needs
# cargo-llvm-cov (prebuilt releases: https://github.com/taiki-e/cargo-llvm-cov/releases)
# plus `rustup component add llvm-tools`.
coverage:
    cargo llvm-cov --workspace --summary-only

# Canonical deterministic coverage: offline + all DB-only live suites.
coverage-db: _coverage-offline
    scripts/run_live_suites.sh db cargo llvm-cov --no-report
    cargo llvm-cov report --summary-only

# Supplemental coverage including the mutable People Chain RPC suites. APNs / FCM
# smokes are never merged because they require operator credentials.
coverage-full: _coverage-offline
    scripts/run_live_suites.sh db cargo llvm-cov --no-report
    scripts/run_live_suites.sh chain cargo llvm-cov --no-report
    cargo llvm-cov report --summary-only

_coverage-offline:
    cargo llvm-cov clean --workspace
    cargo llvm-cov --no-report --workspace

# Dependency license/advisory audit (requires `cargo install cargo-deny`).
deny:
    cargo deny check

# Regenerate the committed edge config (the `(routes)` snippet in gateway/Caddyfile)
# from the ONE route table in crates/dub/src/routes/table.rs. The
# `committed_artifacts_are_in_sync` test in `just check` fails if it is stale, so
# run this after changing the table — and never hand-edit between the
# `generated:route-table` markers.
routes:
    cargo run -p routegen

# Regenerate the committed API reference (docs/api-reference/openapi.json + index.html)
# from the `#[utoipa::path]` annotations. The `committed_artifacts_are_in_sync` test
# in `just check` fails if these are stale, so run this after changing any route/DTO.
openapi:
    cargo run -p apidoc-gen

# Re-export every docs/diagrams/<name>.svg from the <name>.html beside it. System
# fonts, because GitHub renders the SVG through <img>, which loads no web fonts.
diagrams:
    for html in docs/diagrams/*.html; do python3 scripts/export_svg.py "$html" "${html%.html}.svg" --system-fonts; done

# Run the device-attestation-api service natively (needs Postgres reachable on localhost:
# `docker compose -f docker-compose.yml -f docker-compose.debug.yml up -d postgres`).
run:
    cargo run -p dub -- --role device-attestation-api

# Run the device-attestation-chain-writer worker (drains the reservation outbox onto People
# Chain). Needs Postgres reachable on localhost — same prerequisite as `run`.
run-writer:
    cargo run -p dub -- --role device-attestation-chain-writer

# Run the notifications relay (stateless /api/v1/notify).
run-notify:
    cargo run -p dub -- --role notify-relay
