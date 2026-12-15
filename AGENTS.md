# AGENTS.md

Operating contract for coding agents in this repo. Keep this file lean and operational —
project narrative, architecture, and specs live in `docs/` and are linked below. Read the relevant
doc before non-trivial work.

## Orientation

Device Uniqueness Backend — a **Rust** backend that proves a device is a distinct physical device
and registers a device name for it on Polkadot's People Chain, built as isolated services. It is a
reference implementation, not a hardened production build (see `README.md`). Context lives in docs,
not here:

- **Overview, glossary, recipes, recurring duties, release steps, access list** → `docs/maintainers.md`
- **Architecture, scope, service boundaries, naming, and data-flow invariants** → `docs/architecture.md`
- **Public API reference** → `docs/api-reference/`
- **Deploy / operations** → `docs/operations.md`

## Keeping docs current

The **code is the source of truth**; the docs must be kept in sync with it. When a change alters behavior, architecture, service boundaries, naming, or invariants, update the matching doc in the **same change**, not later:

- Architecture, scope, service boundaries, naming, or data-flow invariants → `docs/architecture.md`.
  It carries **no delivery status** (no "exists"/"pending"/"in flight", no dated demo notes) — it
  describes the system as designed, so only a design change touches it.
- Deploying it, running it, or diagnosing it → `docs/operations.md`.
- How a maintainer works on it (recipes, feature flags, recurring duties, the release flow, external
  access) → `docs/maintainers.md`.
- The docs' diagrams (state machines, sequences, the topology) are SVGs in `docs/diagrams/`, each
  exported from the `.html` beside it. A change to a state, transition, route or service updates the
  diagram that draws it, not just the prose around it: edit the `.html`, then re-export the `.svg`
  with `just diagrams` (`scripts/export_svg.py`, vendored from the diagram-design skill; it exports
  with system fonts because GitHub renders the SVG through `<img>`, which loads no web fonts).
  Never hand-edit the `.svg`.
- Commands, conventions, config, workspace layout, or gotchas → this file.
- **Public HTTP surface** (routes, request/response fields, status codes, examples) → the API reference is **generated from the code**, not hand-written. Annotate the handler with `#[utoipa::path(...)]` and its bodies with `#[derive(ToSchema)]`; register new handlers in the `paths(...)` list and new types in `components(schemas(...))` in `crates/<service>/src/openapi.rs`; then run `just openapi` and commit the regenerated `docs/api-reference/{openapi.json,index.html}` in the same change. Never hand-edit those two files (a test enforces this — see Gotchas). Edit the page **design** in `docs/api-reference/template.html` (the `<!--@NAV-->` / `<!--@ENDPOINTS-->` placeholders are filled by the generator).

If a change makes a doc wrong, fix the doc (or flag the drift) in the same change instead of leaving it stale.

## Workspace

Thirteen crates today (plans may add more independently-deployable service crates):

- `dub` — **the single deployable binary**. Every service and worker is a *role* of this one
  process (`dub --role device-attestation-api`; `dub --list-roles` prints all eight
  — and `--list-merged-roles` the
  small topology's `all-in-one`). Process wiring only, no
  domain logic: each role module holds that service's former `main` body and enters the service
  crate through its library `routes()` / `run()`. Also serves `--healthcheck` (a GET on this
  container's own `/readyz`, so an image needs no `curl`) and `GET /api/v1/version` (`src/version.rs`,
  merged onto every HTTP role, with the live People `spec_name` where the role holds a People
  connection; it is here, not in `http-common`, so a new `DUB_GIT_COMMIT` recompiles
  only `dub`). Adding a role means adding it to
  `ROLES` **and** to compose — `scripts/verify_role_split.sh` fails if those disagree. Also holds `src/routes.rs`, **the route table**: the ownership map that
  `gateway/Caddyfile` proxies, in Rust, which `--role all-in-one` serves so a consumer can run the
  whole API with no edge. `all-in-one` is accepted by `--role` but deliberately **absent from
  `--list-roles`** (it holds every secret in one process), so the gate rejects it in any manifest.
  **Two topologies**: standard (eight workloads, six on polkadot-test, whose People runtime has no
  `ProofOfInk`) and small (`all-in-one` + the three workers, two on polkadot-test). They
  are mutually exclusive and the compose file here runs the standard one —
  `docs/architecture.md` "Deployment topologies" has the threat model,
  `docs/operations.md` "Choosing a topology" the operator view.
- `chain-types` — what the services share about the chains: the subxt configs (`PeopleConfig`,
  `AssetHubConfig`) and the transaction-extension tuples they sign with. **No generated API and no
  vendored metadata**: every read and call resolves by name against the live runtime
  (`subxt::dynamic` plus local `DecodeAsType` types), so one build serves every network, and the
  deployment's endpoints pick it. Never key behaviour on a network name or `spec_name`
  (paseo-next-v2 and previewnet report the same one); detect a runtime's shape from its metadata.
  Also holds `contract`: the types a role's chain contract is written in, the
  boot-time check, and the transaction-extension coverage check. The contracts
  themselves live in the service crates, beside the code that reads or calls the
  items; anything new a change reads or calls goes into its role's contract in
  the same change.
- `chain-client` — reconnecting People Chain connection + the chain-writer signing key (`WriterSigner`); product-agnostic transport shared by the services.
- `jwt-verify` — the cross-service auth contract: JWKS parsing, Ed25519 signing and verification, claims. It holds **both** halves, but only `device-attestation` is given `JWT_ED25519_SECRET`, so it is the only process that can construct the issuer; every other service builds a verifier from public key material alone. (The crate name predates the issuer moving in.)
- `http-common` — shared axum primitives: the one JSON error envelope every service renders (`{error}`, plus a `fields` array of `{field, message}` on per-field validation failures), the JWT extractor, rate limiter, health, middleware stack, the `bearer_jwt` OpenAPI scheme every `ApiDoc` installs (`openapi::BearerJwt`), Google service-account access tokens (`google`, for Play Integrity and FCM), and fail-fast env helpers; consumed by device-attestation, invite-tickets, turn, notifications and username-indexer. Also holds the two things **every** process installs: the metrics exporter (`metrics::spawn`) and the log subscriber (`telemetry::init`).
- `device-attestation` — the device attestation service (lib + the `voucher-mint` CLI; roles `device-attestation-api`, `device-attestation-chain-writer`, and the `registration-queue` advancer — with `QUEUE_ENABLED` on, its promotion is the only queue exit: down, claims park as `QUEUED` and the writer raises a stranded-queue warning).
- `username-indexer` — device-name indexer + search service.
- `invite-tickets` — synchronous invitation-credential claim service, the route the shipping apps call (lib; roles `invite-tickets-api` and `invite-tickets-pool`). `all-in-one` mounts it only when `INVITE_TICKETS_DATABASE_URL` is set.
- `turn` — stateless TURN credential issuer over a selectable provider (`TURN_PROVIDER`): **Cloudflare Realtime TURN** (default — one credential fetched per request, last good response cached for the duration of an outage) or a self-hosted **coturn** relay (credential computed locally from a shared HMAC secret). Only the selected provider's env vars are read, and setting `TURN_SECRET` while the provider is `cloudflare` is refused at boot. Lib; role `turn-api`. No DB; when proof issuance is enabled, each environment's process maintains a read-only root cache from its own People Chain.
- `notifications` — thin `/api/v1/notify` relay (verify-only Ed25519 JWT, stateless, DB-free, per-subject rate limited; role `notify-relay`) with optional iOS APNs + Android FCM providers.
- `apidoc-gen` — dev-only tool (not deployed) that renders the committed API reference from the service crates' `#[utoipa::path]` annotations. Run via `just openapi`.
- `routegen` — dev-only tool (not deployed) that renders the committed edge config from `dub`'s route table. Run via `just routes`.
- `chain-fixtures` — test-only (a dev-dependency, never in a binary): recorded People and Asset Hub
  metadata, one per runtime shape the services branch on (`People::ALL`, `AssetHub::ALL`), and
  `mock::client`, an `OnlineClient` over a mock RPC that runs offline. A test that depends on a
  runtime's shape names the fixture with that shape, or loops over `ALL`. Two shapes are derived in
  code from a recorded blob (`People::ConsumersOnly`, which no chain runs yet, and
  `AssetHub::LimitsInStorage`, the gateway limits in an unset `Optional` entry). The crate docs hold
  the command that records a blob; add one only when a test needs a shape the others lack.

Each service's boundary, persistence, endpoints, and data-flow invariants are in `docs/architecture.md`.

## Commands

- `just check` — the fast offline gate: fmt `--check` + `clippy -D warnings` + `cargo test --workspace`.
- `just test-live-db` (also `just test-live`) — the deterministic Postgres gate: 13 suites / 55 ignored tests against a per-run isolated Compose project. CI runs it after `just check`; run both before declaring done.
- `just test-live-chain` — optional Postgres + live People Chain suites; external RPC availability keeps it outside the merge/release gate.
- `just chain-contract` — every role's chain contract (`dub::chain_contracts`) against the chains `PEOPLE_RPC_URL` / `ASSET_HUB_RPC_URL` name, without starting a role; `CHAIN_CONTRACT_SKIP_ROLES` drops roles the deployment does not run. The nightly `chain-contract` workflow runs it per reference deployment (paseo-next-v2, previewnet, polkadot-test); also outside the merge gate. A new role goes into `dub::chain_contracts::every_role()` or `CHAIN_FREE_ROLES` — a test fails until it does.
- `just test-live-providers` — optional credentialed APNs/FCM smokes; runs only the providers configured in the environment and fails if neither is configured.
- `just coverage-db` — canonical deterministic coverage (offline + Postgres). `just coverage-full` additionally merges the optional live-chain suites.
- `just run` / `just run-writer` / `just run-notify` — run a role locally (`cargo run -p dub -- --role <name>`).
- Single test: `cargo test -p device-attestation <name>` (or `-p chain-types`, `-p username-indexer`).
- `just deny` — `cargo-deny` audit; **not** in `just check`, needs `cargo install cargo-deny`.
- `just routes` — regenerate the committed edge config (the `(routes)` snippet in `gateway/Caddyfile`) from `crates/dub/src/routes/table.rs`. The same table also emits Traefik rules via `table::chart_routes()` for anyone fronting the services with Traefik; that one is not a committed artifact.
- `just diagrams` — re-export every `docs/diagrams/*.svg` from the `.html` beside it (`scripts/export_svg.py`, stdlib Python only).
- `just openapi` — regenerate the committed API reference (`docs/api-reference/openapi.json` + `index.html`) from the `#[utoipa::path]` annotations. Run after any change to a route, request/response type, status code, or example.
- Images: **ONE image, `$IMAGE_REPO:$IMAGE_TAG`** (`docker-bake.hcl`, one target).
  `docker buildx bake all` builds it from one `cargo build -p dub`. What makes a container a given
  service is its role — compose `command: ["--role", "<svc>"]` — never a different image. The image
  carries `ENTRYPOINT ["dub"]` and **no `CMD`**, so an argument-less container fails loudly instead
  of defaulting into somebody's service. The build context excludes `.git`, so the commit that
  `/api/v1/version` reports comes from the `DUB_GIT_COMMIT` build arg; `image.yml` and `release.yml`
  set it from their checkout, and a build without it reports `commit: null`.
  `scripts/verify_role_split.sh` (in `check.yml`) fails if a compose service names a role
  `dub --list-roles` does not accept, if a role is claimed by more than one or by none, if a
  service name and its role disagree, if the services drift onto different image references, or if a
  `CMD` reappears in the Dockerfile.
  **Publishing** is `image.yml` alone, to `docker.io/paritytech/device-uniqueness-backend`
  (overridable with the `PUBLIC_IMAGE_REPO` repository variable, which `release.yml` also probes;
  `DOCKERHUB_USER`/`DOCKERHUB_PASSWORD` secrets). Its `plan` job picks the lane from the event: a
  PR builds amd64 and pushes nothing; a push to `main` pushes the **commit image**
  `YYYYMMDD-HHMMSS-<shortsha>` (amd64 + arm64) — that shape is what Parity's internal
  deployment promotes on, so nothing else may mint it; a `v*` tag push pushes the **release
  image** `<tag>` for both architectures, also tagged `<tag>-testnet` and `<tag>-polkadot` (the
  names releases had while each network had its own image; they will be dropped); a
  `workflow_dispatch` (`tag`, `ref`) builds any ref under any other tag. The image is the same for
  every network. Every pushing lane pushes by digest and joins one manifest list, then inspects
  what was published (one binary, `dub` entrypoint, no `CMD`, eight roles). The registry build
  cache lives at `buildcache-main-<arch>` and only `main` writes it.
- Config gates, both in `check.yml` and reachable as `just verify-config`:
  `verify_compose_boundaries.sh` (compose secret allowlists) and `verify_role_split.sh` (one image,
  every service's `--role`, plus the release exporter shape).
- Releasing: bump `[workspace.package] version` in `Cargo.toml`, add the matching `## [X.Y.Z]`
  section to `CHANGELOG.md`, merge, tag `vX.Y.Z`, then dispatch `release.yml` manually. The workflow
  refuses a tag that disagrees with either the manifest or the changelog. Pushing the tag (with
  git — a tag created through the API starts no workflow) starts `image.yml`, which publishes the
  `<tag>` image; let it finish before dispatching `release.yml`, which pins the compose bundles
  (one preset per reference deployment, paseo-next-v2 and polkadot-test) to it only when it is
  pullable and otherwise ships bundles that build from source. The release goes up as a
  **pre-release**; polkadot-pop-e2e's Release Gate then runs against it (previewnet and
  paseo-next-v2 forks at their live runtimes, the gate commit pinned in `release.yml`, `uses:`
  and `gate_ref` together), and only a pass promotes it to a full, latest release. A red gate leaves
  it a pre-release — `docs/operations.md` "Release Gate" says what to do. **Record the runtimes the release
  was tested against in that changelog section** — the People and Asset Hub `spec_name` /
  `spec_version` per deployment from the last green `chain-contract` run (its summary lists
  them; dispatch it on the release commit if the last run is stale) — because the notes are
  generated from that section, so this is the only place they are written.
- `just dev-secrets` — write a fresh JWT seed + public key (and a `TURN_SECRET` under `coturn`) into `.env`, creating it from `.env.example` if missing; also replaces values an older `.env.example` published. `--force` rotates.
- Local stack: `docker network create dub-edge` once, `just dev-secrets`, then `docker compose up`
  (Postgres + `device-attestation-api` + `device-attestation-chain-writer` + `username-indexer` + its own Postgres).
  All env vars in `.env.example`. Nothing publishes a host port: add
  `-f docker-compose.yml -f docker-compose.debug.yml` to republish them on `127.0.0.1`.
- Edge: its own project, so environment restarts never touch it. Locally:
  `GATEWAY_ADDRESS=http://localhost EDGE_HTTP_PORT=8000 EDGE_HTTPS_PORT=8443 docker compose -f gateway/docker-compose.yml -p edge up -d`,
  then curl `127.0.0.1:8000` with a `Host:` header.
- Metrics and logs: their own compose project. `docker network create dub-metrics` once, then
  `docker compose -f observability/docker-compose.yml -p observability up -d`
  (Prometheus + Loki + Alloy + Grafana). **Grafana on `127.0.0.1:3000` is the
  entry point** (dashboard `dub-overview`, anonymous read-only); Prometheus UI
  on `127.0.0.1:9091`, Alloy's on `127.0.0.1:12345`. Every process exports
  metrics on 9090 over that network only; scrape targets live in
  `observability/prometheus.yml`. Logs need no per-service wiring: Alloy
  discovers containers through a read-only Docker socket and labels them from
  Docker metadata, so a service only has to emit `LOG_FORMAT=json`.

## Conventions (beyond rustfmt/clippy defaults)

- Workspace lints: `unsafe_code = "forbid"`, clippy `uninlined_format_args = warn` → inline format args (`"{v:?}"`, not `"{}", v`).
- **Errors:** domain enums via `thiserror` (`ConfigError`, `JwtError`, `InsertError`, …); HTTP maps through `http::error::AppError` (`impl IntoResponse`). `anyhow` only in the bin `main`s, never in library public APIs.
- **sqlx is runtime-checked** — queries use `sqlx::query(...)` with bound `$n` params; there are **no** `query!`/`query_as!` macros and **no `.sqlx` cache**. Do not add compile-time SQL macros or `cargo sqlx prepare`; deterministic runtime database suites run separately in CI.
- **Migrations auto-run** via `sqlx::migrate!("./migrations")` in `db::connect` on every boot (advisory-locked, safe across replicas). Don't run them by hand; add schema as new `crates/<service>/migrations/*.sql`.
- **Config is fail-fast** (`Config::from_env`): required vars (e.g. `DEVICE_ATTESTATION_DATABASE_URL`, `JWT_ED25519_SECRET`, `PEOPLE_RPC_URL`, `ASSET_HUB_RPC_URL`, `ATTESTER_ACCOUNT`) have no defaults and abort startup if missing/malformed. Don't add fallbacks for them.
- **No committed fallback for a secret, verify key or chain endpoint** — not in code, and not in `docker-compose.yml` (pass through as `KEY: ${KEY:-}`; `verify_compose_boundaries.sh` enforces it for the keys in its `NO_DEFAULT_KEYS`). `.env.example` ships the JWT seed, its public key and `TURN_SECRET` blank (`just dev-secrets` fills them); it keeps the dev signer SURIs (`//Alice`, `//Bob`) and chain endpoints for local use, and `release.yml` blanks the SURIs in the release bundle. Values once published as dev defaults are refused at boot by `http_common::config::reject_dev_secret`; if you ever publish another, add it to that denylist and to `$devSecrets` in `helm/templates/_helpers.tpl`. Test fixtures use their own values (e.g. `[7u8; 32]`), never the old dev seed.
- **Per-service config keys are namespaced.** The database URLs are `DEVICE_ATTESTATION_` / `INDEXER_` / `INVITE_TICKETS_DATABASE_URL` and the rate limits `INVITE_TICKETS_` / `TURN_RATE_LIMIT[_WINDOW_SECS]` — a bare `DATABASE_URL` used to name several different Postgres instances, so `all-in-one` would have wired services to each other's databases. The names these keys used to have — the bare `DATABASE_URL` / `RATE_LIMIT[_WINDOW_SECS]`, and `IDENTITY_DATABASE_URL` for the service that used to be `identity-service` — were read for one release with a deprecation `WARN` and are no longer read at all: an environment setting only an old name fails fast at boot. `verify_compose_boundaries.sh` asserts each credential reaches only its own services and that nothing is left on a bare name. `BIND_ADDR` and `PEOPLE_RPC_URL` stay shared — one listener, one chain.
- Module layout: `foo.rs` + optional `foo/` children (no new `foo/mod.rs`); short `lib.rs` (docs + lints + `pub mod` + curated re-exports); doc every `pub` item.
- **Every role starts the same two lines**: `http_common::telemetry::init("<service>")` then `http_common::metrics::spawn("<service>")`, as the first two lines of its `run()`, with its OWN service name — both are process-global and `metrics::spawn` sets `service` as a global label, so hoisting either into `main` would relabel every scrape target. Don't build a subscriber in a role. Logs are aggregated, so prefer structured fields (`tracing::warn!(reservation_id, %error, "…")`) over interpolated message text — the field is queryable, the sentence is not. Don't add the service/environment name as a field: the log shipper labels those.

## Configuration

All vars + dev defaults are in `.env.example` (compose auto-loads `.env`).
Non-obvious: `AUTH_ENABLED=false` is the current **M0 mode** — platform attestation is a **no-op**
(a JWT is still issued and the sr25519 account proof still verified); `ENFORCE_AUTH` toggles soft
(log-only) vs hard rejection. `LOG_FORMAT` defaults to `text` in the binaries and `json` in
compose — containers ship to Loki, `just run` is read by a human.

## Gotchas / forbidden

- **Don't run migrations manually** — auto-applied on boot.
- **Don't scale `device-attestation-chain-writer`** past one instance (nonce lane). `registration-queue` is also single-instance (its lease guards promotion order and doubles as the queue's liveness signal).
- **Don't add `.sqlx` / `query!` compile-time SQL** — runtime-checked by design.
- **Don't hand-edit `docs/api-reference/openapi.json` or `index.html`** — both are generated by `just openapi`; the `apidoc-gen` `committed_artifacts_are_in_sync` test (part of `just check`) fails if they're stale. Change the annotations (content) or `template.html` (design), then regenerate.
- **Don't hand-edit the route table between the `generated:route-table` markers** in `gateway/Caddyfile`. That region is rendered by `just routes` from the ONE table in `crates/dub/src/routes/table.rs`, which is also what `--role all-in-one` serves; `routegen`'s `committed_artifacts_are_in_sync` test (part of `just check`) fails if it is stale. Change the table, run `just routes`, and commit both together.
- **Run `just check` and `just test-live-db` before declaring done** — CI runs both on push/PR. `cargo-deny` is separate (`just deny`).
- **Don't add `ports:` to `docker-compose.yml`** — the edge container is the only thing that
  publishes on the host (enforced by `scripts/verify_compose_boundaries.sh`). Local port access
  goes in `docker-compose.debug.yml`, loopback-only.
- **Don't widen the observability project's ports past `127.0.0.1`, and don't edit the Grafana
  dashboard in the UI** — Grafana/Prometheus/Alloy are tunnel-only (same script enforces it), and
  the dashboard is provisioned read-only from
  `observability/grafana/dashboards/dub-overview.json`. Change the file, restart Grafana.
- **Don't push, tag, or cut a release without explicit consent.** Operations live in `docs/operations.md`; releasing is a manual `workflow_dispatch`.
- **`device-attestation-api` blocks on the People Chain RPC at startup** — no reachable RPC, no boot.
