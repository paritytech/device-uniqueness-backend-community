# Maintainer handbook

Welcome. If you're reading this, you're probably about to look after the Device
Uniqueness Backend (DUB): keeping it building, keeping it working with the
chains it talks to, cutting releases, and being the person who can answer "why
does it do that?". This page assumes you know Rust and Docker and nothing about
the project.

It won't repeat the other documents. It gives you the shape of the system in a
few minutes, tells you where each kind of answer lives, and walks through the
work that comes back week after week.

| If you need… | Read |
| --- | --- |
| The mental model, the vocabulary and the routine work | this page |
| Why the system is shaped this way, and the rules the code must keep | [architecture.md](architecture.md) |
| How to deploy, run, monitor and repair it | [operations.md](operations.md) |
| The HTTP API (generated from the code) | [api-reference/](api-reference/) |
| Commands, conventions and gotchas, in short form | [AGENTS.md](../AGENTS.md) |
| What changed in each release | [CHANGELOG.md](../CHANGELOG.md) |

---

## Contents

- [The system in five minutes](#the-system-in-five-minutes)
- [Glossary](#glossary)
- [A tour of the repository](#a-tour-of-the-repository)
- [Feature flags](#feature-flags)
- [How a change gets in](#how-a-change-gets-in)
- [Recipes](#recipes)
- [Recurring duties](#recurring-duties)
- [When a chain runtime changes](#when-a-chain-runtime-changes)
- [Cutting a release](#cutting-a-release)
- [Access a maintainer needs](#access-a-maintainer-needs)

---

## The system in five minutes

A phone app wants to give its user a name on Polkadot's People Chain, and it
wants to be sure one physical phone can't farm a pile of names. DUB is the
backend between the app and the chains. Here's what happens:

1. The phone proves it's a genuine device running the genuine app, through
   Apple App Attest, Android Play Integrity or Android key attestation. In
   return it gets a JWT.
2. With that JWT it claims a device name such as `alice.07`. DUB checks the
   claim, stores it, and later writes it to the chains on the user's behalf,
   paying the fees itself.
3. A few smaller services sit around that core because apps like this need
   them anyway: device-name search, invitation tickets, TURN credentials for
   WebRTC calls, and a push notification relay.

DUB doesn't run a chain, and it doesn't prove that someone is a unique
*person*. Device uniqueness is one signal among several.

### The big picture

![System map of one environment: the Caddy edge in front of five HTTP services, three singleton workers and three Postgres databases, with signed transactions and reads against People Chain and Asset Hub](diagrams/system-map.svg)

Solid arrows into a chain are transactions the backend signs and pays for.
Dotted ones are reads. Three things in this picture will save you a lot of
confusion later:

- Only `device-attestation-api` can mint a JWT. Every other service just
  verifies tokens with the public key. A script in CI enforces this boundary
  and the other secret boundaries, so it holds even when someone forgets.
- Registration is asynchronous. The API stores the claim and answers `202`
  straight away, and the chain writer puts it on chain afterwards. If you want
  to know how far a claim has got, look at its database row. The row is the
  source of truth, and the chain is reconciled to it.
- Three processes must never run twice: the chain writer, the queue advancer
  and the ticket pool. Each one either signs transactions from a single
  account or guards an ordering, and two copies would fight over nonces.

### One binary, many roles

There's one Rust binary, `dub`, and one container image. What turns a container
into a particular service is its argument, for example `dub --role turn-api`.
`dub --list-roles` prints the eight roles.

There's also a ninth role, `all-in-one`, which serves all five HTTP services
from one process for small deployments. It's left out of `--list-roles` on
purpose, because it puts every secret in the same process. The trade-off is
explained in [Deployment topologies](architecture.md#deployment-topologies).

### The life of a registration

![Registration part 1, intake: the app gets a JWT, checks availability and posts a signed claim; device-attestation-api stores it as QUEUED or RESERVED and answers 202](diagrams/registration-lifecycle-a.svg)

![Registration part 2, on chain: the queue promotes QUEUED rows; the chain writer submits PeopleLite.attest to People, records ASSIGNED, then reserves the name on Asset Hub](diagrams/registration-lifecycle-b.svg)

![Registration part 3, searchable: Asset Hub emits NameReserved, username-indexer projects the labels, and the app finds the name through search](diagrams/registration-lifecycle-c.svg)

That's the happy path. Each step also has its edge cases: retries, reorgs,
duplicate claims, runtime upgrades. They're all written down, with the reason
behind each one, in
[architecture.md](architecture.md#registration-from-claim-to-chain).

---

## Glossary

These are the words you'll meet in the code, the logs and the docs. Where a
term has two names, use the first one.

| Term | Meaning |
| --- | --- |
| **device name** | The name a device registers, `base.NN`, e.g. `alice.07`. Always say *device name* in prose. The code, API and database still spell it `username` (`/api/v1/usernames`, `username_reservations`, `username-indexer`); treat those as identifiers, not vocabulary. |
| **base** | The part before the dot (`alice`). |
| **discriminator** (digits) | The two digits after the dot. `01`–`99` are offered; `00` never is. A base with all 99 taken is `EXHAUSTED`. |
| **devicehood** | The status a registered device gets on People: proof that it is a distinct device. |
| **personhood** | Proof that an account belongs to a unique human. DUB does not issue it. |
| **reserved name** (full name) | An optional personhood name without digits (`alice`) that a claim can reserve at the same time, sent as `dotns.reservedUsername`. If the chain refuses it, the whole registration fails, which is why intake checks it first. |
| **candidate** | The on-chain account the device name is registered *for*. Proven by `candidateSignature`. It is deliberately not the same as the JWT subject. |
| **JWT subject** | The per-install auth key the device logged in with. Used for rate limits and abuse caps, never as the beneficiary. |
| **attester** (attester authority) | The on-chain account, `ATTESTER_ACCOUNT`, that vouches for registrations. Published at `GET /api/v1/attester`; clients sign against it. |
| **signer** | The hot key the writer signs with. Either the attester itself or a delay-0 `Any` proxy of it. It must be funded on both chains. |
| **outbox** | The `username_reservations` table: one row per claim, which the writer moves through its states. |
| **People half / dotNS half** | The two independent state machines on one outbox row: `status` (registration on People) and `dotns_status` (the label on Asset Hub). |
| **lane** | The writer's submission loop for one chain: the **People lane** and the **dotNS lane**. Each owns one nonce sequence. |
| **nonce lane** | A (signing account, chain) pair. Only one process may ever submit on each. |
| **dotNS** | The Polkadot naming system on Asset Hub. `DotnsGateway` is the pallet DUB calls (`reserve_name`); the contracts behind it (`DotnsPopController`, `DotnsRegistrar`) run on `pallet_revive`. |
| **device-name label / full-name label** | What Asset Hub records per account in `DotnsGateway::AccountNames`: the device name (on-chain field `lite`) and, optionally, the personhood name (on-chain field `full`). |
| **registration queue** | An optional throttle on free registrations, ordered by the subject's balance group (1–4). |
| **voucher** | A single-use key the operator mints with the `voucher-mint` CLI. It skips the device gates and the queue (`INSTANT`). |
| **PoUD** | Proof of unique device: the per-device checks at claim time (Apple DeviceCheck on iOS, Widevine evidence on Android). |
| **M0 mode** | `AUTH_ENABLED=false`. Platform attestation is skipped, but a JWT is still issued and the account proof is still checked. This is the default in `.env.example`. |
| **DIM / invitation ticket** | A Proof-of-Ink invitation. `invite-tickets` hands out pre-registered ticket keypairs. `ProofOfInk` is the only DIM. |
| **ring-VRF proof** | An anonymous membership proof. `turn-api` accepts one instead of a JWT on `/api/v1/turn/issue-with-proof`. |
| **PoC** (proof of compute) | An optional hashing puzzle that anonymous callers solve before they can search. |
| **chain contract** | The list of pallets, calls, storage items and so on that a role relies on. The role checks it when it connects. |
| **runtime shape** | Which variant of a runtime a chain runs (e.g. whether `attest` still takes the device name). The code detects it from metadata, never from a network name. |
| **environment** (`ENV_ID`) | One deployment's set of services, e.g. `paseo-next-v2`. Several can share a host and an edge. |
| **topology** | Standard (one process per service) or small (`all-in-one` plus the workers). |

---

## A tour of the repository

```text
crates/
  dub/                  the binary: --role dispatch, route table, /api/v1/version, chain_contracts
  device-attestation/   auth, claims, availability, outbox, queue, chain writer, voucher-mint CLI
  username-indexer/     Asset Hub projection, search, proof-of-compute
  invite-tickets/       ticket claim API + keypair pool
  turn/                 TURN credential issuer (Cloudflare or coturn), ring-VRF proof route
  notifications/        APNs / FCM relay
  chain-types/          chain configs, extension tuples, chain-contract types and checks
  chain-client/         reconnecting RPC client, signer, batched reads, adaptive batch size
  jwt-verify/           JWT issue/verify, JWKS
  http-common/          error envelope, JWT extractor, rate limiter, health, telemetry, metrics
  chain-fixtures/       recorded runtime metadata + mock RPC (tests only)
  apidoc-gen/           renders docs/api-reference (dev tool, `just openapi`)
  routegen/             renders the gateway route table (dev tool, `just routes`)
gateway/                the edge: Caddyfile (route table is generated) + its compose project
observability/          Prometheus, Loki, Alloy, Grafana + the dashboard JSON
helm/                   reference Kubernetes chart (not deployed by this repo)
scripts/                CI gates, live-test runner, dev secrets, environment reset
docs/                   this handbook, architecture, operations, API reference
```

Most of the interesting code is in `device-attestation`. If you want to read
your way in, these are good places to start:

| To understand… | Start at |
| --- | --- |
| How a process becomes a role | `crates/dub/src/roles.rs`, `crates/dub/src/main.rs` |
| Which service owns which URL | `crates/dub/src/routes/table.rs` |
| The auth handshake | `crates/device-attestation/src/auth/token.rs` |
| A device-name claim | `crates/device-attestation/src/usernames/register.rs` |
| The outbox states and queries | `crates/device-attestation/src/chain/outbox.rs` |
| The chain writer | `crates/device-attestation/src/chain/writer/` (`engine.rs`, `people.rs`, `dotns.rs`, `pipeline/`) |
| What each role needs from each chain | `crates/dub/src/chain_contracts.rs` and the `contract` modules it gathers |
| The schema | `crates/<service>/migrations/*.sql` (applied automatically at boot) |
| Every config variable | `.env.example`, which documents each one |

---

## Feature flags

Most of what differs between one deployment and another is behind a flag. The
defaults below are the ones in `.env.example`.

| Flag | Default | Read by | What turning it on does |
| --- | --- | --- | --- |
| `AUTH_ENABLED` | `false` | device-attestation-api | Verifies platform attestation at `/auth/token`. Off is M0 mode. |
| `ENFORCE_AUTH` | `false` | device-attestation-api | With `AUTH_ENABLED`, rejects failed attestation (`403`) instead of only logging it. |
| `QUEUE_ENABLED` | `false` | api **and** writer (must match) | Free claims wait as `QUEUED` until `registration-queue` promotes them. |
| `INTAKE_PAUSED` | `false` | device-attestation-api | `POST /usernames` answers `503`, so the outbox drains. Used before a People runtime upgrade. |
| `REGISTRATION_VOUCHERS_ENABLED` | `false` | device-attestation-api | Accepts `lifetimePoUDVoucher` for an `INSTANT` claim. |
| `DEVICE_CHECK_IOS_ENABLED` | `false` | device-attestation-api | Apple DeviceCheck: one free claim per iOS device. |
| `WIDEVINE_DEDUP_ENABLED` / `_ENFORCE` | `false` | device-attestation-api | Android device-evidence check: log only, then enforce. |
| `DOTNS_SETTLE_ENABLED` | `false` | writer | Writer pays to settle pending dotNS claims (costs the signer funds). |
| `SPECULATIVE_INDEXING_ENABLED` | `true` | username-indexer | Indexes unfinalized blocks so new names are searchable sooner. |
| `POC_ENABLED` | `false` | username-indexer | Anonymous search needs a solved proof-of-compute puzzle. |
| `TURN_PROOF_ENABLED` | `false` | turn-api | Mounts `/api/v1/turn/issue-with-proof` (ring-VRF instead of JWT). |
| `TURN_PROVIDER` | `cloudflare` in code, `coturn` in `.env.example` | turn-api | Which TURN backend mints credentials. |
| `METRICS_ENABLED` | `true` | every role | The Prometheus exporter on `:9090`. |

`QUEUE_ENABLED` is the one to be careful with. The API and the writer both read
it, and if they disagree, rows either get stranded or drained behind the API's
back.

---

## How a change gets in

![How a change gets in: regenerate the API reference and route table when they change, update the docs, run just check and just test-live-db, then open a pull request](diagrams/change-workflow.svg)

On every pull request and every push to `main`, CI (`.github/workflows/check.yml`) runs the
offline gate, the Helm render checks, the Postgres suites and the dependency
audit. The API reference and the edge route table are both generated, and each
has a test that fails when it's stale, so CI will catch you if you forget to
regenerate either one.

Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`,
`chore:`). We're still pre-1.0, so a breaking change bumps the **minor**
version.

---

## Recipes

These are the changes you'll make most often, with every place each one has to
touch. Several of the steps are backed by a test or a CI script, so if you miss
one you'll usually find out quickly.

### Add or change an HTTP endpoint

1. Write the handler in the crate of the service that owns the route, and
   annotate it with `#[utoipa::path(...)]`. Derive `ToSchema` on its bodies.
2. Register it in that crate's `src/openapi.rs` (`paths(...)` and
   `components(schemas(...))`).
3. If it's a new path prefix, add it to `crates/dub/src/routes/table.rs` and
   run `just routes`. The Helm `Ingress` keeps its own copy by hand, so update
   that too.
4. Run `just openapi` and commit the regenerated `docs/api-reference/`.

### Add a configuration variable

1. Read it in the service's `config.rs`. Required values have **no** default
   and stop the service at boot when they're missing. Never add a fallback for
   a secret, key or endpoint.
2. If more than one service could mean different things by the same name,
   prefix it with the service (`INVITE_TICKETS_DATABASE_URL`, not
   `DATABASE_URL`).
3. Document it in `.env.example`.
4. Pass it through in `docker-compose.yml` to the services that need it
   (`KEY: ${KEY:-}` for secrets). If it's a secret, add it to the allowlists in
   `scripts/verify_compose_boundaries.sh`.
5. Add it to the workload's `env`, `secretKeys` or `optionalSecretKeys` in
   `helm/values.yaml`.

### Read or call something new on a chain

1. Add the item (pallet, call with argument names, storage entry with key
   count, constant, event or runtime API) to the role's **chain contract**,
   next to the code that uses it.
2. Read it dynamically by name, into a local type that derives `DecodeAsType`.
   Nothing is generated from metadata.
3. Check the contract's test against the recorded runtimes in
   `chain-fixtures` still passes. If the item only exists in a runtime shape no
   fixture covers, record one. The command is in
   `crates/chain-fixtures/src/lib.rs`.
4. Run `just chain-contract` against the live chains you care about.

### Add a role

1. Add the role module to `crates/dub`, its name to `ROLES`, and a match arm
   for it in `roles::run()`. A name in `ROLES` without an arm builds fine and
   only fails when the role is started.
2. Add it to `dub::chain_contracts::every_role()`, or to `CHAIN_FREE_ROLES` if
   it doesn't touch a chain. A test fails until you do.
3. Add a compose service with the same name as the role.
   `scripts/verify_role_split.sh` fails if the two disagree.
4. The first two lines of its `run()` are
   `http_common::telemetry::init("<service>")` and
   `http_common::metrics::spawn("<service>")`, with its own service name.
5. Add a scrape target in `observability/prometheus.yml` and a workload in the
   Helm chart.

### Add a database migration

Add a new file to `crates/<service>/migrations/`, named the way that crate's
existing ones are: `NNNN_description.sql` in `device-attestation` and
`invite-tickets`, `YYYYMMDDHHMMSS_description.sql` in `username-indexer`. It
runs on the next boot, under an advisory lock, and you should never run migrations by hand.

There's no rolling back by deploying an older image: sqlx refuses to start
against a schema newer than it knows. So take a backup before releasing a
migration that drops anything.

### Change a diagram in the docs

Each diagram is `docs/diagrams/<name>.svg`, exported from
`docs/diagrams/<name>.html`. Edit the HTML. It's plain inline SVG, so any
editor works and a browser shows you the result. Then regenerate the SVGs with
`just diagrams`, which runs `scripts/export_svg.py` (plain Python, no
dependencies) over every diagram.

Don't edit the `.svg` by hand, because the next export overwrites it. And keep
identifiers in the diagram (status values, role names, routes) spelled exactly
as they are in the code, since that's what people search for.

### Change the Grafana dashboard

Edit `observability/grafana/dashboards/dub-overview.json`, **increment its
`version`**, and restart Grafana. If you forget the version bump, Grafana
quietly keeps showing the old dashboard.

---

## Recurring duties

| How often | What | Where |
| --- | --- | --- |
| Every morning | Check the nightly **chain-contract** run is green. A red run means a runtime upgrade changed something a role uses; see the next section. | `.github/workflows/chain-contract.yml` (runs 03:17 UTC) |
| Every pull request | Keep `check.yml` green, including the `cargo-deny` audit. | GitHub Actions |
| When an advisory appears | Bump the dependency, or justify an exception in `deny.toml`. | `just deny` |
| Before each runtime upgrade on a network you support | Read the upgrade's changes to `PeopleLite`, `Resources`, `DotnsGateway`, `ProofOfInk`, `Utility`, `Proxy`, and the transaction extensions. | [When a chain runtime changes](#when-a-chain-runtime-changes) |
| Before each release | Record the runtimes it was tested against in `CHANGELOG.md`. | [Cutting a release](#cutting-a-release) |
| When a test network is wiped | Operators re-provision chain accounts and reset the outbox. | [After a chain wipe](operations.md#after-a-chain-wipe) |
| When you bump the Rust toolchain | `rust-toolchain.toml` pins the version. Bump it on purpose, and fix any new clippy lints in the same change. | |

---

## When a chain runtime changes

DUB depends on chains it doesn't control, and their runtimes get upgraded
underneath it. To cope with that, one build works on every network: every read
and call is resolved by name against the live runtime, and each role checks its
chain contract when it connects. So when a runtime is upgraded, one of two
things happens:

1. **It changes nothing DUB uses.** You don't have to do anything.
2. **It changes something DUB uses.** The nightly `chain-contract` run goes red
   and names each affected item. Running roles carry on until they're
   restarted, and a restarted role refuses to start. Two parts park instead of
   stopping: the writer's dotNS lane and `turn-api`'s ring roots.

Here's how to handle the second case:

![When the chain-contract run goes red: a new shape gets a fixture, code and contract for both shapes; a new extension goes into chain-types; a removed item needs a decision; then release before the upgrade](diagrams/runtime-upgrade.svg)

Two kinds of upgrade need more than a code change:

- **`PeopleLite.attest` drops the device name** (payload version `1` → `2`).
  Rows signed in the old format can't land on the new runtime, and only the
  client can re-sign them. Operators have to drain the outbox first; see
  [Draining the outbox for a People runtime upgrade](operations.md#draining-the-outbox-for-a-people-runtime-upgrade).
- **The dotNS gateway limits change** (validity window, batch weight). Deploy a
  writer that reads the new shape first, then drain the dotNS backlog. The
  details are in the [dotNS gateway lane](operations.md#dotns-gateway-lane-asset-hub)
  section.

One rule to keep in mind: never base behaviour on a network name or
`spec_name`, because two networks report the same one. Detect the shape from
metadata instead.

---

## Cutting a release

![Cutting a release in seven steps: bump the version, add the changelog section with tested runtimes, merge, tag and push, let image.yml publish the image, dispatch release.yml, get the GitHub Release](diagrams/release-flow.svg)

1. Bump `[workspace.package] version` in `Cargo.toml`.
2. Add a `## [X.Y.Z]` section to `CHANGELOG.md`. The release notes are
   generated from it, so this is the only place they get written. **List the
   runtimes the release was tested against**: the People and Asset Hub
   `spec_name` / `spec_version` for each reference deployment, taken from the
   summary of the last green `chain-contract` run. If that run is stale,
   dispatch a new one on the release commit.
3. Merge.
4. Tag with git and push the tag. Don't create the tag through the GitHub API:
   that doesn't start any workflow. The push starts `image.yml`, which
   publishes the `<tag>` image.
5. Once that run has finished, dispatch `release.yml` for the tag. It refuses a
   tag that disagrees with `Cargo.toml` or the changelog, and it only pins the
   compose bundles to the image if the image can be pulled.

Nothing gets pushed, tagged or released unless someone has explicitly decided
to do it.

---

## Access a maintainer needs

The code is public, but some of what you need to look after it isn't. When
maintenance changes hands, go through this list and make sure every item has a
current holder.

| What | Why | Where it is referenced |
| --- | --- | --- |
| Write access to the GitHub repository, and membership of the code-owner team | Merging, tagging, dispatching workflows | `.github/CODEOWNERS` |
| Docker Hub credentials for the image repository | `image.yml` publishes with them | `DOCKERHUB_USER` / `DOCKERHUB_PASSWORD` secrets, `PUBLIC_IMAGE_REPO` variable |
| A contact for each reference network (paseo-next-v2, previewnet, polkadot-test) | Upgrade schedules, wipes, attester allowance, proxy setup | [Chain prerequisites](operations.md#chain-prerequisites) |
| The attester authority and signer keys of any deployment you operate | Rotating or re-funding the writer | [Config and secret rotation](operations.md#config-and-secret-rotation) |
| The inviter account of any deployment running invite-tickets | Topping up `AvailableInvites` | [Failure modes](operations.md#invite-tickets) |
| Cloudflare Realtime TURN account (if used) | `TURN_API_TOKEN` / `TURN_KEY_ID` | [TURN](architecture.md#turn) |
| Apple developer account (App Attest, DeviceCheck, APNs) and Google Cloud project (Play Integrity, FCM) of the shipping apps | Keys and credentials for attestation and push | `.env.example` |
| The canonical device-name registration spec | The client contract the write path follows | [External references](architecture.md#external-references) |
