# Device Uniqueness Backend

> [!WARNING]
> This open source code is provided for research, experimentation,
> and developer education only. This code has not been audited,
> is actively experimental, and may contain bugs, vulnerabilities, or incomplete
> features. Use at your own risk and obtain legal advice as appropriate - DYOR.
>
> Parity doesn’t deploy the code but may update it based on community feedback.
>
> If you experience problems with any product or service that was built
> on or deployed from this code, you should contact the third party who
> deployed the code in its amended form, not Parity.

A Rust backend that proves a device is a distinct physical device, and registers
a device name for it on Polkadot's People Chain — plus the sibling services a
consumer app tends to need around that. It is a **reference blueprint**: fork it,
point it at whichever network you want, deploy it under whatever name you want.

## What it does

Eight services (six on polkadot-test, whose People runtime has no invite
tickets — see [Choosing a network](docs/operations.md#choosing-a-network)),
each of which owns its Postgres database where it has one, and
each of which deploys independently behind a single-URL
[gateway](gateway/Caddyfile):

- **`device-attestation-api`** — the auth handshake (challenge → hardware
  attestation → JWT + refresh), device-name registration gated on device uniqueness
  (`POST /api/v1/usernames`, availability, queue status), the
  attester key, JWKS, health. Verifies Apple App Attest and Android Play
  Integrity / key attestation.
- **`device-attestation-chain-writer`** — a single-instance worker that drains
  the reservation outbox onto the chain.
- **`registration-queue`** — a single-instance queue advancer; while
  `QUEUE_ENABLED` is on, it is the only path out of the registration queue.
- **`username-indexer`** — a device-name projection with public prefix search,
  plus an optional proof-of-compute gate on that search. Finalized state is
  authoritative; the unfinalized window is indexed speculatively on top of it so
  a new registration is searchable a finality trail sooner.
- **`invite-tickets-api`** / **`invite-tickets-pool`** — synchronous
  invitation-ticket claim, and the keypair pool that keeps it stocked.
- **`turn-api`** — a stateless TURN credential issuer (Cloudflare Realtime TURN, or a self-hosted coturn relay).
- **`notify-relay`** — a stateless APNs / FCM push relay.

Plus **`voucher-mint`**, an operator CLI for minting registration vouchers
(deliberately not an HTTP surface).

Registration can additionally claim a **dotNS** label on Asset Hub, as a second
independent state machine alongside the People Chain registration.

![DUB overview: the app reaches the HTTP services through the edge; services keep claims in Postgres, single-instance workers sign transactions to People Chain and Asset Hub, and the services read both chains](docs/diagrams/readme-overview.svg)

The [maintainer handbook](docs/maintainers.md#the-system-in-five-minutes)
walks through it in five minutes, with the life of a registration end to end.

## What it does not do

- **It is not audited, and it is not a hardened production build.** See
  [Security](#security).
- **It does not run a chain.** It is a client of one, and it needs an attester
  account on that chain with an allowance and a funded signing proxy —
  prerequisites it cannot create for itself.
- **It does not issue personhood.** Device uniqueness is not proof of a person;
  it is one signal among several.
- **It does not ship deployment automation.** Docker Compose is the
  configuration contract. A reference Helm chart lives in [`helm/`](helm/) as a
  guide for Kubernetes deployers — templates and example overlays, no real
  environment values; see [operations.md](docs/operations.md#kubernetes-helm).

## One binary, every role

Every service and worker is a `--role` of the single `dub` binary. What makes a
container a given service is its role, not a different image:

```
dub --list-roles                       # all eight
dub --role device-attestation-api
```

## Quickstart

You need Docker with Buildx, and about ten minutes for the first compile.

```bash
git clone https://github.com/paritytech/device-uniqueness-backend-community.git
cd device-uniqueness-backend-community
cp .env.example .env

docker network create dub-edge dub-metrics   # once per host
docker buildx bake all                       # one cargo build, one image
docker compose up -d                         # nothing is published — the edge does that
```

Nothing binds a host port by default. To reach a service directly, layer the
loopback-only debug overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.debug.yml up -d
#   device-attestation 127.0.0.1:8080 · indexer :8081
#   turn :8084 · notify :8085 · invite-tickets :8083 (not on polkadot-test)

curl -fsS http://127.0.0.1:8080/readyz
```

Or run a single role natively: `just run` / `just run-writer` / `just run-notify`,
with environment from `.env.example`.

### The network you are starting from

Out of the box `.env.example` points at **Paseo Next v2**
(`wss://paseo-people-next-system-rpc.polkadot.io` and its Asset Hub), a public
test network that is wiped and re-spawned routinely, and uses the well-known
development keys `//Alice` and `//Bob`. That is enough for the stack to start
and for the read paths to work.

For anything past that you need, on whichever network you target:

- an **attester account** with an attestation allowance,
- a **funded signing key** authorized as that account's `Any`/delay-0 proxy,
- for invites, an inviter account holding `AvailableInvites` quota.

The same binary serves every network: it reads the People and Asset Hub
runtimes it connects to, and refuses to start a role whose chain lacks an item it
uses. The RPC endpoints pick the network. On polkadot-test, whose People
runtime has no `ProofOfInk`, also clear `COMPOSE_PROFILES` so the invite-tickets
services stay off; see [Choosing a network](docs/operations.md#choosing-a-network).

If you repoint `PEOPLE_RPC_URL`, point `ASSET_HUB_RPC_URL` at an Asset Hub on
the same network running the `signed_at` `reserve_name` in the same edit, and
set `PEOPLE_SS58_PREFIX` to that network's People prefix (`42` on paseo-next-v2
and previewnet, `0` on polkadot-test) — nothing fails on a wrong one, search
just renders accounts as another network's. The dotNS lane is not optional;
where the shape does not match, the writer parks the lane rather than
submitting.

[docs/operations.md](docs/operations.md) covers this from zero, including the
secret boundaries the compose file enforces and why they are worth keeping.

## Documentation

| | |
| --- | --- |
| **Taking over maintenance: start here** — overview, glossary, recipes, recurring duties, releases | [docs/maintainers.md](docs/maintainers.md) |
| Design, scope, service boundaries, data-flow invariants | [docs/architecture.md](docs/architecture.md) |
| Standing it up and running it | [docs/operations.md](docs/operations.md) |
| HTTP API reference (generated from the code) | [docs/api-reference/](docs/api-reference/) |
| Working notes: crate layout, conventions, gotchas | [AGENTS.md](AGENTS.md) |
| How to contribute | [CONTRIBUTING.md](CONTRIBUTING.md) |

A live reference deployment of this code runs at
<https://identity.parity-prod.parity.io> ([API reference](https://identity.parity-prod.parity.io/docs)).
It exists so the API is explorable without deploying anything. It is a test
deployment operated by Parity on a test network — do not build against it, and do
not expect it to be there.

## Develop

```bash
just check                 # fmt + clippy + workspace tests + the config gates
just test-live-db          # deterministic Postgres suites; also required by CI
just test-live-chain       # optional Postgres + live People Chain smokes
just test-live-providers    # optional credentialed APNs / FCM smokes
just coverage-db           # canonical offline + Postgres coverage report
just deny                  # dependency licence and advisory audit
just openapi               # regenerate docs/api-reference after route/DTO changes
just routes                # regenerate the gateway route table
```

`just openapi` and `just routes` produce **committed generated artifacts** — a
test in `just check` fails if either is stale. Never hand-edit them.

## Releases

**This repository publishes binaries and the container image.** Pushing a
`vX.Y.Z` tag builds the image (see "About the container image" below); the
[release workflow](.github/workflows/release.yml), dispatched manually for that
tag once the image is up, creates a GitHub Release. It starts as a pre-release
and becomes the latest release only after polkadot-pop-e2e's
[Release Gate](https://github.com/paritytech/polkadot-pop-e2e) has run the PoP
chain tests through it on forks of previewnet and paseo-next-v2. Each one attaches:

- `dub-<version>-<target>.tar.gz` — the single `dub` binary for
  `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and
  `aarch64-apple-darwin`, the same for every network;
- `dub-compose-<version>-<deployment>.tar.gz`, one each for `paseo-next-v2` and
  `polkadot-test` — `docker-compose.yml`, `.env.example` (already pointing at
  that deployment's chains) and the gateway config, so the stack stands up on a
  host with no source tree;
- `SHA256SUMS`, covering every asset above.

**Verifying a tagged build.** Download `SHA256SUMS` alongside the assets and run
`sha256sum -c SHA256SUMS`. To satisfy yourself the binaries are this source,
build them yourself: `docker buildx bake all` compiles the very same
`Dockerfile` stage the release exports from.

### About the container image

The public image at `docker.io/paritytech/device-uniqueness-backend` is
published from this repository by the [image workflow](.github/workflows/image.yml),
which builds the same `Dockerfile` stage the release tarballs are exported
from:

- **Release images**: pushing a `vX.Y.Z` tag builds `<tag>` for `linux/amd64`
  and `linux/arm64`, one image for every network; let that run finish before
  dispatching the release workflow, which pins the compose bundles to it. The
  same image is also tagged `<tag>-testnet` and `<tag>-polkadot`, the names
  releases had while each network had its own image; those names will be
  dropped. There is deliberately no `stable` or `latest` — pin the exact
  version.
- **Commit images**: every push to `main` builds `YYYYMMDD-HHMMSS-<shortsha>`
  (`linux/amd64` + `linux/arm64`). These track unreleased work and exist for
  Parity's own deployment pipeline; a release tag is what to run.

Tags that predate this arrangement — `v0.5.0` and earlier, `stable` (last moved
then, and never moved by this workflow), and the commit images before it —
were pushed from Parity's private tree and do not correspond to tags here.

The compose bundle still does not blindly pin to the image. The release
workflow checks that `<tag>` is anonymously pullable; if it is, the bundles pin
to it, and if it is not (the image run has not finished, or the Docker Hub
repository is private), the bundles keep their `build:` stanzas
and the release notes say so. Either way the bundle works — the second case
just needs a source checkout beside it:

```bash
tar xzf dub-compose-<version>-<deployment>.tar.gz && cp .env.example .env
docker network create dub-edge dub-metrics

docker buildx bake all   # only if the bundle was not pinned to an image
docker compose up -d
```

Changes per release: [CHANGELOG.md](CHANGELOG.md). **Pre-1.0, breaking changes
bump the minor** — `0.4.x` → `0.5.0` can break you.

## Security

Before deploying it for real use cases, you are responsible for:

- Reviewing the code yourself — we publish a reference, not a hardened
  production build
- Checking that the dependencies are up to date and free of known
  vulnerabilities
- Securing your own fork or deployment environment (keys, secrets, network
  configuration)
- Tracking the latest tagged release and commits for security fixes; older
  releases are not backported (exceptions might apply)

This code has **not been audited**. The defaults in `.env.example` are
development defaults — well-known dev keys, a public test network, permissive
toggles — and every one of them must be replaced before a deployment anyone else
can reach.

To report a vulnerability, what is in scope, and the bug bounty position, see
[SECURITY.md](SECURITY.md). Please do not report suspected vulnerabilities
through public GitHub issues.

## Licence

[GPL-3.0-only](LICENSE). Copyright (C) 2026 Parity Technologies (UK) Ltd.

Third-party dependencies and the licences they declare are inventoried in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); `cargo deny check licenses`
gates that set in CI.
