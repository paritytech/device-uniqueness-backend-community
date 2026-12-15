# Operations

Standing this backend up on a server, and running it once it is up. For what the
system *is* and why it is shaped this way, read
[architecture.md](architecture.md) first; for the vocabulary, the
[maintainer handbook](maintainers.md#glossary).

## Contents

**Setting up**

- [Before you start](#before-you-start) — prerequisites, secret boundaries, nonce lanes
- [1. Install Docker and create the shared networks](#1-install-docker-and-create-the-shared-networks)
- [2. Code and config](#2-code-and-config) — including [choosing a network](#choosing-a-network)
- [3. Run](#3-run)
- [Running the released binaries, without Docker](#running-the-released-binaries-without-docker)
- [4. Verify](#4-verify)
- [Chain prerequisites](#chain-prerequisites)
- [Choosing a topology](#choosing-a-topology)
- [Kubernetes (Helm)](#kubernetes-helm)

**Running it**

- [Observability](#observability) — including [key signals](#key-signals)
- [Registration outbox](#registration-outbox) — where a claim is, and why
- [dotNS gateway lane (Asset Hub)](#dotns-gateway-lane-asset-hub)
- [Writer rules](#writer-rules)
- [Config and secret rotation](#config-and-secret-rotation)
- [Draining the outbox for a People runtime upgrade](#draining-the-outbox-for-a-people-runtime-upgrade)
- [After a chain wipe](#after-a-chain-wipe)
- [Backups](#backups)
- [The edge: routes, TLS, docs](#the-edge-routes-tls-docs)
- [TURN proof issuance capacity](#turn-proof-issuance-capacity)
- [Proof-of-compute gate on public search](#proof-of-compute-gate-on-public-search)

**When something is wrong**

- [Failure modes](#failure-modes) — start with the triage chart, then the table for the component

---

## How a host is laid out

Everything here is Docker Compose. If you deploy to anything else, the compose
file is the configuration contract to port: the same image, the same `--role`
arguments (`dub --list-roles` prints them), the same environment allowlists. For
Kubernetes there is a reference Helm chart — see
[Kubernetes (Helm)](#kubernetes-helm).

**Separate compose projects share a host.** The services live in an
*environment* project started from [`docker-compose.yml`](../docker-compose.yml);
the public edge is a separate project started from
[`gateway/docker-compose.yml`](../gateway/docker-compose.yml), and monitoring a
third, started from
[`observability/docker-compose.yml`](../observability/docker-compose.yml). They meet on a
shared external Docker network, `dub-edge`, that neither owns, where each
environment registers its services under `ENV_ID`-suffixed aliases
(`device-attestation-api-paseo-next-v2`, …). The edge resolves those aliases by
Docker DNS and is **the only container that publishes a host port** (80/443).
Nothing else is reachable from outside the machine, and a second environment on
the same host collides with nothing. Monitoring meets the environments the
same way, on its own network, `dub-metrics`.

![Three compose projects on one host: the edge (the only published ports) reaches services over dub-edge; observability scrapes over dub-metrics and reads the Docker socket; the environment calls the chains over RPC](diagrams/host-layout.svg)

Grafana and Prometheus listen on `127.0.0.1` only; reach them over an SSH
tunnel.

**Every command below needs its project**, or it acts on the wrong stack — or on
none.

---

## Before you start

- A Linux server with sudo and outbound internet — the services dial a People
  Chain RPC at startup and will not become ready without one.
- A DNS A record pointing your domain at the server, direct rather than proxied.
- Ports 80/443 open.
- **An attester account on the People Chain**, with an attestation allowance, and
  a funded signing key authorized as that account's `Any`/delay-0 proxy. This is
  the one prerequisite the software cannot create for you; see
  [Chain prerequisites](#chain-prerequisites).

### Secret boundaries

Worth understanding before you write a `.env`, because the compose file enforces
it and a "simplification" here is a real downgrade:

- The JWT **signing** seed lives only in `device-attestation-api`. `turn-api`,
  `notify-relay`, `username-indexer` (for the proof-of-compute bypass) and
  `invite-tickets-api` where it runs get the **public** key (or JWKS) only.
- Each chain-submitting worker holds only its own signing secret: the invite
  inviter SURI lives only in `invite-tickets-pool`.
- `turn-api` additionally holds whichever credential secret its `TURN_PROVIDER`
  selects — `TURN_API_TOKEN` (Cloudflare) or `TURN_SECRET` (a coturn relay) —
  and never both. No other service sees either. `TURN_KEY_ID` and the other
  selectors are not secrets but are still service-scoped: a copy elsewhere means
  another service was meant to mint credentials.
- Push credentials (`APNS_*` / `FCM_*`) live only in `notify-relay`.

> The `invite-tickets` services run only where the People runtime has
> `ProofOfInk` — see [Choosing a network](#choosing-a-network). On
> polkadot-test, ignore every mention of them here; `all-in-one` serves no
> claims unless `INVITE_TICKETS_DATABASE_URL` is set.

Compose uses the root `.env` for interpolation only, and gives every application
container an explicit environment allowlist, so no service can read another's
key. `scripts/verify_compose_boundaries.sh` asserts this, and runs in CI.

### Nonce lanes

`device-attestation-chain-writer` submits as the attester authority, and where
invite-tickets runs `invite-tickets-pool` also submits, as "an inviter". **No two
submitters may sign as the same account** — two independent submitters on one
account race nonces. Give each its own account; separate proxy delegates of one
cold primary works well. (On polkadot-test there is one submitter, so this is
one account.)

---

## 1. Install Docker and create the shared networks

Caddy is not installed on the host — it runs as the edge container.

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 ca-certificates curl gnupg
sudo systemctl enable --now docker

# Owned by no project: both the environment and the edge attach to it.
sudo docker network create dub-edge

# Same idea for metrics: the environment and the observability project meet
# here, and nothing else does (Prometheus is never reachable from the edge).
sudo docker network create dub-metrics
```

## 2. Code and config

```bash
git clone https://github.com/paritytech/device-uniqueness-backend-community.git ~/dub
cd ~/dub
```

`ENV_ID` names this environment and is what the network aliases are suffixed
with. It defaults to `paseo-next-v2`; a second environment on the same host sets
its own. It is unrelated to `PEOPLE_NETWORK`, which is the wire literal the
clients parse.

Copy the template and edit it — `.env.example` documents every variable, its
default, and what breaks if it is wrong:

```bash
cp .env.example .env && chmod 600 .env
```

Signing secrets and verify keys ship **empty**, and every service refuses to
boot without them. In a source checkout, `just dev-secrets` fills them in for
local use: a fresh `JWT_ED25519_SECRET` and its `JWT_ED25519_PUBLIC_KEY`, plus a
`TURN_SECRET` when `TURN_PROVIDER=coturn`. It also replaces values an older
`.env.example` published. Anywhere else, generate them yourself:

```bash
openssl rand -hex 32      # JWT_ED25519_SECRET (then publish its public key)
openssl rand -base64 32   # TURN_SECRET, coturn only; must match the relay
```

Any value this repository ever published as a default (the `0x0101..01` JWT
seed, its public key `0x8a88e3dd..6f5c`, and the old TURN placeholders) is
**refused at boot** in every encoding, by `device-attestation-api`, `turn-api`
and every verify-only service, and by the Helm chart at render time. A
deployment still running one of them must rotate before upgrading (see
[Config and secret rotation](#config-and-secret-rotation)).

The values you must decide, at minimum:

| Variable | What it is |
| --- | --- |
| `COMPOSE_PROFILES` | `invite-tickets` on paseo-next-v2 and previewnet; **empty** on polkadot-test, whose People runtime has no `ProofOfInk`. See [Choosing a network](#choosing-a-network) directly below. |
| `ENV_ID` | This environment's name; suffixes every network alias. |
| `PEOPLE_RPC_URL` | People Chain RPC. **Required**, with no built-in default: every role that reaches the chain refuses to boot without it. Must be a **full** node serving the legacy `state_queryStorageAt` — see the availability failure mode below. |
| `ASSET_HUB_RPC_URL` | Asset Hub RPC. **Required**, with no built-in default, by `device-attestation-api` (reads `LiteLabelOwner` for availability and the digit choice), the writer (submits `reserve_name`) and `username-indexer` (projects `DotnsGateway::AccountNames`; it has no `PEOPLE_RPC_URL`). Same `state_queryStorageAt` requirement. **Must name the same network as `PEOPLE_RPC_URL`** — a split pair claims labels on the wrong chain, unrecoverably. |
| `PEOPLE_SS58_PREFIX` | The People Chain's SS58 prefix, which `username-indexer` (and `all-in-one`) renders every account in search with. **Required**, with no default: the indexer reads Asset Hub only, and Asset Hub's own prefix differs. `42` on paseo-next-v2 and previewnet, `0` on polkadot-test. A wrong value fails nothing — accounts just render as the other network's addresses — so set it with the endpoints. |
| `ATTESTER_ACCOUNT` | The on-chain attester authority (SS58). |
| `CHAIN_WRITER_SIGNER_SURI` | The writer's signing key; must be an authorized attester or its proxy, and funded. |
| `JWT_ED25519_SECRET` | 32 bytes. `device-attestation-api` only. **Required**, no default; published dev seeds are refused. |
| `JWT_ED25519_PUBLIC_KEY` or `JWT_JWKS_JSON` | The verify-only half, for the other services. **Required**, no default; the published dev key is refused on both. |
| `INVITE_INVITER_SIGNER_SURI` | The invite pool's own account — **not** the writer's. Unused on polkadot-test. |
| `TURN_PROVIDER` | `cloudflare` (the code default) or `coturn`. Picks which of the two rows below is required. `.env.example` selects `coturn`, because that provider needs no account anywhere and so lets the quickstart stack boot offline. |
| `TURN_API_TOKEN` + `TURN_KEY_ID` | `cloudflare` only. The token is the secret; the key id is not, but both are `turn-api` only — and `verify_compose_boundaries.sh` fails if either appears on another service. |
| `TURN_SECRET` + `TURN_REALM` + `ICE_SERVERS` | `coturn` only, all three required. `TURN_SECRET` has no default, and the old published placeholders are refused. The secret and algorithm must match your relay's `--use-auth-secret` config exactly, and `ICE_SERVERS` must name at least one relay: nothing upstream supplies it on this provider, so an empty list would mint credentials with nothing to use them against. |

The values in `.env.example` point at a public test network
(`wss://paseo-people-next-system-rpc.polkadot.io`) and use well-known dev
signer keys (`//Alice`, `//Bob`). They exist so `docker compose up` works on a
laptop. **Replace every one of them before a deployment anyone else can
reach.** The compose file itself carries no chain endpoint, JWT key, TURN
secret or chain signer SURI: unset in `.env`, each reaches its service empty
and the service refuses to start, naming it. The release bundle's
`.env.example` ships the signer SURIs blank as well.

### Choosing a network

**One image serves every network.** The binary reads the People and Asset Hub
runtimes it connects to, so the endpoints you set pick the network; there is
nothing to choose at build time.

| Deployment | People runtime | invite-tickets |
| --- | --- | --- |
| paseo-next-v2, previewnet | `next-people-paseo` | yes |
| polkadot-test | `people-polkadot` | no — the runtime has no `ProofOfInk` |

- **Endpoints go together.** `PEOPLE_RPC_URL` / `ASSET_HUB_RPC_URL` must name
  the same network; `.env.example` lists each network's pair. Every connection
  logs `connected to the chain` with the runtime's `spec_name` and
  `spec_version`, and `device-attestation-api` reports the People `spec_name`
  as `network` in `GET /api/v1/version`. `PEOPLE_SS58_PREFIX` goes with the
  network too (`42` on paseo-next-v2 and previewnet, `0` on polkadot-test),
  but a wrong value is **silent**: nothing at boot checks it, and search just
  serves every account with the other network's prefix. Correcting it later is
  safe — the indexer sees the prefix differs from the one its projection was
  built with and rebuilds it (see [After a chain wipe](#after-a-chain-wipe)).
- **Run**: keep `COMPOSE_PROFILES=invite-tickets` where the People runtime has
  `ProofOfInk` to start the three invite-tickets services. Leave it empty on
  polkadot-test: `invite-tickets-pool` and `invite-tickets-api` check their
  chain at connect and refuse to start against a runtime without `ProofOfInk`.
  `invite-tickets-api` starts with a warning when its RPC cannot be reached,
  since it serves claims from its database alone.
- **A runtime the build does not fit.** Each role checks at connect that the
  runtime has every item it uses, and refuses to start naming each one that is
  missing or changed shape. That, not a build flag, is what stops a role on the
  wrong chain.
- **Edge**: the route table is the same everywhere. An environment with no
  `invite-tickets-api` points `INVITE_TICKETS_UPSTREAM` at its own
  `device-attestation-api`, so the claim path answers a JSON 404 instead of a 502.

## 3. Run

```bash
# the service image — one cargo build, one runtime stage (several minutes the
# first time). `bake` is the only builder: compose's `build.target` keys exist
# so `docker compose build` works too, but bake shares the compile.
export DUB_GIT_COMMIT=$(git rev-parse HEAD)   # the commit /api/v1/version reports
sudo -E docker buildx bake all

# the environment (migrations run on boot, advisory-locked)
sudo docker compose up -d --no-build

# the public edge — acquires the certificate for GATEWAY_ADDRESS on first start
# (unset, it answers only `localhost`)
sudo GATEWAY_ADDRESS=<your domain> \
  docker compose -f gateway/docker-compose.yml -p edge up -d

# monitoring — its own project, so an environment restart never stops it
sudo docker compose -f observability/docker-compose.yml -p observability up -d
```

To run a tagged release instead of building, use that release's compose bundle
(`dub-compose-<version>-<deployment>.tar.gz`, one each for paseo-next-v2 and
polkadot-test) rather than pinning the image by hand. Its bundled
`.env.example` already carries that deployment's endpoints, SS58 prefix and
`COMPOSE_PROFILES`; for another network, start from either and change those.
The release workflow pins the bundles to `<repo>:<tag>` only when the image is
anonymously pullable at that tag; when none is, it ships the compose file
with its `build:` stanzas, and the release notes say so — that case needs a
source checkout beside the bundle.

To pin the image by hand instead, set `IMAGE_REPO=docker.io/paritytech/device-uniqueness-backend`
and `IMAGE_TAG=<tag>` (for example `v0.11.0`) in `.env` and
`up -d --no-build`. Only release tags are meant to be run; the same image serves
every network. Releases are also tagged `<tag>-testnet` and `<tag>-polkadot`,
the names they had while each network had its own image, and those names will
be dropped. The `YYYYMMDD-HHMMSS-<shortsha>` tags are
unreleased `main` builds for Parity's own pipeline, and `v0.5.0`, `stable` and
everything earlier were pushed from a different tree — see "About the container
image" in the [README](../README.md).

Recreate the **whole project**, never a single service — `up -d <service>` on its
own leaves the rest on the previous image, and a stack split across two builds
fails in ways neither build does (an old writer reading config the new compose no
longer passes).

Migrations run automatically on boot. Never run them by hand.

## Running the released binaries, without Docker

Everything above is Compose. The release also publishes the bare `dub` binary,
and systemd is a fine way to run it — but Compose was doing three things for you
that now become your job: it supplied Postgres, it gave every role its own
network namespace, and it handed each process only the variables that role is
allowed to see. Re-read [Secret boundaries](#secret-boundaries) first: **nothing
below enforces them**, so a flat environment shared by every unit puts
`JWT_ED25519_SECRET` in the same process as public search.

**1. Take the tarball for your platform.** Assets are
`dub-<version>-<target>.tar.gz`, one binary for every network.

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar xzf dub-<version>-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 0755 \
  dub-<version>-x86_64-unknown-linux-gnu/dub /usr/local/bin/dub

dub --list-roles    # all eight roles
```

**2. Provide Postgres yourself.** Each database belongs to one service: create
the roles and databases named in the `*_DATABASE_URL` defaults in
`.env.example` — `device_attestation` and `username_indexer`, plus
`invite_tickets` where invite-tickets runs. Migrations still run automatically on
first boot, advisory-locked; never run them by hand.

**3. Load the environment — `dub` does not read `.env`.** This is the one that
bites: Compose reads that file, the binary does not. It reads real environment
variables only, and a required one that is missing aborts startup. So either
source it into the shell, or let systemd do it:

```bash
sudo install -d -m 0750 /etc/dub
sudo install -m 0640 .env.example /etc/dub/env    # then edit it as step 2 describes
```

**4. Give every role its own ports.** Under Compose each container had its own
namespace, so all of them could use `0.0.0.0:8080` and `0.0.0.0:9090`. On one
host the second process to start simply fails to bind. Assign a pair per role —
this scheme matches the debug overlay, so the doc's other `curl` examples still
apply:

| Role | `BIND_ADDR` | `METRICS_ADDR` |
| --- | --- | --- |
| `device-attestation-api` | `127.0.0.1:8080` | `127.0.0.1:9090` |
| `username-indexer` | `127.0.0.1:8081` | `127.0.0.1:9091` |
| `invite-tickets-api` (with `ProofOfInk`) | `127.0.0.1:8083` | `127.0.0.1:9093` |
| `turn-api` | `127.0.0.1:8084` | `127.0.0.1:9094` |
| `notify-relay` | `127.0.0.1:8085` | `127.0.0.1:9095` |
| `device-attestation-chain-writer` | — (no HTTP) | `127.0.0.1:9096` |
| `registration-queue` | — | `127.0.0.1:9097` |
| `invite-tickets-pool` (with `ProofOfInk`) | — | `127.0.0.1:9098` |

Bind to loopback and let a reverse proxy publish, exactly as the Compose
deployment does — nothing but the edge should hold a public port.

**5. One unit per role.** A single template unit takes the role as its instance
name, so adding a role is `systemctl enable dub@<role>`:

```ini
# /etc/systemd/system/dub@.service
[Unit]
Description=Device Uniqueness Backend — %i
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/dub --role %i
EnvironmentFile=/etc/dub/env
EnvironmentFile=-/etc/dub/%i.env      # per-role overrides: ports, and the
                                      # secrets only this role may see
User=dub
Restart=always
RestartSec=5s
# LOG_FORMAT defaults to text in the binary; set json here if you ship logs.
Environment=LOG_FORMAT=json

[Install]
WantedBy=multi-user.target
```

The per-role file is where the secret boundaries are rebuilt by hand: keep
`JWT_ED25519_SECRET` in `device-attestation-api.env` and nowhere else, the
writer's SURI in `device-attestation-chain-writer.env`, the TURN credential
secret (`TURN_API_TOKEN` or `TURN_SECRET`) in `turn-api.env`, and give every other role the verify-only
`JWT_ED25519_PUBLIC_KEY` instead. The `environment:` block of each service in
[`docker-compose.yml`](../docker-compose.yml) is the authoritative list of what
that role should receive.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now dub@device-attestation-api dub@username-indexer \
  dub@turn-api dub@notify-relay \
  dub@device-attestation-chain-writer dub@registration-queue
```

**The singleton rules still apply, and nothing enforces them here.** Exactly one
`device-attestation-chain-writer` and one `registration-queue` across the whole
deployment (one `invite-tickets-pool` too, where invite-tickets runs) — the Postgres lease is
a deploy-overlap guard, not a licence to run two.

**6. Front it yourself.** No edge comes with the binaries. Run Caddy against the
committed [`gateway/Caddyfile`](../gateway/Caddyfile) — the route table is
generated and stays correct — or map the same ownership into whatever proxy you
already run. `https://<domain>/docs` is served from `docs/api-reference/` in a
checkout; without one, drop that route or serve the directory from the release.

Health probes work the same as in a container: `dub --healthcheck` GETs this
process's own `/readyz` on its `BIND_ADDR` port, and `--url` points it anywhere.

```bash
dub --healthcheck --url http://127.0.0.1:8081/readyz
```

## 4. Verify

```bash
curl -fsS https://<domain>/readyz                                    # {"chain":"up","db":"up",…}
curl -fsS https://<domain>/api/v1/version                            # {"version":"…","commit":"…","network":"…"}
curl -fsS https://<domain>/api/v1/attester
curl -fsS 'https://<domain>/api/v1/usernames/search?prefix=alice'    # routed to the indexer
curl -fsS https://<domain>/docs/ -o /dev/null                        # the API reference
sudo docker compose logs device-attestation-chain-writer | tail -5
#   healthy startup: "connected signer=0x…" then "acquired writer lease"
```

Confirm the host exposes nothing else:

```bash
sudo docker ps --format '{{.Names}}\t{{.Ports}}'   # only the edge maps 80/443
ss -ltn                                            # no 8080–8085, no 5432–5435
```

Per-service `/readyz` needs the debug overlay, which republishes the ports on
loopback only. Layer it on, poke, then drop back:

```bash
sudo docker compose -f docker-compose.yml -f docker-compose.debug.yml up -d
curl -fsS http://127.0.0.1:8081/readyz     # index freshness + Postgres + People Chain RPC
sudo docker compose up -d --remove-orphans   # back to no published ports
```

Failure isolation is worth checking once: stop `notify-relay` and confirm auth,
registration and search stay healthy, then bring it back.

## Chain prerequisites

The backend registers device names on someone else's chain, so several things must
be true on-chain before it can do anything. After a chain wipe or a fresh
network, re-check all of them:

- `ATTESTER_ACCOUNT` is a recognised attester authority.
- The writer's signing key is an `Any`/delay-0 **proxy** of that account.
- The authority holds an **attestation allowance** (`dub_attester_allowance`).
- The writer's signing account is **funded** on both chains it submits to
  (`dub_account_free_balance_planck{role="signer",chain=…}`).
- **Where invite-tickets runs:** the invite inviter account holds `ProofOfInk`
  `AvailableInvites` quota, or claims return `422 Pool exhausted`.

None of these are things the software can provision. On a permissioned test
network they are an ask of whoever operates it.

What the backend needs from the **runtimes** themselves is checked for you. Each
role checks, when it connects, that the pallets, calls, storage entries,
constants, events and runtime APIs it uses are there in the shape it uses them,
and refuses to start otherwise, listing every item that failed:

```
People at wss://…: the connected People runtime lacks what this role relies on:
  Resources::Consumers (storage): no such storage entry
  …
```

A role checks only what it does: `QUEUE_ENABLED` adds the signer balance to
`device-attestation-api`'s list, `DOTNS_SETTLE_ENABLED` adds the `Revive` items
to the writer's, and `POOL_DIMS` decides which DIMs' invite items the pool
needs. Two roles do not stop: the writer's dotNS lane runs the check at each
dial and parks with the reason, and `turn-api`'s root refresher runs it at each
reconnect and serves no roots until it passes.

To check a chain before deploying to it, run every role's check against it at
once, without starting any role:

```bash
PEOPLE_RPC_URL=wss://… ASSET_HUB_RPC_URL=wss://… just chain-contract
# where People has no ProofOfInk:
CHAIN_CONTRACT_SKIP_ROLES=invite-tickets-api,invite-tickets-pool PEOPLE_RPC_URL=… ASSET_HUB_RPC_URL=… just chain-contract
```

It prints each role's result and the runtimes' `spec_name` / `spec_version`,
and fails listing each item a role relies on that is missing or changed shape.
The nightly `chain-contract` workflow runs it against paseo-next-v2, previewnet
and polkadot-test, so a runtime upgrade that would stop a role shows there
first. A red run there means: a role restarted against that chain will refuse
to start (or, for the dotNS lane and `turn-api`'s roots, park) until a release
supports the new runtime.

## Choosing a topology

The backend deploys in one of two shapes. They serve an **identical** public API;
they differ in how many processes hold how many secrets. The reasoning and the
full threat model are in
[architecture.md](architecture.md#deployment-topologies) — read that before
choosing, not after.

| | standard | small |
|---|---|---|
| workloads | 8, or 6 on polkadot-test | 4, or 3 on polkadot-test |
| HTTP tier | one service per surface | one `all-in-one` process |
| workers | three singletons (two on polkadot-test) | the same ones |
| `JWT_ED25519_SECRET` reaches | `device-attestation-api` only | the process that also serves public search |
| `/readyz` on a dead dependency | that service leaves rotation | reports `degraded`, stays in rotation |

**The standard topology is the default**, and it is what the compose file here
runs. Choosing the small one is a security decision, not a configuration change:
one process ends up holding `JWT_ED25519_SECRET` (mint a token for any subject),
`POC_HMAC_SECRET`, the TURN credential secret and all three database URLs, in the same address
space that serves the unauthenticated public
`GET /api/v1/usernames/search`. `all-in-one` is deliberately absent from
`dub --list-roles` for that reason.

Moving between them is a **full redeploy, not a scale operation** — different
workloads, different secret distribution, a different ingress target. The
databases and chain accounts are unchanged; both shapes run the same code.

In the small topology **invite-tickets is opt-in**: `all-in-one` mounts it only
when `INVITE_TICKETS_DATABASE_URL` is set, and then reads the rest of its config
(`PEOPLE_NETWORK`, `INVITE_TICKETS_RATE_LIMIT[_WINDOW_SECS]`) as
`invite-tickets-api` does, and refuses to start against a People runtime
without `ProofOfInk`. The `starting all-in-one` log line says which with
`invite_tickets=true|false`. Unset, the process skips that database and its
migrations, leaves `invite-tickets-api` out of `/readyz`, and answers the claim
path with the JSON 404. Leave it unset on polkadot-test, which has no
`ProofOfInk`: the process would refuse to start.

## Kubernetes (Helm)

[`helm/`](../helm/) is a **reference chart**, not a deployed one: templates plus
example overlays, with every environment-specific value left empty. Nothing in
this repository installs it. Copy it, or point your deployment repo at it, and
write one values file per environment starting from
[`values-example.yaml`](../helm/values-example.yaml) (standard topology) or
[`values-small.yaml`](../helm/values-small.yaml) (small topology).

```bash
helm template dub helm -f helm/values-example.yaml --set global.imageTag=<tag>
```

It renders the compose contract as Kubernetes objects:

- **One image, one tag**, every workload a `Deployment` whose only distinguishing
  arg is `--role <name>`, on every network. On polkadot-test disable both
  invite-tickets workloads: both refuse to start there.
- **One `Secret` per workload**, holding only the keys that workload declares in
  `secretKeys` / `optionalSecretKeys` — the compose allowlists, per key, never
  `envFrom`. Values are references your tooling resolves at apply time (e.g.
  vals `ref+vault://`); the chart rejects the committed dev credentials.
- **The singletons** (`device-attestation-chain-writer`, `registration-queue`,
  `invite-tickets-pool`) are pinned to one replica with a `Recreate` strategy —
  a rolling surge would briefly run two signers on one nonce lane.
- **One `Ingress`** carrying the route table — a hand-kept copy of
  `crates/dub/src/routes/table.rs`, so update it when that table changes. `pathType` is `ImplementationSpecific`
  because the table's prefixes are literal. `/docs` is served by a small static
  server from a ConfigMap of `docs/api-reference/` (`helm/files` is a symlink to
  it — copy the files if you move the chart out of this repo).
- **Render-time refusals** for the failure modes that are silent at runtime:
  missing image tag or host, a mixed topology, a secret on the wrong workload,
  `QUEUE_ENABLED` without `registration-queue`, a TURN provider without its
  credential, APNs key without its selectors, metrics disabled (the workers'
  only liveness probe is `:9090/metrics`).

Databases are yours to provide (a managed Postgres, an in-cluster operator, a
Cloud SQL proxy); point each workload's `*_DATABASE_URL` secret at its own.
Migrations run on boot as everywhere else.

---

# Running it

Everything from here on is day-2 work: watching, repairing and changing a
deployment that is already up.

## Observability

Every process serves Prometheus metrics on port 9090 (`METRICS_ADDR`), published
to no host port and routed by no edge rule: reachable only from the
`dub-metrics` network, under the same `<service>-$ENV_ID` alias Prometheus
scrapes in [`observability/prometheus.yml`](../observability/prometheus.yml),
which holds one job per environment labelled `env_id`. Adding an environment
means copying that job with the other `ENV_ID` suffix, listing **only the
services that environment deploys** (an undeployed target is a permanent
`down`), and keeping the `env_id` label — it is what the dashboard filters on, so
a job without it merges two environments into one line.

The same project runs the logs half: **Loki** stores them (14-day retention),
**Alloy** ships them by discovering this host's containers through a read-only
Docker socket, and **Grafana** is the single UI over both, with the committed
`Device Uniqueness Backend — overview` dashboard. Nothing is configured per
service: `LOG_FORMAT=json` is all a process contributes, and the labels
(`project`, `service`, `container`, `level`) come from Docker metadata.

Prometheus (`127.0.0.1:9091`) and Grafana (`127.0.0.1:3000`) are **loopback-only**
— reach them over an SSH tunnel. Set `GRAFANA_ADMIN_PASSWORD` before exposing
that port anywhere else, and set `METRICS_ENABLED=false` to turn an
environment's exporters off entirely.

```bash
ssh -N -L 3000:127.0.0.1:3000 <server>
open http://127.0.0.1:3000/d/dub-overview     # anonymous read-only
```

**Check the `environment` selector before reading anything** — every panel,
metrics and logs alike, is scoped to it. The dashboard is provisioned read-only:
edit `observability/grafana/dashboards/dub-overview.json` in the repo and restart
Grafana rather than clicking, and **increment its `version` once per change** —
Grafana skips re-importing a provisioned dashboard whose version has not risen,
so an edit otherwise silently does nothing.

Ad-hoc questions go to Explore:

```logql
{env_id="paseo-next-v2"}                            # one environment, everything
{service="device-attestation-chain-writer"}         # one service, every environment
```

### Key signals

The repository ships no alert rules. These are the signals worth wiring into
yours, roughly in order of how much they matter. Each links to the section
that explains it.

| Signal | Healthy | Worry when | See |
| --- | --- | --- | --- |
| `dub_readyz_ok`, `dub_dependency_up{component}` | `1` | `0` for more than a few minutes | [Failure modes](#failure-modes) |
| `dub_outbox_depth{status}`, `dub_outbox_oldest_age_seconds{status}` | `RESERVED` / `RETRY_AFTER` near zero and young | Ages climbing: the writer is not draining | [Registration outbox](#registration-outbox) |
| `dub_chain_submit_total{outcome}` | `ok` rising with traffic | `deferred` sustained while `ok` is flat | [Registration outbox](#registration-outbox) |
| `dub_attester_allowance`, `dub_dotns_attester_allowance` | well above daily volume | approaching zero — registration stops in that half | [Chain prerequisites](#chain-prerequisites) |
| `dub_account_free_balance_planck{role="signer",chain=…}` | above `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK` | near the floor (always pin `chain`) | [dotNS gateway lane](#dotns-gateway-lane-asset-hub) |
| `dub_dotns_lane_connected` | `1` | `0` with `PENDING` depth rising | [dotNS gateway lane](#dotns-gateway-lane-asset-hub) |
| `dub_dotns_breaker_open` | `0` | `1` — **alert** | [The pipelined dotNS lane](#the-pipelined-dotns-lane) |
| `dub_dotns_sweep_unreadable_total` | flat | rising — **alert** | [The pipelined dotNS lane](#the-pipelined-dotns-lane) |
| `dub_dotns_outbox_oldest_signature_age_seconds` | well under the validity window | over half of it — rows are about to expire | [dotNS gateway lane](#dotns-gateway-lane-asset-hub) |
| `dub_outbox_undrained` | — | only matters during a drain | [Draining the outbox](#draining-the-outbox-for-a-people-runtime-upgrade) |
| `dub_indexer_checkpoint_lag_blocks`, `dub_indexer_subscribed` | lag near zero, `1` | lag climbing, or subscription flapping | [Failure modes: search](#search-and-the-indexer) |
| `dub_invite_pool_depth`, `dub_inviter_available_invites` | pool near `POOL_TARGET_SIZE` | pool under ~10% of target, or quota near zero | [Failure modes: invite tickets](#invite-tickets) |
| `dub_turn_proof_busy_total{reason}` | flat | rising during game bursts | [TURN proof issuance capacity](#turn-proof-issuance-capacity) |
| Writer log `queue advancer is down with claims queued` | absent | present — **page** | [Failure modes: registration](#registration-intake-and-the-queue) |

## Registration outbox

`username_reservations` is the source of truth
(`RESERVED → SUBMITTING → ASSIGNED | RETRY_AFTER | FAILED_TERMINAL`, with
`QUEUED` before `RESERVED` when the queue is on); the chain is reconciled to
it. The full state machines, with every transition, are drawn in
[architecture.md](architecture.md#registration-is-an-outbox).

**"Where is my registration?"** Find the row, then read its two statuses:

![Where is my registration: read the row's status, and for ASSIGNED its dotns_status, each with what to check next](diagrams/registration-triage.svg)

```bash
sudo docker compose exec -T postgres psql -U device_attestation -d device_attestation \
  -c "select id, full_username, status, attempt, tx_hash, left(last_error,120) as err
      from username_reservations order by id desc limit 10;"
```

- `RETRY_AFTER` retries automatically, up to 8 attempts.
- `FAILED_TERMINAL` never retries — inspect `last_error`. It holds its
  discriminator for 30 minutes after failing (`FAILED_DISCRIMINATOR_HOLD`) and
  then releases it, so the same `full_username` can appear again on a newer row.
  The failed row stays for the record. A signature rejection
  (`PeopleLite.InvalidAttestationSignature`) that clusters on one client build
  is usually a payload-format change: the row's `payload_version` (also a field
  on the writer's retry and terminal logs) is the format that claim declared, so
  `group by payload_version` separates a client that signs a new format under an
  old declaration from individually bad signatures.
- `last_error` `payload version 1 is no longer accepted: the runtime takes 2`
  means the row was claimed before the People runtime dropped the device name from
  `PeopleLite.attest` and was still in the outbox when the upgrade was enacted.
  It is terminal: the client must claim again, signing format `2`. Drain the
  outbox before that upgrade to avoid it. A row deferred with `payload version 2
  awaits the runtime upgrade` was accepted by a writer or intake on the newer
  runtime and is waiting for this one; it spends no attempt. The writer logs the
  connected runtime's shape and accepted payload version at boot (`connected
  People runtime's attest shape`).
- **While that upgrade's stepped migration runs**, blocks carry inherents only,
  so nothing the writer submits is included. Each submission waits out
  `CHAIN_WRITER_FINALIZE_SECS` and is deferred as `finalization timed out`
  without spending an attempt, and the lane resumes once the migration has
  finished. Expect a burst of `outcome="deferred"` for the length of the
  migration. The writer's "already landed" read only tests whether the
  candidate has a consumer record, so a half-translated `Consumers` does not
  mislead it.
- **Not every failure spends one of those 8.** A refusal that belongs to the
  *signer* rather than the row — its next nonce still held by an earlier
  transaction of ours waiting in the node's pool, or a submission the writer
  stopped watching when `CHAIN_WRITER_FINALIZE_SECS` ran out — holds the row in
  `RETRY_AFTER` at an unchanged `attempt` and logs `submission deferred without
  spending an attempt`. One writer signs from one account and the chain serves
  that account strictly in nonce order, so while one transaction is stuck every
  row behind it gets the identical refusal; billing that to whoever is standing
  in the queue would fail valid registrations for someone else's traffic jam.
  Deferrals count on `dub_chain_submit_total{outcome="deferred"}` — a burst
  while `outcome="ok"` stays flat is one slow inclusion holding the lane, and it
  clears itself; a sustained one is a pool or RPC problem worth looking at.
- Independent check: query `Resources.UsernameOwnerOf("<base>.<NN>")` on the
  People Chain. On a runtime whose `PeopleLite.attest` takes no device name, query
  `Resources.Consumers(<candidate account>)` instead: that runtime records the
  account, not the name.
- A pass submits its whole claimed set as **one** `Utility.force_batch`, so rows
  share a `tx_hash` and a `nonce`. Many rows on one hash is normal, not a
  duplicate submission.

### Batch size is adaptive

`CHAIN_WRITER_BATCH_SIZE` (default 25, the People lane) and
`CHAIN_WRITER_DOTNS_BATCH_SIZE` (default 3, the dotNS lane) are *maxima*, one
per lane. `dub_chain_batch_size{lane="people"|"dotns"}` is the size actually in use: it
halves when a whole batch is refused as too big, or fails for a reason the writer does
not recognise (floor 1), and climbs back one per successful
submission, but never back into the smallest size it has seen fail — that one is
retried only after 20 consecutive successful submissions. A chain that rejects
*every* batch of two or more (a proxy whose `ProxyType` allows the inner call but
not `Utility.force_batch` is the case to check first) therefore settles at a size
of 1 rather than alternating 1 → 2 → fail and paying a fee on every other pass. A
failure that would repeat at any size — a chain read before submission, a nonce held or
already spent, a finalization timeout, a lost connection to the node (a dropped or
reconnecting connection, a request timeout, an ended status stream) — backs the set off
without shrinking the lane.

- Size sitting well below the max, or pinned at 1 → the chain is rejecting whole
  batches. Look for `registration batch failed as a whole` in the logs; the line
  carries the reason and the next size. The usual cause is the block's weight
  budget (each `attest` verifies two sr25519 signatures and writes storage),
  which the halving search resolves on its own within a few passes. If it settles
  much lower than its maximum, lower that lane's maximum to near it so a fresh
  writer does not re-run the search on every restart.
- The dotNS lane sizes itself from the chain. Each `reserve_name` is charged
  the gateway's contract-call weight up front (`MaxLimits.contract_call_weight`,
  4 MiB of proof, with the limits in storage; `MaxContractCallWeight`, 2 MiB,
  with the limits as constants), so only 1 fits in an extrinsic with the
  limits in storage and 3 with them as constants. Each pass reads that and caps the
  lane at it — `dub_dotns_batch_cap` — on top of `CHAIN_WRITER_DOTNS_BATCH_SIZE`,
  so a runtime upgrade lowers the size before anything is sent. A `Transaction would exhaust the block limits` refusal still
  re-queues the set at an unchanged `attempt` and halves the lane.
- The dotNS lane keeps up to `CHAIN_WRITER_DOTNS_IN_FLIGHT` (default 1)
  transactions waiting for inclusion at once. At 1 it sends, waits for
  finality, then sends the next; raising it lets the lane send the next name
  once the previous one is in a best block instead of waiting for a finality
  round (~36 s on paseo-next-v2). The throughput gain of a wider window has not
  been measured yet. See "The pipelined dotNS lane" below.
- A whole-batch failure does **not** advance any row toward `FAILED_TERMINAL`:
  `attempt` is unchanged and the set is deferred on one shared backoff. Rows
  piling up in `RETRY_AFTER` with a low `attempt` is the batch failing, not the
  rows.
- `dub_chain_batch_failed_total{lane}` counts whole-batch failures;
  `dub_chain_batch_item_failed_total{lane}` counts individual rejected calls. The
  first climbing with the second flat means the chain, not the claims. A batch
  that *submitted* but had to be resolved from chain state is neither: it counts
  on `dub_chain_batch_reconciled_total{lane}`, leaving the lane's size and
  failure counter untouched.
- `dub_registration_latency_seconds` is end-to-end intake→on-chain, measured per
  row from its own `created_at`. Only assignments this writer's own submission
  produced are recorded; a row the chain already showed as owned (an idempotent
  replay, or one carried over from a previous writer at startup) is assigned
  without touching the histogram, so its age does not skew the number.
- **A count-guard error is serious.** `force_batch reported a different number of
  items than calls submitted` at ERROR means the positional mapping was discarded
  and chain state decided instead. Nothing is mis-assigned — that is what the
  guard is for — but a repeat means the runtime's batch event shape changed and
  the fan-out needs revisiting.

## dotNS gateway lane (Asset Hub)

A second, independent state machine on the same row. `status` is the People
registration; `dotns_status` is the Asset Hub reservation. **A dotNS failure
never changes `status`.** `ASSIGNED` + `DOTNS_FAILED_TERMINAL` means the device name
works and the dotNS name does not.

```bash
sudo docker compose exec -T postgres psql -U device_attestation -d device_attestation \
  -c "select id, full_username, status, dotns_status, dotns_attempt, dotns_tx_hash,
             left(dotns_last_error,120) as err
      from username_reservations where dotns_status is not null
      order by id desc limit 10;"
```

- `NULL` — the request carried no `dotns` block, or the row predates the lane.
  There is no backfill; those are never submitted.
- `EXPIRED` — **not a bug to retry.** `reserve_name` enforces a validity window
  on the client's `signedAt` — `dub_dotns_signature_validity_seconds`, 24 h with
  the limits in storage (3 days with them as constants), and governance can lower it —
  and the backend cannot re-sign: only the client holds the candidate key. It
  means the row sat unsubmitted for the whole window — writer down, parked in
  `QUEUED`, or a backlog deeper than the lane drains in time. The client must
  re-register.
- `FAILED_TERMINAL` — inspect `dotns_last_error`. Common causes: `dotns signature
  does not verify` (the client bound it to a different attester than
  `GET /api/v1/attester` returns), `lite label reserved by another account`, or a
  contract revert. A `QueueFull` revert means the reserved name's queue filled
  after intake checked it. A name registered, or granted on the dotNS name
  whitelist, in the meantime reverts with `PersonhoodNameUnavailable`, which
  shows as an undecoded contract failure until the gateway decodes it.
- `ABANDONED` — the People half reached `FAILED_TERMINAL`, so this half was never
  attempted. Nothing is wrong with the reservation; there is no device name to
  attach a name to. Diagnose the People `last_error`. With `dotns_last_error`
  `duplicate claim: …` instead, the row is `ASSIGNED` but another row already
  holds its account's device name on Asset Hub (or is putting it there), so
  this half was closed to keep the account at one name.
- `RETRY_AFTER` with a **future-dated** signature error is not a failure: the
  client's `signedAt` is further ahead of the chain's clock than the gateway's
  future-skew bound (`dub_dotns_future_skew_seconds`) allows. It clears itself once `dotns_not_before` passes
  and costs no attempt. A steady stream means client clock skew.

Watch `dub_dotns_lane_connected` (`1` up, `0` parked, absent = disabled),
`dub_dotns_outbox_depth{status}`, `dub_dotns_attester_allowance`, and
`dub_account_free_balance_planck{role="signer",chain="asset-hub"}`. A parked lane
with rising `PENDING` depth is the expected shape while Asset Hub is down; a
*connected* lane with rising `PENDING` depth is not. The Asset Hub allowance is a
**second budget**, separate from People's — either hitting zero stops
registration in its own half.

Rows expire when the backlog outlasts the signature window, so alert on that
before clients have to re-register. The repo ships no alert rules; these are the
expressions to wire into yours:

```promql
# The oldest unsent row's client signature has used half its window. The
# signature age is measured from the client's signedAt, which is what the
# window runs from; `dub_dotns_outbox_oldest_age_seconds` is time in status and
# resets on every deferral. `scalar()` drops the validity gauge's labels so the
# two sides compare.
max(dub_dotns_outbox_oldest_signature_age_seconds{status=~"PENDING|RETRY_AFTER"})
  > 0.5 * scalar(max(dub_dotns_signature_validity_seconds))

# Rows are expiring.
delta(dub_dotns_outbox_depth{status="EXPIRED"}[1h]) > 0
```

`dub_dotns_signature_validity_seconds`, `dub_dotns_future_skew_seconds` and
`dub_dotns_batch_cap` are read from the chain on every pass with rows due, so a
`set_limits` call or a runtime upgrade shows on them without a restart. The
exception is a runtime that still keeps the limits as constants backed by
`pallet-parameters` (Asset Hub Polkadot until it moves
them to storage): a constant's value is the one the metadata held
when the lane connected, so a governance change to one of those parameters
shows only after the writer restarts (or the lane parks and redials) or the
runtime upgrades. **Restart the writer after such a parameter change.** Until
then it holds the old window, and a raised one makes it expire rows the chain
would still accept. The batch cap follows `MaxLimits`, not `set_limits`: `reserve_name` is charged the
`MaxLimits` contract-call weight whatever the live limit, so only a runtime
upgrade moves it. A lane that cannot read its runtime context on a pass parks
(`dub_dotns_lane_connected` drops to `0`) and redials on its usual interval.

**Before a runtime upgrade that changes the gateway limits** (such as
the move of the limits to storage, which shortens the window to 24 h and leaves
room for one name per transaction): deploy a writer that reads the new shape first —
an older one cannot reconnect once the upgrade is enacted — and drain the dotNS
backlog, `QUEUED` rows included, so nothing waits out the shorter window.

`dub_account_free_balance_planck` carries `chain` on **every** series, People
included. A selector written as `{role="signer"}` alone matches both chains —
always pin `chain="people"` or `chain="asset-hub"` in alerts and dashboards.

### Settling pending claims

The gateway mints from a Root origin, and pallet-revive does not let Root
deploy a contract. A name whose owner has no `LabelStore` yet is therefore kept
by `DotnsPopController` as a **pending claim**: the name is owned, but its label
is not in the owner's store, and `NameRegistered` is not emitted, until a signed
origin calls `settlePendingClaims`. Pending claims never lapse.

With `DOTNS_SETTLE_ENABLED=true` the writer settles them. Every
`DOTNS_SETTLE_INTERVAL_SECS`, after a dotNS pass that found nothing to do, it:

1. reads the signer's Asset Hub free balance, and does nothing that step if it
   is at or below `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK`;
2. maps the signer in pallet-revive (`Revive.map_account`) if it is not mapped
   yet, and does nothing else that step;
3. reads one page of `pendingClaimUsers` (up to `DOTNS_SETTLE_MAX_ACCOUNTS`);
4. dry-runs `settlePendingClaims(user, DOTNS_SETTLE_CLAIM_LIMIT)` for each, from
   the signer, and skips any that would revert;
5. submits the rest as one `Utility.force_batch` of `Revive.call`s, signed by
   the signer itself (never proxied), with a quarter more weight and a tenth
   more deposit than the dry run used. The batch stops at half of a normal
   extrinsic's weight, so it never fills a block the lane also needs, and at
   the deposits the balance holds above the floor, so it never spends what
   `reserve_name` needs for its fees.

The walk keeps its place in the controller's set between steps. It reads a page
again until every account on it has settled or been passed over (its dry run
reverts, its call failed in the block, or it does not fit an extrinsic on its
own), because the set fills a settled account's slot with its last account.
Passed accounts are remembered by address and tried again once the walk
reaches the end of the set and starts over.

It covers every account the controller lists, including names other backends
minted. **The signer pays**: each settled account costs the fee plus its new
`LabelStore` deposit, about 0.53 PAS on Paseo Next, where about 9,800 accounts
were pending when this was written. Fund the signer for the backlog before
turning it on. Settlement stops at `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK`
(logging `dotns settlement paused`) and resumes by itself once the signer is
topped up, so set the floor to cover the reservation fees the signer must pay
until a top-up lands. On Paseo Next a settlement needs about 1.2 MB of proof, so a step
settles two accounts; at the default interval the backlog takes days.

Watch `dub_dotns_pending_claim_accounts` (the controller's live count, read
each step) fall, and `dub_dotns_settle_total{outcome}`: `ok` settled, `failed`
submitted but rejected in the block, `revert` skipped after the dry run. A
step whose dry run fails as a whole logs `work between passes failed` with the
dispatch error: `StorageDepositNotEnoughFunds` (Revive error `0x17`) means the
signer cannot pay the deposit.

### The pipelined dotNS lane

The dotNS lane keeps up to `CHAIN_WRITER_DOTNS_IN_FLIGHT` Asset Hub
transactions waiting for inclusion and follows each to finality. A row whose transaction ended without a
verdict stays `SUBMITTING`; the sweep settles it from chain evidence, so
`SUBMITTING` rows that outlive a transaction's ~2 min mortality are normal while
the sweep works and are never resent blindly.

**Requirement on `ASSET_HUB_RPC_URL`:** block pruning at its default
(`archive-canonical`), or keeping at least as many blocks as the longest writer
outage to tolerate. Default state pruning (256 blocks) is fine. Point it at one
node, or a load balancer that keeps the connection on one node.

**Signer balance:** set `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK` to at least
`CHAIN_WRITER_DOTNS_IN_FLIGHT` times the worst-case `reserve_name` fee, so a full
window can be paid after settlement has run.

The lane holds new broadcasts, logging why at debug level, while: the window is
full; finality lags over 32 blocks; settlement has waited over twice its
interval; rows written by a writer from before this change are not yet released
(once, after the deploy); or the breaker is open.

Watch:

- `dub_dotns_in_flight{state="pending"|"included"}`, `dub_dotns_unresolved`.
- `dub_dotns_inclusion_seconds` — broadcast to best block, what clients wait on.
  `dub_dotns_finality_seconds` — broadcast to finality.
- `dub_dotns_breaker_open` = 1 — **alert.** Five broadcasts in a row ended with
  no answer from the pool (`dotns lane breaker opened` in the logs). The lane
  then sends one probe at a time, waiting after each unanswered one at least as
  long as a probe can take (12 s) and doubling the wait every time, up to
  5 min, until the pool answers. Check the Asset Hub RPC endpoint.
- `dub_dotns_sweep_unreadable_total` rising — **alert.** The sweep could not
  read a block body in a transaction's window, so those rows wait; after five
  such sweeps they are re-queued at the cost of one attempt. The RPC node is
  pruning blocks; see the requirement above.
- `dotns sweep stopped at its time limit` in the logs — a sweep spends at most a
  quarter of `CHAIN_WRITER_FINALIZE_SECS` on chain reads; the RPC is slow, and
  the next sweep resumes from the bodies already read.
- `dub_dotns_released_total{how}` — how the sweep settled rows: `landed`,
  `verdict`, `verdict_unreadable` (one attempt spent), `body_unreadable` (a
  block body stayed unreadable; one attempt spent), `not_included` (re-queued
  without an attempt), `legacy`.
- `dub_dotns_nonce_resync_total{cause}` and `dub_dotns_fenced_skip_total` —
  expected in small numbers; a steady climb of `no_verdict` means transactions
  are being dropped from the pool. `held` counts broadcasts the pool refused
  although the runtime accepts them: it already holds that transaction, or
  another at its nonce, so their rows wait for the sweep like an unanswered
  broadcast, without counting toward the breaker.

## Writer rules

- **Exactly one instance.** A nonce lane is (signing account, chain). Never
  `--scale device-attestation-chain-writer`. It holds two lanes on one account,
  People and Asset Hub; that is safe because nonces are per chain, and both sit
  behind the same single lease. The `writer_lease` table is a best-effort
  deploy-overlap guard only — the chain nonce plus outbox reconciliation is the
  real serializer.
- Restart-safe: never resubmits a `SUBMITTING` row blindly. The People lane
  reconciles them against chain state; the dotNS lane's sweep settles them from
  chain evidence (see "The pipelined dotNS lane"). A reconcile whose owner read fails logs
  `reconcile failed; retrying on the next pass` (with a `lane` field) and is
  retried at the start of every pass until it reads every row, so a flaky RPC
  delays those rows but never strands them.
- **A lane fails alone.** `lane failed; restarting it` (with a `lane` field,
  `people` or `dotns`) means only that lane restarted, after one
  `CHAIN_WRITER_POLL_SECS`; the other kept running. `writer lease lost;
  re-acquiring it` means both stopped and the writer is re-acquiring the lease.
  A `lane stalled` error means a pass or restart ran past twice
  `CHAIN_WRITER_FINALIZE_SECS` (usually a hung RPC) and was cancelled.
- **A database outage still ends the process.** `writer lease renewal failed`
  repeats while the database is unreachable; once the lease has gone
  unrenewed for about two thirds of `CHAIN_WRITER_LEASE_TTL_SECS` the writer
  gives it up, fails to re-acquire it while the database is still down, and
  exits non-zero — so the orchestrator's restart count shows the outage.
- **The periodic checks run beside the lanes**, every `CHAIN_WRITER_POLL_SECS`:
  the attester-resource reads and outbox gauges (each when its
  `ATTESTER_RESOURCE_POLL_SECS` is due) and the queue check. A busy or failed
  lane does not delay them. A resource read that hangs logs `attester resources
  read timed out` (or `dotns attester resources read timed out`) after 30s, and
  the rest of the check still runs.
- **One dotNS condition refuses to start:** a missing `ASSET_HUB_RPC_URL`. The
  dotNS lane is not optional, so a writer without an endpoint would accept
  blocks nothing submits. Not restart-fixable; correct the `.env`.
- **Everything else dotNS parks the lane, not the writer.** Asset Hub is dialled
  on the first pass rather than at boot, and re-dialled every 30s while down, so
  an unreachable endpoint leaves rows in `PENDING` and keeps People registrations
  flowing. The parking warning names the cause and is logged once per distinct
  cause, not once per pass — read the first occurrence, not the latest.
- `sudo docker compose restart device-attestation-chain-writer` reuses the
  existing container, so it never changes the image. A version change is a
  project-wide `up -d`.

## iOS DeviceCheck gate

DeviceCheck is the iOS uniqueness gate at username claim: Apple keeps one bit
per device, and a device Apple reports as already used gets the `200`
ineligible outcome instead of a free registration. Two variables control it,
and neither depends on `ENFORCE_AUTH` (which governs platform attestation):

| Variable | Effect |
| --- | --- |
| `DEVICE_CHECK_IOS_ENABLED` | Queries Apple on every iOS claim. Needs `APPLE_TEAM_ID`, `DEVICE_CHECK_KEY_ID` and `DEVICE_CHECK_PRIVATE_KEY`. |
| `DEVICE_CHECK_IOS_ENFORCE` | `true`: a seen device is refused, a missing `Device-Token-iOS` is a `401`, Apple being unreachable fails the claim, and a granted claim marks the device. `false`: the verdict is only reported, nothing is refused or marked. |

Unset (or blank), `DEVICE_CHECK_IOS_ENFORCE` inherits `ENFORCE_AUTH`, which was
the only behaviour before it existed, and `device-attestation-api` warns at
boot. Set it explicitly: the Helm chart refuses to render a workload that
enables DeviceCheck without it. The inheritance is deprecated: a later
release will refuse to boot when DeviceCheck is enabled and
`DEVICE_CHECK_IOS_ENFORCE` is unset. A typical rollout:

1. `DEVICE_CHECK_IOS_ENABLED=true`, `DEVICE_CHECK_IOS_ENFORCE=false`: watch the
   verdicts. The boot log warns that seen devices still register.
2. `DEVICE_CHECK_IOS_ENFORCE=true`, whatever stage attestation is at. Until
   `AUTH_ENABLED` and `ENFORCE_AUTH` are both on, the boot log warns that the
   platform claim routing requests to the gate is not attestation-backed.

## Config and secret rotation

Everything is in the checkout's `.env` (mode 600); apply changes with
`sudo docker compose up -d`.

| Rotating | Consequence |
| --- | --- |
| `JWT_ED25519_SECRET` | Invalidates outstanding JWTs; clients re-authenticate. Update the verify-only half everywhere in the same change. |
| the writer key | Must be an authorized attester or proxy, and funded, **before** the switch. |
| `TURN_API_TOKEN` (`cloudflare`) | Does **not** invalidate credentials already issued — Cloudflare honours those until they expire (up to `TURN_TTL_SECS`). Roll the token in Cloudflare, update every `turn-api`, then recreate each service. A stale token only stops *new* issuance: Cloudflare answers 4xx, which is treated as permanent rather than transient, so it is **not** served out of the outage cache — issuance goes to 503 at once and the `cloudflare rejected TURN issuance` log line names it. Rolling with the old token still live avoids the gap. |
| `TURN_SECRET` (`coturn`) | **Does** invalidate outstanding credentials (up to `TURN_TTL_SECS` old), because the relay recomputes the HMAC. Update the relay and every `turn-api` together, then recreate each service — a mismatch means the relay rejects everything this service mints. |
| `POC_HMAC_SECRET` | Invalidates outstanding puzzles (≤90s old); in-flight solvers get a `402` and request a new one. Safe to rotate any time. |

## Draining the outbox for a People runtime upgrade

A People runtime upgrade that changes `PeopleLite.attest`'s consumer
registration (dropping the device name and reserved name from it) also changes what the consumer signature covers. A row signed for the old
runtime cannot land on the new one: the writer fails it as
`payload version 1 is no longer accepted`, and only the client can claim again.
Drain the outbox before the upgrade is enacted so no row is caught by it.

1. **Ship both sides of the new format before the upgrade is scheduled.**
   - A backend release that handles both shapes (payload version `2`). It keeps
     working on either side of the upgrade.
   - App releases that sign the new consumer message, `(account, verifier,
     identifierKey)`, and send `payloadVersion: 2` once the runtime has taken
     the upgrade. Intake accepts only the version the connected runtime takes,
     so after step 5 a client that still signs the old message and omits
     `payloadVersion` gets a `400` on `payloadVersion` for every claim. Until
     those releases are out and adopted, resuming intake only moves the outage
     from the writer to the clients.
2. **Pause intake.** Set `INTAKE_PAUSED=true` for `device-attestation-api` (or
   `all-in-one`) and recreate it:
   `sudo docker compose up -d device-attestation-api`. `POST /api/v1/usernames`
   now answers `503` `INTAKE_PAUSED` before it reads or writes anything. The
   writer and the `registration-queue` advancer keep running, so the outbox only
   shrinks. Leave the advancer up: with `QUEUE_ENABLED` on, `QUEUED` rows only
   leave the queue through it.
3. **Wait for the drain.**

   ```bash
   sudo docker compose exec device-attestation-chain-writer dub --outbox-drained
   ```

   It exits `0` and prints `drained` once every People-lane row is `ASSIGNED`
   or `FAILED_TERMINAL`. Otherwise it prints each other status that still has
   rows, with its count, and exits `1`. It reads
   `DEVICE_ATTESTATION_DATABASE_URL`, which the writer container already has,
   and never migrates. The `dub_outbox_undrained` gauge reports the same count from the
   writer. A row in `RETRY_AFTER` takes up to its 8 attempts with backoff, so
   allow minutes, not seconds. The dotNS half is not counted: Asset Hub is not
   part of this upgrade.
4. **Enact the upgrade.** Expect `submission deferred` while its stepped
   migration runs (see [Registration outbox](#registration-outbox)). The writer
   logs nothing new to act on.
5. **Resume intake.** Unset `INTAKE_PAUSED` and recreate the service. Intake now
   accepts only payload version `2`, which the upgraded runtime takes.

A row still undrained at step 4 is not lost silently: it fails with
`payload version 1 is no longer accepted`, and its client has to claim again.

## After a chain wipe

Test networks get re-spawned. Two databases hold state derived from the chain
that just disappeared, and they need opposite treatment.

**`username-indexer` heals itself.** `sync_state.genesis_hash` records which
chain the checkpoint belongs to. On boot, a mismatch against the connected
chain's genesis makes the indexer discard the projection and the checkpoint and
run a full bootstrap. Expect one long first boot, a
`connected chain is not the one this projection was built from` WARN, then
`finalized username bootstrap complete` with `trigger=ChainChanged`. Nothing to
do.

`sync_state.ss58_prefix` works the same way for `PEOPLE_SS58_PREFIX`: boot with
a different prefix from the one the projection was rendered with and the indexer
discards it and re-bootstraps, logging
`projection was rendered with another SS58 prefix` and then
`trigger=Ss58PrefixChanged`. That is how a wrong prefix gets corrected; without
it, only accounts that later changed on chain would pick up the new one. During
a rolling update, an old replica still running with the old prefix renders the
blocks it indexes with it until it is replaced, so restart every replica
together when you change the prefix.

The same mechanism rebuilds the projection the first time an indexer whose
source moved to Asset Hub (`ASSET_HUB_RPC_URL`, replacing its `PEOPLE_RPC_URL`)
boots against a database built from People: the genesis differs, so it
re-bootstraps from `DotnsGateway::AccountNames`. Search serves the old rows
until the rebuild starts, then fills back in as the scan pages through. A device
name that never reached Asset Hub (its dotNS half failed terminally) is not
in the rebuilt projection.

**The device-attestation database needs a decision, so it is a script.** Its
outbox is not derivable from anything: `username_reservations` rows name
device names no chain will confirm, and every row except an old `FAILED_TERMINAL`
one keeps occupying a discriminator, `ASSIGNED` rows included. A base with 100
historical assigned rows reports `EXHAUSTED` against an empty chain. But the same database also holds `app_attest_keys` (per-install device
keys; clearing them makes every tester reinstall) and `registration_vouchers`.

```bash
# report only; deletes nothing, stops nothing
scripts/reset_env_state.sh --project <compose-project> --confirm <compose-project> --dry-run

# stop the writers, clear the outbox + lease, restart
scripts/reset_env_state.sh --project <compose-project> --confirm <compose-project>
```

`--confirm` must repeat `--project`: when two environments run from the same
compose file on one host, naming the target twice is what stops a reset landing
on the wrong stack. Add `--include-indexer` to force the projection rebuild by
hand rather than letting the boot guard do it.

Then re-check the [chain prerequisites](#chain-prerequisites) the wipe also
cleared.

## Backups

There are no automatic backups. Before anything risky:

```bash
sudo docker compose exec -T postgres pg_dump -U device_attestation device_attestation \
  | gzip > ~/device-attestation-$(date +%Y%m%d-%H%M%S).sql.gz

# restore into an empty DB:
gunzip -c ~/device-attestation-<timestamp>.sql.gz \
  | sudo docker compose exec -T postgres psql -U device_attestation -d device_attestation
```

The edge's `edge_caddy_data` volume holds the TLS certificates and the ACME
account key. Losing it is not fatal — Caddy re-issues — but repeated loss burns
Let's Encrypt duplicate-certificate allowance, so include it:

```bash
sudo docker run --rm -v edge_caddy_data:/data -v ~:/backup alpine \
  tar czf /backup/caddy-data-$(date +%Y%m%d).tgz -C /data .
```

## The edge: routes, TLS, docs

The route table is the **committed**
[`gateway/Caddyfile`](../gateway/Caddyfile), mounted read-only into the edge
container. It is a **generated artifact** — the region between the
`generated:route-table` markers comes from the one ownership map in
`crates/dub/src/routes/table.rs` via `just routes`, and a test fails if it is
stale. Never hand-edit inside the markers.

Never edit a running copy either. Change the repo file, pull, then validate and
reload in place — the mount means the new file is already inside the container,
so this drops no connection. Recreating the edge would interrupt **every**
environment, since it is the only container on 80/443:

```bash
sudo docker run --rm -v "$PWD/gateway/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile
sudo docker compose -f gateway/docker-compose.yml -p edge \
  exec -T caddy caddy reload --config /etc/caddy/Caddyfile
```

A reload only re-reads the file. Changing the container's *environment* or ports
— a new `{$VAR}` placeholder, which must also join the `environment:`
pass-through list in `gateway/docker-compose.yml` — needs `up -d`, and accepts
that brief interruption.

Set `GATEWAY_ADDRESS` to your domain in the edge project's environment rather
than editing the file; unset, the site answers only `localhost`. Certificates live in `edge_caddy_data` and renew
automatically. `https://<domain>/docs` serves `docs/api-reference/` mounted from
the checkout; a pull updates the files, but recreate the edge project if the
mount looks stale.

## TURN proof issuance capacity

Only matters with `TURN_PROOF_ENABLED=true`. Every
`POST /api/v1/turn/issue-with-proof` costs one ring-VRF verification, and that
verification is the route's whole CPU cost. Players' apps refresh credentials
together — when they learn of a game, then 10 and 3 minutes before it — so the
route sees its load as a burst of one request per player within a few seconds.

Measure what one core verifies on the hardware you deploy to, under the CPU
quota the pods get:

```bash
cargo build --release -p turn --example verify_throughput
systemd-run --user --scope -p CPUQuota=20% \
  ./target/release/examples/verify_throughput --domain 11 --iterations 100
```

On a recent x86 laptop core one verification takes 4 to 7 ms (140 to 240 per
second per core). Domains 11 to 16 cost within 15% of each other, and the
ring's member count does not matter (`--members 10000` costs the same as 8). A
0.2-CPU quota serves 30 to 50 per second. The cores a burst needs are
`requests / seconds / per-core rate` across all `turn-api` replicas: 5,000
players in 5 s is 1,000 verifications a second, about 5 to 7 full cores, while
two 0.2-CPU pods serve 60 to 100. An autoscaler cannot react inside a 5 s
burst, so provision for the largest game ahead of it.

To check a deployment shape end to end, `proof_load` runs real `turn` servers
under a CPU quota and fires players at `issue-with-proof` with the shipping
app's retry policy (3 tries, 1 s and 2 s apart, 5 s timeout), then counts the
players left without credentials. The header of
`crates/turn/examples/proof_load.rs` shows how to start it. With 10,000 players
arriving at once on the laptop above:

| Servers | Queue | Players without credentials |
|---|---|---|
| 2 × 0.2 CPU | 50 ms, 64 waiters | 98.7% |
| 2 × 0.2 CPU | 3 s, 1024 waiters (default) | 92.1% |
| 4 × 1 CPU | default | 27.7% |
| 8 × 1 CPU | 50 ms, 64 waiters | 70.7% |
| 6 × 1 CPU | default | 0.04% |
| 8 × 1 CPU | default | 0% |

Neither change is enough alone: the queue turns capacity into served players,
and the capacity has to be there. Server cores may be slower than a laptop's,
so measure on the deployed hardware and leave margin.

Three settings shape the queue, per process:

| Variable | Default | Meaning |
|---|---|---|
| `TURN_PROOF_CONCURRENCY` | `auto` | Verifications run at once. `auto` is the CPUs the process may use minus one, floor one — a 0.2-CPU pod gets 1. Set it to the pod's CPU limit. |
| `TURN_PROOF_MAX_WAIT_MS` | `3000` | How long a request queues for a slot before 503. Must be under the clients' 5 s fetch timeout (5000 or more is refused at boot); leave margin, since the verification runs after the wait. |
| `TURN_PROOF_MAX_WAITERS` | `1024` | How many requests may queue. One arriving with the queue full gets 503 at once. Size it to what the process verifies within the wait (rate × wait); a deeper queue only makes callers wait out the timeout. |

Saturation is visible without the logs: `dub_turn_proof_busy_total{reason}`
counts requests turned away (`queue_full` or `wait_timeout`),
`dub_turn_proof_wait_seconds` is how long served requests queued, and
`dub_turn_proof_verify_seconds` is the measured verification cost in production,
which is the per-core rate to size with. While requests are being turned away
the process also logs `proof verification saturated; answering 503` at `warn`,
at most once every 5 s, with the number turned away for each reason since the
last line (`queue_full`, `wait_timeout`).

## Proof-of-compute gate on public search

Off by default. When on, `GET /api/v1/usernames/search` needs **either** a valid
device-attestation JWT **or** a solved puzzle from `POST /api/v1/poc/issue`, so
only anonymous callers have to mine. An unverifiable bearer is treated as
anonymous — this route never returns 401.

```bash
# in the environment's .env — username-indexer only
POC_ENABLED=true
POC_HMAC_SECRET=<random, >=32 chars>   # required when enabled; boot fails without it
sudo docker compose up -d username-indexer
```

The service also needs verify-only JWT material (`JWT_JWKS_JSON` or
`JWT_ED25519_PUBLIC_KEY`) or it refuses to boot — without it every caller would
be anonymous and authenticated clients would be forced to mine anyway.

```bash
curl -sX POST https://<domain>/api/v1/poc/issue                       # 201 + puzzle
curl -so /dev/null -w '%{http_code}\n' 'https://<domain>/api/v1/usernames/search?prefix=a'  # 402
```

`POC_DIFFICULTY_BITS` (1–32, default 16) is the number of leading zero bits, so
each extra bit doubles the expected work. 16 bits is roughly 0.1s of native
single-threaded mining; raise it only with a measurement from the slowest client
you expect.

---

## Failure modes

Start here when something looks wrong. The chart finds the component; each
table below lists that component's symptoms, most common first, with the log
line or status to look for.

![Failure triage: each symptom points to the failure-modes table for its component](diagrams/failure-triage.svg)

### Registration intake and the queue

| Symptom | Action |
|---|---|
| `POST /api/v1/usernames` answers `409` `Too many pending username claims for this account` | The caller's JWT subject already holds `USERNAME_MAX_OPEN_CLAIMS_PER_SUBJECT` (default 3) open claims, on any base: rows still `QUEUED`, `RESERVED`, `SUBMITTING` or `RETRY_AFTER`, plus `FAILED_TERMINAL` rows for 30 minutes after they failed. It clears as they land or the failures age out. To see what it holds: `select base, status, count(*) from username_reservations where account_id = '<subject>' and status <> 'ASSIGNED' and (status <> 'FAILED_TERMINAL' or updated_at > now() - interval '30 minutes') group by 1, 2;`. Recent `FAILED_TERMINAL` rows dominating is a client whose claims keep failing on chain (read their `last_error`) or someone cycling claims that fail. One honest subject waiting on a long queue (`QUEUE_ENABLED`) with several claims is rare; raise the cap if it is not, or set it to `0` to disable it. To spot many subjects converging on one base (the cap no longer bounds that), `select account_id, count(*) from username_reservations where base = '<base>' and status <> 'ASSIGNED' group by 1 order by 2 desc;`. |
| `POST /api/v1/usernames` answers `202` with a device name other than the one requested | The candidate account already holds a device name, and a claim for it is answered with that name ([one name per account](architecture.md)): a live claim in the outbox, by any subject, or a label in Asset Hub's `DotnsGateway::AccountNames`. Nothing was stored. The log line is `claim answered with the candidate's existing device name`, with `source` `outbox` or `asset_hub`. The account is matched by its 32 bytes, so the same account under another SS58 prefix counts. To see the account's rows: `select id, full_username, status, dotns_status, account_id, created_at from username_reservations where candidate_key = ss58_account_key('<SS58>') order by created_at;`. When the answering row is `ASSIGNED` with a dead `dotns_status` (`FAILED_TERMINAL`, `EXPIRED`, `ABANDONED`) and the request carried a newer `dotns` signature for the same name, its dotNS half is re-opened: log line `dotNS half re-armed with a fresh reservation signature`. |
| `POST /api/v1/usernames` answers `503` `INTAKE_PAUSED` | `INTAKE_PAUSED=true` is set for an [outbox drain](#draining-the-outbox-for-a-people-runtime-upgrade). Unset it once the upgrade is through. |
| Writer: `queue advancer is down with claims queued; holding the throttle` | The registration queue is enabled but `registration-queue` is dead, so free-lane claims park as `QUEUED` and nothing drains. This is deliberate: the queue is the free lane's throughput control and a dead queue never falls back to unthrottled registration. Restart it. To retire the queue instead, set `QUEUE_ENABLED=false` for **both** `device-attestation-api` and the writer (writer last). Treat a warning that survives one restart as a page. |
| `QUEUED` rows draining with the advancer down, or stranded-queue warnings while intake goes direct | `QUEUE_ENABLED` is split between api and writer. Writer off + api on = the janitor silently drains a queue the api is still filling, and the throttle is gone. Writer on + api off = warnings about leftovers no new claim joins. The values must match; `scripts/verify_compose_boundaries.sh` pins both. |

### The chain writer

| Symptom | Action |
|---|---|
| A row is `FAILED_TERMINAL` with `not assigned, candidate already registered: …` | On a People runtime without device names, the chain showed its candidate as registered, but another row for the same candidate is already `ASSIGNED`; the message names its device name. (A runtime that keeps device names reads the row's own name instead, so it never writes this.) The row was a second claim for an account that has its device name, and its dotNS half is `ABANDONED`. Nothing to do. Intake answers such claims with the existing name, so a new one means two claims raced past it, or were stored before it. |
| Writer log `another row was assigned to this candidate; dotNS halves closed so the account keeps one name on Asset Hub` | A row was assigned from the chain's own evidence while a writer before the one-name rule had left another row for the same account `ASSIGNED`. One dotNS half stays open (the other row's if its name is already reserved or in flight, otherwise this row's); the rest are `ABANDONED`. Nothing to do. |
| Writer log `closed dotNS halves of duplicate claims: their account already holds a device name` | The dotNS lane, before it claims, found open dotNS halves of `ASSIGNED` rows whose account already has another `ASSIGNED` row reserved, in flight, or open and stored first, and closed them as `ABANDONED` (`closed` is how many). Expected only while a writer of a release before the one-name rule is still running, as during a rolling deploy: it can still assign a duplicate. Nothing to do; if it keeps appearing after every writer runs this release, two claims for one account raced past intake. |
| Writer: `registration parked without spending an attempt` / `dotns reservation parked …` | Usually the signer cannot pay fees on that chain. For registrations it can also be the runtime refusing every claim right now: the `reason` names `PeopleLite::NoAttestationAllowance`, `PaidRegistrationLimitReached`, `TooManyLitePeople` or `LitePeopleCollectionNotCreated`. Those are dispatch errors, so unlike a funding park each parked pass pays one fee for the batch it submitted; fix the attester's allowance or the runtime setup and the rows resume on their own. For a funding park: Rows are held in `RETRY_AFTER` at an unchanged `attempt` and resume by themselves once funded — nothing is lost and no restart is needed. Fund the signer named in the accompanying `chain-writer signer balance below floor` warning (`ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK` is the threshold, and the two chains hold **separate** balances for the same account). A park that persists past a top-up is not a funding problem: read the `reason` field. |
| Writer: `submission deferred without spending an attempt` | The signer's next nonce is held by an earlier transaction of ours still in the node's pool (`priority of the transaction is too low`, `Transaction Already Imported`) or a submit passed `CHAIN_WRITER_FINALIZE_SECS` without being seen finalized. Rows wait 30s at an unchanged `attempt` and resume by themselves; nothing is lost and no restart is needed. Expect a short burst behind one slow inclusion — that is the mechanism working. Persisting for many minutes means the incumbent transaction is not being included: check finality lag and the RPC endpoint, and confirm the signer can pay fees (an unfunded signer parks instead, see the row above). Do **not** restart the writer to clear it — a restart re-reads the nonce and hits the same pool. |
| Writer: `submission deferred …; the signer's nonce was already consumed on chain` | The node refused the signed nonce as `Transaction is outdated`: it is below the signer's current nonce. The writer reads its nonce with `system_accountNextIndex` (best block plus our pool transactions), so an occasional one after a reconnect or finalize timeout is expected; rows wait 6s at an unchanged `attempt` and re-read. A steady stream means **something else is signing from the writer's account** on that chain (another deployment or a manual script) — find and stop it; the writer cannot out-race it. |
| Writer: `rejected deterministically, not retried` in `last_error` | `PeopleLite` or `Resources` rejected the row's own payload in an included block. Another submission would get the same answer, so the row fails on the first pass instead of paying `CHAIN_WRITER_MAX_ATTEMPTS` fees. Any error from those two pallets does this except `NoAttestationAllowance`, `PaidRegistrationLimitReached`, `TooManyLitePeople` and `LitePeopleCollectionNotCreated`: they are about the attester or the network, so they park the row instead (row above). **Payload rejections** (`InvalidAttestationSignature`, `InvalidProofOfOwnership`, `InvalidConsumerRegistrationAccount`, `KeyAlreadyInUse`, `AccountInUse`) mean the client sent a bad or already-used claim. A burst from one client build is a client bug (`group by payload_version`, see Registration outbox); a burst across many fresh subjects for one base is someone trying to exhaust that base. **Reservation rejections** come from the row's `reserved_username` (the personhood name) leg, which `attest` checks **before** it writes the device name: `Resources::UsernameReservationTaken` (that name is owned by someone else), `Resources::QueueFull` (its reservation queue is at `MaxReservationQueueLength`, 10 on next-people-paseo), `Resources::AlreadyHasReservation` (the candidate already reserved another name). Intake refuses these claims with a `409` before a row exists, so a row that reaches here raced that check — a queue that filled in between. The writer **cannot** resubmit without the reservation: the consumer signature covers `reserved_username`, so only the client can re-sign. The client must re-register for another `dotns.reservedUsername` — dropping the reservation leg is not an option any client implements. Note `QueueFull` is not immutable in principle — entries expire and `remove_expired_username_reservation` is permissionless — but nothing drains within the seconds the backoff spans. The device name is unaffected only if `status` is `ASSIGNED`; if it is `FAILED_TERMINAL` the discriminator that row holds is released 30 minutes after it failed (`FAILED_DISCRIMINATOR_HOLD`). |
| Rows stuck in `RETRY_AFTER` with wasm-trap errors | Invalid payload for `PeopleLite.attest`, or attester/proxy authorization missing on-chain. |
| Writer exits at boot | Bad `CHAIN_WRITER_SIGNER_SURI`, or Postgres unreachable. |
| Writer: rows deferred now and then with `Transaction has a bad signature` (or, rarely, `ancient birth block`) | Nothing to do. A registration transaction is mortal for 64 blocks, and once that window has passed the runtime checks it against a later block's hash, so an expired transaction is refused as a bad signature. A birth block reorged off the best chain is refused the same way. The writer defers the row without spending an attempt and signs it afresh on the next pass. It dates transactions from the finalized block, or from the best block once finality lags more than 32 blocks behind, so this should be occasional. A steady run means the node's best and finalized heads disagree with what the writer read: check the RPC node's sync and the relay chain's finality. |
| Every extrinsic failing with `Transaction has a bad signature`, nonce back at 0, on every pass | The chain was reset: the process still holds the old genesis hash, captured when its client connected. The writer defers these rows rather than failing them, so nothing is lost, but nothing lands either. **Restart the service** — reconnecting alone does not re-read it. Then re-check the [chain prerequisites](#chain-prerequisites). |

### Chains, runtimes and RPC endpoints

| Symptom | Action |
|---|---|
| `readyz`: `chain: down` | The service's chain RPC is unreachable or changed — check `PEOPLE_RPC_URL`, or `ASSET_HUB_RPC_URL` for `username-indexer`. |
| `readyz`: `asset_hub: down` | Asset Hub RPC unreachable — check `ASSET_HUB_RPC_URL`. Only `device-attestation-api` (and `all-in-one`) gate on it: availability and registration read `LiteLabelOwner` there. |
| Availability checks failing while `readyz` is green | The endpoint does not serve the legacy `state_queryStorageAt` method (a trimmed or `chainHead`-only RPC or proxy). Availability reads all 100 `{base}.{NN}` keys in one such request on each chain it reads, and the writer resolves `UsernameOwnerOf` or `Consumers` (People, depending on the runtime) and `LiteLabelOwner` (Asset Hub) for a whole claimed set the same way, so writer passes fail wholesale too — but `readyz` only probes that each chain answers, not that it serves this method, so readiness can stay green. Repoint `PEOPLE_RPC_URL` and `ASSET_HUB_RPC_URL` at full nodes. A response that is incomplete, doubled, or for another block also fails closed by design — never as "available". |
| At boot: `the connected People runtime lacks what this role relies on` (or `Asset Hub`), with one line per item | The endpoint serves a runtime without something this role uses, or in another shape. Check the endpoint is the network you meant first. If it is, the runtime changed under this release: each line names the pallet and item, and whether it is missing or reshaped (`takes [...], the code encodes [...]`, `has N key(s)`). A `transaction extensions` line means the runtime added a signed extension this build cannot encode; every transaction would be refused, so the role stops before signing any. Upgrade to a release that supports the runtime. On the writer's dotNS lane the same message parks the lane (`dub_dotns_lane_connected` = 0) instead of stopping the writer; on `turn-api` it stops proof roots. |
| Every extrinsic rejected by the node with a wasm trap in `validate_transaction` (no `Invalid::…` reason at all) | The transaction did not **decode**, so the runtime panicked before validating anything — the extension payload is the wrong shape for the extrinsic format. A v4 signed extrinsic carries no extension-version byte and must be encoded with extension version **0**, which on these runtimes is a shorter list than the highest version they declare. The writer encodes version 0 itself (`chain_client::create_signed_v4`); `invite-tickets` signs through subxt's `create_signed`, where 0.50 encoded the highest version and produced exactly this trap and 0.51 fixed it. `chain-types`' `a_v4_extrinsic_resolves_to_extension_version_zero` fails in CI if a dependency bump regresses it. Seeing this in the wild means either that regression or a tuple that cannot satisfy a name version 0 declares. Distinguish from the row below: a *bad signature* decoded fine and failed a check. |
| `device-attestation-api` never healthy | It blocks on the People Chain RPC at startup. Check connectivity to `PEOPLE_RPC_URL`. |

### Search and the indexer

| Symptom | Action |
|---|---|
| `username-indexer` never healthy | Check its Postgres, its RPC, and its bootstrap logs. |
| Search fails while device-attestation routes work | Check the indexer's logs and its edge route; for a direct `readyz`, layer the debug overlay and curl `127.0.0.1:8081`. |
| A just-registered device name is not in search results | With `SPECULATIVE_INDEXING_ENABLED` on (the default) the expected gap is about one block after the registration is *authored*, not after it is finalized. Check `dub_indexer_checkpoint_lag_blocks` first: a climbing lag means the projection is genuinely behind (a restart backlog is replayed block by block). A **flat, near-zero lag** means the indexer is caught up and the row is being withheld downstream — search hides accounts whose `identifier_key` predates chat-spec RFC-0004, so a client that sets that key in a later transaction than the one registering the username is invisible until it lands. |
| `best block subscription dropped; resubscribing` repeating, or `dub_indexer_subscribed` flapping | The RPC endpoint accepts the subscription and closes it. Retries back off exponentially to 60s, and the `SYNC_INTERVAL_SECS` fallback still forces a pass, so the projection keeps advancing — but at poll speed, not block speed. Check the endpoint's subscription limits, or repoint the indexer's `ASSET_HUB_RPC_URL`. |
| A device name appeared in search and then vanished | Expected, and rare: a speculative row whose block was discarded at the tip. `dub_indexer_speculative_retracted_total` counts them. It re-appears once the registration lands on the canonical chain — usually, but not always: the registration is re-submitted against a chain where the name may since have been taken, and a name is owned by one account forever. If the rate is high, the endpoint's fork rate is high — check `dub_chain_finality_trail_blocks`, or set `SPECULATIVE_INDEXING_ENABLED=false` to serve finalized state only. `dub_indexer_speculative_failed_total` climbing instead means the window could not be read at all; the finalized projection is unaffected, but nothing is being admitted early. |
| `unfinalized window too wide; admitting nothing new` | The best head has run more than `MAX_SPECULATIVE_WINDOW` (64) blocks ahead of finality, so the chain's finality is stalled rather than merely trailing. The indexer stops admitting new speculative rows and search goes back to finalized-only latency for anything new — but rows already held are still re-checked against the best head every pass, so nothing gets stranded for the length of the stall. Investigate finality on the chain, not the indexer. `dub_indexer_speculative_stood_down_total` counts it. |
| Public search suddenly returning `402` | The proof-of-compute gate is on. Expected for anonymous callers; if *authenticated* clients see it, the indexer's verify-only JWT material is wrong — compare it against `device-attestation-api`'s `/.well-known/jwks.json`. |
| `402 puzzle has already been used` on a first attempt | The client is reusing a puzzle (one solve = one request), or a proxy is retrying. Each request needs a fresh `POST /api/v1/poc/issue`. |
| `spent_puzzles` growing without bound | The pruner is failing (`pruning expired spent puzzles failed`). Rows are harmless but unbounded until it recovers. |

### Invite tickets

| Symptom | Action |
|---|---|
| Claims returning `422 Pool exhausted` | The ticket pool drained. Check `invite-tickets-pool` logs: `ticket batch finalized … registered=0` means the inviter is out of `AvailableInvites` quota or unauthorized; `pool tick failed` means RPC or signer trouble. Pool size is logged each tick — treat sustained `available < ~10% of POOL_TARGET_SIZE` as the alert threshold. |
| `invite-tickets-pool`: `POOL_DIMS names the retired Game DIM` | The environment still sets the old `POOL_DIMS=Game,ProofOfInk`. Game invitations left the runtime, so the pool skips `Game` and mints `ProofOfInk` only. Set `POOL_DIMS=ProofOfInk` to clear the warning. `POOL_DIMS=Game` alone fails at boot, because no DIM is left. |
| Claims returning `410 Gone` with `dim: "Game"` | Expected: a client still asks for Game tickets, which the runtime no longer accepts. Players join a game with devicehood or personhood. The old `Game` rows stay in the database, unclaimable. |
| `invite-tickets-pool`: `another maintainer instance holds the pool lock` | A second replica or a stuck deploy overlap. Scale back to exactly one. |
| `invite-tickets-api` exits at boot naming `ProofOfInk` | Its `PEOPLE_RPC_URL` names a runtime without `ProofOfInk` (polkadot-test), where its tickets cannot be redeemed. Disable the invite-tickets workloads there. An unreachable RPC does not stop it: it waits up to 10 s, logs `People runtime unreachable; starting without the ProofOfInk check` and serves, with `network: null` on `/api/v1/version`. |

### TURN

| Symptom | Action |
|---|---|
| `turn-api` exits: `TURN_PROOF_PRODUCTS: must list at least one product id` | The proof route is enabled with no accepted product. Every proof is made under a product-scoped context, so the list is required — set it, or turn the feature off. |
| `/api/v1/turn/issue-with-proof` returns 503 `All verification slots are busy.` | The proof route ran out of verification capacity: every slot stayed busy for `TURN_PROOF_MAX_WAIT_MS`, or the queue already held `TURN_PROOF_MAX_WAITERS`. `dub_turn_proof_busy_total{reason}` says which, and so does the `proof verification saturated` `warn` line, which counts each reason apart. Add CPU or replicas and raise `TURN_PROOF_CONCURRENCY` to match — see [TURN proof issuance capacity](#turn-proof-issuance-capacity). A 503 `ring roots not yet available` instead means no root snapshot has loaded (`proof ring roots not loaded` in the log). |
| `/api/v1/turn/issue` returns 503 | Only possible on `TURN_PROVIDER=cloudflare`: Cloudflare could not issue *and* no cached credential is usable. Two distinct log lines say which. `cloudflare rejected TURN issuance` (`error`) is Cloudflare answering 4xx — a wrong, revoked or mis-scoped `TURN_API_TOKEN`, or a `TURN_KEY_ID` it cannot mint against; that answer is never absorbed by the cache, so it surfaces on the first request rather than when the cache runs out. `cloudflare unreachable` is the transient path: a `warn` means callers are being served the cached credential, an `error` means there is nothing left to serve. The 503 does not consume the caller's rate-limit slot. `turn-api` is stateless, so `readyz` never gates on this. |
| TURN 201s minted but the relay rejects the credentials | `TURN_PROVIDER=coturn` only: `TURN_SECRET` or `TURN_AUTH_ALGORITHM` has drifted from the relay's config. They must match exactly; rotate together. `turn-api` computes locally and cannot detect this, so `readyz` never gates on it either. |
| `turn-api` exits: `TURN_SECRET is set but the provider is cloudflare` | A relay deployment upgraded without naming its provider. Set `TURN_PROVIDER=coturn` to keep the relay, or remove `TURN_SECRET` to move to Cloudflare. Deliberately fatal: booting on Cloudflare defaults would fail at request time instead. |
| Every caller gets the same TURN username | `TURN_PROVIDER=cloudflare` only: the cached credential is being served because Cloudflare is down, which suspends the per-request unlinkability until it returns. Expected during an outage; if it persists, fix issuance — the log line naming the cache is `warn`-level and repeats on every request. |

### Database and migrations

| Symptom | Action |
|---|---|
| Every device-attestation role fails at boot: `payment_requests is not empty; export it before dropping` | Migration `0010` drops the retired paid lane's table and refuses while it holds rows, which would mean a quote was issued somewhere. Nothing is applied and every process that connects to the database stops at startup. Export the rows (`CONFIRMED` and `FAILED_CONFLICT` ones record money received) and settle them with support, then `DELETE FROM payment_requests` and restart. |
| An image older than migration `0010` fails at boot after the upgrade | sqlx refuses to start against a database holding a migration the binary does not know, and `0010` does not restore `payment_requests`. Roll forward instead; returning to an older image means restoring a backup taken before the upgrade. |
| `migration N was previously applied but has been modified` | The volume holds an older schema. Back up first, then `docker compose down && docker volume rm <project>_pgdata && docker compose up -d`. **This destroys database state.** |

### The edge and the host

| Symptom | Action |
|---|---|
| No TLS certificate | DNS not propagated, 80/443 blocked, or another process holding the ports. `dig +short <domain>`, `sudo ss -ltnp '( sport = :443 )'`, and the edge project's logs. |
| Edge answers 502 | The upstream alias does not resolve: the environment project is down, or its `ENV_ID` does not match the Caddyfile's upstream suffix. `sudo docker network inspect dub-edge`. |
| `network dub-edge not found` | Created out of band, once per host: `sudo docker network create dub-edge`. |
| `/docs` returns 404 | The edge mounts `../docs/api-reference` from the checkout. Confirm the path exists, and recreate the edge project after a pull. |
| Down after a reboot | Should not happen (`restart: unless-stopped`). If it does, bring up both projects. |
