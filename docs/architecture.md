# Device Uniqueness Backend — Architecture

> What the system is, how it is divided, and the rules (invariants) the code
> keeps, each with its reason. The code and its tests are the source of truth:
> a change that makes this file wrong updates it in the same change.
>
> New here? Read the [maintainer handbook](maintainers.md) first: it has the
> five-minute overview and the glossary this page assumes.

## Contents

- [Design goals](#design-goals)
- [Services and shared crates](#services-and-shared-crates)
- [Deployment topologies](#deployment-topologies)
- [Authentication](#authentication)
- [Registration: from claim to chain](#registration-from-claim-to-chain)
- [The chain writer](#the-chain-writer)
- [Chains and runtimes](#chains-and-runtimes)
- [username-indexer](#username-indexer)
- [invite-tickets](#invite-tickets)
- [turn](#turn)
- [notifications](#notifications)
- [The edge](#the-edge)
- [HTTP conventions and health](#http-conventions-and-health)
- [Naming and how the workspace grows](#naming-and-how-the-workspace-grows)
- [Design decisions left open](#design-decisions-left-open)
- [External references](#external-references)

---

## Design goals

**One Rust Cargo workspace of small, independently deployable services.**
Boundaries exist to isolate secrets, persistence, deployment lifecycle and
failures: a notification, TURN, invite or indexing fault must never disrupt
login, attestation or device-name registration.

The principles behind every boundary:

- **`device-attestation` is the sole JWT issuer.** The other services are
  *verify-only*: they validate its asymmetric JWT against its public key
  **when a route needs auth**, but never mint tokens, never call
  device-attestation synchronously, and never read its tables. Verify-only
  does not mean every route needs a JWT: device-name search, for example, is
  public.
- **Shared code is minimal and product-agnostic.** No shared database, no
  shared product logic.
- **Each service owns its data.** Stateful services have their own database;
  stateless ones add none without evidence. No shared tables.
- **One public API behind one path-routing front door.** Every service renders
  the same JSON error envelope (`{error}`, plus `fields` on per-field
  validation failures), so a client sees one API rather than a federation.

![Only device-attestation-api holds the JWT signing key; the four verify-only services use its public key; the three workers hold their own signer keys and databases](diagrams/secret-boundaries.svg)

---

## Services and shared crates

### Deployable services

| Service | Responsibility | Processes (roles) |
|---|---|---|
| `device-attestation` | Device **attestation** and the auth handshake; **sole JWT issuer**; the device-name **write** path; **eligibility** and the registration **queue**; the reservation **outbox** and the chain writer that drains it. | `device-attestation-api` (N replicas), `device-attestation-chain-writer` (single instance), `registration-queue` (single instance) |
| `username-indexer` | A read-only projection of Asset Hub's `DotnsGateway::AccountNames` with public prefix search, plus the optional proof-of-compute gate. Can be down without affecting registration. | `username-indexer` (+ its own Postgres) |
| `invite-tickets` | Synchronous invitation-ticket claims from a pre-registered keypair pool. The route the shipping apps call for Proof-of-Ink claims. | `invite-tickets-api` (N replicas), `invite-tickets-pool` (single instance) |
| `turn` | Stateless TURN credential issuer, over Cloudflare Realtime TURN or a self-hosted coturn relay. | `turn-api` |
| `notifications` | Stateless push relay (APNs, FCM). | `notify-relay` |
| `gateway` (edge) | Public URL routing via Caddy; the only thing that publishes host ports. | `caddy`, in its own compose project |

Plus **`voucher-mint`**, an operator CLI in `device-attestation` for minting
registration vouchers. It is deliberately not an HTTP surface.

Each service is described in its own section below.

### Shared library crates

| Crate | What it holds | Used by |
|---|---|---|
| `chain-types` | What the services share about the chains: the subxt configs (`PeopleConfig`, `AssetHubConfig`), their transaction-extension tuples, and the types and boot-time check of each role's chain contract (`chain_types::contract`). | chain-client, device-attestation, username-indexer, invite-tickets, turn |
| `chain-client` | The reconnecting chain connection, batched storage reads, the writer signing key (`WriterSigner`, `proxy_target`) and the adaptive batch size. | the services that reach a chain |
| `jwt-verify` | The cross-service auth contract: JWT issue and verify, JWKS. It contains the issuer, but only `device-attestation` is given the signing key, so being the sole issuer is a **deployment** boundary, not a code one. | device-attestation (issue + verify); invite-tickets, turn, notifications, username-indexer (verify) |
| `http-common` | Shared axum scaffolding: the JSON error envelope, JWT extractor, rate limiter, health, middleware stack, env helpers, the `bearer_jwt` OpenAPI scheme, Google service-account tokens, and the log subscriber (`telemetry::init`) and Prometheus exporter (`metrics::spawn`) every process installs. Logs go to stdout only; shipping and storing them is the host's job. | device-attestation, invite-tickets, turn, notifications, username-indexer |
| `chain-fixtures` | Recorded runtime metadata, one blob per runtime shape the code branches on, and an offline client over a mock RPC. A dev-dependency only, never linked into a binary. | tests |

Postgres bootstrap and config loading are still modules inside each service
(see [how the workspace grows](#how-the-workspace-grows-lazy-extraction)).

---

## Deployment topologies

The system runs in one of **two** shapes. They serve an identical public API —
a client cannot tell them apart — and differ only in how many processes hold
how many secrets.

![Standard topology: five HTTP services and three workers. Small topology: one all-in-one process with every HTTP secret, beside the same three workers](diagrams/topologies.svg)

### Standard: eight workloads (the default)

> Counts here are for a People runtime with `ProofOfInk` invitations
> (paseo-next-v2, previewnet). polkadot-test's has none, so a deployment there
> runs no invite-tickets: six workloads and two singleton workers; everything
> else is identical. See [Choosing a network](operations.md#choosing-a-network).

Five HTTP services and three single-instance workers, each its own process
with its own environment. This is what the committed `docker-compose.yml`
runs, and it is the recommended shape.

Its defining property is **secret compartmentalisation**, enforced rather than
intended. `device-attestation-api` is the one process holding
`JWT_ED25519_SECRET`, so it is the one process that can mint a token; the other
four hold only `JWT_ED25519_PUBLIC_KEY` and can verify. `POC_HMAC_SECRET`
reaches `username-indexer` and nothing else. The inviter signing key lives only
on `invite-tickets-pool`. Each of the three databases is reachable only by the
services that own it.

`scripts/verify_compose_boundaries.sh` asserts every one of those against the
rendered compose configuration, and a change that widens them fails CI. A
deployment that renders these workloads some other way (Helm, systemd) is
responsible for reproducing the same boundaries: they are the design, not an
artifact of Compose.

### Small: four workloads (`--role all-in-one` + the three workers)

One process serves all five HTTP surfaces on one port, with the route table
compiled in. The three single-instance workers stay separate, because each owns
a Postgres lease and a nonce lane and can never be merged into anything.

This exists for deployments where running eight workloads is not worth it.
**It is a deliberate trade, not a simplification**, and what is traded away is
the compartmentalisation above.

#### What the small topology gives up

In `all-in-one`, a single process holds, at the same time:

| Secret | What it grants |
|---|---|
| `JWT_ED25519_SECRET` | mint an access token for **any** subject |
| `POC_HMAC_SECRET` | forge proof-of-compute solutions, defeating the anti-scraping gate |
| two or three `*_DATABASE_URL`s | full read/write on device attestation and the device-name projection, and on the ticket pool when invite-tickets is mounted |
| `TURN_API_TOKEN` or `TURN_SECRET` | mint TURN credentials — on the org's Cloudflare account, billed to it, or against the operator's own relay |

and it reaches them from the same address space that serves
`GET /api/v1/usernames/search`, an **unauthenticated, public,
internet-facing** endpoint.

So the difference is concrete: a memory-disclosure or remote-code-execution
bug reachable from the search path reaches a read-only device-name projection and
a verify-only public key in the standard topology, and token minting for the
entire system in the small one. Nothing else differs in this respect — same
code, same handlers, same dependencies. The boundary is the process.

Secondary consequences of one process instead of five:

- **Blast radius.** Five surfaces share one Tokio runtime, one
  `standard_layers` timeout, and three connection-pool budgets.
  `standard_layers` has a timeout but no bulkhead, so a saturated search path
  and the auth handshake compete for the same resources.
- **Boot coupling.** A migration set runs against each database (three with
  invite-tickets mounted, two without) before anything serves, and
  `device-attestation-api`'s blocking People Chain connect gates the whole API.
  With no reachable RPC there is no TURN, no notifications and no ticket
  claims either.
- **Deploy coupling.** Every deploy of any surface restarts all of them.

#### The rules that keep it reviewable

- **Topologies are mutually exclusive.** A deployment runs the eight
  per-service workloads *or* `all-in-one` plus the three workers, never a mix,
  which would pay the cost of the union while still running the
  compartmentalised services.
- **It cannot be reached by accident.** `all-in-one` is accepted by `--role`
  but deliberately **absent from `dub --list-roles`**, so
  `scripts/verify_role_split.sh` rejects it in any manifest that claims to be
  the standard topology. Selecting it has to be a written-down decision.
- **The union is written out by hand.** Whatever grants `all-in-one` its
  secrets should list them rather than compute them, so the list growing is a
  visible diff in review.
- **invite-tickets is opt-in.** `all-in-one` mounts it only when
  `INVITE_TICKETS_DATABASE_URL` is set. Unset, the process never holds the
  ticket pool's credential, its `/readyz` leaves `invite-tickets-api` out, and
  the claim path answers the catch-all JSON 404, as the edge does for an
  environment with no `invite-tickets-api`.
- **Nothing is relaxed for the standard topology.** Every per-service boundary
  assertion still holds; the small topology adds rules rather than loosening
  any.

#### Readiness in the small topology

`all-in-one`'s `/readyz` is **degraded-but-ready**: it reports every component,
and answers `200` with `"status": "degraded"` while some are down, rather than
`503`.

That is the opposite of the per-service behaviour, on purpose. Readiness
decides whether the instance receives traffic at all. With five surfaces behind
one probe, a strict aggregate would turn *"the ticket database is down"* into
*"the whole API is out of rotation, auth included"*: a partial outage made
total. With a single workload there is no healthy replica for the traffic to
move to, so nothing is gained by refusing it. A surface whose dependency is
down fails its own requests; that is where the failure belongs.

`/livez` stays a liveness echo in both topologies: a dependency outage must
never restart a process, or a database blip becomes a crash loop.

---

## Authentication

A device logs in with an sr25519 key generated per install (the **client id**)
and, when attestation is on, proof from the platform that it is the genuine
app on a genuine device.

![Auth handshake: challenge, optional App Attest key registration, token request signed with the install's sr25519 key, platform attestation when AUTH_ENABLED, then an access JWT and rotating refresh token](diagrams/auth-handshake.svg)

- The JWT subject is the client id as `0x`-hex. It is the **abuse-control
  key** (rate limits, the open-claim cap), never the on-chain beneficiary of a
  registration; see [Signatures](#signatures-and-payload-formats).
- `AUTH_ENABLED=false` is **M0 mode**: platform attestation is a no-op, but the
  challenge and the sr25519 proof are still checked and a JWT is still issued.
  With attestation on, `ENFORCE_AUTH` picks soft (log only) or hard (`403`)
  rejection.
- Siblings verify the token against `/.well-known/jwks.json` or a configured
  public key; see [Design goals](#design-goals).

---

## Registration: from claim to chain

This is the heart of the system and where most of the subtlety is. A claim
passes through three stages:

![Registration pipeline: intake inserts an outbox row; the optional queue advancer promotes it; the writer's People and dotNS lanes submit to People and Asset Hub and write the outcome back](diagrams/registration-pipeline.svg)

### Registration is an outbox

`POST /api/v1/usernames` inserts a row in `username_reservations` and returns
`202`; `device-attestation-chain-writer` claims rows and submits the People
Chain calls (`PeopleLite.attest` / `Resources.register_lite_person`). **The
database row is the source of truth; the chain is reconciled to it.** No
service reads another service's tables.

Each row carries **two independent state machines**: `status` for the People
registration and `dotns_status` for the label on Asset Hub.

**People half (`status`):**

![People status state machine: QUEUED or RESERVED; while open (RESERVED or RETRY_AFTER) a pre-submit check can assign it, fail it or defer it; otherwise through SUBMITTING with RETRY_AFTER backoff, ending ASSIGNED or FAILED_TERMINAL](diagrams/outbox-people-states.svg)

**dotNS half (`dotns_status`)** — `NULL` when the claim carried no `dotns`
block or the row predates the lane; such rows are never submitted, and there is
no backfill:

![dotNS status state machine: PENDING until the People half is ASSIGNED; while open (PENDING or RETRY_AFTER) a pre-submit check can reserve, fail, expire, abandon or defer it; otherwise SUBMITTING with RETRY_AFTER backoff, ending RESERVED, or resting in ABANDONED, EXPIRED or FAILED_TERMINAL until a fresh signature re-arms it](diagrams/outbox-dotns-states.svg)

The rules connecting them:

- **A dotNS failure never changes `status`.** `ASSIGNED` + dotNS
  `FAILED_TERMINAL` is a legitimate resting state: the People username works,
  the dotNS name does not.
- **The dependency runs one way.** A People `FAILED_TERMINAL` closes an open
  dotNS half as `ABANDONED`, since a name with no registration behind it can
  never be submitted.
- **Ordering is not free.** `reserve_name` writes `LiteLabelOwner`, a global
  claim on the label, so Asset Hub is attempted **only** for rows already
  `ASSIGNED` on People.
- There is **no bridge between the two stores**: People's
  `Resources::UsernameOwnerOf` is written only by `PeopleLite.attest`, and the
  Asset Hub dotNS contracts only by `DotnsGateway::reserve_name`.

### Intake: what `POST /api/v1/usernames` checks

![POST /api/v1/usernames checks in order and their outcomes: 503 INTAKE_PAUSED, 429 or 400 on the request checks, 202 existing name, 409 unclaimable base, 202 INSTANT, 400 bad voucher, 200 PAYMENT_REQUIRED, or insert and 202](diagrams/intake-checks.svg)

Any refusal after the "already holds a name" check is re-checked: if the
candidate holds a claim by then (a re-sent request racing its first copy), the
answer is that claim. The rules behind each step follow.

#### Signatures and payload formats

- **Registration is authorized by `candidateSignature`, not the JWT subject.**
  Intake verifies the beneficiary's sr25519 signature over
  `pop:people-lite:register using || candidatePubkey || ringVrfKey` (the
  message the chain reconstructs for `PeopleLite.attest`) before enqueuing. It
  then verifies `consumerRegistrationSignature`, by the same key in the same
  form, over the consumer registration payload for the declared format, with
  `ATTESTER_ACCOUNT` as the runtime's `verifier`. The writer's gate repeats both
  checks on every pass. The runtime would reject either only after the signer
  has paid the fee, so a claim that can never land is refused before it takes a
  discriminator. `proofOfOwnership` (a ring-VRF signature) is checked for shape
  only.
- **The JWT authenticates only the device session** — a separate per-install
  auth key — so `candidateAccountId` is deliberately **not** required to equal
  the JWT subject. The stored `account_id` (JWT subject) is the
  abuse-control / rate-limit key; `candidate_account_id` is the on-chain
  beneficiary the writer submits for.
- **A claim declares the format its signatures cover.** A signature cannot be
  inspected, so `payloadVersion` names the signed-payload format; omitted means
  `1`. Format `1`'s consumer signature covers the device name's base and reserved
  name; format `2`'s covers `(account, verifier, identifierKey)` only, for a
  People runtime whose `attest` no longer takes device names. The
  `candidateSignature` message is the same in both. Intake refuses an
  unsupported version with a `400` on that field — before verifying, so a client
  on a newer format is told so rather than told its signature is invalid — and
  before a row exists. The row stores it (`payload_version`), and the writer
  logs it on retries and terminal failures, so a chain signature rejection can
  be traced to the format the client declared. Supporting a new format is a new
  `PayloadVersion` variant, which the candidate verifier matches exhaustively.
- **The People runtime's `attest` shape decides the accepted format.**
  `PeopleLite.attest`'s consumer registration either carries `username` and
  `reserved_username` (format `1`) or does not (format `2`). The backend reads
  which from the live metadata, so one release spans the runtime upgrade and
  also runs on a network that has not taken it. Boot refuses a runtime whose
  `attest` is neither shape. Intake takes only the format the runtime accepts at
  that block. The writer re-reads the shape every pass and builds `attest` from
  the row's format: a row in the older format fails terminally (only the client
  can re-sign), and a row in a format the runtime does not take yet is deferred
  without spending an attempt. **So format-`1` rows still in the outbox when the
  upgrade is enacted are lost to the People lane; drain first** (see
  [operations](operations.md#draining-the-outbox-for-a-people-runtime-upgrade)).
- **Each verifying pallet's `SigningContext` decides the candidate signature's
  form.** A runtime that checks account signatures in a signing context
  exposes it as the `SigningContext` constant of the pallet that verifies them:
  `PeopleLite` on People, `DotnsGateway` on Asset Hub. The backend checks a
  candidate signature against the context of the pallet that will verify it,
  read from that chain's live metadata at the block it works against, with its
  bytes used as they are; with no constant, against the plain message. The
  contexts differ by chain as well as by network, so a context is never shared
  between chains or derived from a network name.

#### One device name per account

**An account holds one device name, and a claim for an account that has one is
answered with it.** People registers a candidate once, so a second claim for
the same `candidateAccountId` could only fail on chain.

- **At intake.** Once the signatures verify, and before the digit and
  reservation checks, intake looks for the candidate's live claim: a row in any
  status but `FAILED_TERMINAL`, whichever JWT subject made it. Preference: an
  `ASSIGNED` one whose name is on Asset Hub or can still get there, then any
  other `ASSIGNED` one, then an open one. Found, the request gets `202` with that
  claim's device name (with `registrationOutcome: "QUEUED"` and its standing while
  queued), and nothing new is stored. With none in the outbox, a device-name label in
  Asset Hub's `DotnsGateway::AccountNames` for the candidate is answered the
  same way.
- **Under concurrency.** The check runs again at insert, under a per-candidate
  advisory lock taken after the per-subject one, so concurrent copies of one
  claim store one row. And a claim that any later check refuses is answered with
  the account's claim if it holds one by then: a first copy still being stored
  takes the digits, the reserved name, the device's free slot and the evidence
  challenge, and would otherwise turn the re-send away.
- **Why.** This is what makes a re-sent claim safe. An HTTP client that retries
  after a lost response asks for the first claim's digits, which that claim now
  holds; answered with a `409`, an app reads "taken" and claims the next digit.
- **Matching by account, not spelling.** SS58 spells one account differently
  under each network prefix and intake accepts any, so the lookup, the lock and
  the index use `candidate_key`, the account's 32 bytes as hex, which the
  database derives from `candidate_account_id` (`ss58_account_key`).
- **Re-arming a dead dotNS half.** An `ASSIGNED` claim whose dotNS half died
  (`FAILED_TERMINAL`, `EXPIRED`, `ABANDONED`) still answers for the account,
  because its People registration is permanent; what is missing is its name on
  Asset Hub, and a second claim could only reserve a different one. So a request
  for the same base, identifier key and reserved name that carries a newer
  `dotns` signature re-opens that row's dotNS half (`PENDING`, attempts reset),
  unless another `ASSIGNED` row for the account holds a live dotNS half. Either
  way it is answered with the name.
- **In the writer.** `PeopleLite::AlreadyRegistered` says the candidate is
  registered, not that this row is. So the writer assigns a row on it only when
  the chain shows the row's own name owned by the candidate, fails it
  otherwise, and re-queues it without spending an attempt when the owner read
  fails: a row that did land, failed, would leave its candidate registered with
  no device name for good. On a runtime that keeps usernames every "already
  landed" read is keyed by the row's own name, so a row it shows as landed is
  the account's registration and is assigned even if an older writer left
  another row for the candidate `ASSIGNED`. On a runtime without usernames the
  read can only see that the candidate is registered, so there the writer never
  assigns a People row while another row for the same candidate is `ASSIGNED`.
- **On Asset Hub.** A failed duplicate's dotNS half is `ABANDONED`, so its
  label never reaches Asset Hub: `reserve_name` refuses a second label for an
  account only from the gateway runtime that added
  `AccountAlreadyHasDeviceName`. When a row is assigned while another is
  `ASSIGNED` for the same account, only one dotNS half stays open: the other
  row's, if its name is already `RESERVED` or `SUBMITTING` (a name on Asset Hub
  cannot be taken back), otherwise the assigned row's own. The dotNS lane
  applies the same rule before every claim, whoever assigned the rows: an open
  half whose account has another `ASSIGNED` row that is reserved, in flight, or
  open and stored first is `ABANDONED` instead of submitted, so a duplicate an
  older writer assigns during a rolling deploy still never reaches
  `reserve_name`.

#### The reserved-name leg

**A claim's optional full-name reservation is checked before it is accepted,
because it cannot be dropped afterwards.**

- `dotns.reservedUsername` is relayed into `attest`'s `reserved_username`: the
  bare, undiscriminated *personhood* name. It is **its own name**: `attest`
  takes it as a separate argument, and nothing requires it to be the claimed
  device name's base. So the preflight reads the reservation state of the reserved
  name — not of the base being claimed — and skips the extra read only when the
  two are equal.
- The runtime validates that leg **before** it writes the device name, so a
  name already owned (`Resources::UsernameReservationTaken`), a reservation
  queue at `Resources::MaxReservationQueueLength` (`QueueFull`), or an account
  that already reserved (`AlreadyHasReservation`) costs the caller the
  **whole** registration, not just the reservation.
- The writer cannot resubmit without the reservation: the consumer signature
  covers `reserved_username`, so only the client can re-sign. Intake therefore
  refuses such a claim with a `409` before a row or a fee exists, and the writer
  treats all three as deterministic rejections, so anything that races the
  check costs one fee rather than `CHAIN_WRITER_MAX_ATTEMPTS`.
- **The same leg is checked on the dotNS contracts.** The gateway forwards a
  claim's `reserved_base_label` to `DotnsPopController`, which reverts, device
  name and all, when the name exists on `DotnsRegistrar`, holds a live grant on
  the name whitelist, or its reservation queue holds `MAX_RESERVATION_QUEUE`
  entries. Intake and availability make those reads first, as `ReviveApi_call`
  dry runs, and treat any of them like People's own reservation check: a `409`
  on the reserved name, `EXHAUSTED` on the base. This is the only reservation
  check left once the People runtime keeps no usernames.
- **Contract addresses are discovered, not configured.** They are resolved once
  per process from `DotnsGateway::DispatcherAddress` (through `TARGET()` where
  that is a `RootGatewayDispatcher`), then the controller's
  `protocolRegistry()`. The whitelist is the exception: like the controller,
  every check reads it from the registry's `nameWhitelist` key, so one
  configured later counts without a restart. Unset means no grants, and a
  whitelist without `granteeOfNode` (dotNS before v2.0.0, whose controller does
  not consult it) reads as no grant. A governance change to the dispatcher
  address is picked up on restart.
- *Trade-off:* the queue length counts expired slots still in the live window.
  The controller clears up to four of them before it checks, so a queue read as
  full can occasionally still take a claim, and intake refuses it anyway.
- *Trade-off:* `base.NN` is genuinely claimable by a caller that sends no
  `dotns.reservedUsername`, and reporting `EXHAUSTED` withholds it. That costs
  nothing in practice: every client reserves unconditionally and no client is
  planned that registers without the reservation leg.

#### Availability and discriminators

- **Availability answers for the whole claim, not just the discriminators.**
  `EXHAUSTED` means nothing is claimable under this base: no free discriminator
  (the offered pool is `01..=99`; `00` is never allocated), **or** a reservation
  leg that would reject the claim. On People, the bare-name owner and the queue
  length are read in the same batched `state_queryStorageAt` as the 100
  discriminator keys, so they cost no extra round trip and cannot disagree about
  their block. The dotNS reads are separate dry runs on Asset Hub, so they can
  answer at a different block than the People reads; a name that changes
  between the two is caught on chain, as any race with the check is.
- **Asset Hub holds every device name issued since the dotNS lane; People
  holds them only until its runtime stops keeping usernames.** Taken discriminators are the union of Asset Hub's
  `DotnsGateway::LiteLabelOwner` (only the gateway issues device-name labels, so it has
  all of them), the outbox, and, while the People runtime's `attest` still takes
  a device name, `Resources::UsernameOwnerOf`, which also holds names registered
  before the dotNS lane existed. Which People reads run is decided from the
  `attest` shape at the block the request reads. `device-attestation-api` reads
  Asset Hub through a read-only client and never submits there.
- **A failed claim gives its discriminator back.** The outbox's share of the
  taken set is every row that can still land, plus `FAILED_TERMINAL` rows for
  `FAILED_DISCRIMINATOR_HOLD` (30 min) after they failed. Device names are unique
  only among rows that are not `FAILED_TERMINAL` (a partial unique index), so a
  failed claim can neither exhaust a base nor block its own name for good.
  Failed rows are kept for their `last_error`, not deleted.
- **Why the hold is safe.** Every People transaction the writer signs is mortal
  for `PEOPLE_TX_MORTALITY_BLOCKS` (64), counted from the finalized block, or
  from the best block while finality lags more than half the window behind it
  (the node checks mortality against its best block, so a stall would otherwise
  leave every transaction dead on arrival). Either way a transaction cannot land
  more than 64 blocks past the head the writer saw, and the hold covers that
  window twice over at a 12 s block time. So a transaction still in flight for a
  failed row is dead before its name is offered again. If it lands anyway, the
  chain read above reports the name as taken, and the chain enforces uniqueness
  regardless.

#### The open-claim cap

**A claimant holds a bounded number of open claims.** Releasing failed rows
makes squatting by failure temporary, but someone could still keep a base full
by cycling claims that are meant to fail.

- Intake refuses a claim with `409` when its JWT subject already holds
  `USERNAME_MAX_OPEN_CLAIMS_PER_SUBJECT` (default 3) open claims, on any base:
  rows that are not `ASSIGNED` and still hold a discriminator — `QUEUED`,
  `RESERVED`, `SUBMITTING`, `RETRY_AFTER`, and `FAILED_TERMINAL` within
  `FAILED_DISCRIMINATOR_HOLD`.
- Counting recent failures is what bounds the attack: if a failure freed its
  slot at once, each slot could be cycled every minute while every failure kept
  its discriminator for 30. The count shares its predicate with the taken-set
  read, so the two cannot drift.
- The cap is **per claimant rather than per base** on purpose: a per-base cap is
  itself something an attacker can fill, locking everyone else out of a name.
  Per subject, a claimant can only use up its own allowance. The cost is that
  the bound on one base is only as strong as subjects are expensive: exhausting
  a base's 99 discriminators takes roughly 99 / cap subjects. With platform
  attestation enforced each subject is a real device; in M0 mode subjects are
  free, and the per-subject rate limit and the writer's signature gates are what
  remain.
- The count and the insert run in one transaction under a per-subject advisory
  lock (`outbox::insert_capped`), so concurrent claims cannot both pass at the
  last slot, and claims by different subjects never wait on each other (a
  hard-mode iOS claim holds the lock across its DeviceCheck call, and only that
  subject's other claims wait on it).
- Voucher claims skip the cap: vouchers are operator-minted and single-use, so
  they cannot drive a cycling attack.

### The registration queue

**The queue is an outbox entry state, not a second pipeline.**

- With `QUEUE_ENABLED` (default off), `POST /api/v1/usernames` inserts claims as
  `QUEUED` rows with a `queue_group` (1–4) derived from the JWT subject's People
  Chain free balance (<10 DOT → 1, ≥10 → 2, ≥100 → 3, ≥1000 → 4; fail-open to 1).
- The advancer — the standalone single-instance `registration-queue` role —
  refreshes groups from chain and promotes up to 4 rows to `RESERVED` per
  iteration (`QUEUE_ADVANCE_INTERVAL_SECS`): slot k serves groups ≥ 5−k,
  earliest-enqueued wins, empty slots are skipped. So every iteration admits one
  claim from group 4, one from groups ≥3, one from groups ≥2 and one from
  anyone. Promotion is the only `QUEUED` exit; the writer path is unchanged from
  `RESERVED` on.
- `GET /api/v1/registration/queue` (JWT) reports position / group / ETA by
  simulating that drain over the current snapshot; the claim response gains
  additive `registrationOutcome: "QUEUED"` + `queue` fields (the queue-disabled
  wire is untouched). Known limitation: an account with several queued claims
  sees only the earliest one's standing (the spec's response is a single
  object).

**A down queue service parks claims; it never unthrottles them.** The queue is
the free lane's throughput control, so `QUEUE_ENABLED` alone is the policy:
while it is on, every free-lane claim inserts as `QUEUED` and advancer
promotion is the only queue exit.

- The advancer holds a `writer_lease` row (`registration-queue-advancer`) that
  is both its single-instance guard and its liveness signal. Liveness affects
  only *progress*: a dead (or never-deployed) advancer leaves claims parked
  durably behind the throttle, drained in fair order when it restarts, and the
  chain writer raises a stranded-queue warning (paced by
  `QUEUE_FALLBACK_AFTER_SECS`) as the operator signal.
- With `QUEUE_ENABLED` **off**, the writer is the janitor: once the advancer
  lease has been expired longer than `QUEUE_FALLBACK_AFTER_SECS` (default 60) it
  drains leftover `QUEUED` rows to `RESERVED` itself (an **absent** lease row
  drains immediately — with the queue disabled nothing else would ever promote
  them), so retiring the queue strands nothing.
- `lease::renew` refuses an already-expired lease, so a stalled-then-recovered
  advancer re-acquires a fresh epoch instead of silently resurrecting a lease
  the janitor may have acted on. During long iterations the advancer renews
  concurrently with the work.
- `device-attestation-api` and the writer read the **same** `QUEUE_ENABLED`
  value and must never be deployed split: a mismatch either strands rows
  (writer on, api off) or drains a queue the api is still filling (writer off,
  api on).

**Turning the queue off with rows still queued is safe, but degrades
visibility.** The flag gates only intake and whether the status route is
mounted (`/api/v1/registration/queue` unmounts → plain-text 404; clients are
documented to treat any 404 as "no longer queued, registration proceeding").
Promotion never consults the flag: a live advancer keeps draining, and a
stopped one hands off to the writer's janitor (which runs only while the
writer's own flag is off). So nothing strands, but users mid-queue lose their
standing display, and a rolling flag flip serves mixed answers across replicas.
Preferred sequence when retiring the queue: flag off everywhere, writer last
(intake stops first), let the advancer drain the rest, then stop the advancer.

---

## The chain writer

`device-attestation-chain-writer` turns outbox rows into transactions. It owns
**two lanes**, one per chain, behind one lease:

![The single chain writer holds writer_lease and runs a sequential People lane, a pipelined dotNS lane to Asset Hub, and periodic checks](diagrams/writer-lanes.svg)

### Single instance, two lanes

- **The writer is single-instance by design.** A nonce lane is **(signing
  account, chain)**, and one process holds one lane per chain. The
  `writer_lease` table is a best-effort deploy-overlap guard only; the chain
  nonce plus outbox reconciliation is the real serializer. Never run two
  writers; never scale it.
- **Two lanes on one account is safe** because nonces are per chain, and both
  sit behind the same lease, so one lease still means one submitter on each.
- **Lanes fail independently.** A lane error other than a lost lease, or a pass
  that hangs, restarts **that lane only** (nonce forgotten, its `SUBMITTING`
  rows reconciled as soon as its chain is reachable, retried each pass until a
  reconcile reads them all), while the other keeps submitting.
- **The lease has its own heartbeat**, not the lanes', so a stalled lane cannot
  let it lapse under the other lane or the periodic checks. Only a lost lease
  ends both lanes, at once, mid-pass if need be. That is safe because a row is
  marked `SUBMITTING` before its extrinsic is broadcast, so the next holder's
  reconcile settles it.

### Signing and the attester

- **Proxying is derived, not configured.** One canonical `ATTESTER_ACCOUNT`
  (SS58) names the attester authority. The writer signs `PeopleLite.attest`
  directly when that account is its own signer, and wraps it in
  `Proxy.proxy(real = authority, …)` otherwise.
- **A proxied call's real outcome is `Proxy.ProxyExecuted`**, not the
  extrinsic's: the outer extrinsic succeeds even when the inner call is
  rejected. So the writer inspects `ProxyExecuted` before advancing a row,
  recording any rejection as `Pallet::Variant` — resolved through subxt's
  `DispatchError` against the metadata of the block the extrinsic landed in, by
  one implementation shared with the Asset Hub lane. `ASSIGNED` therefore always
  means the registration is on chain. Under batching the `ProxyExecuted` check
  narrows to a whole-batch gate, since it reports the outer `force_batch`; the
  per-row verdict comes from the item events instead.
- **The API and the writer read the same `ATTESTER_ACCOUNT`.** Clients fetch
  `GET /api/v1/attester` and bind their consumer-registration signature to it,
  so the published key and the attesting account are one value by construction
  and cannot drift into `PeopleLite::InvalidAttestationSignature`. The API
  derives the `0x`+hex wire form; nothing configures it separately. Under
  `Proxy.proxy(real = P)`, `P` is what `GET /api/v1/attester` returns, on People
  and Asset Hub alike.

### Batching and reading the result

- **The writer submits a whole pass as one extrinsic.** A claimed set becomes
  one `Utility.force_batch` of `attest` calls (proxied as a whole when the
  signer is a delegate), so N registrations cost one finalization rather than
  N. `force_batch`, never `batch_all`: one poison row must not block its batch.
  A single-row set skips the wrapper and submits a bare `attest`.
- **Each row's fate comes from its own `Utility.ItemCompleted` /
  `ItemFailed`, positionally**, and only when the item count matches the calls
  submitted. Otherwise the positional mapping is discarded entirely and a
  batched "already landed" read decides: `UsernameOwnerOf` by name, or, on a
  People runtime whose `attest` takes no device name, presence of the candidate's
  `Resources::Consumers` record (read dynamically, since that upgrade changes
  the record's type).
- `ASSIGNED` is never inferred from an extrinsic succeeding, and never from
  `ProxyExecuted` being `Ok` around a `force_batch` (it is `Ok` even when every
  item failed).

### Classifying failures

- **A whole-batch failure is nobody's row's fault.** Nonce, signing,
  transport, or a proxy rejection of the batch itself re-queues the set as
  `RETRY_AFTER` at an **unchanged** `attempt`, on one shared backoff. Only
  per-item failures spend a row's attempt budget. Without this, eight
  flapping-RPC passes would send a whole claimed set to `FAILED_TERMINAL` for a
  fault no row caused.
- **A failed submission is classified by its type, never its text.** The writer
  reads subxt's typed errors: a lost connection or a dropped subscription is
  transport; a finalization that outlasts `CHAIN_WRITER_FINALIZE_SECS` is its
  own case; a pool refusal is the node's answer. For a refusal it asks the
  runtime why, validating the same bytes again at the best block the pool judges
  by (`TaggedTransactionQueue`), and gets subxt's `TransactionInvalid`
  (`Payment`, `Stale`, `BadProof`, `ExhaustsResources`, …). A refusal the
  runtime does *not* share means the pool turned the transaction away over one
  it already holds — the identical transaction, or another of ours at that
  nonce. `transactionWatch_v1` reports both the same way, so the writer treats
  the transaction as one that may still land. The legacy RPC's pool codes (1013
  already imported, 1014 too low priority) are read as codes. Only a dispatch
  error is still read by name (`Pallet::Error`), since the rules below are
  written against those names.
- **Rejections that cannot change are terminal on the first pass.** Every
  dispatch error from the registration pallets (`PeopleLite::*`,
  `Resources::*`), including ones a later runtime adds, has judged this row's
  own payload, so paying its fee eight times over is pointless. The exceptions
  are in `NOT_THE_ROWS_FAULT` — `NoAttestationAllowance`,
  `PaidRegistrationLimitReached`, `TooManyLitePeople`,
  `LitePeopleCollectionNotCreated` — errors about the attester or the network
  that every row would get. Those *park*, like an unfunded signer (below):
  spending attempts on them would fail the whole outbox within minutes.
  Dispatch errors from any other pallet (`Proxy::*`, `BadOrigin`) and pool
  refusals the writer does not recognise as the signer's spend an attempt each,
  against `CHAIN_WRITER_MAX_ATTEMPTS`. Transport loss, a finalization timeout
  and the signer's nonce conditions spend nothing: they are deferred (table
  below).
- **A signer that cannot pay parks, it does not fail.**
  `InvalidTransaction::Payment` is rejected at validation, so it enters no
  block, spends no fee and says nothing about the row. The row is re-queued at
  an unchanged attempt, never counted toward `CHAIN_WRITER_MAX_ATTEMPTS`, and
  never made terminal however long the outage lasts. The budget exists to stop
  a bad row retrying forever; a funding gap is not a bad row.

| Outcome | Spends an attempt? | Examples |
|---|---|---|
| **Terminal now** | — | Any `PeopleLite::*` / `Resources::*` dispatch error not listed below; pre-submit gate failure; dotNS signature aged out (`EXPIRED`) |
| **Park** (wait, no attempt) | no | Signer cannot pay (a lone submission); `NOT_THE_ROWS_FAULT` errors |
| **Defer, whole batch** | no | Any failed batch submission (nonce fetch, transport loss, finalization timeout, batch too big, an unfunded signer); a failed lane-context or owner read before submitting |
| **Defer, per row** | no | A lone submission's nonce held or spent, transport loss or finalization timeout; `AlreadyRegistered` with a failed owner read; a future-dated dotNS signature; a payload format the runtime does not take yet |
| **Retry** | yes | An item's dispatch error from another pallet (`Proxy::*`, `BadOrigin`); a lone submission refused as too big (`ExhaustsResources`) or by any other refusal not listed above; a lone submission's nonce fetch failing |

### Adaptive batch size

**The batch-size setting is a ceiling, and each lane has its own.** Each lane
holds an adaptive size (AIMD, `chain_client::settle_batch_size`):

- **Halved** when a batch is refused as too big
  (`InvalidTransaction::ExhaustsResources`) or fails for a reason the writer
  does not recognise (floor 1) — but **not** when the failure would repeat at
  any size: a read before submission, a nonce held or already spent, a
  finalization timeout, a lost connection.
- **Grows by one** per successful submission, capped at the configured value
  and at one below the smallest size known to have failed. The lane re-probes
  that size only after a long clean run, so a chain that rejects every batch of
  two or more converges on 1 instead of alternating forever.
- **The lanes size independently**, from `CHAIN_WRITER_BATCH_SIZE` (People) and
  `CHAIN_WRITER_DOTNS_BATCH_SIZE` (dotNS), because Asset Hub's weight budget and
  `reserve_name`'s cost are unrelated to People's: `reserve_name` dispatches
  through the dotNS contract on `pallet_revive` and declares enough weight that
  a handful in one `force_batch` exceeds a block, so the dotNS ceiling defaults
  an order of magnitude lower.
- **The dotNS lane also caps itself each pass** at how many `reserve_name` calls
  fit in `max_extrinsic`, each charged the gateway's contract-call weight
  (`MaxLimits.contract_call_weight`, or `MaxContractCallWeight` before the
  limits moved to storage) plus a fixed margin for the pallet's benchmarked
  weight, which is not in metadata. A runtime upgrade that shrinks that lowers
  the size on the next pass, before anything is sent.

Published as `dub_chain_batch_size{lane}` and `dub_dotns_batch_cap`.

### The dotNS lane

**It is pipelined; the People lane is sequential.** The People lane sends one
extrinsic and waits for it to finalize before the next. The dotNS lane keeps up
to `CHAIN_WRITER_DOTNS_IN_FLIGHT` extrinsics waiting for inclusion at once, on
consecutive nonces of its signer, and follows each with a watch until it
finalizes; a slot frees when its extrinsic is in a best block. Its transactions
are mortal (64 blocks).

**The rule that keeps pipelining safe: a row whose transaction ended without a
verdict stays `SUBMITTING` until chain evidence settles it** — dropped, invalid
after acceptance, timed out, an unanswered broadcast, a lost subscription, or a
restart. A *sweep* then decides it, using blocks and nonces, never time:

![dotNS sweep: a SUBMITTING row with no verdict is settled from the signer nonce or mortality, then a search of finalized bodies gives a verdict, a free re-queue, or after five unreadable sweeps a re-queue costing one attempt](diagrams/dotns-sweep.svg)

- An unreadable body after five sweeps is safe to re-queue: the transaction is
  decided and the row's candidate does not own the name, so sending it again
  cannot register it twice.
- A sweep's chain reads are bounded by a share of the finalization timeout, so
  a slow RPC cannot hold a pass past the lane's stall bound; the bodies it has
  read are kept across restarts, so the next sweep resumes where the last
  stopped. This replaces the restart reconcile for this lane.
- Every write from a watch or the sweep is fenced on `dotns_tx_hash`, so a late
  result never overwrites a row that has moved on.

**Freshness bounds come from the chain, not from config, and can change at
runtime.** `reserve_name` enforces a validity window and a future-skew bound
against the client's `signedAt`: the `DotnsGateway::Limits` storage value,
which governance changes with `set_limits` within the runtime's
`MinLimits`/`MaxLimits` — or, on a runtime that still keeps them as constants,
the `MaxValiditySeconds`/`MaxFutureSkewSeconds` constants. The writer picks the
source from the metadata, reads it every pass, and enforces **both** bounds
before spending an extrinsic (`device-attestation-api`'s
`DOTNS_MAX_FUTURE_SKEW_SECS` is a separate value on a separate process and
cannot be the only guard). The backend **cannot re-sign**; only the client
holds the candidate key.

- An aged-out row is `EXPIRED`: terminal, never retried.
- A future-dated one is *deferred* behind `dotns_not_before` without spending an
  attempt: the clock resolves it, so failing it would kill a row that was always
  going to succeed.

**A dotNS problem parks the dotNS lane; it never stops the writer.** Only one
dotNS condition aborts startup: a missing `ASSET_HUB_RPC_URL`, a config error
knowable before any row is claimed. Asset Hub is connected lazily on the first
pass, not at boot, so an unreachable endpoint leaves rows in `PENDING` and
keeps People attesting instead of crash-looping the process. The lane's chain
contract, `reserve_name`'s arguments included, is checked on that same path at
each dial, and a mismatch parks the lane rather than the writer.
`dub_dotns_lane_connected` is the signal.

**Settling pending claims (optional).** The gateway mints from a Root origin,
which `pallet_revive` does not let deploy a contract, so a name whose owner has
no `LabelStore` stays a pending claim on `DotnsPopController` until a signed
origin calls `settlePendingClaims`. That call is permissionless and its signer
pays the fee and the store's deposit; device-name holders have no Asset Hub
funds, so the writer's signer is the only party placed to make it.

- It signs from the same account as `reserve_name`, so it shares that lane's
  nonce and runs between the lane's passes, never beside them.
- Each step walks one page of the controller's own list of accounts with
  pending claims (`pendingClaimUsers`), so it needs no bookkeeping and also
  covers names other backends minted. It dry-runs each settlement and submits
  only those that would succeed, as one `Utility.force_batch` of
  `Revive.call`s, bounded by half a normal extrinsic's weight and by the
  signer's free balance above `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK` (so it
  never spends what `reserve_name` needs for fees). The calls are the signer's
  own, never proxied: the attester authority is not who pays.
- *Trade-off:* settling every listed account spends the operator's funds on
  names other backends minted, so it is off unless `DOTNS_SETTLE_ENABLED` is
  set. Nothing in DUB reads the settled label: the indexer reads the gateway's
  own record, which is written at mint whether or not the name is settled.

---

## Chains and runtimes

![One build: each role's chain contract is checked against live metadata at connect, tested offline against chain-fixtures, and checked nightly against the reference networks](diagrams/chain-contracts.svg)

- **One build serves every network.** Nothing is generated from a runtime's
  metadata and no metadata ships in the binary: every chain read and call
  resolves by name against the runtime the process connects to, and each role's
  contract refuses at connect a runtime that lacks an item it uses. The
  endpoints a deployment sets pick the network. The signing path, the
  transaction-extension tuples (the union of every known runtime's extensions)
  and the edge route table are the same on every network.
- **Never key behaviour on a network name or `spec_name`** (paseo-next-v2 and
  previewnet report the same one): detect a runtime's shape from its metadata.
- **Every build has every role.** On a People runtime with no `ProofOfInk`
  (polkadot-test) a deployment runs no invite-tickets, and both invite-tickets
  roles' contracts refuse to start there. `all-in-one` mounts invite-tickets
  only when `INVITE_TICKETS_DATABASE_URL` is set, and then checks the same
  contract.

### Chain contracts

**Each role states what it relies on in each runtime, and checks it when it
connects.** The list is a `chain_types::contract::Contract`, written by hand:
per item the pallet, the call (with its argument names in the order the code
encodes them), storage entry (with its number of keys), constant, event or
runtime API method.

- **Where runtimes differ**, a requirement lists the shapes the code knows
  (`Resources::UsernameOwnerOf` and the reservation queue, or
  `Resources::Consumers`; the gateway limits in storage, or as constants).
- **Code-defined checks cover what names alone do not**: `attest`'s consumer
  registration (`AttestShape`), the transaction extensions a signing role must
  encode, and the types of every item a role reads dynamically, held to the
  types the code encodes keys and decodes values with (`storage_key_takes` /
  `storage_value_reads_as` / `constant_reads_as`).
- **A role checks only what it does**: the api's People contract grows with
  `QUEUE_ENABLED`, the writer's Asset Hub one with `DOTNS_SETTLE_ENABLED`, the
  invite pool's with `POOL_DIMS`. A failing role refuses the runtime naming
  **every** item that failed.
- **Where they live**: beside the code that uses them —
  `device_attestation::chain::contract`, `username_indexer::ASSET_HUB_CONTRACT`,
  `turn::proof::roots::CONTRACT`, `invite_tickets::chain::contracts` — and
  `dub::chain_contracts` gathers them per role. A change that reads or calls
  something new adds it there in the same change.
- **How they are tested**: each contract has a test that the recorded runtimes
  in `chain-fixtures` it supports meet it (every one for device-attestation,
  username-indexer and turn; the invite runtime for invite-tickets, whose test
  also asserts the `people-polkadot` ones refuse it). The nightly
  `chain-contract` workflow checks every role against the live chains of each
  reference deployment, so a runtime upgrade that breaks a role is caught
  before the role is restarted against it.
- **Shape is still read where it is used, per block**, because a runtime can
  upgrade while a role runs.
- **Roles that do not stop** on a chain problem follow the same rule: the
  writer's dotNS lane checks at each dial and parks, and turn's root refresher
  checks at each reconnect and serves no roots, as for a genesis mismatch.

### `chain-types` and `chain-client`

`chain-types` has one subxt config per chain family, `PeopleConfig` and
`AssetHubConfig` (their transaction-extension sets differ, and a merged tuple
would exceed subxt's 26-member limit), those extension tuples, and the
contracts each role checks at connect. It opens no connection and holds no key:
the reconnecting transport, batched storage reads and signing are
`chain-client`'s. Every service reads and encodes the chains dynamically, by
name, into types of its own, so a runtime upgrade that leaves their items alone
needs no new build. Tests run against recorded metadata from `chain-fixtures`,
one blob per runtime shape the code branches on.

---

## username-indexer

A read-only projection of device names for **public prefix search**
(`GET /api/v1/usernames/search`, paginated, per-IP rate limited), plus the
optional proof-of-compute gate and its `POST /api/v1/poc/issue` puzzle
issuance. The single-name lookup (`GET /api/v1/usernames/{username}`) and
the list endpoint are retired in favour of `search` and serve the JSON 404.

![username-indexer projects Asset Hub's DotnsGateway::AccountNames into its database from a bootstrap scan, finalized events and speculative best blocks, and serves search](diagrams/indexer.svg)

- **It projects Asset Hub's `DotnsGateway::AccountNames`, not People.** The
  gateway issues every device name and records each account's labels there
  (`{lite, full}`, each with the chat key the contracts hold), and announces
  every write with `NameReserved` or `NameRegistered`. Once People's
  `Resources` stops keeping usernames, this is the only source left. Bootstrap
  scans the map; each finalized block's gateway events name the accounts to
  re-read. The `lite` label holds the device name, the `full` label (a
  personhood name) shadows it for display, and the chat key is the identifier key. The record and the two
  events decode dynamically, naming only the fields read. An account with no
  device-name label, or no chat key on either label, cannot fill a row and is
  skipped.
- **Finalized state is authoritative; the unfinalized window is indexed
  speculatively on top**, so a new registration is searchable about one block
  after it is authored rather than after finality. A speculative row whose
  block is discarded is retracted.
- **Accounts render with the People SS58 prefix**, because that is how clients
  know them and Asset Hub's own prefix differs on paseo-next-v2. The indexer has
  no People connection to read it from, so it is required configuration
  (`PEOPLE_SS58_PREFIX`, no default).
- *Trade-off:* a device name that reached People but never Asset Hub (a dotNS
  half that failed terminally) is not searchable. After the People upgrade it
  exists nowhere else either.
- **Projection writes are serialized on one Postgres advisory lock.** Bootstrap
  and the incremental sync loop share one lock id; a full bootstrap runs **only
  when there is no usable `sync_state` checkpoint**, and each sync pass takes
  the lock with `pg_try_advisory_lock` (skipping the pass if another instance
  holds it). So the service is safe as N replicas on one shared Postgres, and
  restarts resume incrementally from the checkpoint.
- **A checkpoint is usable only for the chain it was taken from.**
  `sync_state.genesis_hash` stamps which chain the block number belongs to. On
  boot, a mismatch means the projection restates storage that no longer exists,
  so the checkpoint and rows are discarded together (one transaction) and a full
  bootstrap rebuilds them. This is automatic because the projection is derived
  state; the alternative is serving a dead chain's device names. A NULL stamp means
  the row predates the column and is adopted.
- **A projection is usable only with the SS58 prefix it was rendered with.**
  `sync_state.ss58_prefix` stamps it. The prefix is configuration, so it can
  change while the chain stays the same; a mismatch on boot discards and
  rebuilds, because incremental sync only rewrites accounts that change on chain
  and would otherwise mix two prefixes. A NULL stamp is adopted.
- **Public reads share one per-IP rate-limit bucket, and it is the outermost
  layer on the route.** It does no cryptography, so a caller that has exhausted
  its window cannot force JWT verification or puzzle hashing.

### The proof-of-compute gate

Either-or, and off by default.

- With `POC_ENABLED=false` (the shipping default) there is no
  `/api/v1/poc/issue` route and search behaves as above.
- With it on, search admits a caller that presents **either** a valid
  device-attestation JWT **or** a solved puzzle. `POST /api/v1/poc/issue`
  returns an HMAC-signed `{sessionId, timestamp, difficulty, checksum}` (no row
  written — issuance is stateless). The client returns
  `Proof-Of-Compute: base64(sessionId:timestamp:difficulty:counter:checksum)`
  where `sha256(sessionId || timestamp || counter)` has at least `difficulty`
  leading zero bits.
- Verification order is checksum → expiry → work → **one-shot consume**
  (`spent_puzzles`, a primary-key insert, so a puzzle cannot be replayed against
  another replica).
- A bearer token that fails verification degrades to *anonymous* and never
  yields a `401`: search must not become an authenticated route. Rejections are
  `400` for a malformed header and `402` for everything else, each naming its
  reason in `error`.
- Both shipping mobile apps authenticate search, so the gate costs them
  nothing; the anonymous callers are the desktop/host path (and Android's
  `DISABLE_AUTH` nightly build).
- The indexer never publishes JWKS. It holds **verify-only** key material
  (`JWT_JWKS_JSON` / `JWT_ED25519_PUBLIC_KEY`), and only when `POC_ENABLED=true`,
  so authenticated callers can bypass the gate.

---

## invite-tickets

JWT-gated `POST /api/v1/invitation-ticket/claim`: synchronous
invitation-credential claims from a pre-staged, on-chain-registered sr25519
keypair pool in its own Postgres.

![invite-tickets-pool registers keypairs on chain and stores them; invite-tickets-api claims one row with FOR UPDATE SKIP LOCKED and returns a ticket-key signature](diagrams/invite-tickets.svg)

- **The pool has two states.** A ticket row is `available` (generated and
  registered on chain) or `claimed`. Failed registrations are never inserted.
- **The claim is one transaction**: pre-check count (`0` → `422 Pool
  exhausted`) → `SELECT … FOR UPDATE SKIP LOCKED ORDER BY created_at LIMIT 1`
  and flip to `claimed` (no row → `409 Ticket race lost`) → sign → post-claim
  count returned as `remaining`.
- The signature is sr25519 by the **ticket** key over the **decoded 32-byte
  account id** of `who` (Substrate signing context), not the address string.
- Pools are keyed `(dim, network)`, FIFO by `created_at`. `ProofOfInk` is the
  only DIM. Rows stored under the retired `Game` DIM stay in the table but
  nothing reads them: a `Game` claim is answered `410 Gone` before any lookup
  (still charged to the per-subject rate limit, so a retrying old build is
  throttled with a 429). There are no Game tickets: joining a game takes
  devicehood or personhood. There is deliberately no separate request/status
  pair: the claim is synchronous.
- **`invite-tickets-api` holds no signing secret** besides the pool rows it
  serves, and serves from its database alone. It reads the People runtime only
  at boot, to refuse one without `ProofOfInk`; an unreachable RPC does not stop
  it. Chain RPC and the inviter secret belong only to `invite-tickets-pool`.
- **`invite-tickets-pool` must not share a signing account with any other
  submitter**: two independent submitters on one account race nonces. Give each
  its own inviter (e.g. separate proxy delegates of one cold primary). As for
  the attester, proxying is **derived**: `INVITER_ADDRESS` names the account
  holding the invites, and a signing key whose own account differs wraps the
  batch in `Proxy.proxy(real = INVITER_ADDRESS, force_proxy_type = Any)`.

---

## turn

A stateless TURN credential issuer. No database; N replicas need no
coordination for credentials (rate limits, credential caches and ring-root
caches stay per replica). On `cloudflare` each replica fetches its own
credentials and rides out an outage on its own cache; on `coturn` each
computes from the same shared secret. Each environment runs its own process, because one
process pins exactly one People Chain RPC and genesis for its root cache.

![turn-api: a JWT route and a ring-VRF proof route; TURN_PROVIDER picks Cloudflare or a local coturn HMAC; proofs verify against a ring-root cache refreshed from People](diagrams/turn.svg)

### Providers

The provider is the one axis on which this service genuinely differs. Only the
selected provider's configuration is read, so a deployment holds one
provider's secret and not the other's. A `TURN_SECRET` present while the
provider is `cloudflare` is refused at boot rather than ignored, so an existing
relay deployment cannot silently land on the wrong provider.

- **`cloudflare`** (default). Cloudflare mints both halves of the credential and
  returns the ICE server list with them, so there is no shared secret and
  nothing computed locally.
  - One credential is fetched per request. The last good response is cached and
    served if Cloudflare is unreachable; after three consecutive failures the
    client serves that cache directly for 30 s rather than making every caller
    wait out a timeout; with nothing cached, issuance is a `503`.
  - **The cache covers transient failure only.** A 4xx that is not 408 or 429 is
    Cloudflare saying this request will never succeed as configured (a revoked,
    wrong or mis-scoped token), so it is a `503` on the first request, rather
    than a stale credential served to everyone at `warn` until the cache runs
    out and the breaker stops making the calls that would surface the error.
  - A cached credential is served only while a floor of its life remains,
    derived from `TURN_TTL_SECS` (a minute, but never more than a quarter of the
    TTL), so a short TTL narrows the window rather than emptying the cache.
  - Serving from cache is the one window in which callers share a username; it
    is logged at `warn` on every request for that reason.
- **`coturn`**. A relay the operator runs in `--use-auth-secret` mode. This
  service computes the credential itself (username = `expiry:id`, password =
  HMAC over the username under the relay-shared secret) and echoes the
  configured `ICE_SERVERS`, which is required on this provider and must name at
  least one relay: nothing upstream supplies it here, so an empty list would
  mint credentials with nothing to use them against. It reaches no network, so
  it cannot be unavailable and never returns that `503`.

The response reports the life remaining on the credential: the configured
`TURN_TTL_SECS` on `coturn`; on `cloudflare` the TTL Cloudflare granted, except
when a cached credential is served, when it is whatever that one has left.

### Two authorization paths

- **`POST /api/v1/turn/issue`**: JWT-gated, called by the apps. No CORS
  headers.
- **`POST /api/v1/turn/issue-with-proof`** (behind `TURN_PROOF_ENABLED`): a
  device proven under devicehood, or a person, redeems a ring-VRF membership
  proof instead of presenting a JWT.

How the proof route works:

- **One request, no challenge round trip.** The client supplies a timestamp; the
  server derives the proved message itself as
  `blake2b256(label ‖ timestamp)` and accepts it only within a bounded clock
  skew, so nothing about the request is minted or stored. There is
  deliberately no client-chosen nonce and no genesis in the digest: the product
  builds this message and only needs a clock; chain identity is the ring root
  the server verifies against. Ring-VRF proofs are deterministic, so a person's
  proof for one second is one fixed value.
- **Which ring.** The request repeats the collection id from TrUAPI's
  `ringLocation`; the server accepts only the canonical
  `pop:polkadot.network/people-lite` and `pop:polkadot.network/people` ids,
  selects that collection's independently refreshed root cache, and never falls
  through to the other. Required `ringIndex` and `ringRevision` name the single
  server-held root verification runs against, so every request costs at most
  one ring verification, and a pair the server no longer holds is refused before
  admission. Proof bytes are the host's raw ring-VRF signature, with no SCALE
  length prefix.
- **Per-product context.** Each request names the `productId` it proves for,
  and the server verifies under the context it derives for that product
  (`blake2b256("product/" ‖ productId ‖ "/" ‖ indexBytes(suffix))`, the
  derivation the hosts use); an unlisted product is refused before
  verification. One context per product rather than one shared context is what
  keeps hosts from prompting the user (they prompt only when the proof context
  is not the calling product's own), at the cost of a per-person budget that is
  also per product.
- **Capacity.** Requests never read the chain. Verification concurrency
  defaults to available CPUs minus one (floor one), and a request that finds
  every slot busy queues — up to `TURN_PROOF_MAX_WAITERS`, each for at most
  `TURN_PROOF_MAX_WAIT_MS` (1024 and 3 s by default, under the clients' 5 s
  fetch timeout) — before returning `503`. A burst of players refreshing
  together is absorbed by the queue rather than turned into retries, and a dead
  RPC never blocks boot or `/turn/issue`. Sizing:
  [operations](operations.md#turn-proof-issuance-capacity).
- **CORS.** This is the browser-callable route: `OPTIONS` answers the preflight
  (echoing the requested headers) and every response carries
  `access-control-allow-origin: *`. It is not origin-authorized — the proof is
  the authorization — so the wildcard gives a browser only what a non-browser
  client already had.

### Privacy of the proof alias

The contextual alias recovered from a proof stays private under both
providers, by different means. On `cloudflare` it is an in-memory rate-limit
key and nothing else, because Cloudflare mints the username and no part of the
response is derived from the prover. On `coturn` there is no external minter,
so the alias is also an input to a domain-separated, `TURN_SECRET`-keyed HMAC
yielding one opaque 16-byte credential id per person and product —
recoverable by nobody without the secret, and 16 bytes rather than the JWT
route's 8 random ones so the two routes' credentials are indistinguishable by
shape. Neither provider puts the alias itself in a response, a log or a metric.

### Rate limits

Both routes admit against their rate limit before issuing, and hand the slot
back if issuance then fails upstream. An outage is not the caller's doing, and
on the proof route the budget is per person and per product while a proof for a
given second is one fixed value, so charging a `503` to it would lock a person
out of a route that gave them nothing.

---

## notifications

`notify-relay` is a thin `/api/v1/notify` relay, and an **isolated failure
domain**.

- Stateless, DB-free, and shares no `depends_on` with any other service, so its
  `/readyz` needs no external probe: readiness is the bound listener. Provider
  outages are per-request `200 success:false`, never unreadiness. Stopping it,
  or feeding it bad provider secrets, can only fail `/api/v1/notify`.
- Rate-limited **per authenticated subject** (JWT `accountId`), keyed on
  `route:subject` — never raw client IP — enforced after JWT verification, with
  `429` + `Retry-After` and the shared `{error}` envelope (no machine-readable
  code; that dialect is device-attestation's).
- Holds only the JWT **public** key. Push secrets (`APNS_*` / `FCM_*`) are its
  own. iOS APNs (token auth, HTTP/2) and Android FCM (v1, OAuth2) are each
  optional.
- `APNS_ENVIRONMENT` picks the APNs host tried first; a `BadDeviceToken`
  rejection is retried once against the other host, so one relay serves both
  production and sandbox device tokens.
- It is the one service shared across environments at the edge, and verifies
  every environment's tokens from a merged JWKS.

---

## The edge

Public-URL routing via **Caddy**, one site block per environment.

![Caddy routes by path to each environment's upstreams: search and PoC to username-indexer, tickets, TURN, the shared notify-relay, docs, and everything else to device-attestation-api](diagrams/edge-routing.svg)

- **The route table is generated.** The committed `gateway/Caddyfile`'s
  `(routes)` snippet is rendered by `just routes` from the one ownership map in
  `crates/dub/src/routes/table.rs` — the same table `--role all-in-one` serves.
  It is imported once per environment with that environment's upstreams.
- **Upstreams are container aliases** suffixed with `ENV_ID`
  (`device-attestation-api-paseo-next-v2`), resolved over the shared external
  `dub-edge` network. An environment that does not run a service points that
  route at its own `device-attestation-api`, so it answers the JSON 404 instead
  of a 502.
- **The only container publishing host ports** (80/443, plus 443/udp), and it
  holds no secrets. Both are enforced by the compose boundary script.

---

## HTTP conventions and health

- **Stack.** Each service's router is wrapped in a tower-http stack (request id
  → trace → 30 s timeout) with graceful shutdown.
- **Health.** `/livez` (liveness echo), `/readyz` (readiness) and
  `/healthcheck`. On `device-attestation-api`, `/readyz` gates on a live
  Postgres `SELECT 1`, the People Chain RPC and the Asset Hub RPC.
  `username-indexer`'s also reports index freshness. JWKS is served at
  `/.well-known/jwks.json` by `device-attestation-api` only.
- **Version.** Every HTTP role, `all-in-one` included, serves
  `GET /api/v1/version` from `dub::version`: the workspace version and the git
  commit, compiled into the binary so a deployment cannot misreport them, and as
  `network` the `spec_name` of the People runtime the role is connected to, read
  once at boot (`device-attestation-api`, `invite-tickets-api` and `all-in-one`;
  `null` on every other role, and when the chain could not be read at boot).
  Through the edge it is `device-attestation-api`'s answer.
- **State.** `device-attestation`'s `AppState` carries the Postgres pool,
  `ChainClient`, `Jwt` and `Config`, plus the rate limiter, the attestation CRL
  cache and the optional DeviceCheck / Play Integrity clients.

---

## Naming and how the workspace grows

### Naming convention

**Plain, boring, descriptive names. No decorative prefixes.**

- A name says what the thing **is or does** in plain English: a new engineer
  guesses the role in under a second.
- **No workspace prefix** (`id-`, `shared-`, `svc-`, `lib-`). The repo is
  already the namespace; `Cargo.toml` and `docker ps` show the plain name. The
  non-attestation services (`notifications`, `turn`, `invite-tickets`) are
  *not* device attestation; don't imply otherwise.
- Lowercase kebab-case, short, greppable. Boring is good.
- **No themed or metaphorical names** (no `mint`/`citadel`/`signet`/nautical
  etc.) and **no invented `-ity` brands** (the `-ity` policy is public-facing
  only and exempts crate/CLI names; it also avoids colliding with
  Trinity/Levity/Nominality/…).

### Where each concern lives

- **attestation** → inside `device-attestation` (not a service, not a shared
  lib).
- **availability** → `device-attestation` (Asset Hub `LiteLabelOwner`, People
  Chain while its runtime keeps usernames, plus the outbox).
- **device-name write** → `device-attestation`.
- **device-name read/search** → `username-indexer`, a true carve-out.
- **proof of compute** → `username-indexer` (the gate protects its public read;
  issuance lives with it).
- **free-registration eligibility and queue** → `device-attestation`.
- **chain writer** → a worker *inside* the `device-attestation` boundary.
- **notifications / turn / invites** → independent thin services, each outside
  the device-attestation boundary.
- **DIM tickets (Proof-of-Ink)** → `invite-tickets`.
- **gateway** → Caddy path routing (infra).

**Do not create these as separate crates or services:** `attestation`,
`availability`, `eligibility`, `queue`, `writer`. They all live **inside**
`device-attestation`; splitting any out contradicts the design (a single
device-attestation failure and secret boundary).

### How the workspace grows (lazy extraction)

The tables above are the **agreed vocabulary** for parts as they come to
exist, not a list of folders to create. The current crate list is in
`AGENTS.md` → Workspace.

- **Services** become crates **when you build them**: a service gets a folder
  the day work starts, not before.
- **Shared libs are extracted lazily — only when a *second* service needs the
  code.** Until then the logic lives as **modules inside** the owning service
  (today: `device-attestation/src/{config,db,chain}.rs`). `jwt-verify` was the
  first such extraction, pulled out the day `notifications` became the second
  verify consumer. Don't create a shared crate speculatively.
- **When you do extract, prefer a few focused crates, not extremes:**
  - ❌ many tiny crates scaffolded up front (premature boundaries, churn).
  - ❌ one `common`/`shared` grab-bag (every service recompiles and pulls
    everything).
  - ✅ a handful that each do one clear thing. `chain-types`, `jwt-verify` and
    `chain-client` are shared today; the next candidate is optionally a small
    `platform` grouping of `config` + `telemetry` (+ `postgres`), **only if**
    they always travel together.

---

## Design decisions left open

Two things are deliberately not fixed by this design, because the right answer
depends on the deployment:

1. **Database topology.** "No shared tables" is decided; whether the three
   logical databases are separate instances, separate databases on one
   instance, or separate schemas is not. The compose file runs three Postgres
   containers, the shape that makes the boundaries hardest to violate by
   accident, and the most expensive to operate. A single instance with three
   databases preserves every invariant the code relies on.
2. **Where the attester authority lives.** The design assumes the writer signs
   as a delay-0 `Any` proxy of a cold authority account, so the hot key can be
   rotated without touching the identity clients pin. Nothing enforces that: a
   deployment may sign as the authority directly, and accept that rotating the
   key changes what `GET /api/v1/attester` returns.

---

## External references

- **Canonical device-name registration spec** (the ground truth for the
  `/usernames` write path and eligibility): the "New JWT / Integrity / PoUD /
  Username Claim Logic" spec. It covers Android TEE attestation
  (`POST /auth/android/attestation`), PoUD (Android `{androidId, widevineId}` /
  iOS DeviceCheck), the INSTANT / PAYMENT_REQUIRED / QUEUED decision flow, the
  balance-priority queue (G1 <10 … G4 ≥1000), QR-voucher bypass, and
  `/registration/queue`. Digest it fully before changing the attestation or
  eligibility logic.
- **Divergence from the spec:** its paid lane (deposit quotes,
  `/usernames/payment-status`) is deliberately not part of this design.
  `PAYMENT_REQUIRED` is a terminal "device not eligible" outcome that keeps the
  spec's wire value for client compatibility.
