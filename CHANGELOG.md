# Changelog

Notable changes to the published binaries. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning:
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0, a breaking change bumps the **minor**. Pin an exact `vX.Y.Z`.

## [Unreleased]

## [0.12.0] - 2026-12-11

Runtimes this release was tested against:

| chain     | runtime                | spec_version     |
| --------- | ---------------------- | ---------------- |
| People    | `next-people-paseo`    | 3006000, 3007000 |
| People    | `people-polkadot`      | 2007001          |
| Asset Hub | `next-asset-hub-paseo` | 3006000, 3007000 |
| Asset Hub | `statemint`            | 2007000          |

**Upgrading.** There is one image and one binary for every network: remove
`DUB_NETWORK` from `.env`, build scripts and Helm values (`global.network`),
and pull `<tag>`. Set `PEOPLE_RPC_URL` for `invite-tickets-api`. An edge that
relied on the retired `identity.dotspark.app` default must set
`GATEWAY_ADDRESS`. Upgrading from 0.10.x, also follow 0.11.0's note.

### Added

- **Every role checks the chain runtimes it uses when it connects.** Each lists
  the calls (by argument name, in encode order), storage entries (by key
  count), constants, events and runtime APIs it relies on, and refuses a runtime
  that lacks any, naming every item that failed. Signing roles also check that
  the runtime's transaction extensions are all ones this build can encode.
  - Where runtimes differ, the known shapes are accepted: People's device-name
    items or `Resources::Consumers`; the gateway limits in storage or as
    constants.
  - The check grows with what is enabled: `QUEUE_ENABLED`,
    `DOTNS_SETTLE_ENABLED`, `POOL_DIMS`.
  - The writer's dotNS lane parks on a failed check instead of stopping, and
    `turn-api`'s proof roots stop until it passes.
  - This replaces the `attest` and `reserve_name` shape checks against the
    vendored metadata. `reserve_name`'s argument **types** are no longer compared
    with the vendored ones: the call is encoded by name against the live types.
  - `registration-queue` no longer checks `attest`, which it never submits;
    `username-indexer`, `turn-api` and `invite-tickets-pool` are checked for the
    first time.
  - `device-attestation-api` requires `DotnsGateway::AccountNames` on Asset
    Hub, keyed by account and with the `lite.label` bytes it reads, so a
    runtime that reshapes it is refused at boot rather than failing each claim.

### Changed

- **One build for every network; `DUB_NETWORK` is gone.** Nothing is
  generated from a runtime's metadata any more and no metadata ships in the
  binary: every service reads and encodes the chains by name against the
  runtime it connects to, and each role's chain contract refuses at connect a
  runtime that lacks something it uses. The endpoints a deployment sets pick
  the network. **Breaking for anyone who builds or deploys:**
  - The `DUB_NETWORK` build argument is no longer read: not by the Dockerfile,
    `docker-bake.hcl`, compose or cargo. Remove it from `.env` and build
    scripts.
  - Every build has all eight roles, and `dub --help` no longer names a
    network. On polkadot-test, whose People runtime has no `ProofOfInk`, keep
    `COMPOSE_PROFILES` empty as before: both invite-tickets roles now refuse to
    start there through their chain contracts, where before the roles did not
    exist.
  - `invite-tickets-api` requires `PEOPLE_RPC_URL`. It reads the People
    runtime once at boot and refuses one that answers without `ProofOfInk`,
    whose tickets could not be redeemed; when the RPC cannot be reached it
    starts with a warning, so an RPC outage does not stop claims. It still
    never reads the chain while serving.
    `all-in-one` runs the same check when it mounts invite-tickets.
  - `GET /api/v1/version` reports as `network` the `spec_name` of the People
    runtime the process is connected to (`next-people-paseo`,
    `people-polkadot`), read once at boot, instead of `testnet` or `polkadot`.
    The roles that report it are `device-attestation-api`,
    `invite-tickets-api` and `all-in-one`; every other role reports `null`, as
    these do when the chain could not be read at boot.
  - Release images: one image per release, tagged `<tag>`. For this release
    the same image is also tagged `<tag>-testnet` and `<tag>-polkadot`, so a
    deployment pinned to the old names keeps pulling; those names will be
    dropped, so move to `<tag>`. Commit images keep their shape. The
    registry build cache is one ref per architecture,
    `buildcache-main-<arch>`.
  - Release assets: the binaries are `dub-<version>-<target>.tar.gz`, one per
    platform. The compose bundles are presets for the two reference
    deployments, `dub-compose-<version>-paseo-next-v2.tar.gz` and
    `dub-compose-<version>-polkadot-test.tar.gz`, and both pin `<tag>`.
  - Helm: `global.network` is gone, and the chart no longer refuses the
    invite-tickets workloads on polkadot-test; disable them there yourself.
    Left enabled, both refuse to start there.
  - The boot warning `live runtime and the vendored metadata disagree` is
    gone, with the metadata it compared against. Every connection still logs
    the runtime's `spec_name`, `spec_version` and `transaction_version`.

- **`device-attestation` reads People by name against the live runtime**, as
  it already did Asset Hub: account balances, attestation allowances, name
  owners, reservation queues and their capacity. It no longer uses the People
  types generated from the vendored metadata, so these reads keep working
  through a People upgrade that leaves their items alone. The boot-time
  contract still refuses a People runtime that declares one of these items
  with types the code would fail to encode or decode.

- **`turn-api` reads a collection's ring size by field name** from
  `Members::Collections` instead of through the generated People types, so its
  proof roots no longer depend on the rest of that record (the owner, the ring
  mode, the inclusion delay) matching the vendored metadata. Its boot-time
  contract still refuses a People runtime whose `Members::Collections` has no
  `ring_size` field with the three ring sizes the code decodes.

- **`invite-tickets-pool` reads and submits by name against the live
  runtime.** The inviter's quota and balance are dynamic reads, and the ticket
  batch (`Utility.force_batch` of `ProofOfInk.set_invite_ticket`, wrapped in
  `Proxy.proxy` with `force_proxy_type` `Any` when signing as a proxy) is
  encoded against the live types. A People upgrade that changes another
  pallet's calls no longer breaks every refill. Its boot-time contract still
  refuses a People runtime whose quota, balance or ticket batch the pool would
  fail to read or encode.

- **`all-in-one` mounts invite-tickets only when `INVITE_TICKETS_DATABASE_URL`
  is set**, on any build. Unset, it opens no ticket database, leaves
  `invite-tickets-api` out of `/readyz`, and answers the claim path with the
  JSON 404. Before, a `testnet` build required it and a `polkadot` build never
  mounted the surface. A small-topology deployment that serves claims keeps
  working unchanged. The Helm chart lists the variable among `all-in-one`'s
  optional secrets, so a `polkadot` values file no longer overrides
  `secretKeys` to drop it.

- **The edge answers `localhost` unless `GATEWAY_ADDRESS` is set.** Its
  default site was `identity.dotspark.app`, which is retired; an edge that
  relied on that default must now set `GATEWAY_ADDRESS` to its domain. The API
  reference and README point at the reference deployment,
  `https://identity.parity-prod.parity.io`.

## [0.11.0] - 2026-12-10

Runtime versions this release targets:

| build      | People runtime      | spec_version |
| ---------- | ------------------- | ------------ |
| `testnet`  | `next-people-paseo` | 3007000      |
| `polkadot` | `people-polkadot`   | 2005003      |

**Upgrading.** Set `PEOPLE_SS58_PREFIX` for `username-indexer` (and
`all-in-one`) before upgrading: `42` on paseo-next-v2 and previewnet, `0` on
polkadot-test. Without it the indexer refuses to boot.

### Added

- **`ANDROID_SIGNING_DIGEST_PLAYSTORE` and `ANDROID_SIGNING_DIGEST_WEBSITE`
  take a comma-separated list of SHA-256 fingerprints.** After a Play App
  Signing key upgrade, Android 16 and lower report the previous certificate
  and Android 17+ the new one; list both so neither is rejected with
  `APK_FINGERPRINT_MISMATCH`. Every listed Play digest counts toward
  `appFromOfficialStore`. The list applies to Play Integrity, key attestation
  and Widevine evidence alike. Key attestation and Widevine accept a
  certificate that attests several digests, such as a rotation lineage, when
  any of them is listed. A single value works as before; a blank or
  malformed entry (`a,,b`, a trailing comma) fails at boot.

### Changed

- **Vendored `testnet` metadata refreshed to v0.3.7.** `testnet` now builds
  against `next-people-paseo` / `next-asset-hub-paseo` `3007000`
  (individuality v0.3.7). People drops the `GameAsInvited` transaction
  extension along with Game's invites, and its transaction version moves to 8;
  Asset Hub keeps the gateway limits in `DotnsGateway::Limits` storage, which
  the writer already reads. `3006000` stays in `KNOWN_RUNTIMES`, so a binary
  pointed at a node that has not upgraded yet still signs.
- **turn: proof requests queue through a burst instead of failing at once.**
  A `POST /api/v1/turn/issue-with-proof` that finds every verification slot
  busy now queues for up to `TURN_PROOF_MAX_WAIT_MS` (default 3000) behind at
  most `TURN_PROOF_MAX_WAITERS` others (default 1024), instead of 50 ms behind
  64. When players refresh credentials together before a game, the queue
  absorbs the burst rather than answering 503. The 503 body and
  `Retry-After: 1` are unchanged. New metrics: `dub_turn_proof_busy_total{reason}`,
  `dub_turn_proof_wait_seconds` and `dub_turn_proof_verify_seconds`; saturation
  also logs one throttled `warn`. Two new examples size the route:
  `verify_throughput` measures verification cost, and `proof_load` fires many
  players at `issue-with-proof` with the app's retry policy — see "TURN proof
  issuance capacity" in `docs/operations.md`.

- **`username-indexer` takes the People SS58 prefix from `PEOPLE_SS58_PREFIX`
  instead of the vendored People metadata.** It is required, with no default,
  and must be below 16384. Accounts still render with the People prefix, as
  before; this is the first step off the vendored metadata, so the prefix no
  longer depends on which `DUB_NETWORK` the binary was built for. The Helm chart
  refuses to render the indexer or `all-in-one` without it, and the release
  bundles set it per network. The indexer stamps the prefix next to its
  checkpoint (`sync_state.ss58_prefix`, a new migration) and rebuilds the
  projection when `PEOPLE_SS58_PREFIX` no longer matches it, so correcting a
  wrong value re-renders every account rather than only those that change
  later. An existing checkpoint is adopted with the configured prefix on the
  first boot.
- **Every chain connection logs the live runtime's `spec_name`** beside its
  `spec_version` and `transaction_version`.
- **invite-tickets: Game invitation tickets are retired** (`testnet` builds).
  The People runtime no longer has `Game.set_invite_ticket` or
  `sign_up_with_invite`, so joining a game takes devicehood or personhood.
  `ProofOfInk` is now the only DIM.
  - `POST /api/v1/invitation-ticket/claim` with `"dim": "Game"` returns
    **`410 Gone`** (`{"error": "Game invitation tickets are retired. …"}`)
    before any other validation. Any other unknown `dim` still returns the
    `400` field error, whose message now lists only `"ProofOfInk"`.
  - `invite-tickets-pool` no longer mints Game tickets. `POOL_DIMS` now
    defaults to `ProofOfInk` (`.env.example`, compose and the chart too). An
    environment that still names `Game` gets a deprecation `WARN` and the
    entry is skipped. `POOL_DIMS=Game` on its own fails at boot.
  - Game rows already in the `invite_tickets` table stay there and are never
    claimed. No migration.

### Fixed

- **An account gets one device name.** A second claim for the same
  candidate account could land a second name on Asset Hub: the writer read
  `PeopleLite::AlreadyRegistered` ("the candidate is already registered") as
  "this row landed", marked the duplicate `ASSIGNED`, and the dotNS lane then
  reserved its label too. The usual trigger was a client re-sending a claim
  after a lost response: the re-send asked for the first claim's digits, got a
  `409`, and the app claimed the next free digit.
  - `POST /api/v1/usernames` for a candidate that already holds a claim (any
    status but `FAILED_TERMINAL`, from any subject) answers `202` with that
    claim's username, and its queue standing while it is `QUEUED`. Nothing new
    is stored. It is checked once the signatures verify and before the digit
    and reservation checks, and again under a per-candidate lock at insert, so
    concurrent copies of one claim store one row. A claim refused by any later
    check (its digits, its reserved name, a device gate) is answered the same
    way if the account holds a claim by then: the first copy of a re-sent
    claim, still being stored when the re-send was checked, is what took them.
  - With no claim in the outbox, a device name in Asset Hub's
    `DotnsGateway::AccountNames` for the candidate is answered the same way.
    `device-attestation-api` reads that storage entry on Asset Hub, keyed by
    account, for the `lite.label` bytes.
  - The account is matched by its 32 bytes, whatever SS58 prefix the client
    spelled it with: the same account under two prefixes is one account.
  - An `ASSIGNED` claim whose dotNS half ended `FAILED_TERMINAL`, `EXPIRED` or
    `ABANDONED` still answers for the account (People registered it for good).
    A request for the same name that carries a newer `dotns` signature
    re-opens that dotNS half instead of being stored, so the account can still
    get its name on Asset Hub.
  - The writer assigns a row on `AlreadyRegistered` only when the chain shows
    the row's own name owned by the candidate; otherwise it fails the row, and
    its dotNS half is `ABANDONED`. When the owner read itself fails, the row is
    re-queued without spending an attempt. On a runtime without usernames,
    where the chain cannot tell one row's registration from another's, it
    never assigns a People row while another row for the same candidate is
    `ASSIGNED`. On one that keeps usernames the chain's read of the row's own
    name decides; when that assigns a row while another is `ASSIGNED`, only one
    of their dotNS halves stays open.
  - Accounts that already hold two names on Asset Hub keep them; nothing is
    reverted. Migration `0016` closes, once, the open dotNS half of every
    duplicate the old writer left `ASSIGNED`, so it is never submitted: a row
    whose account already has an `ASSIGNED` row that is reserved, in flight, or
    open and stored first gets `dotns_status = 'ABANDONED'`. An older row whose
    dotNS half is dead never closes another's. The dotNS lane applies the same
    rule before every claim, so a duplicate a writer of the previous release
    assigns after the migration ran (during a rolling deploy) is closed too,
    with a `closed dotNS halves of duplicate claims` warning. Migration `0015` adds the
    generated `candidate_key` column (and the `ss58_account_key` function it is
    derived with) and an index on it for the per-candidate reads; it rewrites
    `username_reservations` once.

## [0.10.0] - 2026-12-02

Runtime versions this release targets:

| build      | People runtime      | spec_version |
| ---------- | ------------------- | ------------ |
| `testnet`  | `next-people-paseo` | 3006000      |
| `polkadot` | `people-polkadot`   | 2005003      |

**Upgrading.** No signing secret, verify key or chain endpoint has a default
any more, in the binaries or in `docker-compose.yml`. Set `JWT_ED25519_SECRET`,
`JWT_ED25519_PUBLIC_KEY` (or `JWT_JWKS_JSON`), `PEOPLE_RPC_URL`,
`ASSET_HUB_RPC_URL`, `CHAIN_WRITER_SIGNER_SURI`, `INVITE_INVITER_SIGNER_SURI`
(testnet) and, under `TURN_PROVIDER=coturn`, `TURN_SECRET` explicitly. Before upgrading, check that no environment runs a published dev
value (compare `/.well-known/jwks.json` against `0x8a88e3dd..6f5c`, and the
relay's `static-auth-secret` against the old placeholders): the new release
refuses to boot on them, and rotating the JWT seed logs every client out, so
plan that rotation with the app teams. Local checkouts run `just dev-secrets`.

`username-indexer` (and `all-in-one`) now reads Asset Hub instead of People:
set `ASSET_HUB_RPC_URL` for it before upgrading. Its first boot rebuilds the
search projection from Asset Hub. Migration `0014` runs on first boot, after
which a 0.9.x binary will not start against the database: take a snapshot
first if you need a way back. Deploy this release before the
`DotnsGateway` limits runtime (individuality-community#253) is enacted; see
the dotNS entries below.

### Changed

- **`username-indexer` reads Asset Hub instead of People, and needs
  `ASSET_HUB_RPC_URL` in place of `PEOPLE_RPC_URL`.** It projects
  `DotnsGateway::AccountNames`, which holds every device name with its chat
  key, and follows the gateway's `NameReserved` / `NameRegistered` events,
  since People's `Resources` stops keeping usernames
  (paritytech/individuality-community#129). The first boot against an existing
  database rebuilds the projection from Asset Hub (the genesis differs).
  Accounts still render with the People SS58 prefix. An account with no device-name
  label or no chat key is skipped, and a username that reached People but never
  Asset Hub is no longer searchable. Set `ASSET_HUB_RPC_URL` for
  `username-indexer` (and `all-in-one`) before upgrading.
- **The dotNS lane reads the gateway limits from wherever the runtime keeps
  them, on every pass.** individuality-community#253 moves `DotnsGateway`'s
  validity window, future-skew bound and contract-call weight from constants
  into a `Limits` storage value that governance changes with `set_limits`, and
  shortens the window from 3 days to 24 h. The writer picks storage or constants
  from the metadata, so it runs on both shapes, and re-reads them each pass, so
  a `set_limits` call or a runtime upgrade applies without a restart (the batch
  cap follows `MaxLimits`, which `reserve_name`'s weight charges, so only an
  upgrade moves it). On a runtime that keeps the limits as constants backed by
  `pallet-parameters` (Asset Hub Polkadot before #253), a parameter change shows
  only after a writer restart or a runtime upgrade: restart the writer after
  one, or it keeps the old window. A lane whose runtime turns unreadable while connected now
  parks and redials instead of failing every pass. Releases
  before this one cannot reconnect the dotNS lane once that runtime is enacted:
  **deploy this release first**, and drain the dotNS backlog so no row waits out
  the shorter window. New gauges: `dub_dotns_signature_validity_seconds`,
  `dub_dotns_future_skew_seconds`, `dub_dotns_batch_cap`, and
  `dub_dotns_outbox_oldest_signature_age_seconds{status}` (age of the oldest
  client signature, which the window runs from).
- **The dotNS batch size follows the chain.** Each pass caps the lane at how
  many `reserve_name` calls fit in one extrinsic: 3 against today's runtimes, 1
  after #253, which charges each call 4 MiB of proof up front.
  `CHAIN_WRITER_DOTNS_BATCH_SIZE` remains an upper bound on top of that.
- **A whole-batch failure shrinks the batch only when size could be the cause.**
  Both lanes still halve on `Transaction would exhaust the block limits` and on
  failures the writer does not recognise, but no longer on a failed read before
  submission, a held or stale nonce, a finalization timeout, or a lost
  connection to the node (a dropped or reconnecting connection, a request
  timeout, an ended status stream), which would fail the same way at any size.
  Those still back off.
- **The writer reads why a submission failed from subxt's types, not its
  text.** A pool refusal is validated again at the best block
  (`TaggedTransactionQueue`), and the runtime's `TransactionInvalid` decides
  what happens to the row: `Payment` parks, `Stale`, `BadProof` and
  `AncientBirthBlock` defer without an attempt, `ExhaustsResources` halves the
  batch. A refusal the runtime does not share means the pool already holds the
  transaction or another at its nonce; it defers too, and on the pipelined
  dotNS lane its rows wait for chain evidence, since the held copy may land
  (`dub_dotns_nonce_resync_total{cause="held"}`). The legacy RPC's pool codes
  1013 and 1014 are read as codes, and lost connections from subxt's error
  types. Rows record the node's own words as before. Only dispatch errors are
  still matched by `Pallet::Error` name.
- **The dotNS lane is pipelined.** Up to `CHAIN_WRITER_DOTNS_IN_FLIGHT`
  Asset Hub transactions wait for inclusion at once, on consecutive nonces,
  each followed to finality; a slot frees when its transaction is in a best
  block. The default is 1, the old send–finalize–send pace, until a wider
  window's gain has been measured; raising it lets a name reach Asset Hub
  without waiting for the previous one to finalize. dotNS transactions are now mortal (64
  blocks). A row whose transaction ends without a verdict stays `SUBMITTING`
  until a sweep settles it from chain evidence, instead of being deferred 30 s
  and resent. Migration `0014` adds `dotns_nonce`, `dotns_birth_block`,
  `dotns_included_block` and `dotns_calls`. **Requires** the Asset Hub RPC node
  to keep block bodies (default block pruning), and
  `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK` at least `CHAIN_WRITER_DOTNS_IN_FLIGHT`
  fees. After the deploy the lane holds new
  broadcasts until rows a previous writer left `SUBMITTING` are released. New
  metrics: `dub_dotns_in_flight`, `dub_dotns_unresolved`,
  `dub_dotns_inclusion_seconds`, `dub_dotns_finality_seconds`,
  `dub_dotns_breaker_open`, `dub_dotns_sweep_unreadable_total`,
  `dub_dotns_released_total`, `dub_dotns_nonce_resync_total`,
  `dub_dotns_fenced_skip_total`.
- **Vendored `testnet` metadata refreshed to v0.3.6.** `testnet` now builds
  against `next-people-paseo` / `next-asset-hub-paseo` `3006000`
  (individuality v0.3.6). No transaction-extension changes. `3005000` stays in
  `KNOWN_RUNTIMES`, so a binary pointed at a node that has not upgraded yet
  still signs.
- **Published dev secrets are refused at boot.** `device-attestation-api`
  rejects the `0x0101..01` JWT seed, every verify-only service rejects its public
  key (pinned or inside `JWT_JWKS_JSON`), and `turn-api` rejects both TURN
  placeholders this repository has shipped. Matching is on decoded bytes, so
  hex, `0x`-hex and base64 spellings are all caught. An empty
  `JWT_ED25519_SECRET` now reports as missing instead of a length error.
  (security_findings#121)
- **`docker-compose.yml` no longer falls back to committed secrets.**
  `JWT_ED25519_SECRET`, `JWT_ED25519_PUBLIC_KEY` and `TURN_SECRET` pass through
  empty when unset, and `.env.example` ships them blank. The chain writer's and
  invite pool's signer SURIs no longer default to `//Alice` / `//Bob` in compose
  either; the repo `.env.example` keeps them for local use, and the release
  bundle ships them blank. The release bundle fails to build if it carries a
  value for any of these, the Helm chart refuses them at
  render time, and `scripts/verify_compose_boundaries.sh` fails on any non-empty
  compose default for them. (security_findings#121)
- **`PEOPLE_RPC_URL` is required.** `device-attestation-api`, the chain writer
  and the `registration-queue` advancer no longer fall back to the public Paseo
  Next endpoint, superseding the "built-in fallbacks" noted for 0.7.0;
  unset or empty aborts boot. Compose no longer defaults it or
  `ASSET_HUB_RPC_URL`, so the two cannot end up on different networks by
  omission. `.env.example` still names the Paseo Next pair for local use.
  (security_findings#146)

### Added

- **`DEVICE_CHECK_IOS_ENFORCE`**: the iOS DeviceCheck gate's posture, no longer
  tied to `ENFORCE_AUTH`. iOS uniqueness can now be enforced while attestation
  is still soft, or left advisory under hard attestation. Unset, it inherits
  `ENFORCE_AUTH` as before and logs a boot warning; the Helm chart requires it
  whenever `DEVICE_CHECK_IOS_ENABLED` is `"true"`. Boot also warns when the gate
  is enabled but advisory, and when it is enforced without hard attestation.
  (security_findings#141)
- `just dev-secrets` (`scripts/dev_secrets.sh`) writes a fresh JWT seed, its
  public key and, under `coturn`, a `TURN_SECRET` into `.env`.
- **`GET /api/v1/version` reports the running build.** Every HTTP role, `all-in-one` included, answers `{version, commit, network}` for the binary that is running: the workspace version, the git commit it was built from, and its `DUB_NETWORK`. All three are compiled in, so a deployment setting can't change or disable them. Published images and release binaries record the commit; a build that does not pass `DUB_GIT_COMMIT` reports `commit: null`.

### Fixed

- **The dotNS lane no longer parks after a runtime upgrade that only
  renumbers types.** The `DotnsGateway::reserve_name` check compared type ids,
  which are indices into each runtime's own registry; it now compares argument
  names in order and the call's structural type hash, and a real type change
  reports as such instead of printing two identical name lists. (#121)
- **A failed chain dial no longer leaks its websocket.** subxt's background
  driver kept the connection open after the client was dropped, so the writer's
  DotnsGateway retry left one Asset Hub connection open every 30 s until the
  node refused new ones (`429 Too many connections`). The connections the
  writer and the API dial now close when their last client is dropped. (#121)

### Deprecated

- Leaving `DEVICE_CHECK_IOS_ENFORCE` unset while `DEVICE_CHECK_IOS_ENABLED` is
  `true`. A later release will refuse to boot instead of inheriting
  `ENFORCE_AUTH`; set it explicitly now. (security_findings#141)

## [0.9.0] - 2026-11-19

Runtime versions this release targets:

| build      | People runtime      | spec_version |
| ---------- | ------------------- | ------------ |
| `testnet`  | `next-people-paseo` | 3005000      |
| `polkadot` | `people-polkadot`   | 2005003      |

**Upgrading from 0.8.x.** `device-attestation-api` and `all-in-one` refuse to
start without `ASSET_HUB_RPC_URL`, which must name the same network as
`PEOPLE_RPC_URL` (the compose default is Paseo, so a `polkadot` deployment
overrides it). Every claim now also reads Asset Hub, so that RPC is on the
claim path. Migrations `0012` and `0013` run on first boot, after which a 0.8.x
binary will not start against the database: take a snapshot first if you need
a way back. This release supports the People runtime both before and after
the username removal (paritytech/individuality-community#129); the username
indexer still reads People and needs a later release once that runtime ships.

### Added

- **A JWT subject holds at most 3 open username claims at a time
  (`USERNAME_MAX_OPEN_CLAIMS_PER_SUBJECT`, `0` disables).** An open claim is a
  row that has not landed and still holds a discriminator: `QUEUED`,
  `RESERVED`, `SUBMITTING` or `RETRY_AFTER`, or `FAILED_TERMINAL` within the
  30 minutes its discriminator is held. The count spans every base. A subject
  that already holds that many gets a `409` (`Too many pending username claims
  for this account. Try again once one completes.`) until one lands or a
  failure ages out. Because recent failures count, a claim that fails fast
  frees no slot early, so one subject cycling claims that are meant to fail
  cannot hold more than the cap's worth of discriminators. The cap is the
  subject's own, so other subjects' claims never use it up. Concurrent claims
  are serialised per subject, so the cap holds under load. Voucher claims are
  exempt. Migration `0013` indexes the count.
- **`consumerRegistrationSignature` is verified, at intake and before
  submission.** It used to be checked for shape only, so a claim with a
  correct `candidateSignature` and random bytes here was accepted, took a
  discriminator, and failed on chain after the signer paid its fee. Intake now
  rebuilds the payload the runtime verifies, `(account, verifier,
  identifierKey, base, reservedUsername)` for format `1` and `(account,
  verifier, identifierKey)` for format `2`, with `ATTESTER_ACCOUNT` as the
  verifier, and answers a signature that does not verify with a `400` on that
  field. The writer's gate checks it again, so rows stored before this release
  fail without paying a fee. Clients that sign as the runtime expects see no
  change.
- **The writer can settle dotNS pending claims (`DOTNS_SETTLE_ENABLED`, off
  by default).** A gateway-minted name whose owner has no `LabelStore` stays a
  pending claim on `DotnsPopController`, with no label in a store and no
  `NameRegistered` event, until a signed origin settles it. With settlement on,
  the writer walks the controller's `pendingClaimUsers`, dry-runs
  `settlePendingClaims` for each account, and submits the ones that would go
  through as one `Utility.force_batch` of `Revive.call`s from its signer,
  between the dotNS lane's passes and on that lane's nonce. It maps the signer
  in pallet-revive first if needed. **The signer pays** each account's fee and
  new `LabelStore` deposit (about 0.53 PAS on Paseo Next). New settings
  `DOTNS_SETTLE_INTERVAL_SECS`, `DOTNS_SETTLE_CLAIM_LIMIT` and
  `DOTNS_SETTLE_MAX_ACCOUNTS`; new metrics `dub_dotns_settle_total{outcome}` and
  `dub_dotns_pending_claim_accounts`. See `docs/operations.md`, "Settling
  pending claims".
- **Payload version `2`, for a People runtime without usernames.** When
  `PeopleLite.attest`'s consumer registration no longer carries `username` and
  `reserved_username` (paritytech/individuality-community#129),
  `consumerRegistrationSignature` covers `(account, verifier, identifierKey)`
  only, and clients declare `payloadVersion: 2`. The backend reads the shape
  from the live People runtime rather than the vendored metadata, so this
  release works before and after that upgrade. Intake accepts only the version
  the connected runtime takes and answers any other with a `400` on
  `payloadVersion`. The writer builds `attest` in the matching shape, fails a
  format-`1` row once the runtime has dropped the username (the client must
  re-sign), and defers a format-`2` row while the runtime still takes it. The
  boot check on `attest` now compares argument names and accepts either
  consumer shape, instead of requiring the vendored types.

- **An outbox drain for a People runtime upgrade.** `INTAKE_PAUSED=true` makes
  `POST /api/v1/usernames` answer `503` `INTAKE_PAUSED` before it reads or
  writes anything, while the writer and the queue advancer keep going.
  `dub --outbox-drained` exits `0` once every People-lane row is `ASSIGNED` or
  `FAILED_TERMINAL`, and otherwise lists what is left per status and exits
  `1`. The writer publishes the same count as `dub_outbox_undrained`. See
  `docs/operations.md`, "Draining the outbox for a People runtime upgrade".

### Changed

- **The reserved personhood name is checked on the dotNS contracts.** Intake
  answers `409` and availability reports `EXHAUSTED` when the bare name exists
  on `DotnsRegistrar`, holds a live grant on the dotNS name whitelist, or its
  `DotnsPopController` reservation queue is full, read on Asset Hub, as well as
  on People while its runtime keeps usernames. Before, a claim like that was
  accepted and then reverted on chain, taking the device name with it. No new
  configuration: the contracts are found from
  `DotnsGateway::DispatcherAddress`.
- **`device-attestation-api` now needs `ASSET_HUB_RPC_URL`, and refuses to
  start without it.** Availability and the intake's digit choice read Asset
  Hub's `DotnsGateway::LiteLabelOwner`, as well as People's
  `Resources::UsernameOwnerOf` while the People runtime still keeps usernames.
  Once it does not (paritytech/individuality-community#129), the People reads
  stop; a base is still `EXHAUSTED` over a taken or full personhood name, read
  from the dotNS contracts (above). The API connects read-only and never
  submits to Asset Hub. Set `ASSET_HUB_RPC_URL` for `device-attestation-api` (and `all-in-one`)
  before upgrading; it must name the same network as `PEOPLE_RPC_URL`.

- **The writer's "already landed" read and `/readyz` survive the People
  runtime's username removal.** On a runtime whose `attest` takes no username,
  a People row counts as landed once its candidate has a `Resources::Consumers`
  record, instead of reading the removed `Resources::UsernameOwnerOf`.
  `/readyz`'s People Chain probe reads a `PeopleLite::AttestationAllowance` key
  instead of a `UsernameOwnerOf` one, so readiness stays green through that
  upgrade.

### Fixed

- **A failed claim no longer holds its username for ever.** A
  `FAILED_TERMINAL` outbox row used to keep its discriminator permanently, so
  99 failed claims, garbage ones included, exhausted a base for good. It now
  releases the discriminator 30 minutes after failing
  (`FAILED_DISCRIMINATOR_HOLD`). Migration `0012` replaces the table-wide
  unique constraint on `full_username` with a partial unique index that skips
  failed rows. To make the release safe, People registration transactions are
  now **mortal for 64 blocks** where they used to be immortal: a transaction
  not included in that window is dropped and the row is resubmitted under a
  fresh nonce. The window counts from the finalized block, or from the best
  block while finality lags more than 32 blocks behind it, so a finality stall
  cannot make every transaction dead on arrival and fail the outbox. The node
  refuses an expired transaction as `Transaction has a bad signature` (the
  runtime checks it against a later block's hash), and a birth block reorged
  off the best chain the same way. The writer defers either, like an ancient
  birth block, without spending an attempt, and signs afresh on the next pass.
- **A rejected claim fails on the first pass instead of paying for eight.**
  The writer used to fail at once only on three `Resources` reservation
  errors. Any other rejection of the claim, such as a bad
  `proofOfOwnership` that only had its shape checked at intake, was
  resubmitted up to `CHAIN_WRITER_MAX_ATTEMPTS`
  times, with a fee each time. Now every `PeopleLite::*` / `Resources::*`
  dispatch error fails the row immediately, except four that are about the
  attester or the network: `NoAttestationAllowance`,
  `PaidRegistrationLimitReached`, `TooManyLitePeople` and
  `LitePeopleCollectionNotCreated`. Those park the row like an unfunded
  signer, so running out of attestation allowance can no longer fail the whole
  outbox. Errors from other pallets or the transport keep the retry budget.

## [0.8.2] - 2026-11-17

Runtime versions this release targets:

| build      | People runtime      | spec_version |
| ---------- | ------------------- | ------------ |
| `testnet`  | `next-people-paseo` | 3005000      |
| `polkadot` | `people-polkadot`   | 2005003      |

### Changed

- **Vendored metadata refreshed for both networks.** `polkadot` now builds
  against People and Asset Hub `2005003` (polkadot-test v2.5.3), and `testnet`
  against `next-people-paseo` / `next-asset-hub-paseo` `3005000`
  (paseo-next-v2 v0.3.5). The previous runtimes (`2005000`, `3004000`) stay in
  `KNOWN_RUNTIMES`, so a binary pointed at a node that has not upgraded yet
  still signs.

## [0.8.1] - 2026-11-16

Runtime versions this release targets:

| build      | People runtime      | spec_version |
| ---------- | ------------------- | ------------ |
| `testnet`  | `next-people-paseo` | 3004000      |
| `polkadot` | `people-polkadot`   | 2005000      |

### Changed

- **TURN reports `proof-roots` without gating on it.** With
  `TURN_PROOF_ENABLED`, `dub_dependency_up{component="proof-roots"}` drops to
  `0` while either personhood collection has no ring roots younger than ten
  minutes, and `all-in-one` reports it as a degraded component and stays
  ready. `turn-api`'s own `/readyz` lists `"proof-roots": "up"` once both are
  loaded but never answers `503` for it: a slow or dead People Chain leaves
  `/api/v1/turn/issue` in rotation, and only proofs answer `503`.

### Fixed

- **`all-in-one` serves `/api/v1/turn/issue-with-proof`.** It verifies proofs
  against the People Chain's rings, as `turn-api` does, where it used to
  answer every one with `503 ring roots not yet available`.

- **The proof root refresher retries a failed People Chain connection**,
  where it used to stop for the life of the process, and loads roots as soon
  as it connects rather than one refresh period later.

- **A registration no longer waits behind the previous row's dotNS
  reservation.** The chain writer ran its People and dotNS (Asset Hub) passes
  one after the other in one loop, and each pass awaits inclusion. While an
  Asset Hub `reserve_name` was in flight, no People registration was
  submitted, so a registration arriving just after another waited out that
  row's whole People and dotNS round trip before its own began: about 160s to
  a dotNS name instead of 70–100s. The two lanes now run concurrently under
  the same lease. They sign on different chains with their own nonces, and a
  row still reaches the dotNS lane only once it is `ASSIGNED`. An idle dotNS
  lane is woken as soon as a People pass lands, rather than finishing its
  `CHAIN_WRITER_POLL_SECS` sleep first. A lane that fails restarts on its own
  (its nonce forgotten, its `SUBMITTING` rows reconciled, on its first pass
  that reaches its chain if the chain was down at restart) while the other
  keeps submitting, so an Asset Hub or dotNS fault no longer interrupts People
  registration. A lane pass or restart that hangs for twice
  `CHAIN_WRITER_FINALIZE_SECS` counts as a failure and restarts the lane. One
  heartbeat renews the lease every third of `CHAIN_WRITER_LEASE_TTL_SECS`,
  whatever the lanes are doing; only a lost lease stops both, immediately
  rather than at the end of the current pass, and the writer re-acquires it and
  reconciles as before. A heartbeat that cannot reach the database gives the
  lease up before it could expire, so a database outage still ends the process
  as it did. A pass that claimed rows but only put them back (deferred, retried
  or parked) waits `CHAIN_WRITER_POLL_SECS` before the next, so a row that is
  not yet submittable cannot spin a lane. The attester-resource and queue
  checks run beside the lanes rather than on either, so neither chain's round
  trips delay them (the queue janitor's fallback drain included); a hung
  resource read times out after 30s instead of stalling the queue check behind
  it, and the Asset Hub resource read runs as soon as the dotNS lane first
  connects rather than one `ATTESTER_RESOURCE_POLL_SECS` later.

## [0.8.0] - 2026-10-27

Runtime versions this release targets:

| build      | People runtime      | spec_version |
| ---------- | ------------------- | ------------ |
| `testnet`  | `next-people-paseo` | 3004000      |
| `polkadot` | `people-polkadot`   | 2005000      |

### Added

- **`POST /usernames` accepts a `payloadVersion`.** It declares the format of
  the payloads the claim's signatures cover. Omitted means `1`, which is the
  only format today. An unsupported version is a `400` on `payloadVersion`
  before anything is stored, not an invalid-signature error. The version is
  stored with the reservation (migration `0011_payload_version`, applied on
  boot; existing rows become `1`), and the chain writer's retry and
  terminal-failure logs include it.
- **`device-attestation-api` checks the People runtime's `PeopleLite::attest`
  shape at boot.** Asset Hub's `DotnsGateway::reserve_name` was already
  checked. If the argument names or types of the connected runtime differ from
  the vendored metadata, the process refuses to start and the error names
  both shapes. That happens when `PEOPLE_RPC_URL` points at a different
  runtime than the build. The Asset Hub metadata is now vendored per network
  in `chain-types`.

### Changed

- **Candidate and dotNS reservation signatures follow the runtime's signing
  context rule.** An individuality runtime that checks these account signatures
  over `context ++ message` (paritytech/individuality-community#196) exposes
  the context as the `SigningContext` constant of the verifying pallet
  (`PeopleLite` on People, `DotnsGateway` on Asset Hub). Intake
  (`candidateSignature`) and the chain writer's gates read the constant from the
  runtime metadata at the block they work against: the message in that context
  when it is there, the plain message when it is not. A release works on any
  network, before and after the runtime upgrade, and switches as soon as the
  upgrade is enacted.
- **The People lane verifies the candidate signature before submitting.** A
  row whose `candidateSignature` the runtime would reject as
  `InvalidAttestationSignature` is failed at the gate, like a dotNS reservation
  with a bad signature, instead of spending attempts and fees on-chain.
- **`dotns.signedAt` must be a JSON integer.** `POST /usernames` used to accept
  a whole-valued float (`1780000000.0`) there; it is now a `400` on
  `dotns.signedAt`, like a fractional one.

## [0.7.0] - 2026-09-16

### Added

- **The container image is published from this repository.** Until now
  `docker.io/paritytech/device-uniqueness-backend` was pushed from Parity's
  private tree and its tags did not correspond to tags here. One image
  workflow now publishes it from this repository, from the same `Dockerfile`
  stage the release tarballs are exported from:
  - **Release images**, `<tag>-<network>` (e.g. `v0.7.0-testnet`,
    `v0.7.0-polkadot`), multi-arch (`linux/amd64` + `linux/arm64`), built when
    the `vX.Y.Z` tag is pushed; the release workflow, dispatched after that,
    pins the compose bundle to them. No bare `<tag>`, `stable` or `latest`: an
    image carries a binary built for one runtime, so a tag must name its
    network, and pinning an exact version is the only supported mode.
  - **Commit images**, `YYYYMMDD-HHMMSS-<shortsha>` (`linux/amd64` + `linux/arm64`, `testnet`),
    one per push to `main`. Pull requests build the image without pushing.
  - A manual run of the image workflow builds any ref for either network under
    a tag of the operator's choosing; the commit-image shape is refused there,
    since it is the key the internal deployment promotes on.

### Changed

- **`turn-api` gains a credential provider, and defaults to Cloudflare Realtime
  TURN.** The relay this service was built against is decommissioned, and
  Cloudflare does not do shared-secret HMAC credentials: it mints both halves
  itself and returns the ICE server list with them. `TURN_PROVIDER` now selects
  the source — `cloudflare` (the new default) fetches one credential per request
  from `generate-ice-servers`, and `coturn` keeps the previous behaviour of
  computing the credential locally from a secret shared with a relay you run.
  Only the selected provider's variables are read, so a deployment holds one
  provider's secret and not the other's.

  **Operators on a self-hosted relay: set `TURN_PROVIDER=coturn` and nothing else
  changes.** `TURN_SECRET`, `TURN_AUTH_ALGORITHM`, `TURN_REALM` and `ICE_SERVERS`
  keep their meanings under that provider. Leaving `TURN_SECRET` set without
  naming the provider is refused at boot with a message saying what to set, so
  the upgrade cannot silently land on Cloudflare and fail at request time.
  Operators moving to Cloudflare set `TURN_KEY_ID` and `TURN_API_TOKEN`, which
  are required by that provider and have no defaults.

  **Clients need no release**, but the 201 body's `username` and `password`
  should be treated as opaque: on `cloudflare` they are unstructured Cloudflare
  values, so anything parsing `username` as `{unixExpiry}:{hexId}` must stop.
  `ttl` is now the life remaining on the credential rather than the configured
  TTL (identical on `coturn`, which mints to order; lower on `cloudflare` only
  when a cached credential is served). Both routes can answer `503` on
  `cloudflare` when it is unreachable and nothing is cached — unreachable on
  `coturn`, which computes locally.

  On `cloudflare`, each request getting its own credential is what keeps callers
  mutually unlinkable; the last good response is cached and served during an
  outage, and after three consecutive failures the client serves that cache
  directly for 30s rather than making every caller wait out a timeout. The proof
  route's alias-derived credential id remains on `coturn`, where the HMAC keying
  it still exists; on `cloudflare` the alias is purely an in-memory throttle key,
  since nothing derived from the prover reaches a Cloudflare-minted credential.

- **The dotNS lane has its own batch-size ceiling, `CHAIN_WRITER_DOTNS_BATCH_SIZE`
  (default 3).** Both writer lanes used to climb back to `CHAIN_WRITER_BATCH_SIZE`
  (25), but `reserve_name` dispatches through the DotNS contract on
  `pallet_revive` and declares enough weight that Asset Hub refuses a
  `force_batch` of four or more at submission (`Transaction would exhaust the
  block limits`). The lane already recovered — it re-queued the set without
  spending an attempt and halved its way down — but it paid a few minutes of
  delay for that search after every restart and on every burst. It now starts at
  the size that fits. `CHAIN_WRITER_BATCH_SIZE` no longer caps the dotNS lane.

- **PreviewNet is gone; `testnet` means paseo-next-v2.** The default endpoints
  are now `wss://paseo-people-next-system-rpc.polkadot.io` and
  `wss://paseo-asset-hub-next-rpc.polkadot.io` in `.env.example`, compose and
  the built-in fallbacks. `DUB_NETWORK=testnet` still selects the same
  `next-people-paseo` metadata — the runtime did not change, only the deployment
  it names — so no rebuild is required, but an environment relying on the old
  `wss://previewnet.substrate.dev` defaults must now set `PEOPLE_RPC_URL` and
  `ASSET_HUB_RPC_URL` explicitly. The previewnet Prometheus job, the Alloy
  `dub-previewnet` log label, the `identity-previewnet.dotspark.app` gateway
  site block and its `PREVIEW_GATEWAY_ADDRESS` variable are removed, as are the
  two previewnet-only entries in `KNOWN_RUNTIMES` (the signing extension tuples
  are unchanged — they were already the union).

### Fixed

- **The quickstart stack boots again.** `.env.example` and compose selected the
  `cloudflare` provider with no credentials to go with it — no placeholder can
  stand in for a real Cloudflare account — so `cp .env.example .env && docker
  compose up` crash-looped `turn-api` at boot, and so did `--role all-in-one`.
  Both now default to `coturn`, which computes credentials locally and needs
  nothing off the machine, with the documented dev-only secret and a loopback
  `ICE_SERVERS`. The code default is unchanged: `TURN_PROVIDER` unset is still
  `cloudflare`, which is what a deployment wants.

- **`ICE_SERVERS` is required under `TURN_PROVIDER=coturn`.** It was optional
  and defaulted to empty, so a relay deployment that forgot it booted clean and
  answered every request `201 {"servers": []}` — a credential with no relay to
  use it against, failing at the client rather than at boot.

- **A Cloudflare 4xx is no longer served out of the outage cache.** Every
  non-2xx was classified retryable, so a revoked, wrong or mis-scoped
  `TURN_API_TOKEN` was indistinguishable from an outage: the stale credential
  went to every caller at `warn` level for up to `TURN_TTL_SECS` while the
  breaker suppressed the calls that would have surfaced it. 4xx other than 408
  and 429 now fail immediately with `cloudflare rejected TURN issuance`.

- **A short `TURN_TTL_SECS` no longer empties the Cloudflare outage cache.** The
  floor on a cached credential's remaining life was a fixed 60s, so any TTL at
  or under a minute rejected each credential the instant it was stored and every
  Cloudflare blip became a 503. The floor is now derived from the TTL.

- **An upstream 503 no longer spends the caller's rate-limit slot.** Both TURN
  routes admit against the limit before issuing; the slot is now handed back if
  issuance then fails upstream. It mattered most on `/turn/issue-with-proof`,
  where the budget is per person and per product and a ring-VRF proof for a
  given second is one fixed value, so a caller could not cheaply retry until the
  window rolled.

- **`verify_compose_boundaries.sh` enforces the TURN secret boundary it
  documents.** `TURN_API_TOKEN` and `TURN_SECRET` were forbidden only on a
  named handful of services, so `device-attestation-*` or `invite-tickets-*`
  could have gained a billable Cloudflare minting credential with the gate
  still passing. Both are now forbidden on every service but `turn-api`.

- **Compose now passes device-attestation-api its attestation settings.** The
  service's environment allowlist was missing the Play Integrity
  (`PLAY_INTEGRITY_*`, `GOOGLE_CREDENTIALS`), DeviceCheck (`DEVICE_CHECK_*`,
  `APPLE_TEAM_ID`), Widevine dedup (`WIDEVINE_DEDUP_*`) and
  `REGISTRATION_VOUCHERS_ENABLED` variables. Values set in `.env` never reached
  the container, so these features stayed off under Docker. The Android CRL
  variables stay out on purpose. `verify_compose_boundaries.sh` now requires the
  verification keys on the api and forbids them on every other service.

## [0.6.0] - 2026-09-16

### Added

- **One tree for every network: `DUB_NETWORK`.** The `fork` line and `main`
  are merged. The People runtime is chosen at build time — `testnet` (default,
  covering previewnet and paseo-next-v2) or `polkadot` — and selects the
  vendored metadata (`crates/chain-types/metadata/metadata.<network>.scale`,
  replacing `people.scale`) and whether invite-tickets is built. On `polkadot`
  (no `Game` / `ProofOfInk`) `dub --list-roles` lists six roles and the claim
  path answers the catch-all 404; on `testnet` nothing changes. Compose passes
  it as a build arg and keeps the invite-tickets services behind the
  `invite-tickets` profile (`COMPOSE_PROFILES`). CI checks both builds, and a
  release ships every asset for both networks under one tag: binaries are
  `dub-<version>-<network>-<target>.tar.gz`, with a compose bundle per network
  whose `.env.example` already names it.

  Runtime versions this release targets:

  | build      | People runtime         | spec_version |
  | ---------- | ---------------------- | ------------ |
  | `testnet`  | `next-people-paseo-v2` | 3000000      |
  | `polkadot` | `people-polkadot`      | 2005000      |

- **Widevine device dedup for Android username claims.**
  `POST /api/v1/usernames` accepts three optional evidence fields,
  `attestationChain`, `deviceChallenge` and `deviceId`, sent together or not at
  all. The leaf key of the chain must attest
  `SHA-256(domain ‖ deviceChallenge ‖ accountKey ‖ deviceId)`. The raw device id
  never leaves the device, and the server stores only an HMAC of the hashed id
  (migration `0009`, `widevine_devices`), so a database dump cannot be tested
  against candidate ids. One free registration per physical device: the device
  record is reserved in the same transaction as the username, consumed when the
  registration lands on chain and deleted on terminal failure so the device can
  claim again. Off by default. `WIDEVINE_DEDUP_ENABLED=true` verifies and logs
  the would-be outcome without changing routing (soft mode), and requires
  `WIDEVINE_DEDUP_HMAC_KEY` (32 bytes, hex or base64). Adding
  `WIDEVINE_DEDUP_ENFORCE=true` gates the claim: a seen device or an Android
  claim without evidence gets the ineligible outcome, malformed evidence a `400
  DEVICE_EVIDENCE_MALFORMED`, evidence that fails verification a `403
  DEVICE_EVIDENCE_INVALID`, and an unreachable attestation revocation list a
  retryable `503 DEVICE_EVIDENCE_UNAVAILABLE`. Enforcing without `AUTH_ENABLED`
  and `ENFORCE_AUTH` logs a warning at boot, because the gate is then advisory.

### Removed

- **`DOTNS_GATEWAY_ENABLED` is gone; the dotNS lane is always on.**
  `device-attestation-api` always accepts the `dotns` block, and
  `device-attestation-chain-writer` requires `ASSET_HUB_RPC_URL`, refusing to
  start without it. The variable is no longer read, so an environment that set
  it to `false` now claims labels: before upgrading, make sure
  `ASSET_HUB_RPC_URL` names the Asset Hub of the same network as
  `PEOPLE_RPC_URL`. An Asset Hub whose `reserve_name` this backend does not
  encode (Paseo next's) parks the lane rather than stopping the writer.

- **The paid registration lane is retired.** It never quoted in any
  deployment. A claim the device gate turns away (a DeviceCheck slot already
  used, a Widevine device already recorded or an enforced Android claim without
  evidence, a lost device race) gets the terminal
  `200 {"registrationOutcome":"PAYMENT_REQUIRED"}` with nothing stored, as it
  already did with the lane's default `PAYMENT_LANE_ENABLED=false`; the wire
  value is kept because shipped Android clients match on it. Removed:
  `GET /api/v1/usernames/payment-status`, the chain writer's deposit watcher,
  the non-store-install routing (FR-005) that only ran with the lane on, the
  `payment_requests` table (migration `0010`, which refuses to drop a non-empty
  table), and the `PAYMENT_LANE_ENABLED`, `PAYMENT_MASTER_ACCOUNT`,
  `PAYMENT_AMOUNT_PLANCK`, `PAYMENT_REQUEST_TTL_SECS` and
  `PAYMENT_POLL_INTERVAL_SECS` settings, which are no longer read. The edge
  now routes only `/api/v1/usernames/search` to `username-indexer` (the
  GET-reads carve-out existed for `payment-status`); every other path under
  `/api/v1/usernames` reaches `device-attestation-api`, whose 404 body is the
  same shared envelope. Regenerate or redeploy `gateway/Caddyfile`. DeviceCheck,
  Widevine dedup, the registration queue and vouchers are unchanged.

### Fixed

- **The writer's transactions decode on runtimes that declare several
  transaction-extension versions.** subxt 0.50 signs a v4 extrinsic with the
  extensions of the *highest* version the metadata declares, but the runtime
  decodes v4 with version 0 only. Both polkadot-test chains declare two, so
  every registration and `reserve_name` failed with `wasm trap: wasm
  'unreachable' instruction executed`. Both lanes now sign through
  `chain_client::create_signed_v4`. On a single-version runtime (PreviewNet's
  Asset Hub) version 0 is that version, so the encoding is unchanged.
- **Signing covers the polkadot-test runtimes' extensions.** People gains
  `CheckMetadataHash`; Asset Hub gains `VerifyMultiSignature` (as `Disabled`)
  and `PrevalidateAttests`. The Paseo gates stay, so every network signs from
  one tuple.
- **A full-name reservation that would sink the claim is refused at intake.**
  `attest` checks the `dotns.reservedUsername` leg *before* it writes the lite
  username, and the consumer signature covers it, so a reserved name that is
  already owned or whose reservation queue is full used to cost the whole
  registration, with no retry able to drop the leg. Intake now reads that
  name's reservation state (not the base's, as the two need not match) and
  answers `409` before a row or a fee exists. Availability reports `EXHAUSTED`
  for a base whose bare name is owned or queue-full, read in the same batched
  request as the discriminators. The writer treats
  `Resources::UsernameReservationTaken`, `QueueFull` and
  `AlreadyHasReservation` as deterministic rejections, so a claim that races
  the check costs one fee instead of `CHAIN_WRITER_MAX_ATTEMPTS`.
- **`turn-api`'s proof-root refresher no longer leaks connections.** It dialled
  a fresh People Chain client every time a refresh failed and never closed the
  old one. It now holds one connection for the life of the process.

- **A contested signer nonce no longer fails registrations terminally.** One
  writer signs from one account and the chain serves that account strictly in
  nonce order, so while one of our transactions waits in a node's pool it owns
  that nonce: a replacement may only displace it by bidding strictly higher
  priority, and the writer attaches no tip, so every copy ties and every copy is
  refused. The single-row submit path charged each of those refusals to the row
  that happened to be next, which burned all 8 attempts in about three minutes —
  far less than a transaction may legitimately sit in a pool — and sent valid
  registrations to `FAILED_TERMINAL` against a healthy chain. A submit the
  writer stops watching at `CHAIN_WRITER_FINALIZE_SECS` did the same, and could
  additionally mark a row failed that was included moments later. Both are now
  recognised as signer-wide conditions and deferred on a fixed 30s backoff at an
  unchanged `attempt`, matching what the whole-batch path already did: a row
  waits out the jam and is re-read against chain state on its next pass. They
  count on `dub_chain_submit_total{outcome="deferred"}` and log `submission
  deferred without spending an attempt`. Genuine row-level rejections are
  unaffected and still spend their budget.
- **The writer reads its signer nonce the way the node validates it.** Both
  lanes used subxt's `account_nonce`, which reads at the *finalized* block, so
  any transaction of ours in a best block but not yet finalized left the read one
  behind and the next submission was refused as `Transaction is outdated`. That
  refusal was then logged as a pool jam and held for 30s, then re-read from the
  same lagging state. The nonce now comes from `system_accountNextIndex` (best
  block plus our own pool transactions). An `outdated` refusal that still occurs
  is logged as its own case (`the signer's nonce was already consumed on chain`)
  and deferred for 6s instead of 30s, still without spending an attempt.

### Changed

- **Vendored People metadata refreshed to `next-people-paseo` 3004000, and both
  signing tuples gained the gates that runtime added.** Pulled from Paseo Next
  v2 (`wss://paseo-people-next-system-rpc.polkadot.io`), which PreviewNet is now
  byte-identical to. Unlike the 3003000 refresh this one changes how we sign:
  `transactionVersion` moved 5 → 6, the runtime publishes a versioned extension
  set, and the encoding set now declares **`CheckMetadataHash`** — which had no
  slot in `PeopleTransactionExtensions`, so signing against the upgraded chain
  would have failed. It is subxt's real extension, not a `Noop`: its value is
  one byte but its implicit is `Option<[u8; 32]>`, and encoding nothing there is
  a signer-payload mismatch. The individuality Asset Hubs moved to 3004000 too
  and now declare **`VerifyMultiSignature`** (the same `pallet_verify_signature`
  gate People has always had) and **`PrevalidateAttests`**;
  `AssetHubTransactionExtensions` gained both, so the dotNS gateway write lane
  keeps signing. Every earlier runtime stays in the known-runtime list, so a
  binary pointed at a node that has not upgraded yet still signs. In the trimmed
  pallet surface, `Game` gained a `product_name` constant, `Members` a
  `RetiredIdentifiers` storage entry, and `System::Events` plus the
  call-wrapping extrinsics (`Utility::batch`/`force_batch`, `Proxy::proxy`,
  `People::under_alias`, `PeopleLite::dispatch_as_signer`) re-shaped around the
  new calls; nothing this workspace constructs changed name or arity.

- **subxt 0.50.3 → 0.51.1, which is required for the runtime above.** subxt
  0.50 builds a **v4** extrinsic whenever the chain advertises version 4, but
  encodes the transaction extensions from the runtime's **highest** extension
  version. Those were the same thing until `next-people-paseo` /
  `next-asset-hub-paseo` 3004000 split them into version 0 (the short legacy
  list) and version 1 (the full one). A v4 extrinsic carries no
  extension-version byte and is defined to use version 0, so one holding
  version 1's bytes does not decode at all: the node traps inside
  `validate_transaction` before it ever checks the signature. **Every write to
  an upgraded chain would have failed**, whatever the metadata said. 0.51
  resolves a versionless extrinsic to version 0 and fixes it; no workspace code
  changed to adopt it. Verified against all four live runtimes by handing each
  node's own `TaggedTransactionQueue_validate_transaction` a transaction built
  by the unchanged writer path: `Valid` on People and Asset Hub, paseo-next-v2
  and previewnet alike, where the same calls on 0.50.3 did not decode on any of
  them. Two `chain-types` tests pin the behaviour — one that a versionless
  extrinsic resolves to extension version 0, one that the tuple satisfies every
  name that version declares — so a bump that regressed it fails in CI rather
  than on chain. The runbook gains a row for the trap, which looks nothing like
  a bad signature.

- **`username-indexer` indexes the unfinalized window speculatively.** The sync
  loop now subscribes to **best** block headers rather than finalized ones, and
  each pass reconciles the finalized range first (unchanged, authoritative) and
  then the unfinalized window `(finalized, best]` against the best head. A new
  registration therefore reaches search about a block after it is *authored*
  instead of after it is finalized — a gap measured at 2-5 blocks on the People
  chain. New `SPECULATIVE_INDEXING_ENABLED` (default `true`) turns it off.

  Speculative rows carry `assigned_usernames.speculative_from_block` and obey one
  rule: **speculation may add rows and retract rows it added, and may never
  modify or delete finalized state.** That rule sets the scope: a *new*
  registration is admitted early, while a change to an account that already holds
  a finalized row — a personhood upgrade, an identifier key rotation — still
  becomes visible only at finality.

  The window is re-derived from the finalized head on every pass rather than
  checkpointed, so a block discarded at the tip — on PreviewNet's People chain,
  structurally about one height in eight — is retracted on the next pass instead
  of stranding a row the finalized pass would never revisit. Because
  `Resources::Consumers` is append-only on chain, that re-check is the only thing
  that ever retracts a row, so it runs on every pass: when a wake carries no
  header the best head is read over RPC instead, and when the window is too wide
  to scan the loop stops admitting but keeps re-checking what it already holds.
  Failure there is contained — the finalized pass is never failed or backed off
  by it. The checkpoint, `/readyz` freshness and the lag gauges keep their
  existing finalized-only meaning. Startup drops any speculative rows a previous
  run left behind, under the projection lock so a booting replica cannot clear
  rows a live one is serving. New metrics: `dub_chain_best_head_block`,
  `dub_chain_finality_trail_blocks`, `dub_indexer_speculative_window_blocks`,
  `dub_indexer_speculative_admitted_total`,
  `dub_indexer_speculative_retracted_total`,
  `dub_indexer_speculative_stood_down_total`,
  `dub_indexer_speculative_failed_total`.

- **`username-indexer` syncs on block headers instead of a timer.** The
  resync loop now subscribes to the People Chain's block stream and indexes on
  each header, so a newly registered username reaches
  `GET /api/v1/usernames/search` about a block after it is authored rather than
  up to `SYNC_INTERVAL_SECS` (default 30s) later. Headers are only a signal —
  every pass still re-reads the checkpoint and indexes up to the head — so a
  dropped or coalesced header costs nothing, and a burst is drained into one
  pass. `SYNC_INTERVAL_SECS` keeps its name and default but is now the fallback:
  the longest the loop sits without a header before forcing a pass anyway.
  Nothing to change in an environment. Two new metrics: `dub_indexer_subscribed`
  (1 while the best-header subscription is live) and
  `dub_indexer_resubscribes_total`.

- **Rate limits refill continuously instead of resetting per window.** Every
  limiter (`device-attestation-api` auth routes, username search,
  invite-tickets, `turn-api`, `notify-relay`) keeps its existing
  limit-per-window settings, now read as a burst that refills at
  `limit / window`. A client can no longer spend a full window at its end and
  another at the start of the next. Per-IP keys now come from the **rightmost**
  `X-Forwarded-For` entry (then `CF-Connecting-IP`, then `True-Client-IP`)
  instead of the leftmost, which the client controls. Idle keys are evicted
  after an hour, and at most 8192 are held. invite-tickets' `Retry-After` is
  now the actual wait rather than the whole window.

## [0.5.0] - 2026-09-02

### Fixed

- **The invite-ticket pool mints again after People Chain 3000000.** The
  vendored metadata is refreshed from `next-people-paseo` 3000000, which
  paseo-next-v2 and previewnet both run (their metadata is identical). The
  upgrade did not touch `Game`/`ProofOfInk::set_invite_ticket` at all — what
  moved was `RuntimeCall`, which `PeopleLite` grew `register_with_fee` and
  `create_lite_people_collection` into. The pool never signs a bare
  `set_invite_ticket`; it signs the `Utility.force_batch` and `Proxy.proxy`
  wrappers around it, and those carry `RuntimeCall`, so every tick failed
  validation with `The extrinsic payload is not compatible with the live
  chain` and no ticket was minted. `/api/v1/invitation-ticket/claim` kept
  serving the pool it already had, so the first symptom an operator would
  have seen is `422 Pool exhausted` once it drained. Nothing about the wire format changed: pallet and call indices
  are identical on both sides of the upgrade, and username registration
  (`PeopleLite::attest`, `Resources::register_lite_person`) was never
  affected.
- **The dotNS lane can sign against Asset Hub 3000000.** That runtime dropped
  the `AsRingAlias` transaction extension and declares `AsScarcity` in its
  place. `AssetHubTransactionExtensions` had no member for it, and subxt
  resolves a runtime's extensions by name, so every Asset Hub submission
  would have failed to encode. The tuple now carries both gates: as with the
  People tuple, it is the union across every runtime in `KNOWN_RUNTIMES`, not
  a snapshot of the newest, so a binary pointed at a node that has not
  upgraded yet still signs.
- **An unfundable signer no longer fails registrations terminally.** A
  transaction rejected with `Inability to pay some fees`
  (`InvalidTransaction::Payment`) never enters a block, spends nothing and says
  nothing about the row, so it now **parks** the row — re-queued at an
  *unchanged* `attempt` behind a 5-minute `not_before` — instead of spending one
  of `CHAIN_WRITER_MAX_ATTEMPTS`. Previously a drained signer walked a row
  through its whole budget in about three minutes (`2^attempt` backoff, clamped
  at 6) and wrote `FAILED_TERMINAL`. On the dotNS lane that was unrecoverable:
  the client's reservation stays valid for `MaxValiditySeconds` (three days) and
  only the client holds the key that can re-sign it, so a funding gap an
  operator had not noticed yet destroyed claims that had days of validity left.
  Parked rows resume on their own once the signer is topped up; the existing
  `chain-writer signer balance below floor` warning and
  `dub_account_free_balance_planck` gauge remain how the outage is seen, now
  joined by `dub_chain_submit_total{outcome="parked"}`.
- **A rejection that cannot change is no longer retried.** A dispatch error
  named in `DETERMINISTIC_REJECTIONS` — currently
  `Resources::UsernameReservationTaken` — is terminal on the first pass. Such a
  call reached a block and paid its fee, and is byte-identical on every retry,
  so the previous behaviour paid the same fee eight times to be told the same
  thing, draining the very signer whose exhaustion then parks the lane.
  `last_error` now distinguishes the two terminal routes: `rejected
  deterministically, not retried: …` versus `max attempts reached: …`.

### Changed

- **`device-attestation-chain-writer` submits a whole pass as one extrinsic.** A
  claimed set now becomes one `Utility.force_batch` of `PeopleLite.attest` calls
  (wrapped as a whole in `Proxy.proxy` when the signer is a delegate) instead of
  one extrinsic per row, so N registrations cost one finalization rather than N.
  The dotNS gateway lane batches `DotnsGateway.reserve_name` the same way on
  Asset Hub. A single-row set still submits a bare call, unwrapped. Each row's
  outcome comes from its own `Utility.ItemCompleted` / `ItemFailed`
  positionally — and only when the item count matches the calls submitted;
  otherwise the positional mapping is discarded and chain state decides, so
  `ASSIGNED` can never be inferred from a mapping that does not line up.
  Failures split: a whole-batch fault (nonce, signing, transport, a proxy
  rejection of the batch) re-queues the set at an **unchanged** `attempt` on one
  shared backoff, while a per-item failure spends that row's own budget as
  before, carrying its dispatch error into `last_error` resolved to
  `Pallet::Variant`.
- **`CHAIN_WRITER_BATCH_SIZE` is now a maximum rather than a fixed claim size.**
  Each lane holds an adaptive size — halved on a whole-batch failure (floor 1),
  grown by one per successful submission, capped at the configured value — so
  the writer finds the chain's real per-batch ceiling instead of being
  configured with a guess. A lane also remembers the smallest size it has seen
  fail and stops one below it, re-probing that size only after 20 consecutive
  successful submissions: without that memory a chain that rejects *every* batch
  of two or more would make the lane alternate 1 → 2 → fail forever, paying a
  fee and a nonce on every other pass. The People and Asset Hub lanes size
  independently. The variable name and default (25) are unchanged; only its
  meaning is — a configured value that does not fit a `u16` falls back to the
  default rather than claiming the whole outbox at once.
- **The writer's owner reads are batched.** A drain pass resolves
  `Resources::UsernameOwnerOf` for its whole claimed set in one
  `state_queryStorageAt`, as does the startup `SUBMITTING` reconcile and the
  dotNS lane's `LiteLabelOwner` read — one round trip per pass instead of one
  per row. Unchanged semantics: a partial or unexpected answer is an error, never
  "unowned". Because one read now decides a whole set, a failed read is treated
  as a whole-batch fault: the set is re-queued at an **unchanged** `attempt` on
  one shared backoff, so a flapping RPC cannot walk an entire claimed set to
  `FAILED_TERMINAL`. The startup reconcile reads in chunks and keeps the rows it
  did resolve, rather than abandoning all of them on one bad response.

### Added

- **Metadata drift is visible at boot.** Every chain connection now logs the
  live `spec_version` and `transaction_version` once, and the People Chain
  connections compare it against the `spec_version` the vendored blob was
  generated from — read out of the blob's own `System::Version`, so the two
  cannot be edited apart. A mismatch is a `WARN` naming the file to refresh.
  Previously a runtime upgrade under a stale blob announced itself only as a
  throttled pool tick or a failed write, minutes to days later. The check is
  diagnostic and never fatal: most upgrades change nothing this workspace
  signs, and a chain that cannot be read has already failed the connect.
- **Batch observability.** `dub_chain_batch_size{lane}` (the adaptive size in
  use), `dub_chain_batch_items{lane}` (rows per submission),
  `dub_chain_batch_failed_total{lane}` (whole-batch failures),
  `dub_chain_batch_item_failed_total{lane}` (individual rejected calls),
  `dub_chain_batch_reconciled_total{lane}` (rows from a batch that submitted but
  had to be resolved from chain state — kept off the whole-batch failure counter
  so that one keeps meaning "the chain is rejecting batches"), and
  `dub_registration_latency_seconds` (end-to-end intake→on-chain, per row, and
  only for assignments the writer's own submission produced).
- **Chain failures are named the same way on both lanes.** `ProxyExecuted` and
  `Utility.ItemFailed` are now decoded through subxt's own `DispatchError`,
  against the metadata of the block the extrinsic landed in, by one
  implementation shared by People and Asset Hub. The dotNS lane previously
  recorded an undecoded value in `dotns_last_error`, having no vendored Asset Hub
  metadata to resolve names against; it now records `Pallet::Variant` like the
  People lane. People's names come from the runtime that actually executed the
  call rather than from the vendored metadata blob. The one error name the
  writer treats as success is now matched pallet-qualified
  (`PeopleLite::AlreadyRegistered`), so a gateway error that happens to be
  spelled the same way is retried rather than recorded as a reservation that
  landed.
- **`subxt` pinned to 0.50.3** (from 0.50.1), which picks up `frame-decode`
  0.18.1: V5 signer payloads now include the transaction extension version and
  call data as an immutable base implication, and unknown `Option<T>`
  transaction extensions encode as `None` instead of failing. Both are on the
  path this release's batched submission takes.

### Fixed

- **A proxied dotNS reservation rejected by the gateway is no longer recorded as
  reserved.** `Proxy.proxy` emits `ExtrinsicSuccess` even when the inner call
  fails, and the Asset Hub lane was reading that as success — the People lane has
  checked `ProxyExecuted` since the earlier silent-failure fix, but its Asset
  Hub twin never did. The check fails closed: a result field that is not a
  `Result<(), DispatchError>` is an error rather than a pass.

## [0.4.0] - 2026-08-25

Initial public release. Development up to this point happened in a private
repository, so this entry describes the state of the project at first publish
rather than a delta from a public predecessor.

The version starts at 0.4.0 rather than 0.1.0 so that it does not collide with
the internally-tagged 0.1–0.3 series, whose `docker.io/paritytech/device-uniqueness-backend`
images are public and were built from earlier source than this. A `v0.3.0`
here would name binaries that disagree with the `v0.3.0` image already
published under that name.

### Added

- **Device attestation and username registration for Polkadot's People Chain**,
  as eight services that are all `--role`s of one `dub` binary:
  `device-attestation-api` (auth handshake, username registration with free and
  paid lanes, JWKS), `device-attestation-chain-writer` (drains the reservation
  outbox onto the chain), `registration-queue` (queue advancer),
  `username-indexer` (finalized-chain username projection, prefix search, and
  the optional proof-of-compute gate), `invite-tickets-api` and
  `invite-tickets-pool`, `turn-api` (coturn REST credential issuer) and
  `notify-relay` (APNs / FCM push relay). Plus `voucher-mint`, an operator CLI.
- **A dotNS gateway lane** that claims Asset Hub labels alongside the People
  Chain username, as an independent state machine on the same row.
- **A single-URL Caddy gateway** whose route table is generated from one
  in-code ownership map (`crates/dub/src/routes/table.rs`), with a Traefik
  emitter for deployments that front the services differently.
- **A generated OpenAPI reference** under `docs/api-reference/`, kept in sync
  with the handlers by a test.
- **A Docker Compose stack** covering every service, its Postgres databases,
  the gateway, and an optional Prometheus / Loki / Grafana project.

### Changed since the 0.3.0 image

For anyone comparing against the published `v0.3.0` container image, the
source here is ahead of it. The **public HTTP surface is unchanged** — the
generated OpenAPI document is byte-identical — but the binaries are not the
same build:

- **JWT issuance and verification were consolidated into the `jwt-verify`
  crate.** `device_attestation::jwt` is gone and `Jwt` is re-exported from
  `jwt-verify`, which now carries the issuer, the verifier and the JWKS
  document. Issuing still requires the signing key that only
  `device-attestation` is given, so the sole-issuer property is unchanged.
  This pulls in `jsonwebtoken`, `sha2` and `hex` as new dependencies.
- **Both target Asset Hubs now take the `signed_at` `reserve_name` shape.** The
  boot-time shape guard remains and still refuses to return a client on a
  mismatch; it now guards against future runtime drift rather than
  distinguishing two live runtimes.

### Fixed relative to the pre-publish source

- **`cargo deny check licenses` passes.** `CC0-1.0` and `CDLA-Permissive-2.0`
  were missing from the allow list, so the audit failed on four transitive
  crates.
- **Three security advisories cleared** by updating the lockfile: `h2`
  0.4.15 → 0.4.19 (RUSTSEC-2026-0258), plus the yanked `num-bigint` and `spin`.
  Four advisories with no available fix are ignored with per-entry reasons in
  [`deny.toml`](deny.toml).
- **`jsonwebtoken` is pinned to `9`** rather than `*`. A wildcard version can
  resolve across a semver-major on any `cargo update`.
- **`.env.example` ships a working dev `TURN_SECRET`.** It previously carried
  the literal placeholder `<base64-secret>`, and `turn-api` refuses to boot on
  invalid base64 — so the documented quickstart crash-looped one service.

[Unreleased]: https://github.com/paritytech/device-uniqueness-backend-community/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.12.0
[0.11.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.11.0
[0.10.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.10.0
[0.9.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.9.0
[0.8.2]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.8.2
[0.8.1]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.8.1

[0.8.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.8.0

[0.7.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.7.0

[0.6.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.6.0

[0.5.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.5.0

[0.4.0]: https://github.com/paritytech/device-uniqueness-backend-community/releases/tag/v0.4.0
