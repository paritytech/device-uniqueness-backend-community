# Pipelined dotNS lane

Status: revision 8, agreed by both reviewers after six rounds; implemented on `feat/pipelined-dotns-lane`. Owner:
device-uniqueness-backend. Tracks the "overlapping transactions" item of the
Gateway #253 plan and #127 (registration latency).

## Summary

The chain writer's dotNS lane sends one Asset Hub transaction, waits for it to
finalize, then sends the next. After individuality-community#253 a transaction
carries one name, so the lane lands about one name per finality round: a median
of 36 s on paseo-next-v2, about 100 names an hour.

This design lets up to `W` dotNS transactions wait for inclusion at once, on
consecutive nonces of the one signer, and tracks each until it finalizes. A slot
frees when its transaction is in a best block, not when it finalizes, so the lane
sends about `W` transactions per inclusion time (2–4 s) rather than per finality
round, up to what a block admits. A name reaches Asset Hub's best block 1–2
blocks after the lane picks it up.

The rule that keeps this safe: **a row whose transaction ended without a verdict
stays `SUBMITTING` until chain evidence settles it.** Never on a timer, and never
by sending it again while its first transaction could still land.

`W = 1` keeps today's pass structure. The rest of the design (mortality, fenced
writes, evidence-based release) applies at every `W`, so it changes behaviour at
`W = 1` too: a transaction that ends without a verdict no longer defers its row
for 30 s and resends; the row waits for evidence.

## Measurements this rests on

paseo-next-v2 Asset Hub (next-asset-hub-paseo 3004000). Weights from
`System.ExtrinsicSuccess` for 155 extrinsics carrying 218 `reserve_name` calls
over 10.9 h; finality lag sampled from the RPC.

| | Value |
|---|---|
| Block time | 2 s (elastic scaling, velocity 3 on 6 s relay slots) |
| Finality lag | 14–17 blocks (~30 s) |
| Normal-class budget per block | 1.7 T ref time, 8.9 MB proof |
| One `reserve_name`, after refunds and storage reclaim | 101.4 G ref time (the full 100 G contract budget is reported consumed); ~150 KB proof alone, ~21 KB per extra name in the same block |
| Names per block, by weight | ~16 today; 13–16 after #253 |
| Writer cycle today | median 36 s between consecutive transactions in a burst |
| Observed load | ~20 names/hour |

Batching cannot help after #253: a batch of `N` is checked as `N × 4 MiB` against
the 8 MiB per-extrinsic limit, so `N = 1`. Separate transactions are each checked
against what the block has left after earlier refunds.

## How the lane works today

`Drain<L>` (`chain/writer/engine.rs`) runs one claimed set per pass:

1. `L::claim` selects due rows (`PENDING`, or `RETRY_AFTER` past
   `dotns_not_before`). A plain `SELECT`; nothing is locked.
2. The pass reads the lane context (`Link::ctx`), gates rows offline, and reads
   owners at the finalized block. Rows owned by their candidate are landed.
3. The rest are signed at the cached nonce, marked `SUBMITTING` with the
   transaction hash and `attempt + 1` (`mark_dotns_submitting`), submitted, and
   awaited to finality in `finalize`, which also renews the lease while it waits.
4. The outcome is recorded per row (`apply`, `settle`, `classify_submit_failure`).
   Any submission error clears the cached nonce.

Pool refusals do not surface at `submit_and_watch`. The client's backend submits
through `transactionWatch_v1`, which accepts the subscription before the pool
validates the transaction; every submission-time pool refusal arrives as the
stream's first event, `Invalid`, and today reaches the lane from inside
`finalize`.

Settlement (`settle.rs`) borrows the same nonce through `Drain::aside` after any
pass that returns idle. A restart reconciles rows left `SUBMITTING`: owned →
landed, otherwise `RETRY_AFTER`, which spends a second attempt on top of the one
`mark_dotns_submitting` already counted.

Invariants kept:

- **Landed only on chain evidence**: a finalized item result whose positional
  mapping matches the calls submitted, or an ownership read.
- **`SUBMITTING` before broadcast**, so `claim` never picks the row up again.
- **One lease holder**, and every row write guarded by it.
- **A failure that is not the row's never spends its attempt.**

## Design

### States of a transaction

| State | Meaning | Holds a slot of `W` |
|---|---|---|
| Pending | Accepted by the pool, not yet in a best block | yes |
| Included | In a best block, not finalized | no |
| Unresolved | Its row is `SUBMITTING` and the lane follows no watch for its transaction | no |

A row in any of these is `SUBMITTING`, so no state can lead to the same row being
sent twice.

The lane owns a map, `followed: transaction hash → (rows, nonce, state)`. A hash
enters it when its broadcast is accepted and leaves only when the watch's last
message has been collected and recorded. "No watch follows it" means "its hash is
not in `followed`", never "its task has exited", so a verdict sent just before the
sweep runs is never lost.

### Broadcast

`Lane::submit_one` / `submit_batch` split into `broadcast` and a watch.

`broadcast(cx, chain, nonce, rows)`:

1. Build and sign the extrinsic (mortal, below).
2. Mark every row `SUBMITTING` with the transaction hash, the nonce, the birth
   block and `attempt + 1`, and clear `dotns_included_block`.
3. `submit_and_watch`, then wait for the first status, for at most
   `DOTNS_FIRST_STATUS_SECS` (default 12):

   | First thing seen | Meaning | Rows |
   |---|---|---|
   | `Validated` (ready or future) | accepted | spawn the watch, add to `followed` |
   | `Invalid` | refused by the pool | classified as today (`classify_submit_failure`) |
   | `Error`, `Dropped`, the stream ending, a transport error, or the timeout | unknown: the transaction may already be in a pool | unresolved |

   Refusals and how they are classified, all without spending an attempt except
   where noted: stale nonce (`Transaction is outdated`) and priority too low defer;
   already imported (`Transaction is already imported`; the match becomes
   case-insensitive, since today's list only has `Transaction Already Imported`)
   defers; bad signature or ancient birth block (an expired mortality) defers;
   cannot pay parks; `Transaction would exhaust the block limits` re-queues the set
   and shrinks the batch. Anything else spends an attempt, as today.

A refusal or an unknown ending clears the cached nonce.

**Breaker.** An unknown ending is not the row's fault and spends no attempt, so an
RPC that fails every submission would otherwise cycle rows forever, each pass
blocking up to `DOTNS_FIRST_STATUS_SECS`. After 5 consecutive unknown endings the
lane opens a breaker: it holds broadcasts, logs an error, sets
`dub_dotns_breaker_open` to 1, and sends one probe broadcast (the next due row)
per `poll_interval`. The first accepted broadcast closes it.

### The watch

Each accepted transaction gets a watch spawned on the lane's `JoinSet`, so it is
driven continuously, not only while a pass polls it. The watch owns the
transaction progress, the transaction hash and nonce, and its own
`finalize_timeout`. It steps through the stream rather than calling
`wait_for_finalized`, and sends the lane messages tagged with the lane's restart
generation:

- **Included** on the first `InBestBlock`, with the block hash: frees the slot,
  records `dub_dotns_inclusion_seconds`, and stores the block hash on the rows
  (`dotns_included_block`). A later retraction (`NoLongerInBestBlock`) is
  ignored; the watch keeps following the transaction, and a later `InBestBlock`
  overwrites the stored hash.
- **Verdict** on `Finalized`: the extrinsic's events and metadata, so the lane
  runs `check_proxied_call` and `item_results` and records rows through the
  fenced variants of `apply` / `settle`.
- **No verdict** on anything else: `Invalid`, `Dropped` or `Error` after
  `Validated`, the stream ending, the watch's timeout, or the backend's own
  240 s timeout. The hash leaves `followed`; its rows become unresolved. Nothing is
  written to them.

It does not renew the lease. The writer's `hold_lease` task does, and every write
is guarded.

Why a watch that dies without a verdict is not the row's failure: when the pool
drops or invalidates one transaction it also removes every later one from the
same signer, each with the generic "Extrinsic marked as invalid"; a dropped
transaction may still be included from another node's pool; and a timeout says
nothing about inclusion. None of this is evidence about the row.

### Releasing unresolved rows

Each pass, at most once per `poll_interval`, the lane sweeps `SUBMITTING` rows
whose hash is not in `followed`. It reads, at the finalized block, the signer's
account nonce, the block number, and the rows' owners in one batched read. For
each row:

1. **Owned by its candidate** → landed.
2. **Its transaction is decided**: the signer's finalized nonce is past the row's
   nonce, or the finalized block is past the row's birth block plus the mortality
   period. A mortal transaction can only be included between its birth block and
   birth + 64, so the sweep finds out exactly what happened to it:
   - Look for its hash in the bodies of the finalized blocks from its birth block
     to `min(birth + 64, finalized)`, starting with `dotns_included_block` when
     that is on the finalized chain (its number's canonical hash equals it).
     Hashes and bodies are read directly with `chain_getBlockHash` and
     `chain_getBlock` through `AssetHub`'s legacy RPC methods, not through the
     combined backend, which would read an absent body as an empty answer.
     Nodes keep the body of every canonical block by default.
   - **Found, events readable**: read its events at that block and record the
     real verdict through `settle`, exactly as if the watch had delivered it.
   - **Found, events unreadable** (state pruned; default nodes keep 256 blocks,
     about 8.5 min): it was included and the name is not the candidate's, so its
     dispatch failed. Record a failed attempt with the reason "included, verdict
     unreadable". This happens only after a writer outage or handover longer than
     the state window, and spends one attempt.
   - **A body in the range cannot be read**, whether `null` (the node prunes
     blocks) or a transport error, and the hash was not found in the bodies that
     were read: the row stays `SUBMITTING` and is retried on the next sweep.
     Counted on `dub_dotns_sweep_unreadable_total`, which alerts: a persistent
     count means the RPC node breaks the requirement below. No attempt is spent,
     because nothing shows the transaction landed.
   - **Not found, with every body in the range read**: it provably never landed.
     Re-queue the row as `RETRY_AFTER` at its pre-broadcast attempt, without
     spending one. This covers transactions lost in a pool cascade whose nonces
     other rows then used, expired ones, and unknown broadcast endings.

   The lane keeps a cache of block bodies, indexed by extrinsic hash and keyed
   by block number, and a scan position. Each body is fetched at most once and
   shared by every row whose window covers it. A pass reads at most
   `SWEEP_BLOCKS_PER_PASS` (64) new bodies and carries on from the saved position
   on the next, so a backlog after an outage cannot push a pass past the lane's
   stall bound. Entries below the lowest open window are evicted; restart clears
   the cache with the rest of the lane state.

   No path spends an attempt for a transaction that did not land, and none
   re-queues for free one that landed and failed, so nothing loops.
3. **Otherwise** → leave it `SUBMITTING`. Its transaction can still land.

This sweep replaces `reconcile_submitting`. A restart, or a new lease holder, only
clears `followed`, the watches and the cached nonce; every row they followed is
unresolved, and the sweep settles it.

Rows written before this change have no nonce or birth block, and their
transactions are immortal. The sweep releases them only once the signer has
nothing pending: its finalized nonce equals `system_accountNextIndex`. Then owned
→ landed, else `RETRY_AFTER` at the attempt already counted, without a second
one. While any such row remains, the lane holds new broadcasts (step 3 of the
pass), so the condition is reached: a one-time drain after the deploy, affecting
only rows a crashed writer left behind. A legacy transaction sitting in another
node's pool, or in the future queue, can still land after its row was released;
the next triage then reads the owner and records it landed, at the cost of one
extra fee.

The decision uses blocks and nonces, never wall-clock time, so a slow chain only
delays it.

### Fenced writes and restarts

Every write that results from a watch or from the sweep requires
`dotns_status = 'SUBMITTING' AND dotns_tx_hash = $hash`, besides the lease. Each
fenced write is one statement that reports one of three results: written; the
lease is no longer held (→ `WriterError::LeaseLost`, as today); or the lease is
held but the row has moved on (→ logged and skipped). Today's
`guarded_dotns_status` cannot tell the last two apart, so the fenced writes are
new `outbox` functions.

`Drain` outlives lane restarts and lease re-acquisition. `Drain::restart` aborts
the `JoinSet`, clears `followed` and the nonce, and increments the generation, so
messages an aborted watch had already queued are dropped when collected.

### The pass

1. **Collect** watch messages of the current generation: free slots for
   inclusions, record verdicts, remove hashes from `followed`.
2. **Sweep** unresolved rows (rate-limited).
3. **Hold** when any of these holds:
   - `W` transactions are pending;
   - finality lag is over half the mortality period (32 blocks);
   - settlement is enabled, the Asset Hub link is up, and settlement has been due
     for over twice its interval;
   - a legacy `SUBMITTING` row (no nonce) is still unreleased;
   - the breaker is open (below).

   Then wait for the next watch message (at most `poll_interval`), and return
   busy if anything is in flight, idle otherwise.
4. **Claim, gate, triage** as today, at the lane's batch size.
5. **Broadcast** the survivors as one extrinsic. On acceptance, advance the
   nonce, grow the batch size, and spawn the watch.
6. With `W = 1`, wait for the watch's last message before returning, which is
   today's structure.
7. Return busy after a broadcast. Return idle only when nothing was due and
   nothing is in flight. If nothing was due but watches are in flight, wait for
   the next message (at most `poll_interval`) and return busy.

Settlement runs through `Drain::aside` only when nothing is pending or included.
Under load, step 3's "settlement overdue" hold drains the window so it gets a
turn.

### Nonces

One counter per lane (`Drain::nonce`), read from `system_accountNextIndex` when
empty, advanced on every accepted broadcast, and cleared on any refusal, any
unknown ending, any watch ending without a verdict, and restart.

`system_accountNextIndex` returns the best block's account nonce plus the
contiguous ready transactions this node holds from the signer. After a watch dies,
the pool has removed it and its dependants, so the re-read returns the first nonce
it no longer holds, and the next broadcast reuses it. If an old transaction at
that nonce is still alive elsewhere, one of the two loses: a refusal at broadcast
defers its row without an attempt; a loss after acceptance leaves its row
unresolved, and the sweep settles it.

This assumes `ASSET_HUB_RPC_URL` reaches one node, or a load balancer that keeps
the writer's connection on one node. Against a pool of nodes the counter is
re-read more often, and the same rules keep it correct.

### Mortality

dotNS transactions become mortal, like People's (`people.rs`, `birth_block`):
born at the finalized block while finality lags at most half the period, else at
the best block, for `DOTNS_TX_MORTALITY_BLOCKS` = 64. With the measured 14–17
block lag that leaves about 47 blocks (~95 s at 2 s blocks) to be included.
`AssetHubExtrinsicParamsBuilder` has the same `.mortality()` as People's builder;
`AssetHub` gains `best_block` and `finalized_block`.

### Batch size

The adaptive batch size grows on an accepted broadcast and shrinks only on an
`ExhaustsResources` refusal at broadcast. Watches' verdicts do not change it. At a
chain cap of 1 it has no effect.

### Balance

The pool checks each transaction's fee against the signer's balance at
validation. One it cannot pay is refused with `Inability to pay some fees` and the
row parks without an attempt, as today. One accepted while other transactions
from the signer were still pending can fail at inclusion instead; its row becomes
unresolved and is released without an attempt.

Settlement already never spends below `ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK`. Set
the floor to at least `W` times the worst-case `reserve_name` fee, so a full
window can always be paid after settlement has run. The lane does not hold
broadcasts on the balance itself.

## Schema

Migration `0014_dotns_pipeline.sql` adds to `username_reservations`, all
nullable or defaulted so existing rows are unaffected:

| Column | Type | Written |
|---|---|---|
| `dotns_nonce` | `BIGINT` | at broadcast |
| `dotns_birth_block` | `BIGINT` | at broadcast |
| `dotns_included_block` | `TEXT` | on each `InBestBlock`; cleared at broadcast |
| `dotns_calls` | `SMALLINT` | at broadcast: 1 for a bare call, more for a `force_batch`. The sweep reads a verdict as single or batch from this, never from how many rows are still waiting, and maps a batch's items onto every row with that `dotns_tx_hash`, whatever its status |

No status is added; `SUBMITTING` covers pending, included and unresolved.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `CHAIN_WRITER_DOTNS_IN_FLIGHT` | 8 | Most dotNS transactions pending inclusion at once. 1 keeps today's pass structure. |

`DOTNS_FIRST_STATUS_SECS` and `DOTNS_TX_MORTALITY_BLOCKS` are constants, not
configuration.

**Requirement on `ASSET_HUB_RPC_URL`:** block pruning at its default
(`archive-canonical`), or keeping at least as many blocks as the longest writer
outage to be tolerated. State pruning may stay at its default (256 blocks); an
archive node also keeps every verdict readable. The sweep reads everything at
past blocks through `AssetHub`'s legacy RPC methods directly, never through the
combined backend, which can answer an absent body or pruned state with an empty
result: hashes with `chain_getBlockHash`, bodies with `chain_getBlock`, and
events with `state_getStorage` of `System.Events` at the block hash. Only `None`,
or the node's pruned-state answer ("State already discarded" or an unknown
block), means "events unreadable" and spends the attempt. Any other error is
treated as transient: the row stays `SUBMITTING` and the read is retried on the
next sweep, as for unreadable bodies. A failed read is never cached as an empty
block.

## Metrics and logs

- `dub_dotns_in_flight{state="pending"|"included"}` and
  `dub_dotns_unresolved` (gauges).
- `dub_dotns_inclusion_seconds`, `dub_dotns_finality_seconds` (histograms, from
  broadcast).
- `dub_dotns_nonce_resync_total{cause="refused"|"unknown"|"no_verdict"|"restart"}`.
- `dub_dotns_released_total{how="landed"|"verdict"|"verdict_unreadable"|"not_included"|"legacy"}`
  from the sweep.
- `dub_dotns_fenced_skip_total`: fenced writes skipped because the row moved on.
- `dub_dotns_sweep_unreadable_total`: rows decided on an unreadable body (alert).
- `dub_dotns_breaker_open` (gauge): unknown endings have opened the breaker (alert).
- Each broadcast log line carries the nonce, the transaction hash, the birth
  block and the in-flight counts.

## What does not change

- The People lane: same code path, window 1, no mortality change.
- `claim`, the statuses, and the public API.
- How a verdict is turned into row outcomes (`apply`, `settle`,
  `classify_submit_failure`), apart from their writes becoming fenced and the
  case-insensitive match.

## Alternatives considered

- **Batching.** Capped at 1 after #253.
- **Bursts** (send `X`, wait for all `X` to finalize). Bounded by finality; a name
  arriving just after a burst waits a whole cycle.
- **Freeing a slot only at finality.** Simpler accounting, but bounds throughput at
  `W` per finality round (~800 names/hour at `W = 8`).
- **Several signers.** Removes nonce ordering between them, at the cost of keys,
  proxies and allowances. Not needed at current load.
- **Starting the Asset Hub write on People inclusion.** Removes People's finality
  wait from every name's path. Complementary; tracked separately.

## Testing

- Unit: the first-status table, including the timeout; the sweep's outcomes
  (landed; found with a verdict; found with pruned state; not found in the
  mortality window; a missing body; still live; legacy, including the startup
  hold); the body cache and per-pass cap; the breaker opening, probing and
  closing; fenced writes against a moved row and against a lost lease; the
  hold conditions and their guards; nonce clearing; dropping messages from an old
  generation.
- Engine, with a scripted chain: `W` pending; one invalidated after acceptance
  with its dependants; the counter re-read; every row settled exactly once,
  without an attempt spent on the invalidated ones.
- A restart with rows in every state, then the sweep.
- The existing live suites at `W = 1`.
- On a #253 chain: 20 simultaneous registrations, `dub_dotns_inclusion_seconds`
  against the agreed p95.

## Open questions

- The p95 target for `dub_dotns_inclusion_seconds`.
- Which event a dependant's watcher receives in the fork-aware pool when its
  predecessor is invalidated. The design treats any of them as "no verdict", so
  this affects only logs.
