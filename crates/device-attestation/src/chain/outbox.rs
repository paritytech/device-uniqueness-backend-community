// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::num::NonZeroU16;

use sqlx::{PgPool, Row as _};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Waiting in the registration queue (`QUEUE_ENABLED` intake). Entry state;
    /// while the queue is enabled only the advancer moves it to `RESERVED`
    /// (queue disabled: the chain-writer's janitor drains leftovers).
    Queued,
    /// Validated + persisted, not yet submitted. Entry state when the queue is
    /// disabled; otherwise reached via the advancer.
    Reserved,
    /// Extrinsic built + signed + broadcast; recorded before awaiting inclusion.
    Submitting,
    /// Confirmed on-chain (or reconciled as already-owned). Terminal success.
    Assigned,
    /// Transient failure; re-enqueued with backoff via `not_before`.
    RetryAfter,
    /// Permanent failure (bad input, unrecoverable dispatch). Terminal.
    FailedTerminal,
}

impl Status {
    pub const ALL: [Status; 6] = [
        Status::Queued,
        Status::Reserved,
        Status::Submitting,
        Status::Assigned,
        Status::RetryAfter,
        Status::FailedTerminal,
    ];

    /// Whether the People lane is done with a row in this status. Only
    /// `ASSIGNED` and `FAILED_TERMINAL` are: every other status is a row the
    /// writer or the queue advancer will still move, and possibly submit.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        match self {
            Status::Assigned | Status::FailedTerminal => true,
            Status::Queued | Status::Reserved | Status::Submitting | Status::RetryAfter => false,
        }
    }

    /// The status a stored `status` string names.
    #[must_use]
    pub fn parse(stored: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == stored)
    }

    /// The stored `status` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Status::Queued => "QUEUED",
            Status::Reserved => "RESERVED",
            Status::Submitting => "SUBMITTING",
            Status::Assigned => "ASSIGNED",
            Status::RetryAfter => "RETRY_AFTER",
            Status::FailedTerminal => "FAILED_TERMINAL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DotnsStatus {
    /// Carries a dotns block. Not yet submitted to Asset Hub.
    Pending,
    /// Extrinsic built, signed and broadcast. Recorded before awaiting
    /// inclusion.
    Submitting,
    /// Confirmed on Asset Hub, or reconciled as already-owned. Terminal
    /// success.
    Reserved,
    /// Transient failure. Re-enqueued with backoff via `dotns_not_before`.
    RetryAfter,
    /// Permanent failure: bad signature, or label owned elsewhere. Terminal.
    FailedTerminal,
    /// The reservation signature aged out before submission. Terminal. Not
    /// recoverable by the backend. Only the client can re-sign.
    Expired,
    /// The People half failed terminally, so the dotNS half was never
    /// attempted. Terminal.
    Abandoned,
}

impl DotnsStatus {
    pub const ALL: [DotnsStatus; 7] = [
        DotnsStatus::Pending,
        DotnsStatus::Submitting,
        DotnsStatus::Reserved,
        DotnsStatus::RetryAfter,
        DotnsStatus::FailedTerminal,
        DotnsStatus::Expired,
        DotnsStatus::Abandoned,
    ];

    /// The status a stored `dotns_status` string names.
    #[must_use]
    pub fn parse(stored: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == stored)
    }

    /// Whether the dotNS half ended without putting its name on Asset Hub.
    #[must_use]
    pub const fn is_dead(self) -> bool {
        matches!(
            self,
            DotnsStatus::FailedTerminal | DotnsStatus::Expired | DotnsStatus::Abandoned
        )
    }

    /// The stored `dotns_status` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            DotnsStatus::Pending => "PENDING",
            DotnsStatus::Submitting => "SUBMITTING",
            DotnsStatus::Reserved => "RESERVED",
            DotnsStatus::RetryAfter => "RETRY_AFTER",
            DotnsStatus::FailedTerminal => "FAILED_TERMINAL",
            DotnsStatus::Expired => "EXPIRED",
            DotnsStatus::Abandoned => "ABANDONED",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StatusDepth {
    pub depth: i64,
    /// How long the status's oldest row has been in it, from `updated_at`.
    pub oldest_age_secs: Option<f64>,
    /// How old the oldest client reservation signature in the status is, from
    /// `dotns_signed_at`: what the gateway's validity window is measured from.
    /// Only the dotNS depths carry it.
    pub oldest_signature_age_secs: Option<f64>,
}

pub async fn depth_by_status(pool: &PgPool) -> Result<Vec<(Status, StatusDepth)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT status, count(*) AS depth, \
                extract(epoch from now() - min(updated_at))::float8 AS oldest_age_secs \
         FROM username_reservations GROUP BY status",
    )
    .fetch_all(pool)
    .await?;

    let mut observed = std::collections::BTreeMap::new();
    for row in &rows {
        let status: String = row.try_get("status")?;
        observed.insert(
            status,
            StatusDepth {
                depth: row.try_get("depth")?,
                oldest_age_secs: row.try_get("oldest_age_secs")?,
                oldest_signature_age_secs: None,
            },
        );
    }
    Ok(Status::ALL
        .into_iter()
        .map(|status| {
            let depth = observed.remove(status.as_str()).unwrap_or(StatusDepth {
                depth: 0,
                oldest_age_secs: None,
                oldest_signature_age_secs: None,
            });
            (status, depth)
        })
        .collect())
}

/// The People-lane rows that can still be submitted, per non-terminal
/// status, from a [`depth_by_status`] read. Empty once the outbox is drained:
/// the condition for enacting a People runtime upgrade that changes `attest`,
/// since a row signed for the old runtime cannot land after it.
///
/// The dotNS half is not counted. It submits to Asset Hub, which that upgrade
/// does not touch.
#[must_use]
pub fn undrained(depths: &[(Status, StatusDepth)]) -> Vec<(Status, i64)> {
    depths
        .iter()
        .filter(|(status, depth)| !status.is_terminal() && depth.depth > 0)
        .map(|(status, depth)| (*status, depth.depth))
        .collect()
}

pub struct NewReservation {
    pub account_id: String,
    pub candidate_account_id: String,
    pub base: String,
    pub digits: String,
    pub full_username: String,
    pub candidate_signature: Vec<u8>,
    pub ring_vrf_key: Vec<u8>,
    pub proof_of_ownership: Vec<u8>,
    pub consumer_registration_signature: Vec<u8>,
    pub identifier_key: Vec<u8>,
    pub dotns_signature: Option<Vec<u8>>,
    pub dotns_signed_at: Option<i64>,
    pub reserved_username: Option<String>,
    pub payload_version: u16,
}

#[derive(Debug, thiserror::Error)]
pub enum InsertError {
    #[error("username already taken")]
    Conflict,
    /// The claimant already holds its cap of [open claims](open_claims). Only
    /// [`insert_capped`] returns this.
    #[error("too many open claims for this account")]
    TooManyOpenClaims,
    /// The candidate account already holds a [live claim](live_claim_of): a
    /// candidate registers one device name. Only [`insert_capped`] returns
    /// this, and it is checked before the cap.
    #[error("the candidate already holds {}", .0.full_username)]
    CandidateHasClaim(LiveClaim),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Advisory-lock class for [`insert_capped`]. The second key is
/// `hashtext(account_id)`, so claims by different subjects never wait on each
/// other. Two-key advisory locks never collide with single-key ones such as
/// the DeviceCheck claim lock.
const OPEN_CLAIMS_LOCK_CLASS: i32 = 0x0DB0_0C1A;

/// Insert a claim, refusing it with [`InsertError::TooManyOpenClaims`] when
/// its claimant (`account_id`, the JWT subject) already holds `max_open`
/// [open claims](open_claims), on any base. `None` inserts without a cap.
///
/// This is what stops one subject from cycling claims to keep a base full. A
/// failed row keeps its discriminator for [`FAILED_DISCRIMINATOR_HOLD`], so it
/// counts until then: a claim that fails fast frees no slot early, and the
/// discriminators one subject's unlanded rows hold never exceed the cap. The
/// cap is the claimant's own, so nobody else's claims can use it up.
///
/// The count and the insert run under a per-subject advisory lock in one
/// transaction, so concurrent claims cannot both pass at `max_open - 1`. On a
/// caller's transaction it runs as a savepoint, and the lock is held until the
/// caller commits. `queue_group` is `Some` for the `QUEUED` intake lane.
///
/// Before the cap, the claim is refused with [`InsertError::CandidateHasClaim`]
/// when its candidate already holds a [live claim](live_claim_of), read under
/// [`lock_candidate`]: a client that re-sends a claim the first copy of which
/// is still being stored cannot slip a second name past intake's own check.
/// The subject lock is always taken before the candidate lock, so two claims
/// never wait on each other in opposite orders.
pub async fn insert_capped<'a, A>(
    conn: A,
    r: &NewReservation,
    queue_group: Option<i32>,
    max_open: Option<NonZeroU16>,
) -> Result<i64, InsertError>
where
    A: sqlx::Acquire<'a, Database = sqlx::Postgres>,
{
    let mut tx = conn.begin().await?;
    if max_open.is_some() {
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(OPEN_CLAIMS_LOCK_CLASS)
            .bind(&r.account_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(live) = locked_live_claim(&mut tx, &r.candidate_account_id).await? {
        return Err(InsertError::CandidateHasClaim(live));
    }
    if let Some(max_open) = max_open {
        if open_claims(&mut *tx, &r.account_id).await? >= i64::from(max_open.get()) {
            return Err(InsertError::TooManyOpenClaims);
        }
    }
    let id = match queue_group {
        Some(group) => insert_with(&mut *tx, r, Status::Queued, group).await?,
        None => insert_with(&mut *tx, r, Status::Reserved, 1).await?,
    };
    tx.commit().await?;
    Ok(id)
}

/// How many open claims `account_id` (a JWT subject) has, on any base: rows
/// that hold a discriminator and are not `ASSIGNED`. That is every row that can still land (`QUEUED`, `RESERVED`,
/// `SUBMITTING`, `RETRY_AFTER`) plus `FAILED_TERMINAL` rows still inside
/// [`FAILED_DISCRIMINATOR_HOLD`], the same rows [`allocated_discriminators`]
/// counts as taken.
pub async fn open_claims<'e, E>(executor: E, account_id: &str) -> Result<i64, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let sql = format!(
        "SELECT count(*) FROM username_reservations \
         WHERE account_id = $1 AND status <> '{assigned}' AND {HOLDS_DISCRIMINATOR}",
        assigned = Status::Assigned.as_str(),
    );
    sqlx::query_scalar(&sql)
        .bind(account_id)
        .bind(FAILED_DISCRIMINATOR_HOLD.whole_seconds())
        .fetch_one(executor)
        .await
}

/// Advisory-lock class for [`lock_candidate`]. The second key is
/// `hashtext` of the candidate's [key](CANDIDATE_KEY).
const CANDIDATE_LOCK_CLASS: i32 = 0x0DB0_0CA0;

/// SQL for the account a candidate string names, as `candidate_key` stores it:
/// `0x` and the account's 32 bytes in hex, whatever SS58 prefix the client
/// encoded it with (migration `0015`). Binds the candidate as `$1`.
const CANDIDATE_KEY: &str = "COALESCE(ss58_account_key($1), $1)";

/// The dotNS states in which a row holds its account's name on Asset Hub or
/// can still put it there.
const DOTNS_LIVE_STATES: &str = "('PENDING', 'RETRY_AFTER', 'SUBMITTING', 'RESERVED')";

/// The dotNS states in which a row's name is on Asset Hub or on its way:
/// a duplicate's name there cannot be taken back.
const DOTNS_HELD_STATES: &str = "('RESERVED', 'SUBMITTING')";

/// The terminal dotNS states that never put a name on Asset Hub
/// ([`DotnsStatus::is_dead`]).
const DOTNS_DEAD_STATES: &str = "('FAILED_TERMINAL', 'EXPIRED', 'ABANDONED')";

/// Serialize claims for one candidate account until the caller's transaction
/// ends, so a [`live_claim_of`] read and the insert it guards cannot interleave
/// with another claim for the same candidate. Claims for different candidates
/// never wait on each other. Keyed by the account, not its spelling: the same
/// account under two SS58 prefixes takes the same lock.
pub async fn lock_candidate<'e, E>(
    executor: E,
    candidate_account_id: &str,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(&format!(
        "SELECT pg_advisory_xact_lock($2, hashtext({CANDIDATE_KEY}))"
    ))
    .bind(candidate_account_id)
    .bind(CANDIDATE_LOCK_CLASS)
    .execute(executor)
    .await?;
    Ok(())
}

/// [`lock_candidate`], then [`live_claim_of`], in the caller's transaction: the
/// check every insert path runs before it stores a claim, so the read and the
/// insert after it cannot interleave with another claim for the account.
pub async fn locked_live_claim(
    tx: &mut sqlx::PgConnection,
    candidate_account_id: &str,
) -> Result<Option<LiveClaim>, sqlx::Error> {
    lock_candidate(&mut *tx, candidate_account_id).await?;
    live_claim_of(&mut *tx, candidate_account_id).await
}

/// A claim the outbox holds for a candidate account, as intake reports it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveClaim {
    pub id: i64,
    pub base: String,
    pub digits: String,
    pub full_username: String,
    pub status: Status,
    /// The row's queue priority group, read while it is `QUEUED`.
    pub queue_group: i32,
    /// The row's dotNS half: `None` for a claim that carried no `dotns` block.
    pub dotns_status: Option<DotnsStatus>,
}

impl LiveClaim {
    /// Whether this is an `ASSIGNED` claim whose dotNS half ended without
    /// putting its name on Asset Hub, so a fresh reservation signature for the
    /// same name can [re-arm](rearm_dotns) it.
    #[must_use]
    pub fn dotns_dead(&self) -> bool {
        self.status == Status::Assigned && self.dotns_status.is_some_and(DotnsStatus::is_dead)
    }
}

/// The claim `candidate_account_id` already holds: a row in any status but
/// `FAILED_TERMINAL`, so one that landed or can still land. An `ASSIGNED` row
/// whose name is on Asset Hub or can still get there wins, then any other
/// `ASSIGNED` row, then an open one; the oldest first within each.
///
/// One device name per account: People registers a candidate once, so every
/// further claim for it could only fail on chain, or, before the writer
/// stopped reading `PeopleLite::AlreadyRegistered` as landed, put a second
/// name on Asset Hub. The candidate is matched by its account, whatever SS58
/// prefix either side spelled it with.
///
/// An `ASSIGNED` claim whose dotNS half is dead still answers for the account:
/// its People registration is permanent. The way back to a name on Asset Hub
/// is [`rearm_dotns`], not a second claim.
pub async fn live_claim_of<'e, E>(
    executor: E,
    candidate_account_id: &str,
) -> Result<Option<LiveClaim>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(&format!(
        "SELECT id, base, digits, full_username, status, queue_group, dotns_status \
         FROM username_reservations \
         WHERE candidate_key = {CANDIDATE_KEY} AND status <> 'FAILED_TERMINAL' \
         ORDER BY (status = 'ASSIGNED' AND dotns_status IN {DOTNS_LIVE_STATES}) DESC, \
                  (status = 'ASSIGNED') DESC, created_at ASC, id ASC LIMIT 1"
    ))
    .bind(candidate_account_id)
    .fetch_optional(executor)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let status: String = row.try_get("status")?;
    let status = Status::parse(&status).ok_or_else(|| unknown("status", &status))?;
    let dotns_status: Option<String> = row.try_get("dotns_status")?;
    let dotns_status = dotns_status
        .map(|stored| DotnsStatus::parse(&stored).ok_or_else(|| unknown("dotns_status", &stored)))
        .transpose()?;
    Ok(Some(LiveClaim {
        id: row.try_get("id")?,
        base: row.try_get("base")?,
        digits: row.try_get("digits")?,
        full_username: row.try_get("full_username")?,
        status,
        queue_group: row.try_get("queue_group")?,
        dotns_status,
    }))
}

/// The decode error for a stored state string no variant names.
fn unknown(column: &str, stored: &str) -> sqlx::Error {
    sqlx::Error::ColumnDecode {
        index: column.to_string(),
        source: format!("unknown {column} {stored:?}").into(),
    }
}

/// A fresh dotNS reservation signature for a claim's own name.
pub struct DotnsRearm<'a> {
    /// The base the signature covers; must be the row's.
    pub base: &'a str,
    /// The identifier key the signature covers; must be the row's.
    pub identifier_key: &'a [u8],
    /// The reserved personhood name the signature covers; must be the row's.
    pub reserved_username: Option<&'a str>,
    pub signature: &'a [u8],
    pub signed_at: i64,
}

/// Re-open row `id`'s dead dotNS half with a fresh reservation signature, so
/// the dotNS lane reserves the row's own name again. `Ok(true)` when it did.
///
/// One device name per account, and the same one on both chains: an account
/// whose People registration landed but whose dotNS half ended
/// `FAILED_TERMINAL`, `EXPIRED` or `ABANDONED` has no name on Asset Hub, and a
/// second claim could only register a *different* name there. So intake
/// re-arms the existing row instead, and only when:
///
/// - the row is `ASSIGNED` and its dotNS half is dead;
/// - the signature covers exactly what the row's reservation does (its base,
///   identifier key and reserved name), so the lane's offline gate can verify
///   it against the row;
/// - it is newer than the row's stored one, so a replayed request re-arms
///   nothing;
/// - no other `ASSIGNED` row for the account holds a live dotNS half, which
///   would make this a second name.
///
/// The attempt counter, transaction hash and error are cleared: the lane
/// treats it as a new reservation.
pub async fn rearm_dotns<'e, E>(
    executor: E,
    id: i64,
    rearm: &DotnsRearm<'_>,
) -> Result<bool, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let done = sqlx::query(&format!(
        "UPDATE username_reservations AS r \
         SET dotns_status = 'PENDING', dotns_signature = $5, dotns_signed_at = $6, \
             dotns_attempt = 0, dotns_tx_hash = NULL, dotns_last_error = NULL, \
             dotns_not_before = NULL, updated_at = now() \
         WHERE r.id = $1 AND r.status = 'ASSIGNED' \
           AND r.dotns_status IN {DOTNS_DEAD_STATES} \
           AND r.base = $2 AND r.identifier_key = $3 \
           AND r.reserved_username IS NOT DISTINCT FROM $4 \
           AND (r.dotns_signed_at IS NULL OR r.dotns_signed_at < $6) \
           AND NOT EXISTS ( \
               SELECT 1 FROM username_reservations AS o \
               WHERE o.candidate_key = r.candidate_key AND o.id <> r.id \
                 AND o.status = 'ASSIGNED' AND o.dotns_status IN {DOTNS_LIVE_STATES})"
    ))
    .bind(id)
    .bind(rearm.base)
    .bind(rearm.identifier_key)
    .bind(rearm.reserved_username)
    .bind(rearm.signature)
    .bind(rearm.signed_at)
    .execute(executor)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The device name of a row other than `id` that is `ASSIGNED` to
/// `candidate_account_id`'s account, if any.
///
/// The writer reads it before it assigns a People row on a runtime that keeps
/// no device names. There, what the chain shows is only that the candidate is
/// registered, not under which row; and `PeopleLite::AlreadyRegistered` says
/// the same. A candidate that another row already holds is that row's, so this
/// one is a duplicate.
pub async fn other_assigned_name<'e, E>(
    executor: E,
    candidate_account_id: &str,
    id: i64,
) -> Result<Option<String>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query_scalar(&format!(
        "SELECT full_username FROM username_reservations \
         WHERE candidate_key = {CANDIDATE_KEY} AND status = 'ASSIGNED' AND id <> $2 \
         ORDER BY created_at ASC, id ASC LIMIT 1"
    ))
    .bind(candidate_account_id)
    .bind(id)
    .fetch_optional(executor)
    .await
}

/// What [`settle_duplicate_dotns`] writes on a dotNS half it closes.
const ABANDON_DUPLICATE_DOTNS: &str = "dotns_status = 'ABANDONED', \
     dotns_last_error = 'duplicate claim: the candidate already holds a device name; \
     dotNS reservation never attempted', \
     dotns_not_before = NULL, updated_at = now()";

/// Keep one name per account on Asset Hub once row `id` is `ASSIGNED` from the
/// chain's own evidence that it holds the account's People registration.
///
/// Another row for the account can be `ASSIGNED` too: a writer before this
/// release read `PeopleLite::AlreadyRegistered` as landed. Its People status is
/// wrong, but its dotNS half would still put a second name on Asset Hub. So,
/// in the caller's transaction:
///
/// - when another `ASSIGNED` row's dotNS half is `RESERVED` or `SUBMITTING`,
///   the account has (or is getting) that name on Asset Hub, which this
///   backend cannot take back, so row `id`'s open half is closed;
/// - otherwise, while row `id`'s own half is open, every other `ASSIGNED`
///   row's open half is closed, and row `id`'s name, the one People holds, is
///   the one reserved. A row `id` whose half is dead or absent closes nothing:
///   it will never put a name on Asset Hub.
///
/// Closed halves are `ABANDONED`. Returns how many it closed.
pub async fn settle_duplicate_dotns(
    tx: &mut sqlx::PgConnection,
    id: i64,
) -> Result<u64, sqlx::Error> {
    let own = sqlx::query(&format!(
        "UPDATE username_reservations AS r SET {ABANDON_DUPLICATE_DOTNS} \
         WHERE r.id = $1 AND r.dotns_status IN {DOTNS_OPEN_STATES} \
           AND EXISTS ( \
               SELECT 1 FROM username_reservations AS o \
               WHERE o.candidate_key = r.candidate_key AND o.id <> r.id \
                 AND o.status = 'ASSIGNED' AND o.dotns_status IN {DOTNS_HELD_STATES})"
    ))
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if own > 0 {
        return Ok(own);
    }
    let others = sqlx::query(&format!(
        "UPDATE username_reservations AS o SET {ABANDON_DUPLICATE_DOTNS} \
         FROM username_reservations AS r \
         WHERE r.id = $1 AND r.dotns_status IN {DOTNS_OPEN_STATES} \
           AND o.candidate_key = r.candidate_key AND o.id <> r.id \
           AND o.status = 'ASSIGNED' AND o.dotns_status IN {DOTNS_OPEN_STATES} \
           AND NOT EXISTS ( \
               SELECT 1 FROM username_reservations AS h \
               WHERE h.candidate_key = r.candidate_key AND h.id <> r.id \
                 AND h.status = 'ASSIGNED' AND h.dotns_status IN {DOTNS_HELD_STATES})"
    ))
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(others)
}

/// Close every open dotNS half that would put a second device name on Asset
/// Hub; the dotNS lane runs it before each claim. Returns how many it closed.
///
/// Migration `0016` applies the same rule once, at deploy. A writer of the
/// previous release still running then can assign another duplicate after it,
/// so the lane keeps enforcing it: no half reaches `reserve_name` while
/// another `ASSIGNED` row for its account holds the account's name on Asset
/// Hub or can still put it there. That is a row whose dotNS half is
/// `RESERVED` or `SUBMITTING`, or open too and stored first: People registers
/// a candidate once, and the first claim is the one that registration belongs
/// to. A row whose own half is dead or absent never closes another's, since it
/// will never put a name on Asset Hub. Closed halves are `ABANDONED`.
pub async fn abandon_duplicate_dotns(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(&format!(
        "UPDATE username_reservations AS r SET {ABANDON_DUPLICATE_DOTNS} \
         WHERE r.status = 'ASSIGNED' AND r.dotns_status IN {DOTNS_OPEN_STATES} \
           AND EXISTS ( \
               SELECT 1 FROM username_reservations AS o \
               WHERE o.candidate_key = r.candidate_key AND o.id <> r.id \
                 AND o.status = 'ASSIGNED' \
                 AND (o.dotns_status IN {DOTNS_HELD_STATES} \
                      OR (o.dotns_status IN {DOTNS_OPEN_STATES} \
                          AND (o.created_at, o.id) < (r.created_at, r.id))))"
    ))
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

pub async fn insert<'e, E>(executor: E, r: &NewReservation) -> Result<i64, InsertError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    insert_with(executor, r, Status::Reserved, 1).await
}

pub async fn insert_queued<'e, E>(
    executor: E,
    r: &NewReservation,
    queue_group: i32,
) -> Result<i64, InsertError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    insert_with(executor, r, Status::Queued, queue_group).await
}

async fn insert_with<'e, E>(
    executor: E,
    r: &NewReservation,
    status: Status,
    queue_group: i32,
) -> Result<i64, InsertError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let dotns_status = r
        .dotns_signature
        .is_some()
        .then_some(DotnsStatus::Pending.as_str());
    let payload_version =
        i16::try_from(r.payload_version).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let row = sqlx::query(
        "INSERT INTO username_reservations \
           (account_id, candidate_account_id, base, digits, full_username, \
            candidate_signature, ring_vrf_key, proof_of_ownership, \
            consumer_registration_signature, identifier_key, \
            dotns_signature, dotns_signed_at, reserved_username, \
            status, queue_group, dotns_status, payload_version) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) \
         RETURNING id",
    )
    .bind(&r.account_id)
    .bind(&r.candidate_account_id)
    .bind(&r.base)
    .bind(&r.digits)
    .bind(&r.full_username)
    .bind(&r.candidate_signature)
    .bind(&r.ring_vrf_key)
    .bind(&r.proof_of_ownership)
    .bind(&r.consumer_registration_signature)
    .bind(&r.identifier_key)
    .bind(&r.dotns_signature)
    .bind(r.dotns_signed_at)
    .bind(&r.reserved_username)
    .bind(status.as_str())
    .bind(queue_group)
    .bind(dotns_status)
    .bind(payload_version)
    .fetch_one(executor)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(db) if db.is_unique_violation() => InsertError::Conflict,
        _ => InsertError::Db(e),
    })?;
    Ok(row.try_get::<i64, _>("id")?)
}

/// How long a `FAILED_TERMINAL` row keeps its discriminator after it failed.
///
/// A failed row can still have a transaction in flight: the last submission
/// may have timed out rather than been rejected. Every People transaction the
/// writer signs is mortal for
/// [`PEOPLE_TX_MORTALITY_BLOCKS`](super::writer::PEOPLE_TX_MORTALITY_BLOCKS),
/// so once that many blocks have passed it can no longer land. This hold
/// covers that window at a conservative block time, with room for a stalled
/// chain. Releasing too early is not a uniqueness violation, since the chain
/// enforces that; it only means a new claim on the same name may fail on chain.
///
/// Measured from `updated_at`, which is stamped when the row turns
/// `FAILED_TERMINAL` and not written again afterwards. Anything that touched it
/// later would only lengthen the hold.
pub const FAILED_DISCRIMINATOR_HOLD: time::Duration = time::Duration::minutes(30);

/// The SQL predicate for a row that holds its discriminator: any status but
/// `FAILED_TERMINAL`, or failed within [`FAILED_DISCRIMINATOR_HOLD`], bound
/// in seconds as `$2`. [`allocated_discriminators`] and [`open_claims`] share
/// it, so the cap counts exactly the failed rows that still take a
/// discriminator.
const HOLDS_DISCRIMINATOR: &str = "(status <> 'FAILED_TERMINAL' \
     OR updated_at > now() - make_interval(secs => $2::float8))";

/// The discriminators the outbox holds under `base`: every row that can still
/// land, plus `FAILED_TERMINAL` rows failed within
/// [`FAILED_DISCRIMINATOR_HOLD`]. Older failed rows release theirs, so failed
/// claims cannot exhaust a base permanently.
pub async fn allocated_discriminators(
    pool: &PgPool,
    base: &str,
) -> Result<BTreeSet<u8>, sqlx::Error> {
    let sql = format!(
        "SELECT digits FROM username_reservations WHERE base = $1 AND {HOLDS_DISCRIMINATOR}"
    );
    let rows = sqlx::query(&sql)
        .bind(base)
        .bind(FAILED_DISCRIMINATOR_HOLD.whole_seconds())
        .fetch_all(pool)
        .await?;

    rows.into_iter()
        .map(|row| {
            let raw = row.try_get::<String, _>("digits")?;
            raw.parse::<u8>()
                .map_err(|error| sqlx::Error::ColumnDecode {
                    index: "digits".to_string(),
                    source: Box::new(error),
                })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Reservation {
    pub id: i64,
    pub full_username: String,
    pub candidate_account_id: String,
    pub candidate_signature: Vec<u8>,
    pub ring_vrf_key: Vec<u8>,
    pub proof_of_ownership: Vec<u8>,
    pub consumer_registration_signature: Vec<u8>,
    pub identifier_key: Vec<u8>,
    pub reserved_username: Option<String>,
    pub attempt: i32,
    pub dotns_signature: Option<Vec<u8>>,
    pub dotns_signed_at: Option<i64>,
    pub dotns_attempt: i32,
    pub payload_version: u16,
    pub created_at: OffsetDateTime,
}

const SELECT_COLS: &str = "id, full_username, candidate_account_id, candidate_signature, \
     ring_vrf_key, proof_of_ownership, consumer_registration_signature, identifier_key, \
     reserved_username, attempt, dotns_signature, dotns_signed_at, dotns_attempt, \
     payload_version, created_at";

fn row_to_reservation(row: &sqlx::postgres::PgRow) -> Result<Reservation, sqlx::Error> {
    Ok(Reservation {
        id: row.try_get("id")?,
        full_username: row.try_get("full_username")?,
        candidate_account_id: row.try_get("candidate_account_id")?,
        candidate_signature: row.try_get("candidate_signature")?,
        ring_vrf_key: row.try_get("ring_vrf_key")?,
        proof_of_ownership: row.try_get("proof_of_ownership")?,
        consumer_registration_signature: row.try_get("consumer_registration_signature")?,
        identifier_key: row.try_get("identifier_key")?,
        reserved_username: row.try_get("reserved_username")?,
        attempt: row.try_get("attempt")?,
        dotns_signature: row.try_get("dotns_signature")?,
        dotns_signed_at: row.try_get("dotns_signed_at")?,
        dotns_attempt: row.try_get("dotns_attempt")?,
        payload_version: u16::try_from(row.try_get::<i16, _>("payload_version")?).map_err(
            |error| sqlx::Error::ColumnDecode {
                index: "payload_version".to_string(),
                source: Box::new(error),
            },
        )?,
        created_at: row.try_get("created_at")?,
    })
}

pub async fn claim_due(pool: &PgPool, limit: i64) -> Result<Vec<Reservation>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {SELECT_COLS} FROM username_reservations \
         WHERE status = 'RESERVED' \
            OR (status = 'RETRY_AFTER' AND (not_before IS NULL OR not_before <= now())) \
         ORDER BY created_at ASC LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_reservation).collect()
}

pub async fn claim_dotns_due(pool: &PgPool, limit: i64) -> Result<Vec<Reservation>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {SELECT_COLS} FROM username_reservations \
         WHERE status = 'ASSIGNED' \
           AND (dotns_status = 'PENDING' \
                OR (dotns_status = 'RETRY_AFTER' \
                    AND (dotns_not_before IS NULL OR dotns_not_before <= now()))) \
         ORDER BY created_at ASC, id ASC LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_reservation).collect()
}

pub async fn dotns_submitting(pool: &PgPool) -> Result<Vec<Reservation>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {SELECT_COLS} FROM username_reservations \
         WHERE dotns_status = 'SUBMITTING' ORDER BY created_at ASC"
    ))
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_reservation).collect()
}

pub async fn dotns_depth_by_status(
    pool: &PgPool,
) -> Result<Vec<(DotnsStatus, StatusDepth)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT dotns_status, count(*) AS depth, \
                extract(epoch from now() - min(updated_at))::float8 AS oldest_age_secs, \
                extract(epoch from now())::float8 - min(dotns_signed_at)::float8 \
                    AS oldest_signature_age_secs \
         FROM username_reservations WHERE dotns_status IS NOT NULL GROUP BY dotns_status",
    )
    .fetch_all(pool)
    .await?;

    let mut observed = std::collections::BTreeMap::new();
    for row in &rows {
        let status: String = row.try_get("dotns_status")?;
        observed.insert(
            status,
            StatusDepth {
                depth: row.try_get("depth")?,
                oldest_age_secs: row.try_get("oldest_age_secs")?,
                oldest_signature_age_secs: row.try_get("oldest_signature_age_secs")?,
            },
        );
    }
    Ok(DotnsStatus::ALL
        .into_iter()
        .map(|status| {
            let depth = observed.remove(status.as_str()).unwrap_or(StatusDepth {
                depth: 0,
                oldest_age_secs: None,
                oldest_signature_age_secs: None,
            });
            (status, depth)
        })
        .collect())
}

pub async fn submitting(pool: &PgPool) -> Result<Vec<Reservation>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {SELECT_COLS} FROM username_reservations WHERE status = 'SUBMITTING' \
         ORDER BY created_at ASC"
    ))
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_reservation).collect()
}

#[derive(Debug, Clone)]
pub struct Guard {
    pub lease_name: String,
    pub holder_id: String,
    pub epoch: i64,
}

const LEASE_HELD: &str = " AND EXISTS (SELECT 1 FROM writer_lease \
     WHERE name = $5 AND holder_id = $6 AND lease_epoch = $7 AND expires_at > now())";

pub async fn mark_submitting(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    tx_hash: &str,
    nonce: i64,
    attempt: i32,
) -> Result<bool, sqlx::Error> {
    let sql = format!(
        "UPDATE username_reservations \
         SET status='SUBMITTING', tx_hash=$2, nonce=$3, attempt=$4, submitted_at=now(), updated_at=now() \
         WHERE id=$1{LEASE_HELD}"
    );
    let done = sqlx::query(&sql)
        .bind(id)
        .bind(tx_hash)
        .bind(nonce)
        .bind(attempt)
        .bind(&guard.lease_name)
        .bind(&guard.holder_id)
        .bind(guard.epoch)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn mark_assigned<'e, E>(executor: E, guard: &Guard, id: i64) -> Result<bool, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    guarded_status(executor, guard, id, Status::Assigned, None, None).await
}

pub async fn mark_retry(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    not_before: OffsetDateTime,
    attempt: i32,
    err: &str,
) -> Result<bool, sqlx::Error> {
    guarded_status(
        pool,
        guard,
        id,
        Status::RetryAfter,
        Some((not_before, attempt)),
        Some(err),
    )
    .await
}

pub async fn mark_failed<'e, E>(
    executor: E,
    guard: &Guard,
    id: i64,
    err: &str,
) -> Result<bool, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    guarded_status(executor, guard, id, Status::FailedTerminal, None, Some(err)).await
}

/// Where a dotNS transaction was signed: its signer nonce and the block its
/// mortality counts from. Stored on the row so a transaction that ended without
/// a verdict can be settled from chain evidence later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotnsSigning {
    pub nonce: u64,
    pub birth_block: u64,
    /// How many `reserve_name` calls the transaction carried: 1 is a bare
    /// call, more a `force_batch`.
    pub calls: u16,
}

pub async fn mark_dotns_submitting(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    tx_hash: &str,
    attempt: i32,
    signing: DotnsSigning,
) -> Result<bool, sqlx::Error> {
    let sql = format!(
        "UPDATE username_reservations \
         SET dotns_status='SUBMITTING', dotns_tx_hash=$2, dotns_attempt=$3, \
             dotns_not_before=$4, dotns_nonce=$8, dotns_birth_block=$9, \
             dotns_calls=$10, dotns_included_block=NULL, updated_at=now() \
         WHERE id=$1{LEASE_HELD}"
    );
    let done = sqlx::query(&sql)
        .bind(id)
        .bind(tx_hash)
        .bind(attempt)
        .bind(None::<OffsetDateTime>)
        .bind(&guard.lease_name)
        .bind(&guard.holder_id)
        .bind(guard.epoch)
        .bind(i64::try_from(signing.nonce).unwrap_or(i64::MAX))
        .bind(i64::try_from(signing.birth_block).unwrap_or(i64::MAX))
        .bind(i16::try_from(signing.calls).unwrap_or(i16::MAX))
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// What a write fenced on a row's transaction did. Told apart in one statement,
/// because "the row moved on" and "the lease is gone" call for opposite
/// reactions: skip the write, or stop writing at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fenced {
    /// The row was still `SUBMITTING` with this transaction, and was written.
    Written,
    /// The lease is held, but the row is no longer `SUBMITTING` with this
    /// transaction: another write settled it first.
    Moved,
    /// The lease is no longer held.
    LeaseLost,
}

/// `dotns_status` (and its retry fields) for a row, only while the row is still
/// `SUBMITTING` with transaction `tx_hash` and the lease is held.
pub async fn fenced_dotns_status(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    tx_hash: &str,
    status: DotnsStatus,
    retry: Option<(OffsetDateTime, i32)>,
    err: Option<&str>,
) -> Result<Fenced, sqlx::Error> {
    let (not_before, attempt) = match retry {
        Some((nb, a)) => (Some(nb), Some(a)),
        None => (None, None),
    };
    let row = sqlx::query(
        "WITH lease AS (\
             SELECT 1 FROM writer_lease \
             WHERE name = $5 AND holder_id = $6 AND lease_epoch = $7 AND expires_at > now()\
         ), written AS (\
             UPDATE username_reservations \
             SET dotns_status=$2, \
                 dotns_not_before = CASE WHEN $2 = 'RETRY_AFTER' THEN $3 ELSE dotns_not_before END, \
                 dotns_attempt = COALESCE($4, dotns_attempt), \
                 dotns_last_error = COALESCE($8, dotns_last_error), \
                 updated_at = now() \
             WHERE id=$1 AND dotns_status='SUBMITTING' AND dotns_tx_hash=$9 \
               AND EXISTS (SELECT 1 FROM lease) \
             RETURNING 1\
         ) \
         SELECT EXISTS (SELECT 1 FROM lease) AS lease_held, \
                EXISTS (SELECT 1 FROM written) AS written",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(not_before)
    .bind(attempt)
    .bind(&guard.lease_name)
    .bind(&guard.holder_id)
    .bind(guard.epoch)
    .bind(err)
    .bind(tx_hash)
    .fetch_one(pool)
    .await?;
    Ok(fenced(row.try_get("lease_held")?, row.try_get("written")?))
}

fn fenced(lease_held: bool, written: bool) -> Fenced {
    match (lease_held, written) {
        (true, true) => Fenced::Written,
        (true, false) => Fenced::Moved,
        (false, _) => Fenced::LeaseLost,
    }
}

/// Record the best block a watch saw transaction `tx_hash` in, on every row it
/// carries that is still `SUBMITTING` with it.
pub async fn mark_dotns_included(
    pool: &PgPool,
    guard: &Guard,
    tx_hash: &str,
    block_hash: &str,
) -> Result<Fenced, sqlx::Error> {
    let row = sqlx::query(
        "WITH lease AS (\
             SELECT 1 FROM writer_lease \
             WHERE name = $3 AND holder_id = $4 AND lease_epoch = $5 AND expires_at > now()\
         ), written AS (\
             UPDATE username_reservations SET dotns_included_block=$2 \
             WHERE dotns_status='SUBMITTING' AND dotns_tx_hash=$1 \
               AND EXISTS (SELECT 1 FROM lease) \
             RETURNING 1\
         ) \
         SELECT EXISTS (SELECT 1 FROM lease) AS lease_held, \
                EXISTS (SELECT 1 FROM written) AS written",
    )
    .bind(tx_hash)
    .bind(block_hash)
    .bind(&guard.lease_name)
    .bind(&guard.holder_id)
    .bind(guard.epoch)
    .fetch_one(pool)
    .await?;
    Ok(fenced(row.try_get("lease_held")?, row.try_get("written")?))
}

/// A `SUBMITTING` dotNS row with what the sweep needs to settle it.
#[derive(Debug, Clone)]
pub struct DotnsInFlight {
    pub reservation: Reservation,
    pub tx_hash: Option<String>,
    /// `None` on rows written before the pipelined lane.
    pub signing: Option<DotnsSigning>,
    pub included_block: Option<String>,
}

pub async fn dotns_in_flight(pool: &PgPool) -> Result<Vec<DotnsInFlight>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {SELECT_COLS}, {IN_FLIGHT_COLS} FROM username_reservations \
         WHERE dotns_status = 'SUBMITTING' ORDER BY created_at ASC, id ASC"
    ))
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_in_flight).collect()
}

/// Every row transaction `tx_hash` carried, whatever its status now, in the
/// order it carried them: claim order, `created_at` then `id`, exactly as
/// [`claim_dotns_due`] sorts, so a batch's item results map onto the right
/// rows. The tiebreaker matters: rows inserted together share `created_at`.
pub async fn dotns_rows_of_transaction(
    pool: &PgPool,
    tx_hash: &str,
) -> Result<Vec<DotnsInFlight>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {SELECT_COLS}, {IN_FLIGHT_COLS} FROM username_reservations \
         WHERE dotns_tx_hash = $1 ORDER BY created_at ASC, id ASC"
    ))
    .bind(tx_hash)
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_in_flight).collect()
}

const IN_FLIGHT_COLS: &str =
    "dotns_tx_hash, dotns_nonce, dotns_birth_block, dotns_calls, dotns_included_block";

fn row_to_in_flight(row: &sqlx::postgres::PgRow) -> Result<DotnsInFlight, sqlx::Error> {
    let nonce: Option<i64> = row.try_get("dotns_nonce")?;
    let birth: Option<i64> = row.try_get("dotns_birth_block")?;
    let calls: Option<i16> = row.try_get("dotns_calls")?;
    let signing = match (nonce, birth, calls) {
        (Some(nonce), Some(birth), Some(calls)) => Some(DotnsSigning {
            nonce: u64::try_from(nonce).unwrap_or(0),
            birth_block: u64::try_from(birth).unwrap_or(0),
            calls: u16::try_from(calls).unwrap_or(1),
        }),
        _ => None,
    };
    Ok(DotnsInFlight {
        reservation: row_to_reservation(row)?,
        tx_hash: row.try_get("dotns_tx_hash")?,
        signing,
        included_block: row.try_get("dotns_included_block")?,
    })
}

pub async fn mark_dotns_reserved(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
) -> Result<bool, sqlx::Error> {
    guarded_dotns_status(pool, guard, id, DotnsStatus::Reserved, None, None).await
}

pub async fn mark_dotns_retry(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    not_before: OffsetDateTime,
    attempt: i32,
    err: &str,
) -> Result<bool, sqlx::Error> {
    guarded_dotns_status(
        pool,
        guard,
        id,
        DotnsStatus::RetryAfter,
        Some((not_before, attempt)),
        Some(err),
    )
    .await
}

pub async fn mark_dotns_failed(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    err: &str,
) -> Result<bool, sqlx::Error> {
    guarded_dotns_status(
        pool,
        guard,
        id,
        DotnsStatus::FailedTerminal,
        None,
        Some(err),
    )
    .await
}

pub async fn mark_dotns_expired(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    err: &str,
) -> Result<bool, sqlx::Error> {
    guarded_dotns_status(pool, guard, id, DotnsStatus::Expired, None, Some(err)).await
}

pub(crate) async fn guarded_dotns_status(
    pool: &PgPool,
    guard: &Guard,
    id: i64,
    status: DotnsStatus,
    retry: Option<(OffsetDateTime, i32)>,
    err: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let (not_before, attempt) = match retry {
        Some((nb, a)) => (Some(nb), Some(a)),
        None => (None, None),
    };
    let sql = format!(
        "UPDATE username_reservations \
         SET dotns_status=$2, \
             dotns_not_before = CASE WHEN $2 = 'RETRY_AFTER' THEN $3 ELSE dotns_not_before END, \
             dotns_attempt = COALESCE($4, dotns_attempt), \
             dotns_last_error = COALESCE($8, dotns_last_error), \
             updated_at = now() \
         WHERE id=$1{LEASE_HELD}"
    );
    let done = sqlx::query(&sql)
        .bind(id)
        .bind(status.as_str())
        .bind(not_before)
        .bind(attempt)
        .bind(&guard.lease_name)
        .bind(&guard.holder_id)
        .bind(guard.epoch)
        .bind(err)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

const DOTNS_ABANDONED_REASON: &str =
    "People registration failed terminally; dotNS reservation never attempted";

const DOTNS_OPEN_STATES: &str = "('PENDING', 'RETRY_AFTER')";

async fn guarded_status<'e, E>(
    executor: E,
    guard: &Guard,
    id: i64,
    status: Status,
    retry: Option<(OffsetDateTime, i32)>,
    err: Option<&str>,
) -> Result<bool, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let (not_before, attempt) = match retry {
        Some((nb, a)) => (Some(nb), Some(a)),
        None => (None, None),
    };
    let closes_dotns = format!("$2 = 'FAILED_TERMINAL' AND dotns_status IN {DOTNS_OPEN_STATES}");
    let sql = format!(
        "UPDATE username_reservations \
         SET status=$2, \
             not_before = CASE WHEN $2 = 'RETRY_AFTER' THEN $3 ELSE not_before END, \
             attempt = COALESCE($4, attempt), \
             last_error = COALESCE($8, last_error), \
             dotns_status = CASE WHEN {closes_dotns} \
                 THEN '{abandoned}' ELSE dotns_status END, \
             dotns_last_error = CASE WHEN {closes_dotns} \
                 THEN '{reason}' ELSE dotns_last_error END, \
             dotns_not_before = CASE WHEN {closes_dotns} \
                 THEN NULL ELSE dotns_not_before END, \
             updated_at = now() \
         WHERE id=$1{LEASE_HELD}",
        abandoned = DotnsStatus::Abandoned.as_str(),
        reason = DOTNS_ABANDONED_REASON,
    );
    let done = sqlx::query(&sql)
        .bind(id)
        .bind(status.as_str())
        .bind(not_before)
        .bind(attempt)
        .bind(&guard.lease_name)
        .bind(&guard.holder_id)
        .bind(guard.epoch)
        .bind(err)
        .execute(executor)
        .await?;
    Ok(done.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dotns_state_is_live_or_dead_in_sql_as_in_rust() {
        let quoted = |status: DotnsStatus| format!("'{}'", status.as_str());
        for status in DotnsStatus::ALL {
            let (live, dead) = (
                DOTNS_LIVE_STATES.contains(&quoted(status)),
                DOTNS_DEAD_STATES.contains(&quoted(status)),
            );
            assert!(live != dead, "{status:?} must be in exactly one list");
            assert_eq!(dead, status.is_dead(), "{status:?}");
        }
        for list in [DOTNS_OPEN_STATES, DOTNS_HELD_STATES] {
            for status in DotnsStatus::ALL {
                if list.contains(&quoted(status)) {
                    assert!(!status.is_dead(), "{status:?} in {list} is live");
                }
            }
        }
    }

    /// A status holding `rows` rows, of no particular age.
    fn holding(rows: i64) -> StatusDepth {
        StatusDepth {
            depth: rows,
            oldest_age_secs: None,
            oldest_signature_age_secs: None,
        }
    }

    #[test]
    fn only_assigned_and_failed_terminal_are_terminal() {
        let terminal: Vec<Status> = Status::ALL
            .into_iter()
            .filter(|status| status.is_terminal())
            .collect();
        assert_eq!(
            terminal,
            [Status::Assigned, Status::FailedTerminal],
            "every other status is a row the People lane can still submit"
        );
    }

    #[test]
    fn rows_left_outside_the_terminal_statuses_keep_the_outbox_undrained() {
        let depths: Vec<(Status, StatusDepth)> = Status::ALL
            .into_iter()
            .map(|status| (status, holding(3)))
            .collect();

        assert_eq!(
            undrained(&depths),
            [
                (Status::Queued, 3),
                (Status::Reserved, 3),
                (Status::Submitting, 3),
                (Status::RetryAfter, 3),
            ],
            "each non-terminal status with rows is reported with its count"
        );
    }

    #[test]
    fn an_outbox_with_only_terminal_rows_is_drained() {
        let depths: Vec<(Status, StatusDepth)> = Status::ALL
            .into_iter()
            .map(|status| {
                let rows = if status.is_terminal() { 5 } else { 0 };
                (status, holding(rows))
            })
            .collect();

        assert!(
            undrained(&depths).is_empty(),
            "terminal rows, however many, never hold a drain open"
        );
    }

    #[test]
    fn all_covers_every_status() {
        for status in Status::ALL {
            match status {
                Status::Queued
                | Status::Reserved
                | Status::Submitting
                | Status::Assigned
                | Status::RetryAfter
                | Status::FailedTerminal => {}
            }
        }
        let distinct: std::collections::BTreeSet<_> =
            Status::ALL.iter().map(|status| status.as_str()).collect();
        assert_eq!(distinct.len(), Status::ALL.len(), "ALL repeats a status");
    }

    #[test]
    fn dotns_all_covers_every_status() {
        for status in DotnsStatus::ALL {
            match status {
                DotnsStatus::Pending
                | DotnsStatus::Submitting
                | DotnsStatus::Reserved
                | DotnsStatus::RetryAfter
                | DotnsStatus::FailedTerminal
                | DotnsStatus::Expired
                | DotnsStatus::Abandoned => {}
            }
        }
        let distinct: std::collections::BTreeSet<_> = DotnsStatus::ALL
            .iter()
            .map(|status| status.as_str())
            .collect();
        assert_eq!(
            distinct.len(),
            DotnsStatus::ALL.len(),
            "ALL repeats a status"
        );
    }
}
