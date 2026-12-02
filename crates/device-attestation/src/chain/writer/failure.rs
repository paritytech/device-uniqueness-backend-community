// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Why a submission failed, read from subxt's typed errors rather than from
//! their text.
//!
//! A failed submission is one of four things, and the writer treats each
//! differently: the pool refused it, the connection failed before any answer,
//! finalization outlasted the writer's patience, or something else (a
//! dispatch error, mostly). The first is the only one with a reason worth
//! reading, and that reason comes from the runtime itself: on a refusal the
//! transaction is validated again, at the best block the pool judges by,
//! through `TaggedTransactionQueue`, and the answer is subxt's
//! [`TransactionInvalid`]. Nothing here matches on an error's text.

use subxt::client::OnlineClient;
use subxt::error::{
    BackendError, ExtrinsicError, RpcError, TransactionEventsError, TransactionProgressError,
    TransactionStatusError,
};
use subxt::rpcs::Error as Rpc;
use subxt::transactions::{TransactionInvalid, ValidationResult};

use super::engine::FINALIZE_TIMEOUT;
use crate::chain::{asset_hub::AssetHub, people::PeopleChain};

/// Legacy RPC (`author_submitAndWatchExtrinsic`) pool error codes, from
/// `sc-rpc-api`'s author errors. On `transactionWatch_v1` every refusal is an
/// `Invalid` event instead, told apart by revalidating.
const INVALID_TRANSACTION: i32 = 1010;
const ALREADY_IMPORTED: i32 = 1013;
const TOO_LOW_PRIORITY: i32 = 1014;

/// Why the pool refused a transaction.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Refusal {
    /// The runtime refuses it at the best block.
    Invalid(TransactionInvalid),
    /// Legacy RPC 1013: the identical transaction is already in the pool, and
    /// may still land.
    AlreadyImported,
    /// Legacy RPC 1014: another transaction of ours holds this nonce at the
    /// same priority, so this one was not imported and cannot land.
    TooLowPriority,
    /// The runtime accepts it at the best block, so the pool refused it over a
    /// transaction it already holds: the identical one, or another of ours at
    /// this nonce. `transactionWatch_v1` does not say which, so it may still
    /// land.
    Held,
    /// Refused, and the revalidation that would say why could not be read.
    Unexplained,
}

impl Refusal {
    /// Whether the refused transaction could still be included: the pool may
    /// hold an identical copy of it.
    pub(super) fn may_still_land(&self) -> bool {
        matches!(
            self,
            Refusal::AlreadyImported | Refusal::Held | Refusal::Unexplained
        )
    }
}

/// A submission the pool refused. Renders as the node's answer, so the
/// reason a row records reads as it always has.
#[derive(Debug, thiserror::Error)]
#[error("{answer}")]
pub(super) struct Refused {
    pub refusal: Refusal,
    answer: anyhow::Error,
}

/// `finalize_timeout` ran out before the transaction finalized.
#[derive(Debug, thiserror::Error)]
#[error("{FINALIZE_TIMEOUT}")]
pub(super) struct FinalizeTimedOut;

/// What a failed submission came to, as far as the errors' types tell.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Failure {
    Refused(Refusal),
    /// The connection to the node failed before it answered: the transaction
    /// may well be in a pool, holding the signer's nonce.
    Transport,
    /// `finalize_timeout` ran out. The transaction is still alive in the
    /// pool, still holding the signer's nonce, and may be included later.
    FinalizeTimeout,
    /// Anything else: a dispatch error, mostly, which the classifier reads by
    /// its `Pallet::Error` name.
    Other,
}

impl Failure {
    /// Classify a failed submission.
    pub(super) fn of(e: &anyhow::Error) -> Self {
        if let Some(refused) = e.downcast_ref::<Refused>() {
            Failure::Refused(refused.refusal.clone())
        } else if e.downcast_ref::<FinalizeTimedOut>().is_some() {
            Failure::FinalizeTimeout
        } else if is_transport_failure(e) {
            Failure::Transport
        } else {
            Failure::Other
        }
    }

    /// The signer cannot pay the fees (`InvalidTransaction::Payment`).
    pub(super) fn is_unfunded_signer(&self) -> bool {
        matches!(
            self,
            Failure::Refused(Refusal::Invalid(TransactionInvalid::Payment))
        )
    }

    /// The nonce the transaction was signed at is already spent
    /// (`InvalidTransaction::Stale`): by one of our own transactions the nonce
    /// read did not see yet, or by something else signing from the account.
    pub(super) fn is_stale_nonce(&self) -> bool {
        matches!(
            self,
            Failure::Refused(Refusal::Invalid(TransactionInvalid::Stale))
        )
    }

    /// Whether the failure is the signer's, not the row's: *the signer's next
    /// nonce is contested*, or no verdict came at all.
    ///
    /// One writer signs every registration from one account, and the chain
    /// serves that account's transactions in strict nonce order. While an
    /// earlier transaction of ours is still waiting in a node's pool it owns
    /// that nonce: a replacement may only displace it by offering strictly
    /// higher priority, and we attach no tip, so every copy ties and every copy
    /// loses. Each row that reaches the writer next gets the identical refusal
    /// for a condition none of them caused.
    ///
    /// Charging that to the row is the bug this exists to close: eight rows
    /// once went `FAILED_TERMINAL` in three and a half minutes against a
    /// perfectly healthy chain, while the transaction they were queued behind
    /// was included minutes later.
    ///
    /// The signer's, then:
    /// - a pool that holds our transaction already, or another at its nonce;
    /// - a stale nonce;
    /// - a bad proof (`BadProof`). The row cannot cause it: the signatures it
    ///   carries are checked by `PeopleLite` at dispatch and fail as
    ///   `PeopleLite::` errors. What does cause it is the mortality the writer
    ///   signed: once a mortal transaction's 64 blocks have passed, the runtime
    ///   reads its era as starting at a later block, whose hash is not the one
    ///   signed. A birth block reorged off the best chain is refused the same
    ///   way. The next pass signs afresh against the current head;
    /// - a birth block out of the node's reach (`AncientBirthBlock`), rare with
    ///   a 64-block era;
    /// - a lost connection, or a finalization that outlasted its timeout:
    ///   the transaction may be in a pool holding our nonce, so the row learns
    ///   nothing and everything behind it is refused the same way.
    pub(super) fn is_signer_contention(&self) -> bool {
        match self {
            Failure::Transport | Failure::FinalizeTimeout => true,
            Failure::Refused(refusal) => matches!(
                refusal,
                Refusal::AlreadyImported
                    | Refusal::TooLowPriority
                    | Refusal::Held
                    | Refusal::Invalid(
                        TransactionInvalid::Stale
                            | TransactionInvalid::BadProof
                            | TransactionInvalid::AncientBirthBlock
                    )
            ),
            Failure::Other => false,
        }
    }

    /// Whether a failed batch submission should halve the lane's size. Yes
    /// when the runtime said the batch is too big (`ExhaustsResources`). No
    /// for the signer's conditions above: those fail the same at any size.
    /// Anything else halves, so an unrecognised size limit still resolves
    /// itself.
    pub(super) fn shrinks_batch(&self) -> bool {
        matches!(
            self,
            Failure::Refused(Refusal::Invalid(TransactionInvalid::ExhaustsResources))
        ) || !self.is_signer_contention()
    }
}

/// How the pool answered a submission, when it answered at all.
#[derive(Debug, Clone, Copy, PartialEq)]
enum PoolAnswer {
    /// Refused at validation; why is for the runtime to say.
    Invalid,
    AlreadyImported,
    TooLowPriority,
}

/// The pool's answer in a failed submission, if the node gave one.
fn pool_answer(e: &anyhow::Error) -> Option<PoolAnswer> {
    if is_transport_failure(e) {
        return None;
    }
    e.chain().find_map(|cause| {
        if let Some(e) = cause.downcast_ref::<ExtrinsicError>() {
            match e {
                ExtrinsicError::ErrorSubmittingTransaction(b)
                | ExtrinsicError::TransactionStatusStreamError(b) => answer_of(b),
                _ => None,
            }
        } else if let Some(e) = cause.downcast_ref::<TransactionProgressError>() {
            match e {
                TransactionProgressError::CannotGetNextProgressUpdate(b) => answer_of(b),
                TransactionProgressError::TransactionStatusError(
                    TransactionStatusError::Invalid(_),
                ) => Some(PoolAnswer::Invalid),
                _ => None,
            }
        } else if let Some(b) = cause.downcast_ref::<BackendError>() {
            answer_of(b)
        } else {
            None
        }
    })
}

/// The pool's answer in a node's JSON-RPC error.
fn answer_of(b: &BackendError) -> Option<PoolAnswer> {
    match b {
        BackendError::Rpc(RpcError::ClientError(Rpc::User(answer))) => match answer.code {
            INVALID_TRANSACTION => Some(PoolAnswer::Invalid),
            ALREADY_IMPORTED => Some(PoolAnswer::AlreadyImported),
            TOO_LOW_PRIORITY => Some(PoolAnswer::TooLowPriority),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a failed submission lost its connection to the node rather than
/// getting an answer from it.
pub(super) fn is_transport_failure(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        if let Some(e) = cause.downcast_ref::<ExtrinsicError>() {
            match e {
                ExtrinsicError::ErrorSubmittingTransaction(b)
                | ExtrinsicError::TransactionStatusStreamError(b) => is_transport_backend(b),
                ExtrinsicError::UnexpectedEndOfTransactionStatusStream => true,
                _ => false,
            }
        } else if let Some(e) = cause.downcast_ref::<TransactionProgressError>() {
            match e {
                TransactionProgressError::CannotGetNextProgressUpdate(b) => is_transport_backend(b),
                TransactionProgressError::UnexpectedEndOfTransactionStatusStream => true,
                _ => false,
            }
        } else if let Some(e) = cause.downcast_ref::<TransactionEventsError>() {
            match e {
                TransactionEventsError::CannotFetchBlockBody { error, .. } => {
                    is_transport_backend(error)
                }
                _ => false,
            }
        } else if let Some(b) = cause.downcast_ref::<BackendError>() {
            is_transport_backend(b)
        } else {
            false
        }
    })
}

/// Whether a backend error is the connection failing rather than the node
/// answering. subxt names two of these itself; the rest are a client-side
/// RPC failure (a timeout, a closed socket), a dropped subscription, and
/// subxt's own backend giving up on a submission (the `chainHead_follow`
/// subscription stopping under it), none of which is the pool's answer.
fn is_transport_backend(e: &BackendError) -> bool {
    e.is_disconnected_will_reconnect()
        || e.is_rpc_limit_reached()
        || matches!(
            e,
            BackendError::Rpc(
                RpcError::ClientError(Rpc::Client(_)) | RpcError::SubscriptionDropped
            ) | BackendError::Other(_)
        )
}

/// Revalidating a transaction against the runtime at the best block.
pub(super) trait Revalidate {
    /// What the runtime says of `encoded` at the best block, or `None` when
    /// that cannot be read.
    async fn validate_at_best(&self, encoded: &[u8]) -> Option<ValidationResult>;
}

async fn validate_at<T: subxt::Config>(
    client: &OnlineClient<T>,
    best: u64,
    encoded: &[u8],
) -> Option<ValidationResult> {
    let at = client.at_block(best).await.ok()?;
    at.tx().from_bytes(encoded.to_vec()).validate().await.ok()
}

impl Revalidate for AssetHub {
    async fn validate_at_best(&self, encoded: &[u8]) -> Option<ValidationResult> {
        let (best, _) = self.best_head().await.ok()?;
        validate_at(self.online(), best, encoded).await
    }
}

impl Revalidate for PeopleChain {
    async fn validate_at_best(&self, encoded: &[u8]) -> Option<ValidationResult> {
        let (best, _) = self.best_block().await.ok()?;
        validate_at(self.online(), best, encoded).await
    }
}

/// Why the pool refused `encoded`, given that it answered `answer`.
async fn refusal(chain: &impl Revalidate, encoded: &[u8], answer: PoolAnswer) -> Refusal {
    match answer {
        PoolAnswer::AlreadyImported => Refusal::AlreadyImported,
        PoolAnswer::TooLowPriority => Refusal::TooLowPriority,
        PoolAnswer::Invalid => match chain.validate_at_best(encoded).await {
            Some(ValidationResult::Invalid(why)) => Refusal::Invalid(why),
            Some(ValidationResult::Valid(_)) => Refusal::Held,
            Some(ValidationResult::Unknown(_)) | None => Refusal::Unexplained,
        },
    }
}

/// Why the pool refused `encoded`, which it reported as an `Invalid`
/// transaction status rather than as an error.
pub(super) async fn invalid_status(chain: &impl Revalidate, encoded: &[u8]) -> Refusal {
    refusal(chain, encoded, PoolAnswer::Invalid).await
}

/// `e`, from submitting `encoded`, typed as [`Refused`] when the pool
/// refused it, with the reason revalidation gives. Any other error is
/// returned as it was.
pub(super) async fn typed(
    e: anyhow::Error,
    chain: &impl Revalidate,
    encoded: &[u8],
) -> anyhow::Error {
    match pool_answer(&e) {
        Some(answer) => {
            let refusal = refusal(chain, encoded, answer).await;
            anyhow::Error::new(Refused { refusal, answer: e })
        }
        None => e,
    }
}

#[cfg(test)]
mod tests {
    use subxt::rpcs::UserError;

    use super::*;

    fn answered(code: i32, message: &str) -> BackendError {
        BackendError::from(Rpc::User(UserError {
            code,
            message: message.into(),
            data: None,
        }))
    }

    /// Answers whatever is asked with `result`.
    struct Validates(Option<ValidationResult>);

    impl Revalidate for Validates {
        async fn validate_at_best(&self, _: &[u8]) -> Option<ValidationResult> {
            self.0.clone()
        }
    }

    fn invalid(why: TransactionInvalid) -> Validates {
        Validates(Some(ValidationResult::Invalid(why)))
    }

    fn submit_error(code: i32) -> anyhow::Error {
        ExtrinsicError::ErrorSubmittingTransaction(answered(code, "the node's text")).into()
    }

    #[test]
    fn the_pools_answer_is_read_from_typed_errors_only() {
        let answers: [(anyhow::Error, PoolAnswer); 4] = [
            (submit_error(INVALID_TRANSACTION), PoolAnswer::Invalid),
            (submit_error(TOO_LOW_PRIORITY), PoolAnswer::TooLowPriority),
            (submit_error(ALREADY_IMPORTED), PoolAnswer::AlreadyImported),
            (
                TransactionProgressError::TransactionStatusError(TransactionStatusError::Invalid(
                    "anything".into(),
                ))
                .into(),
                PoolAnswer::Invalid,
            ),
        ];
        for (e, answer) in &answers {
            assert_eq!(pool_answer(e), Some(*answer), "{e:#}");
        }

        let none: [anyhow::Error; 6] = [
            submit_error(1012),
            ExtrinsicError::ErrorSubmittingTransaction(BackendError::from(
                Rpc::DisconnectedWillReconnect("reset".into()),
            ))
            .into(),
            ExtrinsicError::UnexpectedEndOfTransactionStatusStream.into(),
            BackendError::Rpc(RpcError::SubscriptionDropped).into(),
            TransactionProgressError::TransactionStatusError(TransactionStatusError::Dropped(
                "pool full".into(),
            ))
            .into(),
            // Only the node's typed answer counts, never the text of an error.
            anyhow::anyhow!("Invalid Transaction (1010): Inability to pay some fees"),
        ];
        for e in &none {
            assert_eq!(pool_answer(e), None, "{e:#}");
        }
    }

    #[test]
    fn a_lost_connection_is_transport_and_never_an_answer() {
        let dropped = || BackendError::from(Rpc::DisconnectedWillReconnect("reset".into()));
        let timed_out = || BackendError::from(Rpc::Client("request timeout".into()));
        let lost: [anyhow::Error; 6] = [
            ExtrinsicError::ErrorSubmittingTransaction(timed_out()).into(),
            ExtrinsicError::TransactionStatusStreamError(dropped()).into(),
            ExtrinsicError::UnexpectedEndOfTransactionStatusStream.into(),
            TransactionProgressError::CannotGetNextProgressUpdate(dropped()).into(),
            anyhow::Error::from(BackendError::Rpc(RpcError::SubscriptionDropped))
                .context("submitting the batch"),
            // subxt's chainHead backend giving up when its follow subscription stops.
            TransactionProgressError::CannotGetNextProgressUpdate(BackendError::other(
                "chainHead_follow emitted 'stop' event during transaction submission",
            ))
            .into(),
        ];
        for e in &lost {
            assert!(is_transport_failure(e), "{e:#}");
            assert_eq!(Failure::of(e), Failure::Transport, "{e:#}");
            assert!(!Failure::of(e).shrinks_batch());
        }
        assert!(!is_transport_failure(&submit_error(INVALID_TRANSACTION)));
        assert!(!is_transport_failure(&anyhow::anyhow!("anything else")));
    }

    #[tokio::test]
    async fn a_refusal_carries_the_runtimes_reason() {
        let e = typed(
            submit_error(INVALID_TRANSACTION),
            &invalid(TransactionInvalid::Payment),
            &[],
        )
        .await;
        assert_eq!(
            e.to_string(),
            submit_error(INVALID_TRANSACTION).to_string(),
            "it still reads as the node's answer"
        );
        let failure = Failure::of(&e);
        assert_eq!(
            failure,
            Failure::Refused(Refusal::Invalid(TransactionInvalid::Payment))
        );
        assert!(failure.is_unfunded_signer());
    }

    #[tokio::test]
    async fn a_refusal_the_runtime_accepts_is_the_pools_hold() {
        let valid = Validates(Some(ValidationResult::Valid(
            subxt::transactions::TransactionValid {
                priority: 0,
                requires: Vec::new(),
                provides: Vec::new(),
                longevity: 64,
                propagate: true,
            },
        )));
        let refusal = invalid_status(&valid, &[]).await;
        assert_eq!(refusal, Refusal::Held);
        assert!(refusal.may_still_land());
        assert!(Failure::Refused(refusal).is_signer_contention());

        let unread = invalid_status(&Validates(None), &[]).await;
        assert_eq!(unread, Refusal::Unexplained);
        assert!(
            unread.may_still_land(),
            "unexplained is not proof it cannot land"
        );
    }

    #[tokio::test]
    async fn the_pools_own_codes_need_no_revalidation() {
        let unused = Validates(None);
        let held = typed(submit_error(ALREADY_IMPORTED), &unused, &[]).await;
        assert_eq!(
            Failure::of(&held),
            Failure::Refused(Refusal::AlreadyImported)
        );
        let tied = typed(submit_error(TOO_LOW_PRIORITY), &unused, &[]).await;
        assert_eq!(
            Failure::of(&tied),
            Failure::Refused(Refusal::TooLowPriority)
        );
        assert!(!Refusal::TooLowPriority.may_still_land());
    }

    #[tokio::test]
    async fn anything_but_a_refusal_is_returned_as_it_was() {
        let lost: anyhow::Error = ExtrinsicError::UnexpectedEndOfTransactionStatusStream.into();
        let e = typed(lost, &Validates(None), &[]).await;
        assert!(e.downcast_ref::<Refused>().is_none());
        assert_eq!(Failure::of(&e), Failure::Transport);
        let timed_out = anyhow::Error::new(FinalizeTimedOut);
        assert_eq!(Failure::of(&timed_out), Failure::FinalizeTimeout);
        assert_eq!(timed_out.to_string(), FINALIZE_TIMEOUT);
    }

    #[test]
    fn the_signers_conditions_defer_and_never_shrink_the_batch() {
        use TransactionInvalid as Why;
        for failure in [
            Failure::Transport,
            Failure::FinalizeTimeout,
            Failure::Refused(Refusal::AlreadyImported),
            Failure::Refused(Refusal::TooLowPriority),
            Failure::Refused(Refusal::Held),
            Failure::Refused(Refusal::Invalid(Why::Stale)),
            Failure::Refused(Refusal::Invalid(Why::BadProof)),
            Failure::Refused(Refusal::Invalid(Why::AncientBirthBlock)),
        ] {
            assert!(failure.is_signer_contention(), "{failure:?}");
            assert!(!failure.shrinks_batch(), "{failure:?}");
        }
        for failure in [
            Failure::Other,
            Failure::Refused(Refusal::Unexplained),
            Failure::Refused(Refusal::Invalid(Why::Payment)),
            Failure::Refused(Refusal::Invalid(Why::ExhaustsResources)),
            Failure::Refused(Refusal::Invalid(Why::Future)),
        ] {
            assert!(!failure.is_signer_contention(), "{failure:?}");
        }
        assert!(
            Failure::Refused(Refusal::Invalid(Why::ExhaustsResources)).shrinks_batch(),
            "a batch too big for a block halves"
        );
        assert!(
            Failure::Other.shrinks_batch(),
            "an unrecognised failure halves, so an unknown size limit still resolves"
        );
    }
}
