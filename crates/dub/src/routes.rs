// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

pub mod table;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Router;
use http_common::error::not_found;

/// The prefix whose owner answers an empty 404 rather than the JSON body.
///
/// Read out of [`table::TABLE`] rather than written here a second time: the
/// generated edge configs and this runtime fallback must agree about where the
/// notify prefix starts, and one literal is how that stays true.
fn notify_prefix() -> &'static str {
    match table::TABLE
        .iter()
        .find(|row| row.owner == "notify-relay")
        .map(|row| row.matches)
    {
        Some(table::Match::Prefix(prefix)) => prefix,
        // The row is asserted to exist and to be a bare prefix by
        // `the_notify_row_is_a_bare_prefix` below, so this is unreachable in a
        // build that passes its tests.
        _ => "/api/v1/notify",
    }
}

pub struct Surfaces {
    /// Auth, attester, the device-name write routes, JWKS — and the global
    /// fallback owner: the edge's `handle { }` sends everything unclaimed here.
    pub attestation: Router,
    /// Device-name reads (`/search`) and proof-of-compute issuance.
    pub indexer: Router,
    /// `/api/v1/invitation-ticket/*`. `None` when the deployment does not run
    /// invite-tickets; the path then falls through to the catch-all JSON 404.
    pub invite_tickets: Option<Router>,
    /// `/api/v1/turn/*`.
    pub turn: Router,
    /// `/api/v1/notify*` — see the module docs for its distinct 404 dialect.
    pub notifications: Router,
}

/// Merge the surfaces into the public route table.
///
/// The caller adds health, `/docs` and the middleware stack; this function owns
/// only who-answers-what.
pub fn merge(surfaces: Surfaces) -> Router {
    let router = Router::new()
        .merge(surfaces.attestation)
        .merge(surfaces.indexer);
    let router = match surfaces.invite_tickets {
        Some(invite_tickets) => router.merge(invite_tickets),
        None => router,
    };
    router
        .merge(surfaces.turn)
        .merge(surfaces.notifications)
        .fallback(fallback)
}

/// The service-wide fallback, reproducing the edge's per-prefix ownership for
/// an unmatched path: the notify prefix answers its owner's empty 404, and
/// everything else answers device attestation's JSON 404 body — that service being the
/// edge's catch-all.
async fn fallback(request: Request) -> Response {
    if request.uri().path().starts_with(notify_prefix()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    not_found().await.into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::{to_bytes, Body, Bytes};
    use axum::extract::Request;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use tower::ServiceExt as _;

    use super::{merge, not_found, notify_prefix, table, Surfaces};

    #[test]
    fn the_notify_row_is_a_bare_prefix() {
        let row = table::TABLE
            .iter()
            .find(|row| row.owner == "notify-relay")
            .expect("the notify row exists");
        assert!(matches!(
            row.matches,
            table::Match::Prefix("/api/v1/notify")
        ));
        assert_eq!(notify_prefix(), "/api/v1/notify");
    }

    #[test]
    fn the_notify_prefix_matches_the_way_the_edge_does() {
        for path in [
            "/api/v1/notify",
            "/api/v1/notify/",
            "/api/v1/notify/bogus",
            "/api/v1/notifyfoo",
        ] {
            assert!(path.starts_with(notify_prefix()), "{path}");
        }
        for path in ["/api/v1/notif", "/api/v1/usernames", "/api/v1/turn/issue"] {
            assert!(!path.starts_with(notify_prefix()), "{path}");
        }
    }

    /// The claim path, answered by whichever router the test mounts: its
    /// status and body.
    async fn claim(invite_tickets: Option<Router>) -> (StatusCode, Bytes) {
        let app = merge(Surfaces {
            attestation: Router::new(),
            indexer: Router::new(),
            invite_tickets,
            turn: Router::new(),
            notifications: Router::new(),
        });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/invitation-ticket/claim")
            .body(Body::empty())
            .expect("request");
        let response = app.oneshot(request).await.expect("infallible");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, body)
    }

    /// Not axum's own empty 404: the catch-all's JSON body, as the edge
    /// answers for an environment with no `invite-tickets-api`.
    #[tokio::test]
    async fn an_unmounted_invite_surface_answers_the_catch_all_404() {
        let catch_all = to_bytes(not_found().await.into_body(), usize::MAX)
            .await
            .expect("body");
        assert!(!catch_all.is_empty());
        assert_eq!(claim(None).await, (StatusCode::NOT_FOUND, catch_all));
    }

    #[tokio::test]
    async fn a_mounted_invite_surface_answers_its_own_path() {
        let invite_tickets = Router::new().route(
            "/api/v1/invitation-ticket/claim",
            post(|| async { StatusCode::IM_A_TEAPOT }),
        );
        assert_eq!(claim(Some(invite_tickets)).await.0, StatusCode::IM_A_TEAPOT);
    }
}
