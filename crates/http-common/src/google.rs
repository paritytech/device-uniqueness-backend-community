// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! OAuth2 access tokens for a Google service account, by the JWT-bearer grant:
//! an RS256 assertion signed with the account's key is exchanged at Google's
//! token endpoint, and the token is cached until a minute before it expires.
//! Shared by Play Integrity verification and FCM delivery.

use std::sync::Mutex;

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

/// Google's OAuth2 token endpoint, also the assertion's audience.
pub const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ASSERTION_LIFETIME_SECS: i64 = 3600;
const TOKEN_REFRESH_BUFFER_SECS: i64 = 60;

/// Why no access token could be had. The messages are the ones each caller
/// logged before this was shared.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The assertion could not be signed.
    #[error("assertion: {0}")]
    Assertion(#[source] jsonwebtoken::errors::Error),
    /// The token endpoint could not be reached.
    #[error("token exchange failed: {0}")]
    Request(#[source] reqwest::Error),
    /// The token endpoint answered with an error status.
    #[error("token exchange rejected ({status}): {body}")]
    Rejected { status: u16, body: String },
    /// The token endpoint's answer did not parse.
    #[error("token response: {0}")]
    Response(#[source] reqwest::Error),
}

#[derive(Serialize)]
struct AssertionClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: i64,
}

struct CachedToken {
    token: String,
    expires_at: i64,
}

/// A service account's access token for one scope, cached between calls.
pub struct ServiceAccountToken {
    client: reqwest::Client,
    client_email: String,
    encoding_key: EncodingKey,
    scope: &'static str,
    token: Mutex<Option<CachedToken>>,
}

impl ServiceAccountToken {
    /// A token source for `client_email`, signing with `private_key_pem` (the
    /// service account's RSA key) and asking for `scope`. Fails when the key is
    /// not a usable RSA PEM.
    pub fn new(
        client: reqwest::Client,
        client_email: impl Into<String>,
        private_key_pem: &str,
        scope: &'static str,
    ) -> Result<Self, jsonwebtoken::errors::Error> {
        Ok(Self {
            client,
            client_email: client_email.into(),
            encoding_key: EncodingKey::from_rsa_pem(private_key_pem.as_bytes())?,
            scope,
            token: Mutex::new(None),
        })
    }

    /// A cached access token, or a fresh one exchanged for a new assertion
    /// when the cached one is within a minute of expiring.
    pub async fn get(&self) -> Result<String, TokenError> {
        if let Some(token) = self.cached() {
            return Ok(token);
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let assertion = self.assertion(now)?;
        let response = self
            .client
            .post(TOKEN_ENDPOINT)
            .form(&[("grant_type", GRANT_TYPE), ("assertion", &assertion)])
            .send()
            .await
            .map_err(TokenError::Request)?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(TokenError::Rejected {
                status: status.as_u16(),
                body,
            });
        }
        let token: TokenResponse = response.json().await.map_err(TokenError::Response)?;
        *self.token.lock().expect("token lock") = Some(CachedToken {
            token: token.access_token.clone(),
            expires_at: now + token.expires_in - TOKEN_REFRESH_BUFFER_SECS,
        });
        Ok(token.access_token)
    }

    /// The RS256 assertion the token endpoint exchanges, issued at `now` (unix
    /// seconds) and valid for an hour.
    pub fn assertion(&self, now: i64) -> Result<String, TokenError> {
        let claims = AssertionClaims {
            iss: &self.client_email,
            scope: self.scope,
            aud: TOKEN_ENDPOINT,
            iat: now,
            exp: now + ASSERTION_LIFETIME_SECS,
        };
        jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.encoding_key)
            .map_err(TokenError::Assertion)
    }

    fn cached(&self) -> Option<String> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let guard = self.token.lock().expect("token lock");
        guard
            .as_ref()
            .filter(|cached| now < cached.expires_at)
            .map(|cached| cached.token.clone())
    }
}
