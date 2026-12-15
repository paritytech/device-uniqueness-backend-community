// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use http_common::openapi::BearerJwt;
use utoipa::OpenApi;

/// The full device-attestation OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Device Uniqueness Backend",
        version = "2",
        description = "**Prove the device and register the username on People Chain.**\n\n\
### Validation flow\n\n\
The iOS smoke drives this sequence end-to-end; each step gates the next:\n\n\
1. `POST /api/v1/auth/challenges` — mint a single-use challenge\n\
2. `POST /api/v1/auth/app-attest/attestations` — iOS App Attest (`202`, no-op in M0)\n\
3. `POST /api/v1/auth/token` — sr25519 proof exchanged for a JWT\n\
4. `POST /api/v1/usernames/available` — JWT-gated People Chain read\n\
5. `POST /api/v1/usernames` — `202` outbox reservation\n\n\
> **Attestation is disabled for M0.** Apple/Google verification is intentionally a \
no-op; the sr25519 account proof and People Chain reads still run end-to-end.\n\n\
Errors come in two shapes. The auth handshake (`/api/v1/auth/*`) answers the \
`ErrorResponse` envelope — `{ error, message }`, where `error` is a stable machine code. \
Every other route answers `{ error }`, a human-readable summary, plus a `fields` array \
of `{ field, message }` when the failure is per-field validation."
    ),
    servers(
        (url = "https://identity.parity-prod.parity.io", description = "Reference deployment")
    ),
    tags(
        (name = "Liveness & Readiness", description = "Process, liveness, and readiness probes."),
        (name = "Discovery", description = "Public keyset and attester authority."),
        (name = "Authentication", description = "The attestation → JWT handshake."),
        (name = "Device names", description = "Availability reads and registration intake.")
    ),
    paths(
        crate::http::health::healthcheck,
        crate::http::health::livez,
        crate::http::health::readyz,
        crate::http::jwks,
        crate::usernames::attester,
        crate::auth::challenge::issue,
        crate::auth::app_attest::register,
        crate::auth::token::issue,
        crate::auth::refresh::rotate,
        crate::usernames::available::check,
        crate::usernames::register::register,
        crate::queue::status,
    ),
    components(schemas(
        crate::http::error::ErrorResponse,
        crate::http::health::Status,
        crate::auth::challenge::ChallengeResponse,
        crate::auth::app_attest::AppAttestRequest,
        crate::auth::token::TokenResponse,
        crate::auth::refresh::RefreshRequest,
        crate::usernames::AttesterResponse,
        crate::usernames::available::AvailableRequest,
        crate::usernames::available::AvailableV1Response,
        crate::usernames::available::NameAvailability,
        crate::usernames::register::RegisterRequest,
        crate::usernames::register::Dotns,
        crate::usernames::register::RegisterResponse,
        crate::queue::QueueStatusResponse,
    )),
    modifiers(&BearerJwt)
)]
pub struct ApiDoc;
