// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Request authentication for Sentin8:SMS (`DESIGN.md` §5).
//!
//! Two paths, as every platform service: a workload presents its enrolled
//! certificate (TLS-injected identity, the certificate IS the credential), or
//! the caller presents a bearer JWT verified against Sentin8:Auth. The
//! certificate path is what lets Sentin8:Post call `POST /v1/send` without
//! minting a user token.

use axum::http::{HeaderMap, StatusCode};

use crate::config::SmsConfig;

pub use sentin8::auth::client::AuthContext;

/// Verify the caller: certificate first, bearer second.
///
/// # Errors
///
/// Returns 401 when neither path authenticates, and when a certificate
/// workload is not enrolled or is disabled (fail-closed - never a silent
/// fallback to bearer for a failed certificate identity).
pub async fn verify_cert_or_token(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &SmsConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    // The TLS layer injects this ONLY after CA-verifying the presented
    // certificate; a client-supplied copy is stripped before injection.
    let subject = headers
        .get("x-sentin8-client-cert-subject")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());

    let Some(subject) = subject else {
        return verify_bearer(config, headers).await;
    };
    let Some(workload) = subject.strip_prefix("m2m-").filter(|w| !w.is_empty()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("certificate CN '{subject}' is not a platform workload identity"),
        ));
    };
    let Some(rec) = registry.get(workload).await else {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("workload '{workload}' is not enrolled"),
        ));
    };
    if !rec.enabled {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("workload '{workload}' is disabled"),
        ));
    }

    let identity = sentin8::auth::client::WorkloadIdentity {
        workload: workload.to_string(),
        scopes: rec.scopes.clone(),
        vertical: Some(rec.vertical.clone()),
        service_type: Some(rec.service_type.clone()),
        thumbprint: headers
            .get("x-sentin8-client-cert-thumbprint")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string(),
    };
    Ok(AuthContext::from_workload(identity, None))
}

/// Verify a bearer token against the platform Auth.
async fn verify_bearer(
    config: &SmsConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.auth_client, headers).await
}

/// Resolve the target environment for a message operation.
///
/// A certificate-authenticated platform workload may name a tenant through
/// `x-sentin8-target-env-id` (the platform tenancy contract); a bearer
/// caller is always confined to the token's own environment.
///
/// # Errors
///
/// Returns 400 when a workload supplies a malformed target env id.
pub fn resolve_message_env(
    req_env: Option<uuid::Uuid>,
    headers: &HeaderMap,
    a: &AuthContext,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    if a.workload.is_some() {
        if let Some(env) = req_env {
            return Ok(env);
        }
        if let Some(env) = headers
            .get("x-sentin8-target-env-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return uuid::Uuid::parse_str(env).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "x-sentin8-target-env-id is not a UUID".to_string(),
                )
            });
        }
    }
    Ok(a.env_id())
}
