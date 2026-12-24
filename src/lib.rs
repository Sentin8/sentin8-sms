// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:SMS service library - re-exports for tests.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Admin UI (SDUI) handlers.
pub mod admin_ui;
/// AT-command session and URC classification.
pub mod at;
/// Auth token verification helpers.
pub mod auth;
/// Environment configuration.
pub mod config;
/// Error taxonomy for the PDU codec and the AT session.
pub mod error;
/// HTTP handlers - send, message history, inbound, health.
pub mod handlers;
/// OpenAPI spec assembly.
pub mod openapi;
/// SMS PDU codec (3GPP TS 23.038 / 23.040).
pub mod pdu;

// The utoipa dump for registration::print - mirrored from main.rs; the lib
// crate compiles registration::print too (test harnesses embedding via #[path]
// never invoke it, so the pointer is referenced, not run).
#[cfg_attr(test, allow(dead_code))]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::SmsOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};

/// Shield (Sentin8:Policy) integration - shared bridge re-exports.
pub mod policy;
/// Service self-registration declarations.
pub mod registration;
/// Axum router and server.
pub mod server;
/// Modem transport seam (serial, TCP).
pub mod transport;
/// The background worker - modem claims, sends, receives, sweeps.
pub mod worker;
