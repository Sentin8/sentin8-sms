// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! SMS service configuration loaded from environment variables
//! (`DESIGN.md` §5, README §5).

use std::env;

use sentin8::auth::client::{Client as AuthClient, ClientOptions};

/// Configuration for Sentin8:SMS.
pub struct SmsConfig {
    /// Listener port (captain-assigned).
    pub port: u16,
    /// Database URL.
    pub database_url: String,
    /// Auth issuer for token verification.
    pub sentin8_auth_issuer: String,
    /// Shared Auth client (discovery + JWKS caches reused per request).
    pub auth_client: AuthClient,
    /// Bus base URL (the shell's outbox relay pushes events here).
    pub sentin8_bus_url: String,
    /// Bus stream family for sms events (default `"sms"`).
    pub stream_family: String,
    /// Retry budget before an outbound row is `dlq`.
    pub max_attempts: i32,
    /// Modem lease lifetime in seconds (renewed every third).
    pub lease_ttl_secs: i64,
    /// Pacing between PDU parts in milliseconds.
    pub send_pacing_ms: u64,
    /// Stored-message recovery scan interval in seconds.
    pub scan_interval_secs: u64,
    /// Wait for a status report before a `sent` row becomes `unknown`.
    pub report_deadline_mins: i64,
    /// Per-modem queued-row cap.
    pub queue_max: i64,
    /// Retention window in days for terminal outbound + inbound rows.
    pub retention_days: i32,
    /// This instance's host identity (`SENTIN8_CAPTAIN_LOCAL_IP`); a serial
    /// modem row carries the same value to pin it to one machine.
    pub host: String,
}

impl std::fmt::Debug for SmsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No secret material is held in this config (references only).
        f.debug_struct("SmsConfig")
            .field("port", &self.port)
            .field("stream_family", &self.stream_family)
            .field("host", &self.host)
            .field("max_attempts", &self.max_attempts)
            .field("retention_days", &self.retention_days)
            .finish()
    }
}

impl Clone for SmsConfig {
    fn clone(&self) -> Self {
        Self {
            port: self.port,
            database_url: self.database_url.clone(),
            sentin8_auth_issuer: self.sentin8_auth_issuer.clone(),
            auth_client: self.auth_client.clone(),
            sentin8_bus_url: self.sentin8_bus_url.clone(),
            stream_family: self.stream_family.clone(),
            max_attempts: self.max_attempts,
            lease_ttl_secs: self.lease_ttl_secs,
            send_pacing_ms: self.send_pacing_ms,
            scan_interval_secs: self.scan_interval_secs,
            report_deadline_mins: self.report_deadline_mins,
            queue_max: self.queue_max,
            retention_days: self.retention_days,
            host: self.host.clone(),
        }
    }
}

impl SmsConfig {
    /// Load the configuration from the environment.
    ///
    /// # Panics
    ///
    /// Panics when `SENTIN8_SMS_PORT` is unset or not a valid `u16` - the
    /// value is injected by Sentin8:Captain, so a missing one is a deployment
    /// defect rather than a runtime condition to tolerate.
    pub fn from_env() -> Self {
        let cfg = sentin8::config::Sentin8Config::from_env();
        let sentin8_auth_issuer =
            env::var("SENTIN8_AUTH_ISSUER").unwrap_or_else(|_| cfg.sentin8_auth_issuer());
        Self {
            port: env::var("SENTIN8_SMS_PORT")
                .expect("SENTIN8_SMS_PORT must be set by captain")
                .parse()
                .expect("SENTIN8_SMS_PORT must be a valid u16"),
            database_url: env::var("SENTIN8_SMS_DATABASE_URL").unwrap_or_else(|_| {
                env::var("DATABASE_URL").unwrap_or_else(|_| {
                    sentin8::config::Sentin8Config::default_database_url().to_string()
                })
            }),
            sentin8_auth_issuer: sentin8_auth_issuer.clone(),
            auth_client: AuthClient::new(ClientOptions {
                base_url: sentin8_auth_issuer,
                ..Default::default()
            }),
            sentin8_bus_url: env::var("SENTIN8_BUS_URL").unwrap_or_else(|_| cfg.sentin8_bus_url()),
            stream_family: env::var("SENTIN8_SMS_STREAM_FAMILY").unwrap_or_else(|_| "sms".into()),
            max_attempts: env_int("SENTIN8_SMS_MAX_ATTEMPTS", 5),
            lease_ttl_secs: env_int("SENTIN8_SMS_LEASE_TTL_SECS", 30),
            send_pacing_ms: env_int("SENTIN8_SMS_SEND_PACING_MS", 1000),
            scan_interval_secs: env_int("SENTIN8_SMS_SCAN_INTERVAL_SECS", 30),
            report_deadline_mins: env_int("SENTIN8_SMS_REPORT_DEADLINE_MINS", 120),
            queue_max: env_int("SENTIN8_SMS_QUEUE_MAX", 500),
            retention_days: env_int("SENTIN8_SMS_RETENTION_DAYS", 30),
            host: env::var("SENTIN8_CAPTAIN_LOCAL_IP").unwrap_or_default(),
        }
    }
}

/// Parse an integer environment variable with a default.
fn env_int<T>(name: &str, default: T) -> T
where
    T: std::str::FromStr,
{
    env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
