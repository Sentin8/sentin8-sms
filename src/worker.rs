// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! The background worker (`DESIGN.md` §2.4, §2.5, §2.6, §7).
//!
//! One supervisor task claims enabled modems on this host and spawns a
//! [`modem_worker`] per modem; each modem task holds the lease, owns the
//! AT session, sends due outbound parts, receives inbound messages and status
//! reports, and renews its lease. Two sweeps close out states that no
//! worker drives: the status-report deadline (`sent` -> `unknown`) and the
//! retention sweep.
//!
//! RLS discipline: the supervisor has no tenant context of its own, and every
//! table is `FORCE ROW LEVEL SECURITY`. Cross-env discovery therefore runs
//! through the owner-side `SECURITY DEFINER` helpers in `sql/init.sql`
//! (`sms_candidate_modems`, `sms_report_deadline_envs`, `sms_retention_envs`),
//! which return only identifiers and env ids; every read and write of row
//! content runs in a per-env transaction with `sentin8_set_tenant_context`
//! awaited on that same connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use crate::at::{self as ats, ModemInfo, Urc};
use crate::transport::TransportSpec;
use crate::{handlers::AppState, pdu};

/// The retry backoff curve (`DESIGN.md` §5): 1s, 5s, 30s, 2min, 10min, then
/// the final step repeats.
pub fn next_retry_at(
    attempts: i32,
    now: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let secs = match attempts {
        0 => 1,
        1 => 5,
        2 => 30,
        3 => 120,
        _ => 600,
    };
    now + chrono::Duration::seconds(secs)
}

/// Start the worker supervisor and the sweeps.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        supervise(state).await;
    });
}

struct ModemRow {
    env_id: Uuid,
    name: String,
    transport: String,
    device_path: Option<String>,
    baud: i32,
    tcp_addr: Option<String>,
    host: String,
    pin_ref: Option<String>,
}

/// The supervisor loop: claim modems on this host, spawn workers, and keep
/// the sweeps running.
async fn supervise(state: AppState) {
    // Shared registry of the modems this instance currently drives, so a
    // modem disabled or deleted is noticed on claim.
    let active: Arc<tokio::sync::Mutex<HashMap<Uuid, Arc<AtomicBool>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    // The two sweeps run on their own loops.
    {
        let sweep_state = state.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = report_deadline_sweep(&sweep_state).await {
                    tracing::warn!(error = %e, "sms: report deadline sweep failed");
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
    }
    {
        let sweep_state = state.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = retention_sweep(&sweep_state).await {
                    tracing::warn!(error = %e, "sms: retention sweep failed");
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }

    loop {
        match claim_and_spawn(&state, &active).await {
            Ok(n) => {
                tracing::debug!(claimed = n, "sms: supervisor pass");
            }
            Err(e) => {
                tracing::warn!(error = %e, "sms: supervisor pass failed");
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// One supervisor pass: list candidate modems, and for each on this host,
/// win its lease and spawn a worker task.
async fn claim_and_spawn(
    state: &AppState,
    active: &Arc<tokio::sync::Mutex<HashMap<Uuid, Arc<AtomicBool>>>>,
) -> anyhow::Result<usize> {
    let candidates: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT modem_id, env_id FROM sms.sms_candidate_modems()")
            .fetch_all(&state.pool)
            .await?;
    let mut claimed = 0usize;
    for (modem_id, env_id) in candidates {
        {
            let guard = active.lock().await;
            if guard.contains_key(&modem_id) {
                continue;
            }
        }
        let modem = match load_modem(&state.pool, env_id, modem_id).await {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = %e, %modem_id, "sms: modem load failed");
                continue;
            }
        };
        // Host locality: a serial modem is pinned to the machine that owns
        // its device; a TCP modem may be claimed by any instance.
        if modem.transport == "serial" && !modem.host.is_empty() && modem.host != state.config.host
        {
            continue;
        }
        let owner = format!("{}:{}", state.config.host, std::process::id());
        let won = acquire_lease(
            &state.pool,
            env_id,
            modem_id,
            &owner,
            state.config.lease_ttl_secs,
        )
        .await?;
        if !won {
            continue;
        }
        claimed += 1;
        let stop = Arc::new(AtomicBool::new(false));
        active.lock().await.insert(modem_id, stop.clone());
        let worker_state = state.clone();
        let active_map = active.clone();
        let owner_cloned = owner.clone();
        tokio::spawn(async move {
            modem_worker::run(worker_state, modem.env_id, modem_id, owner_cloned, stop).await;
            active_map.lock().await.remove(&modem_id);
        });
    }
    Ok(claimed)
}

async fn load_modem(
    pool: &PgPool,
    env_id: Uuid,
    modem_id: Uuid,
) -> anyhow::Result<Option<ModemRow>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            String,
            String,
            Option<String>,
            i32,
            Option<String>,
            String,
            Option<String>,
        ),
    >(
        r#"SELECT id, env_id, name, transport, device_path, baud, tcp_addr, host, pin_ref
             FROM sms.modems WHERE env_id = $1 AND id = $2 AND is_enabled = true"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map(
        |(_id, env_id, name, transport, device_path, baud, tcp_addr, host, pin_ref)| ModemRow {
            env_id,
            name,
            transport,
            device_path,
            baud,
            tcp_addr,
            host,
            pin_ref,
        },
    ))
}

/// Conditionally take the modem lease. The claim is a single UPDATE whose
/// WHERE admits an expired lease or the caller's own lease, so two
/// instances race and exactly one wins.
async fn acquire_lease(
    pool: &PgPool,
    env_id: Uuid,
    modem_id: Uuid,
    owner: &str,
    ttl_secs: i64,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query(
        r#"UPDATE sms.modems
              SET lease_owner = $2,
                  lease_expires_at = now() + make_interval(secs => $3),
                  updated_at = now()
            WHERE env_id = $1 AND id = $4 AND is_enabled = true
              AND (lease_owner IS NULL OR lease_owner = $2 OR lease_expires_at < now())"#,
    )
    .bind(env_id)
    .bind(owner)
    .bind(ttl_secs)
    .bind(modem_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

// ── Status-report deadline sweep ───────────────────────────────────────────

/// Move overdue `sent` rows to `unknown` and emit the outcome. No retry: the
/// message was accepted by the modem; only the report is missing.
pub async fn report_deadline_sweep(state: &AppState) -> anyhow::Result<usize> {
    let envs: Vec<Uuid> = sqlx::query_scalar("SELECT env_id FROM sms.sms_report_deadline_envs()")
        .fetch_all(&state.pool)
        .await?;
    let mut n = 0usize;
    for env_id in envs {
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        let overdue: Vec<Uuid> = sqlx::query_scalar(
            r#"UPDATE sms.outbound SET status = 'unknown', updated_at = now()
                WHERE env_id = $1 AND status = 'sent'
                  AND report_deadline_at IS NOT NULL AND report_deadline_at < now()
                RETURNING id"#,
        )
        .bind(env_id)
        .fetch_all(&mut *tx)
        .await?;
        for id in &overdue {
            let _ = crate::handlers::emit_event_in_tx(
                &mut tx,
                env_id,
                &state.config.stream_family,
                "sentin8:sms:message:failed",
                &serde_json::json!({
                    "message_id": id,
                    "status": "unknown",
                    "error": "no status report before deadline",
                }),
                None,
                Some("sentin8:sms"),
            )
            .await;
        }
        tx.commit().await?;
        n += overdue.len();
    }
    Ok(n)
}

// ── Retention sweep ────────────────────────────────────────────────────────

/// Prune terminal outbound rows, inbound rows, and staged inbound parts older
/// than the configured window (`DESIGN.md` §5, README §5).
pub async fn retention_sweep(state: &AppState) -> anyhow::Result<usize> {
    if state.config.retention_days <= 0 {
        return Ok(0);
    }
    let envs: Vec<Uuid> = sqlx::query_scalar("SELECT env_id FROM sms.sms_retention_envs($1)")
        .bind(state.config.retention_days)
        .fetch_all(&state.pool)
        .await?;
    let mut deleted = 0usize;
    for env_id in envs {
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        let days = state.config.retention_days;
        // Terminal outbound only: an active row is never pruned.
        let o = sqlx::query(
            r#"DELETE FROM sms.outbound
                WHERE env_id = $1
                  AND status IN ('delivered', 'failed', 'dlq', 'unknown')
                  AND updated_at < now() - make_interval(days => $2)"#,
        )
        .bind(env_id)
        .bind(days)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let i = sqlx::query(
            r#"DELETE FROM sms.inbound
                WHERE env_id = $1
                  AND received_at < now() - make_interval(days => $2)"#,
        )
        .bind(env_id)
        .bind(days)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let p = sqlx::query(
            r#"DELETE FROM sms.inbound_parts
                WHERE env_id = $1
                  AND received_at < now() - make_interval(days => $2)"#,
        )
        .bind(env_id)
        .bind(days)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        deleted += (o + i + p) as usize;
    }
    Ok(deleted)
}

// ── Per-modem worker ───────────────────────────────────────────────────────

mod modem_worker {
    //! One task per leased modem: owns the AT session and drives sends,
    //! receives, and lease renewal.

    use super::*;
    use crate::at::Session;
    use crate::error::AtError;

    /// Run until the lease is lost, the modem is disabled, or the stop flag
    /// is set.
    pub async fn run(
        state: AppState,
        env_id: Uuid,
        modem_id: Uuid,
        owner: String,
        stop: Arc<AtomicBool>,
    ) {
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match run_session(&state, env_id, modem_id, &owner, &stop).await {
                Ok(()) => {
                    // Session ended cleanly (lease lost or stop).
                }
                Err(e) => {
                    tracing::warn!(error = %e, %modem_id, "sms: modem session failed; reconnecting");
                }
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        // Release the lease on exit so another instance can take over at once.
        let _ = release_lease(&state.pool, env_id, modem_id, &owner).await;
    }

    async fn run_session(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        owner: &str,
        stop: &Arc<AtomicBool>,
    ) -> anyhow::Result<()> {
        let Some(modem) = load_modem(&state.pool, env_id, modem_id).await? else {
            tracing::info!(%modem_id, "sms: modem disabled or removed; stopping worker");
            return Ok(());
        };
        let spec = TransportSpec::from_row(
            &modem.transport,
            modem.device_path.as_deref(),
            modem.baud,
            modem.tcp_addr.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let transport = spec.open().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut session = Session::new(transport);

        // Resolve the SIM PIN reference, when configured.
        let pin = match modem.pin_ref.as_deref().filter(|r| !r.is_empty()) {
            None => None,
            Some(pin_ref) => match sentin8_secrets_sdk::secrets::resolve_credential_as(
                pin_ref,
                "sms",
                &sentin8_secrets_sdk::secrets::secrets_base_url(),
            )
            .await
            {
                Ok(v) => Some(
                    v.into_string()
                        .map_err(|e| anyhow::anyhow!("pin decode: {e}"))?,
                ),
                Err(e) => {
                    mark_health(
                        state,
                        env_id,
                        modem_id,
                        "degraded",
                        Some(&format!("pin: {e}")),
                    )
                    .await;
                    return Err(anyhow::anyhow!("pin unavailable: {e}"));
                }
            },
        };

        let info = match session.initialize(pin.as_deref()).await {
            Ok(info) => info,
            Err(e) => {
                let error = e.to_string();
                mark_health(state, env_id, modem_id, "degraded", Some(&error)).await;
                return Err(anyhow::anyhow!("{error}"));
            }
        };
        mark_healthy(state, env_id, modem_id, &info).await;
        tracing::info!(%modem_id, name = %modem.name, "sms: modem ready");

        let mut last_scan =
            tokio::time::Instant::now() - Duration::from_secs(state.config.scan_interval_secs);

        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            // Lease renewal: if the lease was lost, stop this worker.
            if !renew_lease(
                &state.pool,
                env_id,
                modem_id,
                owner,
                state.config.lease_ttl_secs,
            )
            .await?
            {
                tracing::warn!(%modem_id, "sms: lease lost; stopping worker");
                return Ok(());
            }
            // Modem disabled while we held it -> stop.
            if !modem_enabled(&state.pool, env_id, modem_id).await? {
                return Ok(());
            }

            // 1. Send due outbound rows, one part at a time, bounded.
            if let Err(e) = drain_outbound(state, env_id, modem_id, &mut session, stop).await {
                // A transport-level failure ends the session; the outer loop
                // reconnects.
                mark_health(state, env_id, modem_id, "degraded", Some(&format!("{e}"))).await;
                session.close().await;
                return Err(anyhow::anyhow!("{e}"));
            }

            // 2. Handle buffered URCs (inbound + status reports).
            if let Err(e) = handle_urcs(state, env_id, modem_id, &mut session).await {
                mark_health(state, env_id, modem_id, "degraded", Some(&format!("{e}"))).await;
                session.close().await;
                return Err(anyhow::anyhow!("{e}"));
            }

            // 3. Stored-message recovery scan (crash safety + lost URC).
            if last_scan.elapsed() >= Duration::from_secs(state.config.scan_interval_secs) {
                if let Err(e) = scan_stored(state, env_id, modem_id, &mut session).await {
                    mark_health(state, env_id, modem_id, "degraded", Some(&format!("{e}"))).await;
                    session.close().await;
                    return Err(anyhow::anyhow!("{e}"));
                }
                last_scan = tokio::time::Instant::now();
            }

            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        session.close().await;
        Ok(())
    }

    /// A claimed outbound row.
    struct DueRow {
        id: Uuid,
        to_msisdn: String,
        body: String,
        attempts: i32,
        max_attempts: i32,
    }

    /// Send one due outbound message (all its parts).
    async fn drain_outbound(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        session: &mut Session,
        stop: &Arc<AtomicBool>,
    ) -> anyhow::Result<()> {
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            let Some(row) = claim_due(state, env_id, modem_id).await? else {
                return Ok(());
            };
            // Encode parts with a fresh UDH reference per attempt.
            let reference = (uuid::Uuid::new_v4().as_bytes()[0]) as u8;
            let (encoding, parts) =
                match pdu::encode_parts(&row.to_msisdn, &row.body, reference, true) {
                    Ok(v) => v,
                    Err(e) => {
                        // Undecodable destination/body: permanent.
                        mark_failed(state, env_id, row.id, &format!("encode: {e}")).await?;
                        continue;
                    }
                };
            let mut part_refs: Vec<crate::handlers::PartRef> = Vec::new();
            let mut failure: Option<(String, bool)> = None;
            for part in &parts {
                match session.send_pdu(&part.pdu).await {
                    Ok(mr) => {
                        part_refs.push(crate::handlers::PartRef {
                            part: i32::from(part.seq),
                            mr: Some(mr),
                            status: "submitted".to_string(),
                        });
                        // Pacing: a GSM modem accepts one SMS per second or slower.
                        if state.config.send_pacing_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(state.config.send_pacing_ms))
                                .await;
                        }
                    }
                    Err(AtError::Modem(text)) => {
                        let permanent = ats::classify_cms_error(&text);
                        failure = Some((text, permanent));
                        break;
                    }
                    Err(e @ (AtError::Transport(_) | AtError::Timeout(_))) => {
                        // Session-level: let the caller tear down and
                        // reconnect. The row stays `sending` with a lease; the
                        // next claim treats a stale `sending` as due.
                        return Err(anyhow::anyhow!("{e}"));
                    }
                    Err(e) => {
                        failure = Some((e.to_string(), false));
                        break;
                    }
                }
            }

            match failure {
                None => {
                    mark_sent(
                        state,
                        env_id,
                        modem_id,
                        row.id,
                        encoding.as_str(),
                        &part_refs,
                    )
                    .await?;
                }
                Some((text, permanent)) => {
                    if permanent || row.attempts >= row.max_attempts {
                        mark_failed(state, env_id, row.id, &text).await?;
                    } else {
                        schedule_retry(state, env_id, modem_id, row.id, row.attempts, &text)
                            .await?;
                    }
                }
            }
        }
    }

    /// Claim one due outbound row (queued, or a stale sending row).
    async fn claim_due(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
    ) -> anyhow::Result<Option<DueRow>> {
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        // A row is due when queued and its retry time arrived, or when it is
        // stuck in 'sending' (a previous session died mid-send).
        let row = sqlx::query_as::<_, (Uuid, String, String, i32, i32)>(
            r#"SELECT id, to_msisdn, body, attempts, max_attempts
                 FROM sms.outbound
                WHERE env_id = $1 AND modem_id = $2
                  AND (status = 'queued' AND (next_retry_at IS NULL OR next_retry_at <= now())
                       OR status = 'sending')
                ORDER BY created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((id, to_msisdn, body, attempts, max_attempts)) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        sqlx::query(
            "UPDATE sms.outbound SET status = 'sending', attempts = attempts + 1, updated_at = now() WHERE env_id = $1 AND id = $2",
        )
        .bind(env_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(DueRow {
            id,
            to_msisdn,
            body,
            attempts,
            max_attempts,
        }))
    }

    async fn mark_sent(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        id: Uuid,
        encoding: &str,
        part_refs: &[crate::handlers::PartRef],
    ) -> anyhow::Result<()> {
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        let deadline =
            chrono::Utc::now() + chrono::Duration::minutes(state.config.report_deadline_mins);
        sqlx::query(
            r#"UPDATE sms.outbound
                  SET status = 'sent', parts_sent = $3, part_refs = $4,
                      report_deadline_at = $5, last_error = NULL, updated_at = now()
                WHERE env_id = $1 AND id = $2"#,
        )
        .bind(env_id)
        .bind(id)
        .bind(part_refs.len() as i32)
        .bind(serde_json::to_value(part_refs).unwrap_or(serde_json::Value::Null))
        .bind(deadline)
        .execute(&mut *tx)
        .await?;
        let _ = crate::handlers::emit_event_in_tx(
            &mut tx,
            env_id,
            &state.config.stream_family,
            "sentin8:sms:message:sent",
            &serde_json::json!({
                "message_id": id,
                "modem_id": modem_id,
                "encoding": encoding,
                "parts_total": part_refs.len(),
                "status": "sent",
            }),
            None,
            Some("sentin8:sms"),
        )
        .await;
        tx.commit().await?;
        Ok(())
    }

    async fn mark_failed(
        state: &AppState,
        env_id: Uuid,
        id: Uuid,
        error: &str,
    ) -> anyhow::Result<()> {
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        sqlx::query(
            "UPDATE sms.outbound SET status = 'failed', last_error = $2, updated_at = now() WHERE env_id = $1 AND id = $3",
        )
        .bind(env_id)
        .bind(error)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let _ = crate::handlers::emit_event_in_tx(
            &mut tx,
            env_id,
            &state.config.stream_family,
            "sentin8:sms:message:failed",
            &serde_json::json!({
                "message_id": id,
                "status": "failed",
                "error": error,
            }),
            None,
            Some("sentin8:sms"),
        )
        .await;
        tx.commit().await?;
        Ok(())
    }

    async fn schedule_retry(
        state: &AppState,
        env_id: Uuid,
        _modem_id: Uuid,
        id: Uuid,
        attempts: i32,
        error: &str,
    ) -> anyhow::Result<()> {
        let next = next_retry_at(attempts, chrono::Utc::now());
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        sqlx::query(
            "UPDATE sms.outbound SET status = 'queued', next_retry_at = $2, last_error = $3, updated_at = now() WHERE env_id = $1 AND id = $4",
        )
        .bind(env_id)
        .bind(next)
        .bind(error)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Handle buffered URCs by reading the stored message or status report at
    /// the index the modem reported.
    async fn handle_urcs(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        for urc in session.drain_urcs() {
            match urc {
                Urc::NewMessage { index } => {
                    let pdu_hex = session
                        .read_message(index)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    if let Err(e) = store_inbound_pdu(state, env_id, modem_id, &pdu_hex).await {
                        tracing::warn!(error = %e, %modem_id, "sms: inbound store failed");
                    }
                    // Always delete the SIM slot after processing so a
                    // corrupt message cannot block the queue.
                    let _ = session.delete_message(index).await;
                }
                Urc::NewStatusReport { index } => {
                    let pdu_hex = session
                        .read_message(index)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let _ = apply_status_report(state, env_id, modem_id, &pdu_hex).await;
                    let _ = session.delete_message(index).await;
                }
                Urc::Other(_) => {}
            }
        }
        Ok(())
    }

    /// The stored-message recovery scan (`AT+CMGL=4`): read every message on
    /// the SIM, decode it, store/dedupe, and delete it.
    async fn scan_stored(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        let stored = session
            .list_messages()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        for (index, pdu_hex) in stored {
            match pdu::decode_deliver(&pdu_hex) {
                Ok(_) => {
                    if let Err(e) = store_inbound_pdu(state, env_id, modem_id, &pdu_hex).await {
                        tracing::warn!(error = %e, %modem_id, "sms: stored inbound store failed");
                    }
                }
                Err(_) => {
                    // Not a DELIVER - try a status report.
                    let _ = apply_status_report(state, env_id, modem_id, &pdu_hex).await;
                }
            }
            let _ = session.delete_message(index).await;
        }
        Ok(())
    }

    /// Store one inbound DELIVER PDU: single part, or stage/reassemble a
    /// concatenated message.
    async fn store_inbound_pdu(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        pdu_hex: &str,
    ) -> anyhow::Result<()> {
        let deliver = pdu::decode_deliver(pdu_hex).map_err(|e| anyhow::anyhow!("{e}"))?;
        let scts = deliver
            .scts
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|t| t.with_timezone(&chrono::Utc));
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;

        let Some(concat) = deliver.concat else {
            // Single part: store it once (dedupe on sender + scts + body).
            let dedupe_key = format!(
                "single:{}:{}:{}",
                deliver.from,
                deliver.scts.as_deref().unwrap_or(""),
                deliver.body
            );
            let inserted: Option<Uuid> = sqlx::query_scalar(
                r#"INSERT INTO sms.inbound
                       (env_id, modem_id, from_msisdn, to_msisdn, body, encoding,
                        parts_total, dedupe_key, tp_scts, raw_pdu)
                   VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $8, $9)
                   ON CONFLICT (env_id, modem_id, dedupe_key) DO NOTHING
                   RETURNING id"#,
            )
            .bind(env_id)
            .bind(modem_id)
            .bind(&deliver.from)
            .bind(&deliver.to)
            .bind(&deliver.body)
            .bind(deliver.encoding)
            .bind(&dedupe_key)
            .bind(scts)
            .bind(pdu_hex)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(id) = inserted {
                let _ = crate::handlers::emit_event_in_tx(
                    &mut tx,
                    env_id,
                    &state.config.stream_family,
                    "sentin8:sms:message:received",
                    &serde_json::json!({
                        "message_id": id,
                        "modem_id": modem_id,
                        "peer_msisdn": deliver.from,
                        "body": deliver.body,
                        "encoding": deliver.encoding,
                        "parts_total": 1,
                        "status": "received",
                    }),
                    None,
                    Some("sentin8:sms"),
                )
                .await;
            }
            tx.commit().await?;
            return Ok(());
        };

        // Concatenated: stage this part, then reassemble when complete.
        let part_key = format!(
            "{}:{}:{}:{}:{}",
            deliver.from,
            deliver.scts.as_deref().unwrap_or(""),
            concat.reference,
            concat.seq,
            concat.total
        );
        sqlx::query(
            r#"INSERT INTO sms.inbound_parts
                   (env_id, modem_id, from_msisdn, to_msisdn, body, encoding,
                    part_ref, part_seq, parts_total, tp_scts, dedupe_key, raw_pdu)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
               ON CONFLICT (env_id, modem_id, dedupe_key) DO NOTHING"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(&deliver.from)
        .bind(&deliver.to)
        .bind(&deliver.body)
        .bind(deliver.encoding)
        .bind(i32::from(concat.reference))
        .bind(i32::from(concat.seq))
        .bind(i32::from(concat.total))
        .bind(scts)
        .bind(&part_key)
        .bind(pdu_hex)
        .execute(&mut *tx)
        .await?;

        // Count distinct sequences for this reference; when all arrived,
        // assemble in order.
        let count: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(DISTINCT part_seq) FROM sms.inbound_parts
                WHERE env_id = $1 AND modem_id = $2 AND from_msisdn = $3
                  AND part_ref = $4 AND parts_total = $5"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(&deliver.from)
        .bind(i32::from(concat.reference))
        .bind(i32::from(concat.total))
        .fetch_one(&mut *tx)
        .await?;
        if count == i64::from(concat.total) {
            let seqs: Vec<(i32, String, String)> = sqlx::query_as(
                r#"SELECT part_seq, body, encoding FROM sms.inbound_parts
                    WHERE env_id = $1 AND modem_id = $2 AND from_msisdn = $3
                      AND part_ref = $4 AND parts_total = $5
                    ORDER BY part_seq ASC"#,
            )
            .bind(env_id)
            .bind(modem_id)
            .bind(&deliver.from)
            .bind(i32::from(concat.reference))
            .bind(i32::from(concat.total))
            .fetch_all(&mut *tx)
            .await?;
            let body: String = seqs.iter().map(|(_, b, _)| b.as_str()).collect();
            let encoding = seqs.first().map(|(_, _, e)| e.as_str()).unwrap_or("gsm7");
            let dedupe_key = format!(
                "concat:{}:{}:{}",
                deliver.from,
                deliver.scts.as_deref().unwrap_or(""),
                concat.reference
            );
            let inserted: Option<Uuid> = sqlx::query_scalar(
                r#"INSERT INTO sms.inbound
                       (env_id, modem_id, from_msisdn, to_msisdn, body, encoding,
                        parts_total, dedupe_key, tp_scts, raw_pdu)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                   ON CONFLICT (env_id, modem_id, dedupe_key) DO NOTHING
                   RETURNING id"#,
            )
            .bind(env_id)
            .bind(modem_id)
            .bind(&deliver.from)
            .bind(&deliver.to)
            .bind(&body)
            .bind(encoding)
            .bind(i32::from(concat.total))
            .bind(&dedupe_key)
            .bind(scts)
            .bind(pdu_hex)
            .fetch_optional(&mut *tx)
            .await?;
            sqlx::query(
                r#"DELETE FROM sms.inbound_parts
                    WHERE env_id = $1 AND modem_id = $2 AND from_msisdn = $3
                      AND part_ref = $4 AND parts_total = $5"#,
            )
            .bind(env_id)
            .bind(modem_id)
            .bind(&deliver.from)
            .bind(i32::from(concat.reference))
            .bind(i32::from(concat.total))
            .execute(&mut *tx)
            .await?;
            if let Some(id) = inserted {
                let _ = crate::handlers::emit_event_in_tx(
                    &mut tx,
                    env_id,
                    &state.config.stream_family,
                    "sentin8:sms:message:received",
                    &serde_json::json!({
                        "message_id": id,
                        "modem_id": modem_id,
                        "peer_msisdn": deliver.from,
                        "body": body,
                        "encoding": encoding,
                        "parts_total": concat.total,
                        "status": "received",
                    }),
                    None,
                    Some("sentin8:sms"),
                )
                .await;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// Apply a status report: match the part by (modem, to, TP-MR) and move
    /// every part to a terminal state when they all resolved.
    async fn apply_status_report(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        pdu_hex: &str,
    ) -> anyhow::Result<()> {
        let report = match pdu::decode_status_report(pdu_hex) {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, %modem_id, "sms: undecodable status report");
                return Ok(());
            }
        };
        let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id)
            .await
            .map_err(|(_, m)| anyhow::anyhow!(m))?;
        // Find the outbound message whose part_refs carries this TP-MR for
        // this destination.
        let candidates: Vec<(Uuid, serde_json::Value)> = sqlx::query_as(
            r#"SELECT id, part_refs FROM sms.outbound
                WHERE env_id = $1 AND modem_id = $2 AND to_msisdn = $3
                  AND status = 'sent'"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(&report.to)
        .fetch_all(&mut *tx)
        .await?;
        for (id, refs_value) in candidates {
            let mut refs: Vec<crate::handlers::PartRef> =
                serde_json::from_value(refs_value).unwrap_or_default();
            let mut matched = false;
            let mut all_resolved = true;
            for r in refs.iter_mut() {
                if r.mr == Some(i32::from(report.message_reference)) && r.status == "submitted" {
                    r.status = report.outcome.to_string();
                    matched = true;
                }
                if r.status == "submitted" {
                    all_resolved = false;
                }
            }
            if !matched {
                continue;
            }
            let new_status = if all_resolved {
                match report.outcome {
                    "delivered" => "delivered",
                    _ => "failed",
                }
            } else {
                "sent"
            };
            sqlx::query(
                "UPDATE sms.outbound SET part_refs = $2, status = $3, updated_at = now() WHERE env_id = $1 AND id = $4",
            )
            .bind(env_id)
            .bind(serde_json::to_value(&refs).unwrap_or(serde_json::Value::Null))
            .bind(new_status)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            if new_status != "sent" {
                let event_type = if new_status == "delivered" {
                    "sentin8:sms:message:delivered"
                } else {
                    "sentin8:sms:message:failed"
                };
                let _ = crate::handlers::emit_event_in_tx(
                    &mut tx,
                    env_id,
                    &state.config.stream_family,
                    event_type,
                    &serde_json::json!({
                        "message_id": id,
                        "status": new_status,
                        "status_code": report.status_code,
                    }),
                    None,
                    Some("sentin8:sms"),
                )
                .await;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn renew_lease(
        pool: &PgPool,
        env_id: Uuid,
        modem_id: Uuid,
        owner: &str,
        ttl_secs: i64,
    ) -> anyhow::Result<bool> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query(
            r#"UPDATE sms.modems
                  SET lease_expires_at = now() + make_interval(secs => $3)
                WHERE env_id = $1 AND id = $2 AND lease_owner = $4"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(ttl_secs)
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    async fn release_lease(
        pool: &PgPool,
        env_id: Uuid,
        modem_id: Uuid,
        owner: &str,
    ) -> anyhow::Result<()> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE sms.modems SET lease_owner = NULL, lease_expires_at = NULL WHERE env_id = $1 AND id = $2 AND lease_owner = $3",
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn modem_enabled(pool: &PgPool, env_id: Uuid, modem_id: Uuid) -> anyhow::Result<bool> {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await?;
        let enabled: Option<bool> =
            sqlx::query_scalar("SELECT is_enabled FROM sms.modems WHERE env_id = $1 AND id = $2")
                .bind(env_id)
                .bind(modem_id)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(enabled.unwrap_or(false))
    }

    async fn mark_healthy(pool_state: &AppState, env_id: Uuid, modem_id: Uuid, info: &ModemInfo) {
        let mut tx = match pool_state.pool.begin().await {
            Ok(tx) => tx,
            Err(_) => return,
        };
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        let _ = sqlx::query(
            r#"UPDATE sms.modems
                  SET health = 'healthy', signal_dbm = $3, last_error = NULL,
                      last_probe_at = now(), updated_at = now()
                WHERE env_id = $1 AND id = $2"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(info.signal_dbm)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }

    async fn mark_health(
        state: &AppState,
        env_id: Uuid,
        modem_id: Uuid,
        health: &str,
        error: Option<&str>,
    ) {
        let mut tx = match state.pool.begin().await {
            Ok(tx) => tx,
            Err(_) => return,
        };
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        let _ = sqlx::query(
            r#"UPDATE sms.modems
                  SET health = $3, last_error = $4, last_probe_at = now(), updated_at = now()
                WHERE env_id = $1 AND id = $2"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(health)
        .bind(error)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_curve_matches_the_design() {
        let now = chrono::Utc::now();
        assert_eq!(next_retry_at(0, now) - now, chrono::Duration::seconds(1));
        assert_eq!(next_retry_at(1, now) - now, chrono::Duration::seconds(5));
        assert_eq!(next_retry_at(2, now) - now, chrono::Duration::seconds(30));
        assert_eq!(next_retry_at(3, now) - now, chrono::Duration::seconds(120));
        assert_eq!(next_retry_at(4, now) - now, chrono::Duration::seconds(600));
        assert_eq!(next_retry_at(9, now) - now, chrono::Duration::seconds(600));
    }
}
