// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! HTTP handlers for Sentin8:SMS (`DESIGN.md` §4).
//!
//! `POST /v1/send` is enqueue-only: it validates an enabled modem in the
//! caller's environment, encodes the body into parts, inserts a durable
//! `outbound` row, and returns 202. The per-modem worker owns the modem.
//! Tenant context is always resolved from the target env header (M2M) or the
//! token's `env_id` claim, and every query runs in an explicit transaction
//! with `sentin8_set_tenant_context` awaited on the same connection.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use utoipa::ToSchema;

use crate::config::SmsConfig;
use crate::pdu;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// Service configuration.
    pub config: Arc<SmsConfig>,
    /// Capped pool, owned by the shell.
    pub pool: sqlx::PgPool,
    /// Workload registry map for the certificate-first gate.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// Shield engine - the only access gate.
    pub policy: Arc<crate::policy::Engine>,
    /// Shared Sentin8:Policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
}

/// Map a database error to an HTTP error.
fn db_err(e: sqlx::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}"))
}

/// Begin a transaction with the tenant RLS context set on the same
/// connection (context is transaction-local; `DESIGN.md` §5).
pub(crate) async fn begin_tenant_tx(
    pool: &sqlx::PgPool,
    env_id: uuid::Uuid,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, (StatusCode, String)> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    Ok(tx)
}

/// Emit an event through the shared outbox helper inside `tx`, so the event
/// commits with the domain change or not at all (`DESIGN.md` §4).
pub(crate) async fn emit_event_in_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    env_id: uuid::Uuid,
    stream_family: &str,
    event_type: &str,
    payload: &serde_json::Value,
    publisher_token: Option<&str>,
    publisher_subject: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    sentin8::bus::outbox::insert_outbox_row_with_publisher(
        &mut **tx,
        env_id,
        stream_family,
        event_type,
        payload,
        publisher_token,
        publisher_subject,
    )
    .await
    .map(|_| ())
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("outbox: {e}")))
}

// ── Request/response shapes ────────────────────────────────────────────────

/// `POST /v1/send` request body.
#[derive(Debug, serde::Deserialize, ToSchema)]
pub struct SendRequest {
    /// Destination MSISDN (E.164, for example `+14155550100`).
    pub to: String,
    /// Message body.
    pub body: String,
    /// Optional sender override (default: the modem's SIM number).
    #[serde(default)]
    pub from: Option<String>,
    /// Optional idempotency key (dedupes enqueue).
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Target environment, accepted only from a certificate-authenticated
    /// platform workload (the platform tenancy contract).
    #[serde(default)]
    pub env_id: Option<uuid::Uuid>,
}

/// `POST /v1/send` response body.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct SendResponse {
    /// Outbound row id.
    pub id: uuid::Uuid,
    /// Status at enqueue (`queued`, or the existing row's status on replay).
    pub status: String,
}

/// One part reference stored in `part_refs`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, ToSchema)]
pub struct PartRef {
    /// 1-based part number.
    pub part: i32,
    /// The TP-MR message reference reported by the modem.
    #[serde(default)]
    pub mr: Option<i32>,
    /// `submitted` | `delivered` | `failed` | `unknown`.
    pub status: String,
}

/// An outbound message projection.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct OutboundMessage {
    /// Row id.
    pub id: uuid::Uuid,
    /// Owning environment.
    pub env_id: uuid::Uuid,
    /// Selected modem.
    pub modem_id: Option<uuid::Uuid>,
    /// Destination MSISDN.
    pub to_msisdn: String,
    /// Sender override.
    pub from_msisdn: Option<String>,
    /// Body.
    pub body: String,
    /// `gsm7` | `ucs2`.
    pub encoding: String,
    /// Parts the message was split into.
    pub parts_total: i32,
    /// Parts submitted so far.
    pub parts_sent: i32,
    /// Per-part references.
    pub part_refs: Vec<PartRef>,
    /// Status.
    pub status: String,
    /// Attempts made.
    pub attempts: i32,
    /// Retry budget.
    pub max_attempts: i32,
    /// Last error.
    pub last_error: Option<String>,
    /// Creation timestamp (RFC 3339).
    pub created_at: String,
    /// Last update timestamp (RFC 3339).
    pub updated_at: String,
}

/// An inbound message projection.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct InboundMessage {
    /// Row id.
    pub id: uuid::Uuid,
    /// Owning environment.
    pub env_id: uuid::Uuid,
    /// Receiving modem.
    pub modem_id: uuid::Uuid,
    /// Sender MSISDN.
    pub from_msisdn: String,
    /// Destination MSISDN.
    pub to_msisdn: Option<String>,
    /// Body.
    pub body: String,
    /// `gsm7` | `ucs2`.
    pub encoding: String,
    /// Parts the message consisted of.
    pub parts_total: i32,
    /// SMSC timestamp (RFC 3339).
    pub tp_scts: Option<String>,
    /// Receipt timestamp (RFC 3339).
    pub received_at: String,
}

/// Query parameters for the message list.
#[derive(Debug, serde::Deserialize, Default, utoipa::IntoParams, utoipa::ToSchema)]
pub struct ListMessagesQuery {
    /// Optional status filter.
    #[serde(default)]
    pub status: Option<String>,
    /// Optional destination filter.
    #[serde(default)]
    pub to: Option<String>,
}

/// A list of outbound messages.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct OutboundList {
    /// Messages, newest first.
    pub messages: Vec<OutboundMessage>,
}

/// A list of inbound messages.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct InboundList {
    /// Messages, newest first.
    pub messages: Vec<InboundMessage>,
}

// ── Enqueue ───────────────────────────────────────────────────────────────

/// `POST /v1/send` - enqueue one SMS for the caller's environment.
///
/// # Errors
///
/// 401 unauthenticated, 403 missing scope, 400 invalid body/destination,
/// 503 no enabled modem in the environment or the queue is full.
#[utoipa::path(
    post,
    operation_id = "sms.message.send",
    path = "/v1/send",
    request_body = SendRequest,
    responses(
        (status = 202, description = "Message accepted for delivery", body = SendResponse),
        (status = 400, description = "Invalid request or destination"),
        (status = 403, description = "Missing sentin8:sms:message:send scope"),
        (status = 503, description = "No enabled modem, or the queue is full"),
    ),
    security(("sentin8:sms:message:send" = [])),
    tag = "messages",
)]
pub async fn send_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SendRequest>,
) -> Result<(StatusCode, Json<SendResponse>), (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    crate::policy::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("sentin8:sms:message:send"),
    )
    .await?;
    let env_id = crate::auth::resolve_message_env(req.env_id, &headers, &a)?;

    // Validate the destination and encode the body up front: a malformed
    // number or an empty body is a permanent rejection, not a queue entry.
    let idempotency_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let (encoding, parts) = pdu::encode_parts(&req.to, &req.body, 0, true)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid message: {e}")))?;

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    // Select the environment's primary enabled modem (lowest priority number
    // first, oldest first within a priority).
    let modem_id: Option<uuid::Uuid> = sqlx::query_scalar(
        r#"SELECT id FROM sms.modems
            WHERE env_id = $1 AND is_enabled = true
            ORDER BY priority ASC, created_at ASC
            LIMIT 1"#,
    )
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(modem_id) = modem_id else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "no enabled modem for this environment".to_string(),
        ));
    };

    // Backpressure: the queue for this modem is capped.
    let queued: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sms.outbound WHERE env_id = $1 AND modem_id = $2 AND status = 'queued'",
    )
    .bind(env_id)
    .bind(modem_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    if queued >= state.config.queue_max {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "send queue is full".to_string(),
        ));
    }

    let part_count = parts.len() as i32;
    let inserted: Option<uuid::Uuid> = sqlx::query_scalar(
        r#"INSERT INTO sms.outbound
               (env_id, modem_id, to_msisdn, from_msisdn, body, encoding,
                parts_total, idempotency_key, status, max_attempts)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'queued', $9)
           ON CONFLICT (env_id, idempotency_key) DO NOTHING
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .bind(&req.to)
    .bind(&req.from)
    .bind(&req.body)
    .bind(encoding.as_str())
    .bind(part_count)
    .bind(&idempotency_key)
    .bind(state.config.max_attempts)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    if let Some(id) = inserted {
        tx.commit().await.map_err(db_err)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(SendResponse {
                id,
                status: "queued".to_string(),
            }),
        ));
    }

    // Idempotent replay: return the existing row's state, never a second send.
    let existing: (uuid::Uuid, String) = sqlx::query_as(
        "SELECT id, status FROM sms.outbound WHERE env_id = $1 AND idempotency_key = $2",
    )
    .bind(env_id)
    .bind(&idempotency_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(SendResponse {
            id: existing.0,
            status: existing.1,
        }),
    ))
}

// ── Reads ─────────────────────────────────────────────────────────────────

/// Row shape for the outbound queries.
#[derive(sqlx::FromRow)]
struct OutboundRow {
    id: uuid::Uuid,
    env_id: uuid::Uuid,
    modem_id: Option<uuid::Uuid>,
    to_msisdn: String,
    from_msisdn: Option<String>,
    body: String,
    encoding: String,
    parts_total: i32,
    parts_sent: i32,
    part_refs: serde_json::Value,
    status: String,
    attempts: i32,
    max_attempts: i32,
    last_error: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl OutboundRow {
    fn projection(self) -> OutboundMessage {
        let part_refs: Vec<PartRef> = serde_json::from_value(self.part_refs).unwrap_or_default();
        OutboundMessage {
            id: self.id,
            env_id: self.env_id,
            modem_id: self.modem_id,
            to_msisdn: self.to_msisdn,
            from_msisdn: self.from_msisdn,
            body: self.body,
            encoding: self.encoding,
            parts_total: self.parts_total,
            parts_sent: self.parts_sent,
            part_refs,
            status: self.status,
            attempts: self.attempts,
            max_attempts: self.max_attempts,
            last_error: self.last_error,
            created_at: self.created_at.to_rfc3339(),
            updated_at: self.updated_at.to_rfc3339(),
        }
    }
}

const OUTBOUND_COLUMNS: &str = "id, env_id, modem_id, to_msisdn, from_msisdn, body, encoding, \
     parts_total, parts_sent, part_refs, status, attempts, max_attempts, last_error, \
     created_at, updated_at";

/// `GET /v1/messages` - list outbound messages for the caller's environment.
#[utoipa::path(
    get,
    operation_id = "sms.message.list",
    path = "/v1/messages",
    params(
        ("status" = Option<String>, Query, description = "Filter by status"),
        ("to" = Option<String>, Query, description = "Filter by destination"),
    ),
    responses(
        (status = 200, description = "Outbound messages", body = OutboundList),
        (status = 403, description = "Missing sentin8:sms:message:read scope"),
    ),
    security(("sentin8:sms:message:read" = [])),
    tag = "messages",
)]
pub async fn list_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListMessagesQuery>,
) -> Result<Json<OutboundList>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    crate::policy::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("sentin8:sms:message:read"),
    )
    .await?;
    let env_id = a.env_id();

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let sql = format!(
        "SELECT {OUTBOUND_COLUMNS} FROM sms.outbound
          WHERE env_id = $1
            AND ($2::text IS NULL OR status = $2)
            AND ($3::text IS NULL OR to_msisdn = $3)
          ORDER BY created_at DESC LIMIT 200"
    );
    let rows: Vec<OutboundRow> = sqlx::query_as(&sql)
        .bind(env_id)
        .bind(q.status.as_deref().filter(|s| !s.is_empty()))
        .bind(q.to.as_deref().filter(|s| !s.is_empty()))
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(OutboundList {
        messages: rows.into_iter().map(OutboundRow::projection).collect(),
    }))
}

/// `GET /v1/messages/{id}` - outbound message detail.
#[utoipa::path(
    get,
    operation_id = "sms.message.get",
    path = "/v1/messages/{id}",
    params(("id" = uuid::Uuid, Path, description = "Outbound message id")),
    responses(
        (status = 200, description = "Outbound message detail", body = OutboundMessage),
        (status = 404, description = "Unknown message"),
    ),
    security(("sentin8:sms:message:read" = [])),
    tag = "messages",
)]
pub async fn get_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<OutboundMessage>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    crate::policy::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("sentin8:sms:message:read"),
    )
    .await?;
    let env_id = a.env_id();

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let sql = format!("SELECT {OUTBOUND_COLUMNS} FROM sms.outbound WHERE env_id = $1 AND id = $2");
    let row: Option<OutboundRow> = sqlx::query_as(&sql)
        .bind(env_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    match row {
        Some(r) => Ok(Json(r.projection())),
        None => Err((StatusCode::NOT_FOUND, "unknown message".to_string())),
    }
}

/// Row shape for the inbound query.
#[derive(sqlx::FromRow)]
struct InboundRow {
    id: uuid::Uuid,
    env_id: uuid::Uuid,
    modem_id: uuid::Uuid,
    from_msisdn: String,
    to_msisdn: Option<String>,
    body: String,
    encoding: String,
    parts_total: i32,
    tp_scts: Option<chrono::DateTime<chrono::Utc>>,
    received_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /v1/inbound` - list inbound messages for the caller's environment.
#[utoipa::path(
    get,
    operation_id = "sms.inbound.list",
    path = "/v1/inbound",
    responses(
        (status = 200, description = "Inbound messages", body = InboundList),
        (status = 403, description = "Missing sentin8:sms:message:read scope"),
    ),
    security(("sentin8:sms:message:read" = [])),
    tag = "messages",
)]
pub async fn list_inbound(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<InboundList>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    crate::policy::require_policy(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("sentin8:sms:message:read"),
    )
    .await?;
    let env_id = a.env_id();

    let mut tx = begin_tenant_tx(&state.pool, env_id).await?;
    let rows: Vec<InboundRow> = sqlx::query_as(
        r#"SELECT id, env_id, modem_id, from_msisdn, to_msisdn, body, encoding,
                  parts_total, tp_scts, received_at
             FROM sms.inbound WHERE env_id = $1
            ORDER BY received_at DESC LIMIT 200"#,
    )
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(InboundList {
        messages: rows
            .into_iter()
            .map(|r| InboundMessage {
                id: r.id,
                env_id: r.env_id,
                modem_id: r.modem_id,
                from_msisdn: r.from_msisdn,
                to_msisdn: r.to_msisdn,
                body: r.body,
                encoding: r.encoding,
                parts_total: r.parts_total,
                tp_scts: r.tp_scts.map(|t| t.to_rfc3339()),
                received_at: r.received_at.to_rfc3339(),
            })
            .collect(),
    }))
}

// ── Health ────────────────────────────────────────────────────────────────

/// `GET /v1/health` - liveness with the binary identity (`DESIGN.md` §5).
#[utoipa::path(
    get,
    operation_id = "sms.health",
    path = "/v1/health",
    responses((status = 200, description = "Liveness (version, build, active connections)", body = sentin8::middleware::health::LiveHealth)),
    tag = "health",
)]
pub async fn health() -> Json<serde_json::Value> {
    let mut payload = serde_json::json!({
        "status": "ok",
        "service": "sentin8:sms",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    });
    if let Some(n) = sentin8::middleware::traffic_counter::process_active_connections() {
        payload["active_connections"] = serde_json::json!(n);
    }
    Json(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_ref_projection_round_trips() {
        let refs = vec![
            PartRef {
                part: 1,
                mr: Some(12),
                status: "delivered".into(),
            },
            PartRef {
                part: 2,
                mr: Some(13),
                status: "submitted".into(),
            },
        ];
        let json = serde_json::to_value(&refs).expect("serialize");
        let back: Vec<PartRef> = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].mr, Some(12));
    }
}
