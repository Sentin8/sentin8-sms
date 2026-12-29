// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:SMS operator surface - SDUI page and data definitions
//! (`DESIGN.md` §4).
//!
//! Sentin8:Dash is a pure rendering host: it knows nothing about sms. The
//! service describes its own admin pages here, Dash paints them, and the
//! sidebar entries are published by `admin_ui` in the service registration so
//! `vertical enroll` writes them.
//!
//! Every page reads through an explicit tenant transaction. The RLS context is
//! transaction-local (`set_config(..., true)`), so a query issued outside the
//! transaction that set it would be denied by row-level security.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use sentin8::sdui::page::*;
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::*;
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::handlers::AppState;

/// Resolve the effective env for an admin read.
#[derive(Deserialize, Default, utoipa::IntoParams, utoipa::ToSchema)]
pub struct TargetEnvQuery {
    /// Target environment for a cross-env admin read.
    #[serde(default)]
    target_env_id: Option<String>,
}

fn resolve_env_id(
    headers: &HeaderMap,
    q: &TargetEnvQuery,
    a: &crate::auth::AuthContext,
) -> Result<Uuid, (StatusCode, String)> {
    let requested = q
        .target_env_id
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok())
        .or_else(|| {
            headers
                .get("x-sentin8-env-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| Uuid::parse_str(s).ok())
        });
    let token_env = a.env_id();
    match requested {
        Some(env) if env != token_env => {
            if a.has_scope("sentin8:sys:admin")
                || a.has_scope("sentin8:sys:env:admin")
                || a.has_scope("sentin8:sys:org:admin")
            {
                Ok(env)
            } else {
                Err((
                    StatusCode::FORBIDDEN,
                    "caller has no role in the target environment".into(),
                ))
            }
        }
        _ => Ok(token_env),
    }
}

/// Scopes that may READ the operator surface.
const READ_SCOPES: &[&str] = &[
    "sentin8:sms:read",
    "sentin8:sms:write",
    "sentin8:sms:admin",
    "sentin8:sms:modem:read",
    "sentin8:sms:message:read",
    "sentin8:sys:admin",
    "sentin8:sys:org:admin",
    "sentin8:sys:env:admin",
];

/// Scopes that may MUTATE through the operator surface.
const WRITE_SCOPES: &[&str] = &[
    "sentin8:sms:write",
    "sentin8:sms:admin",
    "sentin8:sms:modem:write",
    "sentin8:sys:admin",
    "sentin8:sys:org:admin",
    "sentin8:sys:env:admin",
];

/// `GET /v1/admin/ui/{page}` - SDUI page definitions.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(
        ("page" = String, Path, description = "SDUI page name"),
        ("target_env_id" = Option<String>, Query, description = "Target env (RLS context)")
    ),
    responses(
        (status = 200, description = "SDUI page definition (rendered by Sentin8:Dash)", body = sentin8::sdui::response::AdminUiResponse),
        (status = 403, description = "Caller lacks an sms read/admin scope"),
        (status = 404, description = "Unknown page"),
    ),
    security(("sentin8:sms:admin" = [])),
    tag = "admin-ui",
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
    Query(q): Query<TargetEnvQuery>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    a.require_any_scope(READ_SCOPES)?;
    let _ = resolve_env_id(&headers, &q, &a)?;
    let def = match page.as_str() {
        "overview" => AdminPage::new("SMS Overview")
            .widget(card(
                "Self-Hosted SMS",
                "SMS messages are delivered over GSM modems owned by this environment: USB serial or a TCP AT bridge. Each modem is driven by exactly one worker instance; outbound messages are queued, retried, and correlated with SMSC status reports; inbound messages are stored and emitted as platform events.",
            ))
            .build(),
        "modems" => AdminPage::new("Modems")
            .widget(table_with_actions(
                vec![
                    col_s("name", "Name", true),
                    col_s("transport", "Transport", true),
                    col_s("target", "Target", true),
                    col_s("health", "Health", true),
                    col_s("signal_dbm", "Signal (dBm)", true),
                ],
                "/modems",
                vec![row_action_post("Probe", "modems/probe")],
            ))
            .build(),
        "inbound" => AdminPage::new("Inbound SMS")
            .widget(table_with_actions(
                vec![
                    col_s("from_msisdn", "From", true),
                    col_s("body", "Body", true),
                    col_s("parts_total", "Parts", true),
                    col_s("received_at", "Received", true),
                ],
                "/inbound",
                vec![],
            ))
            .build(),
        "outbound" => AdminPage::new("Outbound SMS")
            .widget(table_with_actions(
                vec![
                    col_s("to_msisdn", "To", true),
                    col_s("status", "Status", true),
                    col_s("parts_sent", "Parts", true),
                    col_s("updated_at", "Updated", true),
                ],
                "/outbound",
                vec![row_action_post("Retry", "outbound/retry")],
            ))
            .build(),
        "settings" => AdminPage::new("SMS Settings")
            .widget(card(
                "Configuration",
                "Retry budget, lease lifetime, send pacing, scan interval, report deadline, queue cap, and retention window are environment variables on the SMS service (SENTIN8_SMS_*). A modem's PIN is a secret reference (secrets://...) resolved at session initialization - never a literal.",
            ))
            .build(),
        p if sentin8::sdui::policy_page("sentin8:sms", p).is_some() => {
            sentin8::sdui::policy_page("sentin8:sms", p)
                .expect("policy_page checked in guard")
                .build()
        }
        _ => {
            return Err((StatusCode::NOT_FOUND, format!("Unknown admin UI page: {page}")));
        }
    };
    Ok(Json(AdminUiResponse::page(def)))
}

/// `GET /v1/admin/{resource}` - returns admin data rows for SDUI tables.
#[utoipa::path(
    get,
    path = "/v1/admin/{resource}",
    params(
        ("resource" = String, Path, description = "Admin data resource"),
        ("target_env_id" = Option<String>, Query, description = "Target env (RLS context)")
    ),
    responses(
        (status = 200, description = "The resource's rows for the SDUI table", body = sentin8::sdui::policy_pages::AdminDataRows),
        (status = 403, description = "Caller lacks an sms read/admin scope"),
        (status = 404, description = "Unknown resource"),
    ),
    security(("sentin8:sms:admin" = [])),
    tag = "admin-ui",
)]
pub async fn get_admin_data(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TargetEnvQuery>,
    Path(resource): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    admin_data(state, headers, q, resource).await
}

/// GET alias for `/v1/admin/modems` - the POST-only literal on the same path
/// shadows the `/v1/admin/{resource}` catch-all for GET requests (axum returns
/// 405 instead of falling through), so the data read must be registered
/// explicitly.
#[utoipa::path(
    get,
    path = "/v1/admin/modems",
    params(("target_env_id" = Option<String>, Query, description = "Target env (RLS context)")),
    responses(
        (status = 200, description = "The modems rows for the SDUI table", body = sentin8::sdui::policy_pages::AdminDataRows),
        (status = 403, description = "Caller lacks an sms read/admin scope"),
    ),
    security(("sentin8:sms:admin" = [])),
    tag = "admin-ui",
)]
pub async fn get_admin_data_modems(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TargetEnvQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    admin_data(state, headers, q, "modems".to_string()).await
}

async fn admin_data(
    state: AppState,
    headers: HeaderMap,
    q: TargetEnvQuery,
    resource: String,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    a.require_any_scope(READ_SCOPES)?;
    let env_uuid = resolve_env_id(&headers, &q, &a)?;
    let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_uuid).await?;
    let rows: Vec<serde_json::Value> = match resource.as_str() {
        "modems" => {
            let recs: Vec<(
                Uuid,
                String,
                String,
                Option<String>,
                Option<String>,
                String,
                Option<i32>,
                String,
                Option<String>,
            )> = sqlx::query_as(
                r#"SELECT id, name, transport, device_path, tcp_addr, health,
                          signal_dbm, host, last_error
                     FROM sms.modems WHERE env_id = $1
                    ORDER BY priority ASC, name ASC LIMIT 200"#,
            )
            .bind(env_uuid)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
            recs.iter()
                .map(
                    |(id, name, transport, device, tcp, health, signal, host, err)| {
                        let target = match transport.as_str() {
                            "serial" => device.clone().unwrap_or_default(),
                            _ => tcp.clone().unwrap_or_default(),
                        };
                        serde_json::json!({
                            "id": id,
                            "name": name,
                            "transport": transport,
                            "target": target,
                            "host": host,
                            "health": health,
                            "signal_dbm": signal,
                            "last_error": err,
                        })
                    },
                )
                .collect()
        }
        "inbound" => {
            let recs: Vec<(Uuid, String, String, i32, chrono::DateTime<chrono::Utc>)> =
                sqlx::query_as(
                    r#"SELECT id, from_msisdn, body, parts_total, received_at
                         FROM sms.inbound WHERE env_id = $1
                        ORDER BY received_at DESC LIMIT 200"#,
                )
                .bind(env_uuid)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
            recs.iter()
                .map(|(id, from, body, parts, received_at)| {
                    serde_json::json!({
                        "id": id,
                        "from_msisdn": from,
                        "body": body,
                        "parts_total": parts,
                        "received_at": received_at.to_rfc3339(),
                    })
                })
                .collect()
        }
        "outbound" => {
            let recs: Vec<(Uuid, String, String, i32, chrono::DateTime<chrono::Utc>)> =
                sqlx::query_as(
                    r#"SELECT id, to_msisdn, status, parts_sent, updated_at
                         FROM sms.outbound WHERE env_id = $1
                        ORDER BY updated_at DESC LIMIT 200"#,
                )
                .bind(env_uuid)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
            recs.iter()
                .map(|(id, to, status, parts_sent, updated_at)| {
                    serde_json::json!({
                        "id": id,
                        "to_msisdn": to,
                        "status": status,
                        "parts_sent": parts_sent,
                        "updated_at": updated_at.to_rfc3339(),
                    })
                })
                .collect()
        }
        _ => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("Unknown admin resource: {resource}"),
            ));
        }
    };
    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
    Ok(Json(serde_json::Value::Array(rows)))
}

// ── Modem admin mutation ───────────────────────────────────────────────────

/// Create/update modem body (POST alias for the SDUI renderer).
#[derive(Debug, Deserialize, ToSchema)]
pub struct AdminModemRequest {
    /// Existing modem id (`None` creates a new modem).
    #[serde(default)]
    pub id: Option<String>,
    /// Modem name (unique per environment).
    pub name: String,
    /// `serial` | `tcp`.
    pub transport: String,
    /// Serial device path (serial modems).
    #[serde(default)]
    pub device_path: Option<String>,
    /// Baud rate (serial modems; default 115200).
    #[serde(default)]
    pub baud: Option<i32>,
    /// TCP AT bridge address (tcp modems).
    #[serde(default)]
    pub tcp_addr: Option<String>,
    /// Owning machine for a serial modem (`SENTIN8_CAPTAIN_LOCAL_IP`).
    #[serde(default)]
    pub host: Option<String>,
    /// Secret reference for the SIM PIN.
    #[serde(default)]
    pub pin_ref: Option<String>,
    /// Whether the modem is enabled.
    #[serde(default)]
    pub is_enabled: Option<bool>,
    /// Selection priority (lower wins).
    #[serde(default)]
    pub priority: Option<i32>,
}

/// Modem admin mutation response.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct AdminModemResponse {
    /// Modem row id.
    pub id: Uuid,
    /// Stored name.
    pub name: String,
}

/// `POST /v1/admin/modems` - create or update a modem.
///
/// A `pin_ref` is validated to be a secret reference; a literal PIN is
/// rejected (secret-reference-only rule, `DESIGN.md` §5).
#[utoipa::path(
    post,
    path = "/v1/admin/modems",
    request_body = AdminModemRequest,
    responses(
        (status = 200, description = "Modem created or updated", body = AdminModemResponse),
        (status = 400, description = "Invalid modem configuration"),
        (status = 403, description = "Caller lacks sentin8:sms:modem:write"),
    ),
    security(("sentin8:sms:admin" = [])),
    tag = "admin-ui",
)]
pub async fn admin_upsert_modem(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<AdminModemRequest>,
) -> Result<Json<AdminModemResponse>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    a.require_any_scope(WRITE_SCOPES)?;
    let env_id = a.env_id();

    if !matches!(req.transport.as_str(), "serial" | "tcp") {
        return Err((
            StatusCode::BAD_REQUEST,
            "transport must be serial or tcp".into(),
        ));
    }
    if req.name.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "name is required".into()));
    }
    // A PIN is a secret reference, never a literal.
    if let Some(pin_ref) = req.pin_ref.as_deref().filter(|r| !r.is_empty()) {
        if !pin_ref.contains("://") {
            return Err((
                StatusCode::BAD_REQUEST,
                "pin_ref must be a secret reference (scheme://...), never a literal PIN".into(),
            ));
        }
    }
    // Modem targets are validated at registration (DESIGN.md §5,
    // hardening §3.22.2): a serial path must sit under the device root and
    // a TCP bridge must resolve to an admitted address, so a tenant admin
    // cannot point the worker at an arbitrary host file or interior address.
    match req.transport.as_str() {
        "serial" => {
            let path = req
                .device_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "serial modem needs a device_path".to_string(),
                    )
                })?;
            crate::transport::validate_device_path(path)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        "tcp" => {
            let addr = req
                .tcp_addr
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "tcp modem needs a tcp_addr".to_string(),
                    )
                })?;
            crate::transport::validate_tcp_addr(addr)
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        _ => unreachable!("transport checked above"),
    }
    let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id).await?;
    let id = match req.id.as_deref().and_then(|s| Uuid::parse_str(s).ok()) {
        Some(id) => {
            let res = sqlx::query(
                r#"UPDATE sms.modems
                      SET name = $3, transport = $4, device_path = $5, baud = $6,
                          tcp_addr = $7, host = $8, pin_ref = $9,
                          is_enabled = COALESCE($10, is_enabled),
                          priority = COALESCE($11, priority), updated_at = now()
                    WHERE env_id = $1 AND id = $2"#,
            )
            .bind(env_id)
            .bind(id)
            .bind(req.name.trim())
            .bind(&req.transport)
            .bind(req.device_path.as_deref())
            .bind(req.baud.unwrap_or(115200))
            .bind(req.tcp_addr.as_deref())
            .bind(req.host.as_deref().unwrap_or(""))
            .bind(req.pin_ref.as_deref())
            .bind(req.is_enabled)
            .bind(req.priority)
            .execute(&mut *tx)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("db error: {e}")))?;
            if res.rows_affected() == 0 {
                return Err((StatusCode::NOT_FOUND, "unknown modem".into()));
            }
            id
        }
        None => {
            let id: Uuid = sqlx::query_scalar(
                r#"INSERT INTO sms.modems
                       (env_id, name, transport, device_path, baud, tcp_addr, host,
                        pin_ref, is_enabled, priority)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE($9, false), COALESCE($10, 100))
                   RETURNING id"#,
            )
            .bind(env_id)
            .bind(req.name.trim())
            .bind(&req.transport)
            .bind(req.device_path.as_deref())
            .bind(req.baud.unwrap_or(115200))
            .bind(req.tcp_addr.as_deref())
            .bind(req.host.as_deref().unwrap_or(""))
            .bind(req.pin_ref.as_deref())
            .bind(req.is_enabled)
            .bind(req.priority)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("db error: {e}")))?;
            id
        }
    };
    // Audit: a modem mutation is a privileged configuration change.
    let _ = sentin8::audit::journal_insert(
        &mut *tx,
        &sentin8::audit::AuditEvent {
            id: Uuid::new_v4(),
            service: "sentin8:sms".into(),
            action: sentin8::audit::AuditAction::Update,
            resource_type: "modem".into(),
            resource_id: id.to_string(),
            actor_id: a.sub().to_string(),
            actor_type: "system_user".into(),
            org_id: Uuid::nil(),
            env_id,
            application_id: None,
            severity: sentin8::audit::AuditSeverity::Info,
            timestamp: chrono::Utc::now(),
            correlation_id: Uuid::new_v4().to_string(),
            message: format!("modem {} configured", req.name.trim()),
            before: None,
            after: None,
            details: Some(
                serde_json::json!({ "name": req.name.trim(), "transport": req.transport }),
            ),
        },
    )
    .await;
    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
    Ok(Json(AdminModemResponse {
        id,
        name: req.name.trim().to_string(),
    }))
}

/// Probe request body (POST alias).
#[derive(Debug, Deserialize, ToSchema)]
pub struct AdminProbeRequest {
    /// The modem id to probe.
    pub id: String,
}

/// Probe response.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct AdminProbeResponse {
    /// The modem id.
    pub id: Uuid,
    /// Resulting health status.
    pub health: String,
}

/// `POST /v1/admin/modems/probe` - clear a modem's error so the worker
/// reconnects and re-reads its status at the next opportunity.
#[utoipa::path(
    post,
    path = "/v1/admin/modems/probe",
    request_body = AdminProbeRequest,
    responses(
        (status = 200, description = "Probe requested", body = AdminProbeResponse),
        (status = 404, description = "Unknown modem"),
    ),
    security(("sentin8:sms:admin" = [])),
    tag = "admin-ui",
)]
pub async fn admin_probe_modem(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<AdminProbeRequest>,
) -> Result<Json<AdminProbeResponse>, (StatusCode, String)> {
    let a = crate::auth::verify_cert_or_token(&state.workload_registry, &state.config, &headers)
        .await?;
    a.require_any_scope(WRITE_SCOPES)?;
    let env_id = a.env_id();
    let id = Uuid::parse_str(&req.id)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid modem id".into()))?;
    let mut tx = crate::handlers::begin_tenant_tx(&state.pool, env_id).await?;
    // Clearing last_error and releasing a stale lease makes the worker
    // reconnect and query status on its next tick.
    let res = sqlx::query(
        r#"UPDATE sms.modems
              SET last_error = NULL,
                  lease_owner = CASE WHEN lease_expires_at IS NULL OR lease_expires_at < now()
                                     THEN NULL ELSE lease_owner END,
                  lease_expires_at = CASE WHEN lease_expires_at IS NULL OR lease_expires_at < now()
                                     THEN NULL ELSE lease_expires_at END,
                  updated_at = now()
            WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
    if res.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "unknown modem".into()));
    }
    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db error: {e}")))?;
    Ok(Json(AdminProbeResponse {
        id,
        health: "probing".into(),
    }))
}

// ── Local SDUI widget helpers ──────────────────────────────────────────────

fn col_s(key: &str, label: &str, sortable: bool) -> WidgetDataTableColumn {
    WidgetDataTableColumn {
        key: key.into(),
        label: label.into(),
        sortable,
        width: None,
        format: None,
    }
}
fn table_with_actions(
    columns: Vec<WidgetDataTableColumn>,
    endpoint: &str,
    row_actions: Vec<WidgetButton>,
) -> SduiWidget {
    SduiWidget::DataTable(WidgetDataTable {
        columns,
        data_endpoint: endpoint.into(),
        sortable: true,
        filterable: true,
        page_size: 20,
        empty_message: Some("No rows yet.".into()),
        row_link: None,
        row_actions,
    })
}
fn row_action_post(label: &str, endpoint: &str) -> WidgetButton {
    WidgetButton {
        label: label.into(),
        button_type: ButtonType::Primary,
        route: None,
        endpoint: Some(endpoint.into()),
        icon: None,
    }
}
fn card(title: &str, body: &str) -> SduiWidget {
    SduiWidget::Card(WidgetCard {
        title: Some(title.into()),
        subtitle: None,
        children: vec![SduiWidget::Text(WidgetText {
            text: body.into(),
            text_type: WidgetTextType::Body,
            align: TextAlign::Left,
            max_lines: None,
        })],
        actions: vec![],
    })
}
