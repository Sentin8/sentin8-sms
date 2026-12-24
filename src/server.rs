// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Axum server setup for Sentin8:SMS.

use std::sync::Arc;

use axum::routing::{get, post};

use crate::handlers::{self, AppState};

/// Build state (`DESIGN.md` §2).
///
/// The shell owns the pool, the TLS posture, the middleware stack and the boot
/// sequence; this supplies the state SMS needs and spawns the modem worker.
///
/// # Errors
///
/// Returns the error from any boot step the shell surfaces.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let config = crate::config::SmsConfig::from_env();

    // Certificate-first authorization needs the workload map. Fail-open with a
    // warning on an unreachable Valkey at boot, mirroring every other service:
    // the bearer path keeps serving, and certificate-workload calls fail closed
    // until the next boot rather than the service refusing to start.
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("sentin8:sms").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "sms: workload registry map unavailable at boot - certificate-workload calls \
                     fail-closed until next boot"
                );
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("sentin8:sms")
            }
        };

    // Shield (shell-owned boot): consume the engine the shell booted in step 8.
    let policy_engine = core.admin.policy.clone();

    let state = AppState {
        config: Arc::new(config.clone()),
        pool: core.pool.clone(),
        workload_registry,
        policy: policy_engine.clone(),
        admin: sentin8::shield::admin::SharedAdminState {
            service: "sentin8:sms".to_string(),
            pool: core.pool.clone(),
            policy: policy_engine,
            auth_client: Arc::new(config.auth_client.clone()),
        },
    };

    // The modem supervisor owns every modem on this host: it claims leases,
    // spawns per-modem workers, and runs the status-report deadline and
    // retention sweeps.
    crate::worker::spawn(state.clone());

    Ok(state)
}

/// Add this service's routes onto the shell-provided router.
pub fn routes(
    router: axum::Router<crate::handlers::AppState>,
) -> axum::Router<crate::handlers::AppState> {
    router
        .route("/v1/health", get(handlers::health))
        .route("/v1/send", post(handlers::send_message))
        .route("/v1/messages", get(handlers::list_messages))
        .route("/v1/messages/{id}", get(handlers::get_message))
        .route("/v1/inbound", get(handlers::list_inbound))
        // ── Operator surface (SDUI, DESIGN.md §4) ─────────────────────
        .route("/v1/admin/ui/{*page}", get(crate::admin_ui::get_admin_ui))
        // Literal mutation routes registered before the /v1/admin/{resource}
        // catch-all so axum matches them first.
        .route(
            "/v1/admin/modems",
            axum::routing::post(crate::admin_ui::admin_upsert_modem)
                .get(crate::admin_ui::get_admin_data_modems),
        )
        .route(
            "/v1/admin/modems/probe",
            post(crate::admin_ui::admin_probe_modem),
        )
        .route("/v1/admin/{resource}", get(crate::admin_ui::get_admin_data))
        // ── Shield policy admin API (shared implementation) ─────────────
        .route(
            "/v1/admin/policy-sets",
            get(sentin8::shield::admin::list_policy_sets::<handlers::AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(sentin8::shield::admin::get_policy_set::<handlers::AppState>)
                .put(sentin8::shield::admin::put_policy_set::<handlers::AppState>)
                .delete(sentin8::shield::admin::delete_policy_set::<handlers::AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(sentin8::shield::admin::test_policy_set::<handlers::AppState>),
        )
        .route(
            "/v1/admin/policy-sets/enforce",
            post(sentin8::shield::admin::admin_enforce_policy_set::<handlers::AppState>),
        )
        .route(
            "/v1/admin/policy-sets/shadow",
            post(sentin8::shield::admin::admin_shadow_policy_set::<handlers::AppState>),
        )
        .route(
            "/v1/admin/policy-sets/disable",
            post(sentin8::shield::admin::admin_disable_policy_set::<handlers::AppState>),
        )
        .route(
            "/v1/admin/relations",
            get(sentin8::shield::admin::list_relations::<handlers::AppState>)
                .put(sentin8::shield::admin::put_relation::<handlers::AppState>)
                .delete(sentin8::shield::admin::delete_relation::<handlers::AppState>),
        )
        .route(
            "/v1/admin/relations/check",
            get(sentin8::shield::admin::check_relation::<handlers::AppState>),
        )
        .route(
            "/v1/admin/attributes",
            get(sentin8::shield::admin::list_attributes::<handlers::AppState>)
                .put(sentin8::shield::admin::put_attribute::<handlers::AppState>)
                .delete(sentin8::shield::admin::delete_attribute::<handlers::AppState>),
        )
}

/// Shared policy-admin surface accessor.
impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}
