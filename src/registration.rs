// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Sentin8:SMS.
//!
//! Output via `--print-registration`. The CLI runs the binary with this flag
//! and consumes the JSON to register the service in the platform database.
//! See `DESIGN.md` §4 and §5.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, M2mGrant, PgRole, PolicySetDecl, Registration, SqlMigration,
};

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "sentin8:sms:read,sentin8:sms:write,sentin8:sms:message:read,\
            sentin8:sms:message:send,sentin8:sms:modem:read,sentin8:sms:modem:write",
    role: "sentin8_sms_service",
    bypass_rls: false,
    database: "sentin8",
    cross_schema_grants: &[],
}];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:admin"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:read"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:write"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:message:read"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:message:send"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:modem:read"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:modem:write"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:policy:read"),
    AdminScope::Tuple("sentin8:sms:admin", "sentin8:sms:policy:write"),
];

const ADMIN_UI_PAGES: &[AdminUiPage] = &[
    AdminUiPage {
        route: "overview",
        label: "Overview",
        ui_endpoint: "/v1/admin/ui/overview",
        data_endpoint: "/v1/admin/overview",
        icon: "0xe899",
    },
    AdminUiPage {
        route: "modems",
        label: "Modems",
        ui_endpoint: "/v1/admin/ui/modems",
        data_endpoint: "/v1/admin/modems",
        icon: "0xe1a5",
    },
    AdminUiPage {
        route: "inbound",
        label: "Inbound",
        ui_endpoint: "/v1/admin/ui/inbound",
        data_endpoint: "/v1/admin/inbound",
        icon: "0xe8b8",
    },
    AdminUiPage {
        route: "outbound",
        label: "Outbound",
        ui_endpoint: "/v1/admin/ui/outbound",
        data_endpoint: "/v1/admin/outbound",
        icon: "0xe8b8",
    },
    AdminUiPage {
        route: "settings",
        label: "Settings",
        ui_endpoint: "/v1/admin/ui/settings",
        data_endpoint: "/v1/admin/settings",
        icon: "0xe57f",
    },
];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

/// Default declarative policy set: action-granular scope permits over the
/// live effective scope set, seeded `origin='platform'`, `mode='enforced'`.
const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "scope-mirror",
    description: "Action-granular scope permits for sentin8:sms over the live effective scope set.",
    policies: "permit(principal, action == Action::\"sentin8:sms:read\", resource) when { principal.scopes.contains(\"sentin8:sms:read\") };\npermit(principal, action == Action::\"sentin8:sms:read\", resource) when { principal.scopes.contains(\"sentin8:sms:admin\") };\npermit(principal, action == Action::\"sentin8:sms:write\", resource) when { principal.scopes.contains(\"sentin8:sms:write\") };\npermit(principal, action == Action::\"sentin8:sms:write\", resource) when { principal.scopes.contains(\"sentin8:sms:admin\") };\npermit(principal, action == Action::\"sentin8:sms:message:read\", resource) when { principal.scopes.contains(\"sentin8:sms:message:read\") };\npermit(principal, action == Action::\"sentin8:sms:message:read\", resource) when { principal.scopes.contains(\"sentin8:sms:admin\") };\npermit(principal, action == Action::\"sentin8:sms:message:send\", resource) when { principal.scopes.contains(\"sentin8:sms:message:send\") };\npermit(principal, action == Action::\"sentin8:sms:message:send\", resource) when { principal.scopes.contains(\"sentin8:sms:admin\") };\npermit(principal, action == Action::\"sentin8:sms:modem:read\", resource) when { principal.scopes.contains(\"sentin8:sms:modem:read\") };\npermit(principal, action == Action::\"sentin8:sms:modem:read\", resource) when { principal.scopes.contains(\"sentin8:sms:admin\") };\npermit(principal, action == Action::\"sentin8:sms:modem:write\", resource) when { principal.scopes.contains(\"sentin8:sms:modem:write\") };\npermit(principal, action == Action::\"sentin8:sms:modem:write\", resource) when { principal.scopes.contains(\"sentin8:sms:admin\") };\npermit(principal, action == Action::\"sentin8:sms:policy:read\", resource) when { principal.scopes.contains(\"sentin8:sms:policy:read\") };\npermit(principal, action == Action::\"sentin8:sms:policy:write\", resource) when { principal.scopes.contains(\"sentin8:sms:policy:write\") };",
    schema: None,
    mode: "enforced",
    default_enabled: true,
}];

const RELATIONS: &[sentin8::registration::RelationDecl] = &[];

const M2M_GRANTS: &[M2mGrant] = &[
    // Audit spill journal (the platform standard every service declares).
    M2mGrant {
        workload: "sms-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // Outbox relay: the shell-booted producer workload.
    M2mGrant {
        workload: "sentin8:sms",
        scopes: &["sentin8:bus:produce"],
    },
    M2mGrant {
        workload: "sms",
        scopes: &["sentin8:bus:produce", "sentin8:secrets:secret:read"],
    },
    // Policy hot-reload consumer.
    M2mGrant {
        workload: "sentin8:sms-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "sms-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    // Database-free HostContextResolver resolve workload.
    M2mGrant {
        workload: "sentin8:sms-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

/// The declarative policy sets this service seeds at enroll.
///
/// Exposed so the registration contract test can validate the same text
/// `vertical enroll` validates before touching the database.
pub fn policy_sets() -> &'static [PolicySetDecl] {
    POLICIES
}

/// Print the registration JSON for the CLI.
///
/// # Errors
///
/// Propagates a serialization failure from the shared printer.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;

    let reg = Registration {
        service_type: "sentin8:sms",
        subdomain: "sms",
        health_path: "/v1/health",
        exposure: "",
        admin_scopes: ADMIN_SCOPES,
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(AdminUi {
            label: "SMS",
            icon: "0xe0b7",
            service_flag: "sms",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: policy_sets(),
        relations: RELATIONS,
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &reg, dump)
}
