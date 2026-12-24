// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Router drift guard (`DESIGN.md` §9).
//!
//! Introspects the typed-but-unbound router (`Router<AppState>` before
//! `with_state` - the guard dispatches no request, so no state is needed) and
//! asserts the compiled spec covers every served route and carries no stale
//! spec pairs.

use sentin8::shell::drift_guard::{assert_openapi_covers_router, served_routes, spec_pairs};

#[tokio::test]
async fn openapi_spec_covers_every_served_route() {
    let router: axum::Router<sentin8_sms_server::handlers::AppState> =
        sentin8_sms_server::server::routes(axum::Router::new());
    let served = served_routes(&router);
    let pairs = spec_pairs(
        &<sentin8_sms_server::openapi::SmsOpenApi as sentin8::openapi::OpenApi>::openapi(),
    );
    assert_openapi_covers_router(&served, &pairs, &[]);
}
