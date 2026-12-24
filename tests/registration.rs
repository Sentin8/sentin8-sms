// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Self-registration contract (`DESIGN.md` §4).
//!
//! `vertical enroll` validates every declared policy set with
//! `sentin8::shield::validate_record_text` before it touches the database,
//! and dry-runs each enforced set. This test asserts the same contract at
//! `make test` time so a malformed permit never reaches an enroll run.
//!
//! The defect it guards is a hand-written permit with one colon instead of
//! two (`Action:"x"` instead of `Action::"x"`): it parses as an error only at
//! enroll, and the dry-run mirror's action extractor finds no `Action::"` and
//! falls back to a synthetic action.

/// Every declared set must parse as Shield policy text.
#[test]
fn declared_policy_sets_parse() {
    let sets = sentin8_sms_server::registration::policy_sets();
    assert!(!sets.is_empty(), "the service declares at least one set");
    for set in sets {
        sentin8::shield::validate_record_text(
            set.policy_set_name,
            set.policies,
            set.schema.as_deref(),
        )
        .unwrap_or_else(|e| panic!("policy set '{}' does not parse: {e}", set.policy_set_name));
    }
}

/// Every enforced set must pass the enroll dry-run mirror gate: it must be
/// non-empty, compile, and allow its own referenced action and scope.
#[test]
fn enforced_policy_sets_pass_the_dry_run_mirror() {
    for set in sentin8_sms_server::registration::policy_sets() {
        if set.mode != "enforced" {
            continue;
        }
        sentin8::shield::runtime::dry_run_mirror(set.policies, set.policy_set_name, "sentin8:sms")
            .unwrap_or_else(|e| {
                panic!(
                    "policy set '{}' failed the dry-run: {e}",
                    set.policy_set_name
                )
            });
    }
}

/// Every permit names its action with the double-colon Cedar token.
///
/// `Action::"<scope>"` is the only accepted spelling; a single colon parses
/// as a syntax error and silently evades the dry-run's action extraction.
#[test]
fn permits_use_double_colon_action_token() {
    for set in sentin8_sms_server::registration::policy_sets() {
        for stmt in set.policies.split(';') {
            let stmt = stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            assert!(
                !stmt.contains("Action:\""),
                "single-colon Action token in set '{}': {stmt}",
                set.policy_set_name
            );
            if stmt.starts_with("permit(") {
                assert!(
                    stmt.contains("Action::\""),
                    "permit without a double-colon Action token in set '{}': {stmt}",
                    set.policy_set_name
                );
            }
        }
    }
}
