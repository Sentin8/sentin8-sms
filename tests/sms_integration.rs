// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for Sentin8:SMS (`DESIGN.md` §9).
//!
//! DB-backed tests run against a provisioned PostgreSQL: infra up + the sms
//! SQL applied, then run. They skip silently when the schema is absent.

use sqlx::PgPool;

async fn provision() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://sentin8@localhost:5432/sentin8".into());
    let pool = PgPool::connect(&url).await.ok()?;
    if sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'modems'",
    )
    .fetch_one(&pool)
    .await
    .ok()?
        == 0
    {
        return None;
    }
    Some(pool)
}

async fn set_ctx(pool: &PgPool, env_id: uuid::Uuid) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("set tenant context");
    tx
}

// ── sec_sms_rls_env_isolation ─────────────────────────────────────────────

#[tokio::test]
async fn sec_sms_rls_env_isolation() {
    let Some(pool) = provision().await else {
        return;
    };
    let env_a = uuid::Uuid::new_v4();
    let env_b = uuid::Uuid::new_v4();

    let mut tx = set_ctx(&pool, env_a).await;
    let id: uuid::Uuid = sqlx::query_scalar(
        r#"INSERT INTO sms.modems (env_id, name, transport, device_path, is_enabled)
           VALUES ($1, 'modem-a', 'serial', '/dev/ttyTEST1', true)
           RETURNING id"#,
    )
    .bind(env_a)
    .fetch_one(&mut *tx)
    .await
    .expect("insert modem");
    tx.commit().await.expect("commit");

    let mut tx = set_ctx(&pool, env_b).await;
    let seen: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sms.modems WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    tx.commit().await.expect("commit");
    assert_eq!(seen, 0, "RLS must isolate modems per env");
}

// ── sec_sms_outbound_idempotency ──────────────────────────────────────────

#[tokio::test]
async fn sec_sms_outbound_idempotency() {
    let Some(pool) = provision().await else {
        return;
    };
    let env_id = uuid::Uuid::new_v4();
    let mut tx = set_ctx(&pool, env_id).await;
    let modem_id: uuid::Uuid = sqlx::query_scalar(
        r#"INSERT INTO sms.modems (env_id, name, transport, device_path, is_enabled)
           VALUES ($1, 'modem-idem', 'serial', '/dev/ttyTEST2', true)
           RETURNING id"#,
    )
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .expect("insert modem");
    sqlx::query(
        r#"INSERT INTO sms.outbound
               (env_id, modem_id, to_msisdn, body, encoding, idempotency_key)
           VALUES ($1, $2, '+14155550100', 'hi', 'gsm7', 'key-1')"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .execute(&mut *tx)
    .await
    .expect("first insert");
    let dup = sqlx::query(
        r#"INSERT INTO sms.outbound
               (env_id, modem_id, to_msisdn, body, encoding, idempotency_key)
           VALUES ($1, $2, '+14155550100', 'hi', 'gsm7', 'key-1')"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .execute(&mut *tx)
    .await;
    assert!(dup.is_err(), "idempotency key reuse must be rejected");
}

// ── sms_inbound_dedupe_and_reassembly ─────────────────────────────────────

#[tokio::test]
async fn sms_inbound_dedupe_and_reassembly() {
    let Some(pool) = provision().await else {
        return;
    };
    let env_id = uuid::Uuid::new_v4();
    let mut tx = set_ctx(&pool, env_id).await;
    let modem_id: uuid::Uuid = sqlx::query_scalar(
        r#"INSERT INTO sms.modems (env_id, name, transport, device_path, is_enabled)
           VALUES ($1, 'modem-in', 'serial', '/dev/ttyTEST3', true)
           RETURNING id"#,
    )
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .expect("insert modem");

    // Single-part inbound dedupe.
    sqlx::query(
        r#"INSERT INTO sms.inbound
               (env_id, modem_id, from_msisdn, body, encoding, parts_total, dedupe_key)
           VALUES ($1, $2, '+14155550100', 'hello', 'gsm7', 1, 'k1')"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .execute(&mut *tx)
    .await
    .expect("insert inbound");
    let dup = sqlx::query(
        r#"INSERT INTO sms.inbound
               (env_id, modem_id, from_msisdn, body, encoding, parts_total, dedupe_key)
           VALUES ($1, $2, '+14155550100', 'hello', 'gsm7', 1, 'k1')"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .execute(&mut *tx)
    .await;
    assert!(dup.is_err(), "inbound dedupe key must be unique");

    // Two staged parts for one concatenated message.
    for (seq, key) in [(1, "c1:1"), (2, "c1:2")] {
        sqlx::query(
            r#"INSERT INTO sms.inbound_parts
                   (env_id, modem_id, from_msisdn, body, encoding, part_ref, part_seq,
                    parts_total, dedupe_key)
               VALUES ($1, $2, '+14155550100', 'part', 'gsm7', 9, $3, 2, $4)"#,
        )
        .bind(env_id)
        .bind(modem_id)
        .bind(seq)
        .bind(key)
        .execute(&mut *tx)
        .await
        .expect("stage part");
    }
    let count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(DISTINCT part_seq) FROM sms.inbound_parts
            WHERE env_id = $1 AND modem_id = $2 AND part_ref = 9 AND parts_total = 2"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .fetch_one(&mut *tx)
    .await
    .expect("count parts");
    assert_eq!(count, 2, "both parts staged");
}

// ── sms_retention_prunes_only_terminal_rows ───────────────────────────────

#[tokio::test]
async fn sms_retention_prunes_only_terminal_rows() {
    let Some(pool) = provision().await else {
        return;
    };
    let env_id = uuid::Uuid::new_v4();
    let mut tx = set_ctx(&pool, env_id).await;
    let modem_id: uuid::Uuid = sqlx::query_scalar(
        r#"INSERT INTO sms.modems (env_id, name, transport, device_path, is_enabled)
           VALUES ($1, 'modem-ret', 'serial', '/dev/ttyTEST4', true)
           RETURNING id"#,
    )
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .expect("insert modem");
    // One old terminal row and one old queued row.
    sqlx::query(
        r#"INSERT INTO sms.outbound
               (env_id, modem_id, to_msisdn, body, encoding, idempotency_key,
                status, updated_at)
           VALUES ($1, $2, '+14155550100', 'old', 'gsm7', 'old-delivered',
                   'delivered', now() - interval '60 days'),
                  ($1, $2, '+14155550100', 'old', 'gsm7', 'old-queued',
                   'queued', now() - interval '60 days')"#,
    )
    .bind(env_id)
    .bind(modem_id)
    .execute(&mut *tx)
    .await
    .expect("insert outbound");

    // Apply the same predicate the sweep uses (30-day window).
    let pruned = sqlx::query(
        r#"DELETE FROM sms.outbound
            WHERE env_id = $1
              AND status IN ('delivered', 'failed', 'dlq', 'unknown')
              AND updated_at < now() - make_interval(days => 30)"#,
    )
    .bind(env_id)
    .execute(&mut *tx)
    .await
    .expect("prune")
    .rows_affected();
    assert_eq!(pruned, 1, "only the terminal row is pruned");
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sms.outbound WHERE env_id = $1")
        .bind(env_id)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    assert_eq!(remaining, 1, "active row is kept");
}
