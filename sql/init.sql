-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
-- SPDX-License-Identifier: Apache-2.0

-- Sentin8:SMS - self-hosted SMS delivery service.
-- Design: sentin8-sms/DESIGN.md §3 (data model).
--
-- Every table is env-scoped and RLS-enforced. The sms service role carries no
-- BYPASSRLS, so the policies below are the only access path; the explicit
-- WHERE env_id clauses in handlers and workers are defence-in-depth, never
-- the mechanism.
--
-- Table order matters: GRANT on a table that does not exist yet aborts the
-- whole init migration on a fresh bootstrap, so all grants live at the bottom.
--
-- The `outbox` and `audit_journal` shapes are the canonical platform DDL
-- (sentin8_outbox::outbox_table_sql("sms") and
-- sentin8_audit::audit_journal_sql("sms")).

CREATE SCHEMA IF NOT EXISTS sms;

-- ---------------------------------------------------------------------------
-- modems - one row per (env, name); modems are strictly environment-owned
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sms.modems (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    name                TEXT NOT NULL,
    -- 'serial' | 'tcp'
    transport           TEXT NOT NULL DEFAULT 'serial'
                        CHECK (transport IN ('serial', 'tcp')),
    device_path         TEXT,
    baud                INT NOT NULL DEFAULT 115200,
    tcp_addr            TEXT,
    -- Machine that owns the device (serial modems); empty = any instance
    -- that can reach the address (tcp modems).
    host                TEXT NOT NULL DEFAULT '',
    -- A reference into Sentin8:Secrets, never the SIM PIN itself.
    pin_ref             TEXT,
    is_enabled          BOOLEAN NOT NULL DEFAULT false,
    priority            INT NOT NULL DEFAULT 100,
    lease_owner         TEXT,
    lease_expires_at    TIMESTAMPTZ,
    sim_msisdn          TEXT,
    signal_dbm          INT,
    health              TEXT NOT NULL DEFAULT 'unknown'
                        CHECK (health IN ('unknown', 'healthy', 'degraded')),
    last_error          TEXT,
    last_probe_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT modems_env_name_key UNIQUE (env_id, name),
    CONSTRAINT modems_transport_target_chk CHECK (
        (transport = 'serial' AND device_path IS NOT NULL AND device_path <> '')
        OR (transport = 'tcp' AND tcp_addr IS NOT NULL AND tcp_addr <> '')
    )
);

-- One serial device cannot be registered twice on the same machine.
CREATE UNIQUE INDEX IF NOT EXISTS uniq_sms_modems_serial_device
    ON sms.modems (host, device_path)
    WHERE transport = 'serial' AND device_path IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sms_modems_env_enabled
    ON sms.modems (env_id, is_enabled, priority);

ALTER TABLE sms.modems ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms.modems FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS modems_dml ON sms.modems;
CREATE POLICY modems_dml ON sms.modems
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    )
    WITH CHECK (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    );

-- ---------------------------------------------------------------------------
-- outbound - one row per submitted message
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sms.outbound (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    modem_id            UUID REFERENCES sms.modems (id) ON DELETE SET NULL,
    to_msisdn           TEXT NOT NULL,
    from_msisdn         TEXT,
    body                TEXT NOT NULL,
    encoding            TEXT NOT NULL DEFAULT 'gsm7'
                        CHECK (encoding IN ('gsm7', 'ucs2')),
    parts_total         INT NOT NULL DEFAULT 1,
    parts_sent          INT NOT NULL DEFAULT 0,
    part_refs           JSONB NOT NULL DEFAULT '[]'::jsonb,
    idempotency_key     TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued', 'sending', 'sent',
                                          'delivered', 'failed', 'dlq',
                                          'unknown')),
    attempts            INT NOT NULL DEFAULT 0,
    max_attempts        INT NOT NULL DEFAULT 5,
    next_retry_at       TIMESTAMPTZ,
    report_deadline_at  TIMESTAMPTZ,
    provider_message_id TEXT,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT outbound_env_idempotency_key UNIQUE (env_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_sms_outbound_due
    ON sms.outbound (env_id, modem_id, next_retry_at)
    WHERE status IN ('queued', 'sending');
CREATE INDEX IF NOT EXISTS idx_sms_outbound_env_created
    ON sms.outbound (env_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sms_outbound_report_overdue
    ON sms.outbound (report_deadline_at)
    WHERE status = 'sent';

ALTER TABLE sms.outbound ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms.outbound FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS outbound_dml ON sms.outbound;
CREATE POLICY outbound_dml ON sms.outbound
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    )
    WITH CHECK (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    );

-- ---------------------------------------------------------------------------
-- inbound - one row per reassembled inbound message
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sms.inbound (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    modem_id            UUID NOT NULL REFERENCES sms.modems (id) ON DELETE CASCADE,
    from_msisdn         TEXT NOT NULL,
    to_msisdn           TEXT,
    body                TEXT NOT NULL,
    encoding            TEXT NOT NULL DEFAULT 'gsm7'
                        CHECK (encoding IN ('gsm7', 'ucs2')),
    parts_total         INT NOT NULL DEFAULT 1,
    dedupe_key          TEXT NOT NULL,
    tp_scts             TIMESTAMPTZ,
    raw_pdu             TEXT,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT inbound_dedupe_key UNIQUE (env_id, modem_id, dedupe_key)
);

CREATE INDEX IF NOT EXISTS idx_sms_inbound_env_received
    ON sms.inbound (env_id, received_at DESC);

ALTER TABLE sms.inbound ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms.inbound FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS inbound_dml ON sms.inbound;
CREATE POLICY inbound_dml ON sms.inbound
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    )
    WITH CHECK (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    );

-- ---------------------------------------------------------------------------
-- inbound_parts - staging for concatenated inbound segments
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sms.inbound_parts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    modem_id            UUID NOT NULL REFERENCES sms.modems (id) ON DELETE CASCADE,
    from_msisdn         TEXT NOT NULL,
    to_msisdn           TEXT,
    body                TEXT NOT NULL,
    encoding            TEXT NOT NULL DEFAULT 'gsm7'
                        CHECK (encoding IN ('gsm7', 'ucs2')),
    part_ref            INT NOT NULL,
    part_seq            INT NOT NULL,
    parts_total         INT NOT NULL,
    tp_scts             TIMESTAMPTZ,
    dedupe_key          TEXT NOT NULL,
    raw_pdu             TEXT,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT inbound_parts_dedupe_key UNIQUE (env_id, modem_id, dedupe_key)
);

CREATE INDEX IF NOT EXISTS idx_sms_inbound_parts_group
    ON sms.inbound_parts (env_id, modem_id, part_ref, from_msisdn);

ALTER TABLE sms.inbound_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms.inbound_parts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS inbound_parts_dml ON sms.inbound_parts;
CREATE POLICY inbound_parts_dml ON sms.inbound_parts
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    )
    WITH CHECK (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
    );

-- ---------------------------------------------------------------------------
-- Owner-side worker helpers (RLS drain discipline)
--
-- Every worker query runs under a per-env tenant transaction, but the
-- worker's supervisor has NO tenant context of its own: a bare-pool SELECT
-- over FORCE-RLS'd tables silently returns 0 rows and the worker drains
-- NOTHING. These SECURITY DEFINER helpers return only identifiers and env
-- ids (never row content) so the caller can open a tenant transaction per
-- candidate and read/write under that env's context.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION sms.sms_candidate_modems()
    RETURNS TABLE (modem_id UUID, env_id UUID)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = sms, public, pg_temp AS $fn$
BEGIN
    RETURN QUERY
        SELECT m.id, m.env_id
          FROM sms.modems m
         WHERE m.is_enabled = true
           AND (m.lease_owner IS NULL OR m.lease_expires_at < now())
         ORDER BY m.env_id, m.priority, m.created_at;
END;
$fn$;

CREATE OR REPLACE FUNCTION sms.sms_retention_envs(p_days INT)
    RETURNS TABLE (env_id UUID)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = sms, public, pg_temp AS $fn$
BEGIN
    RETURN QUERY
        SELECT DISTINCT x.env_id FROM (
            SELECT o.env_id FROM sms.outbound o
             WHERE o.status IN ('delivered', 'failed', 'dlq', 'unknown')
               AND o.updated_at < now() - make_interval(days => p_days)
            UNION
            SELECT i.env_id FROM sms.inbound i
             WHERE i.received_at < now() - make_interval(days => p_days)
            UNION
            SELECT p.env_id FROM sms.inbound_parts p
             WHERE p.received_at < now() - make_interval(days => p_days)
        ) x;
END;
$fn$;

CREATE OR REPLACE FUNCTION sms.sms_report_deadline_envs()
    RETURNS TABLE (env_id UUID)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = sms, public, pg_temp AS $fn$
BEGIN
    RETURN QUERY
        SELECT DISTINCT o.env_id FROM sms.outbound o
         WHERE o.status = 'sent'
           AND o.report_deadline_at IS NOT NULL
           AND o.report_deadline_at < now();
END;
$fn$;

-- ---------------------------------------------------------------------------
-- outbox - DBX producer (canonical sentin8_outbox DDL, schema "sms")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sms.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sms_outbox_unrelayed
    ON sms.outbox (created_at) WHERE relayed = false;
ALTER TABLE sms.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON sms.outbox;
CREATE POLICY outbox_select ON sms.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON sms.outbox;
CREATE POLICY outbox_insert ON sms.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON sms.outbox;
CREATE POLICY outbox_update ON sms.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE OR REPLACE FUNCTION sms.sms_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('sms_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON sms.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON sms.outbox
    FOR EACH ROW
    EXECUTE FUNCTION sms.sms_notify_outbox();

-- ---------------------------------------------------------------------------
-- audit journal (canonical sentin8_audit DDL, schema "sms")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sms.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sms_audit_journal_unpushed
    ON sms.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE sms.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON sms.audit_journal;
CREATE POLICY audit_journal_dml ON sms.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Grants (last: a GRANT on a missing table aborts the fresh-bootstrap run)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA sms TO sentin8_sms_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    sms.modems, sms.outbound, sms.inbound, sms.inbound_parts
    TO sentin8_sms_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON sms.outbox TO sentin8_sms_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON sms.audit_journal TO sentin8_sms_service;
GRANT EXECUTE ON FUNCTION
    sms.sms_candidate_modems(),
    sms.sms_retention_envs(INT),
    sms.sms_report_deadline_envs()
    TO sentin8_sms_service;
