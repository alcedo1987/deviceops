CREATE TABLE IF NOT EXISTS jarvis_recovery_jobs (
    id UUID PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    proposal BYTEA NOT NULL,
    proposal_sha CHAR(64) NOT NULL CHECK (proposal_sha ~ '^[0-9a-f]{64}$'),
    action TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);
CREATE INDEX IF NOT EXISTS jarvis_recovery_device ON jarvis_recovery_jobs(device_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS jarvis_catalog_tracks (
    track TEXT PRIMARY KEY,
    high_sequence BIGINT NOT NULL DEFAULT 0 CHECK (high_sequence >= 0)
);
CREATE TABLE IF NOT EXISTS jarvis_catalog_signers (
    track TEXT NOT NULL REFERENCES jarvis_catalog_tracks(track),
    key_id TEXT NOT NULL,
    public_key BYTEA NOT NULL CHECK (octet_length(public_key)=32),
    purpose TEXT NOT NULL CHECK (purpose IN ('publisher','observer')),
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (track, key_id),
    CHECK (valid_until > valid_from)
);
CREATE TABLE IF NOT EXISTS jarvis_catalog_entries (
    track TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    key_id TEXT NOT NULL,
    file_id UUID NOT NULL REFERENCES files(file_id),
    artifact_sha CHAR(64) NOT NULL CHECK (artifact_sha ~ '^[0-9a-f]{64}$'),
    manifest BYTEA NOT NULL,
    manifest_sha CHAR(64) NOT NULL CHECK (manifest_sha ~ '^[0-9a-f]{64}$'),
    signature BYTEA NOT NULL CHECK (octet_length(signature)=64),
    valid_until TIMESTAMPTZ NOT NULL,
    registered_by TEXT NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    withdrawal BYTEA,
    withdrawal_signature BYTEA CHECK (octet_length(withdrawal_signature)=64),
    withdrawn_at TIMESTAMPTZ,
    withdrawn_by TEXT,
    PRIMARY KEY (track, sequence),
    FOREIGN KEY (track, key_id) REFERENCES jarvis_catalog_signers(track, key_id)
);

CREATE TABLE IF NOT EXISTS jarvis_canary_plans (
    id UUID PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES release_tasks(task_id),
    batch_id UUID NOT NULL REFERENCES release_batches(batch_id),
    track TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    rollback_sequence BIGINT NOT NULL,
    manifest_sha CHAR(64) NOT NULL,
    rollback_manifest_sha CHAR(64) NOT NULL,
    target_ids TEXT[] NOT NULL CHECK (cardinality(target_ids) > 0),
    min_success_percent INTEGER NOT NULL CHECK (min_success_percent BETWEEN 1 AND 100),
    observation_seconds INTEGER NOT NULL CHECK (observation_seconds BETWEEN 60 AND 604800),
    state TEXT NOT NULL DEFAULT 'DRAFT' CHECK (state IN ('DRAFT','OBSERVING','PASSED','REJECTED')),
    revision INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    observing_at TIMESTAMPTZ,
    reviewed_by TEXT,
    reviewed_at TIMESTAMPTZ,
    evidence JSONB,
    health_original BYTEA,
    health_signature BYTEA CHECK (octet_length(health_signature)=64),
    CHECK ((state='PASSED') = (evidence IS NOT NULL AND health_original IS NOT NULL AND health_signature IS NOT NULL)),
    FOREIGN KEY (track, sequence) REFERENCES jarvis_catalog_entries(track, sequence),
    FOREIGN KEY (track, rollback_sequence) REFERENCES jarvis_catalog_entries(track, sequence),
    CHECK (sequence > rollback_sequence)
);
ALTER TABLE jarvis_canary_plans ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT ''
    CHECK (octet_length(title) <= 256);
CREATE INDEX IF NOT EXISTS jarvis_canary_task ON jarvis_canary_plans(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_shadow_rules (
    id UUID PRIMARY KEY,
    project_id VARCHAR(64) REFERENCES projects(id),
    label_key TEXT,
    label_value TEXT,
    name TEXT NOT NULL,
    predicate TEXT NOT NULL CHECK (predicate IN ('DEVICE_ACTIVITY_STALE','DEVICE_ERROR','UNRESOLVED_ALERT')),
    window_seconds INTEGER NOT NULL CHECK (window_seconds BETWEEN 60 AND 604800),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

DO $jarvis_shadow_scope$
DECLARE
    target_schema TEXT := current_schema();
    target_table REGCLASS := to_regclass(format('%I.jarvis_shadow_rules', target_schema));
    scope_columns SMALLINT[];
    constraint_row RECORD;
    shape_name CONSTANT TEXT := 'jarvis_shadow_rule_scope_shape';
    legacy_expression CONSTANT TEXT := '(((project_id IS NULL) = (label_key IS NULL)) AND ((label_key IS NULL) = (label_value IS NULL)))';
    shape_expression CONSTANT TEXT :=
        '(((label_key IS NULL) = (label_value IS NULL))' ||
        ' AND ((project_id IS NOT NULL) OR (label_key IS NULL))' ||
        ' AND ((project_id IS NULL) OR (length(btrim((project_id)::text)) > 0))' ||
        ' AND ((label_key IS NULL) OR (length(btrim(label_key)) > 0))' ||
        ' AND ((label_value IS NULL) OR (length(btrim(label_value)) > 0)))';
BEGIN
    -- Serialize schema startup and keep the new CHECK active before removing
    -- the old one. Bind all discovery and DDL to the current schema.
    EXECUTE format('LOCK TABLE %I.jarvis_shadow_rules IN ACCESS EXCLUSIVE MODE', target_schema);
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conrelid = target_table AND conname = shape_name
    ) THEN
        EXECUTE format('ALTER TABLE %I.jarvis_shadow_rules ADD CONSTRAINT %I CHECK (%s)',
            target_schema, shape_name, shape_expression);
    END IF;

    SELECT array_agg(attnum) INTO scope_columns FROM pg_attribute
        WHERE attrelid = target_table AND NOT attisdropped
          AND attname IN ('project_id', 'label_key', 'label_value');
    FOR constraint_row IN
        SELECT conname, contype, convalidated, pg_get_expr(conbin, conrelid) AS expression
        FROM pg_constraint
        WHERE conrelid = target_table AND
              (conname = shape_name OR (contype = 'c' AND conkey && scope_columns))
    LOOP
        IF constraint_row.conname = shape_name AND constraint_row.contype = 'c'
                AND constraint_row.convalidated AND constraint_row.expression = shape_expression THEN
            CONTINUE;
        END IF;
        IF constraint_row.conname <> shape_name AND constraint_row.expression = legacy_expression THEN
            EXECUTE format('ALTER TABLE %I.jarvis_shadow_rules DROP CONSTRAINT %I', target_schema, constraint_row.conname);
        ELSE
            RAISE EXCEPTION 'unrecognized jarvis_shadow_rules scope constraint %.%: %',
                target_schema, constraint_row.conname, constraint_row.expression;
        END IF;
    END LOOP;
END $jarvis_shadow_scope$;

CREATE TABLE IF NOT EXISTS jarvis_shadow_events (
    id UUID PRIMARY KEY,
    rule_id UUID NOT NULL REFERENCES jarvis_shadow_rules(id),
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    state TEXT NOT NULL CHECK (state IN ('NEEDS_EVIDENCE','ACTIONABLE','RESOLVED')),
    evidence JSONB NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT NOT NULL,
    recovery_id UUID UNIQUE REFERENCES jarvis_recovery_jobs(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS jarvis_shadow_active ON jarvis_shadow_events(rule_id,device_id) WHERE state <> 'RESOLVED';
CREATE INDEX IF NOT EXISTS jarvis_shadow_device ON jarvis_shadow_events(device_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_incidents (
    id UUID PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    recovery_id UUID REFERENCES jarvis_recovery_jobs(id),
    canary_id UUID REFERENCES jarvis_canary_plans(id),
    shadow_id UUID REFERENCES jarvis_shadow_events(id),
    revision INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS jarvis_incidents_device ON jarvis_incidents(device_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS jarvis_recovery_dispatches (
    job_id UUID PRIMARY KEY REFERENCES jarvis_recovery_jobs(id),
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    command_id UUID NOT NULL UNIQUE,
    proposal_sha CHAR(64) NOT NULL,
    enrollment_token_sha CHAR(64) NOT NULL,
    dispatcher_id TEXT NOT NULL,
    dispatcher_credential_sha CHAR(64) NOT NULL,
    state TEXT NOT NULL DEFAULT 'QUEUED' CHECK (state IN (
        'QUEUED','EXPIRED','EFFECT_UNKNOWN','SCHEDULED','FAILED','VERIFIED','UNHEALTHY')),
    queued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    reserved_at TIMESTAMPTZ,
    receipt_at TIMESTAMPTZ,
    receipt_status TEXT,
    health_at TIMESTAMPTZ,
    health_actor TEXT,
    health_key_id TEXT,
    health_original BYTEA,
    health_signature BYTEA,
    CHECK ((receipt_at IS NULL)=(receipt_status IS NULL)),
    CHECK ((health_at IS NULL)=(health_original IS NULL)),
    CHECK ((health_at IS NULL)=(health_signature IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS jarvis_reboot_single_unresolved ON jarvis_recovery_dispatches(device_id)
    WHERE state IN ('QUEUED','EFFECT_UNKNOWN','SCHEDULED');
