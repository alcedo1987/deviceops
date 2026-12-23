
-- Phase 2 Wave 2a1. Legacy rows stay in their existing delivery and enrollment domains.
ALTER TABLE files ADD COLUMN IF NOT EXISTS setup_only boolean NOT NULL DEFAULT false;
ALTER TABLE enrollment_installer_keys
    ADD COLUMN IF NOT EXISTS key_origin text NOT NULL DEFAULT 'manual';

DO $$
DECLARE
    required record;
    existing pg_constraint%ROWTYPE;
    expected_expr text;
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_attribute a
        JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
        WHERE a.attrelid='files'::regclass AND a.attname='setup_only'
          AND a.atttypid='boolean'::regtype AND a.attnotnull AND NOT a.attisdropped
          AND pg_get_expr(d.adbin,d.adrelid)='false'
    ) OR NOT EXISTS (
        SELECT FROM pg_attribute a
        JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
        WHERE a.attrelid='enrollment_installer_keys'::regclass AND a.attname='key_origin'
          AND a.atttypid='text'::regtype AND a.attnotnull AND NOT a.attisdropped
          AND pg_get_expr(d.adbin,d.adrelid)=$expr$'manual'::text$expr$
    ) THEN
        RAISE EXCEPTION 'unexpected setup columns on legacy relations' USING ERRCODE='55000';
    END IF;

    FOR required IN SELECT * FROM (VALUES
        ('enrollment_installer_keys'::regclass, 'enrollment_installer_keys_origin_ck',
            $expr$key_origin IN ('manual','setup_session')$expr$),
        ('enrollment_installer_keys'::regclass, 'enrollment_installer_keys_setup_isolation_ck',
            $expr$key_origin <> 'setup_session' OR (revoked = true AND secret_cipher IS NULL)$expr$),
        ('files'::regclass, 'files_setup_only_ck',
            $expr$NOT setup_only OR (
                purpose IS NOT NULL AND purpose='installer_bundle'
                AND platform IS NOT NULL AND platform IN ('windows','linux','macos','android')
                AND artifact_version IS NOT NULL AND btrim(artifact_version)<>''
                AND sha256 IS NOT NULL AND sha256~'^[0-9a-f]{64}$'
                AND scope_mode IN ('global_shared','restricted')
            )$expr$)
    ) AS checks(relation, name, expression)
    LOOP
        SELECT * INTO existing FROM pg_constraint
        WHERE conrelid=required.relation AND conname=required.name;
        IF NOT FOUND THEN
            EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I CHECK (%s)',
                required.relation, required.name, required.expression);
        ELSE
            -- Compare parsed expressions on the same relation. The probe
            -- avoids matching the text formatting of pg_get_constraintdef.
            EXECUTE format('ALTER TABLE %s ADD CONSTRAINT setup_migration_probe_ck CHECK (%s) NOT VALID',
                required.relation, required.expression);
            SELECT pg_get_expr(conbin,conrelid) INTO expected_expr FROM pg_constraint
            WHERE conrelid=required.relation AND conname='setup_migration_probe_ck';
            IF existing.contype <> 'c' OR NOT existing.convalidated OR
                pg_get_expr(existing.conbin,existing.conrelid) IS DISTINCT FROM expected_expr THEN
                RAISE EXCEPTION 'unexpected setup constraint %', required.name USING ERRCODE='55000';
            END IF;
            EXECUTE format('ALTER TABLE %s DROP CONSTRAINT setup_migration_probe_ck', required.relation);
        END IF;
    END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS setup_codes (
    code_id uuid PRIMARY KEY,
    pepper_key_id text NOT NULL CHECK (octet_length(pepper_key_id) BETWEEN 1 AND 80),
    code_digest bytea NOT NULL UNIQUE CHECK (octet_length(code_digest)=32),
    issuer_id varchar(50) NOT NULL,
    project_id varchar(64) NOT NULL,
    org_node_id char(64) NOT NULL CHECK (org_node_id~'^[0-9a-f]{64}$'),
    org_path jsonb NOT NULL,
    kit_mode text NOT NULL CHECK (kit_mode IN ('auto','single')),
    approval_mode text NOT NULL CHECK (approval_mode IN ('manual','auto')),
    max_uses integer NOT NULL CHECK (max_uses BETWEEN 1 AND 100),
    used integer NOT NULL DEFAULT 0,
    issued_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL DEFAULT (CURRENT_TIMESTAMP + interval '15 minutes'),
    revoked_at timestamptz,
    version bigint NOT NULL DEFAULT 1 CHECK (version>0),
    CONSTRAINT setup_codes_org_path_ck CHECK (
        CASE WHEN jsonb_typeof(org_path)='array' THEN jsonb_array_length(org_path) BETWEEN 1 AND 64 ELSE false END
    ),
    CONSTRAINT setup_codes_quota_ck CHECK (used BETWEEN 0 AND max_uses),
    CONSTRAINT setup_codes_ttl_ck CHECK (expires_at-issued_at BETWEEN interval '1 minute' AND interval '60 minutes')
);
CREATE INDEX IF NOT EXISTS ix_setup_codes_org_recent ON setup_codes(org_node_id,issued_at DESC,code_id);
CREATE INDEX IF NOT EXISTS ix_setup_codes_expiry ON setup_codes(expires_at);

CREATE TABLE IF NOT EXISTS setup_code_kits (
    code_id uuid NOT NULL REFERENCES setup_codes(code_id) ON DELETE RESTRICT,
    platform text NOT NULL CHECK (platform IN ('windows','linux','macos','android')),
    file_id uuid NOT NULL REFERENCES files(file_id) ON DELETE RESTRICT,
    file_sha256 char(64) NOT NULL CHECK (file_sha256~'^[0-9a-f]{64}$'),
    file_size bigint NOT NULL CHECK (file_size BETWEEN 1 AND 104857600),
    artifact_version text NOT NULL CHECK (octet_length(artifact_version) BETWEEN 1 AND 128),
    file_updated_at timestamptz NOT NULL,
    PRIMARY KEY (code_id,platform),
    UNIQUE (code_id,platform,file_id)
);

CREATE TABLE IF NOT EXISTS setup_install_sessions (
    install_session_id uuid PRIMARY KEY,
    redeem_request_id uuid NOT NULL UNIQUE,
    redeem_request_sha256 bytea NOT NULL CHECK (octet_length(redeem_request_sha256)=32),
    code_id uuid NOT NULL,
    platform text NOT NULL,
    file_id uuid NOT NULL,
    stage text NOT NULL CHECK (stage IN ('pull','verify','install','pending','complete','failed')),
    version bigint NOT NULL DEFAULT 1 CHECK (version>0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    credential_deadline timestamptz NOT NULL,
    failure_code text,
    device_id varchar(100),
    enrollment_id bigint UNIQUE REFERENCES device_enrollments(id) ON DELETE RESTRICT,
    installer_key_id varchar(80) UNIQUE REFERENCES enrollment_installer_keys(id) ON DELETE RESTRICT,
    approved_at timestamptz,
    first_heartbeat_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT setup_install_sessions_kit_fk FOREIGN KEY (code_id,platform,file_id)
        REFERENCES setup_code_kits(code_id,platform,file_id) ON DELETE RESTRICT,
    CONSTRAINT setup_install_sessions_failure_ck CHECK (
        (stage='failed')=(failure_code IS NOT NULL)
        AND (failure_code IS NULL OR failure_code~'^[a-zA-Z][a-zA-Z0-9_]{0,63}$')
    ),
    CONSTRAINT setup_install_sessions_complete_ck CHECK (
        (stage='complete')=(first_heartbeat_at IS NOT NULL)
        AND (stage<>'complete' OR
            (device_id IS NOT NULL AND enrollment_id IS NOT NULL AND installer_key_id IS NOT NULL
            AND approved_at IS NOT NULL AND first_heartbeat_at>approved_at))
    )
);
CREATE INDEX IF NOT EXISTS ix_setup_sessions_code_recent ON setup_install_sessions(code_id,created_at DESC,install_session_id);
CREATE INDEX IF NOT EXISTS ix_setup_sessions_stage_recent ON setup_install_sessions(stage,updated_at DESC,install_session_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_setup_sessions_live_device ON setup_install_sessions(device_id)
    WHERE device_id IS NOT NULL AND stage NOT IN ('complete','failed');

CREATE TABLE IF NOT EXISTS setup_session_tokens (
    token_id uuid PRIMARY KEY,
    install_session_id uuid NOT NULL REFERENCES setup_install_sessions(install_session_id) ON DELETE RESTRICT,
    purpose text NOT NULL CHECK (purpose IN ('handoff','artifact','android_pair','read','report_verify','report_install','report_failed')),
    expected_stage text,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest)=32),
    expires_at timestamptz NOT NULL,
    receipt_event_id uuid,
    receipt_sha256 bytea,
    consumed_at timestamptz,
    revoked_at timestamptz,
    UNIQUE (install_session_id,purpose),
    CONSTRAINT setup_session_tokens_stage_ck CHECK (
        CASE purpose WHEN 'report_verify' THEN expected_stage IS NOT DISTINCT FROM 'verify'
            WHEN 'report_install' THEN expected_stage IS NOT DISTINCT FROM 'install'
            WHEN 'report_failed' THEN expected_stage IS NOT DISTINCT FROM 'failed'
            ELSE expected_stage IS NULL END
    ),
    CONSTRAINT setup_session_tokens_receipt_ck CHECK (
        (receipt_event_id IS NULL AND receipt_sha256 IS NULL) OR
        (receipt_event_id IS NOT NULL AND receipt_sha256 IS NOT NULL AND octet_length(receipt_sha256)=32 AND consumed_at IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS setup_attempt_buckets (
    dimension text NOT NULL CHECK (dimension IN ('ip','code')),
    bucket_digest bytea NOT NULL CHECK (octet_length(bucket_digest)=32),
    window_started_at timestamptz NOT NULL,
    request_count integer NOT NULL CHECK (request_count>=0),
    consecutive_failures integer NOT NULL CHECK (consecutive_failures>=0),
    locked_until timestamptz,
    touched_at timestamptz NOT NULL,
    PRIMARY KEY (dimension,bucket_digest)
);
CREATE INDEX IF NOT EXISTS ix_setup_attempt_buckets_touched ON setup_attempt_buckets(touched_at);

CREATE TABLE IF NOT EXISTS setup_audit (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code_id uuid,
    install_session_id uuid,
    seq bigint,
    actor_id text,
    stage_before text CHECK (stage_before IN ('pull','verify','install','pending','complete','failed')),
    stage_after text CHECK (stage_after IN ('pull','verify','install','pending','complete','failed')),
    event_type text NOT NULL CHECK (event_type IN (
        'issued','revoked','redeemed','handoff_claimed','artifact_claimed',
        'artifact_transferred','artifact_transfer_failed','android_paired','report',
        'enroll_pending','approved','auto_approved','first_heartbeat','expired'
    )),
    detail_code text NOT NULL CHECK (detail_code~'^[a-zA-Z][a-zA-Z0-9_]{0,63}$' OR detail_code=''),
    occurred_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (install_session_id,seq),
    CONSTRAINT setup_audit_subject_ck CHECK (
        (code_id IS NOT NULL OR install_session_id IS NOT NULL)
        AND ((seq IS NULL AND install_session_id IS NULL) OR (seq IS NOT NULL AND seq>0 AND install_session_id IS NOT NULL))
    )
);
CREATE INDEX IF NOT EXISTS ix_setup_audit_session_event ON setup_audit(install_session_id,event_id);
CREATE INDEX IF NOT EXISTS ix_setup_audit_code_event ON setup_audit(code_id,event_id);


-- An existing same-named object must be the index on the expected relation,
-- not a conflicting table or an index over different keys or sort options.
DO $$
DECLARE
    required record;
    matches boolean;
BEGIN
    FOR required IN SELECT * FROM (VALUES
        ('ix_setup_codes_org_recent','setup_codes'::regclass,false,ARRAY['org_node_id','issued_at','code_id'],ARRAY[0,3,0]::smallint[],false),
        ('ix_setup_codes_expiry','setup_codes'::regclass,false,ARRAY['expires_at'],ARRAY[0]::smallint[],false),
        ('ix_setup_sessions_code_recent','setup_install_sessions'::regclass,false,ARRAY['code_id','created_at','install_session_id'],ARRAY[0,3,0]::smallint[],false),
        ('ix_setup_sessions_stage_recent','setup_install_sessions'::regclass,false,ARRAY['stage','updated_at','install_session_id'],ARRAY[0,3,0]::smallint[],false),
        ('uq_setup_sessions_live_device','setup_install_sessions'::regclass,true,ARRAY['device_id'],ARRAY[0]::smallint[],true),
        ('ix_setup_attempt_buckets_touched','setup_attempt_buckets'::regclass,false,ARRAY['touched_at'],ARRAY[0]::smallint[],false),
        ('ix_setup_audit_session_event','setup_audit'::regclass,false,ARRAY['install_session_id','event_id'],ARRAY[0,0]::smallint[],false),
        ('ix_setup_audit_code_event','setup_audit'::regclass,false,ARRAY['code_id','event_id'],ARRAY[0,0]::smallint[],false)
    ) AS indexes(name, relation, unique_index, columns, ordering, partial)
    LOOP
        SELECT EXISTS (
            SELECT FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid
            JOIN pg_class t ON t.oid=i.indrelid AND t.relnamespace=c.relnamespace
            JOIN pg_am am ON am.oid=c.relam
            WHERE c.relname=required.name AND i.indrelid=required.relation AND am.amname='btree'
              AND i.indisunique=required.unique_index AND i.indisvalid AND i.indisready
              AND (i.indpred IS NOT NULL)=required.partial
              AND (NOT required.partial OR pg_get_expr(i.indpred,i.indrelid)=
                  $expr$((device_id IS NOT NULL) AND (stage <> ALL (ARRAY['complete'::text, 'failed'::text])))$expr$)
              AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
                        JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=k.attnum ORDER BY k.n)=required.columns
              AND ARRAY(SELECT unnest(i.indoption))=required.ordering
        ) INTO matches;
        IF NOT matches THEN
            RAISE EXCEPTION 'unexpected setup index %', required.name USING ERRCODE='55000';
        END IF;
    END LOOP;
END $$;

CREATE OR REPLACE FUNCTION prevent_setup_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'setup audit is append-only' USING ERRCODE='55000';
END;
$$;
CREATE OR REPLACE TRIGGER setup_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON setup_audit
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_setup_audit_mutation();
REVOKE UPDATE, DELETE, TRUNCATE ON setup_audit FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON setup_audit FROM CURRENT_USER;
