
CREATE TABLE IF NOT EXISTS terminal_config_previews (
    id uuid PRIMARY KEY,
    actor_id varchar(50) NOT NULL,
    session_digest bytea NOT NULL,
    request_sha256 bytea NOT NULL,
    snapshot jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    task_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_preview_digest_ck CHECK (octet_length(session_digest)=32 AND octet_length(request_sha256)=32),
    CONSTRAINT tc_preview_snapshot_ck CHECK (jsonb_typeof(snapshot)='object'),
    CONSTRAINT tc_preview_usage_ck CHECK (expires_at > created_at AND ((used_at IS NULL AND task_id IS NULL)
        OR (used_at IS NOT NULL AND task_id IS NOT NULL AND used_at >= created_at AND used_at < expires_at)))
);
CREATE TABLE IF NOT EXISTS terminal_config_tasks (
    id uuid PRIMARY KEY,
    origin_preview_id uuid NOT NULL UNIQUE,
    actor_id varchar(50) NOT NULL,
    idempotency_key uuid NOT NULL,
    request_sha256 bytea NOT NULL,
    kind text NOT NULL,
    profile_id uuid REFERENCES terminal_app_config_profiles(id) ON DELETE RESTRICT,
    profile_revision bigint,
    template_id uuid REFERENCES terminal_parameter_templates(id) ON DELETE RESTRICT,
    template_revision bigint,
    spec jsonb NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_task_idempotency_uq UNIQUE(actor_id,idempotency_key),
    CONSTRAINT tc_task_digest_ck CHECK (octet_length(request_sha256)=32),
    CONSTRAINT tc_task_kind_ck CHECK (
        (kind='runtime_parameters' AND profile_id IS NULL AND profile_revision IS NULL
          AND ((template_id IS NULL AND template_revision IS NULL) OR
               (template_id IS NOT NULL AND template_revision IS NOT NULL AND template_revision>=1)))
        OR
        (kind='business_config' AND profile_id IS NOT NULL AND profile_revision IS NOT NULL AND profile_revision>=1
          AND template_id IS NULL AND template_revision IS NULL)),
    CONSTRAINT tc_task_spec_ck CHECK (jsonb_typeof(spec)='object' AND char_length(reason) BETWEEN 1 AND 280)
);
CREATE TABLE IF NOT EXISTS terminal_config_targets (
    task_id uuid NOT NULL REFERENCES terminal_config_tasks(id) ON DELETE RESTRICT,
    device_id varchar(100) NOT NULL,
    scope_snapshot jsonb NOT NULL,
    baseline_sha256 bytea,
    target_sha256 bytea,
    backup_sha256 bytea,
    state text NOT NULL,
    row_version bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    rollback_until timestamptz,
    PRIMARY KEY(task_id,device_id),
    CONSTRAINT tc_target_snapshot_ck CHECK (jsonb_typeof(scope_snapshot)='object' AND row_version>=1 AND length(device_id)>0),
    CONSTRAINT tc_target_digest_ck CHECK (octet_length(baseline_sha256)=32 AND octet_length(target_sha256)=32
        AND octet_length(backup_sha256)=32),
    CONSTRAINT tc_target_state_ck CHECK (state IN ('QUEUED','RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED',
        'RELOADED','APPLIED_PENDING_REBOOT','APPLIED','NO_CHANGE','FAILED_BEFORE_WRITE','RELOAD_FAILED','UNKNOWN',
        'ROLLBACK_QUEUED','ROLLBACK_VALIDATED','RESTORED','ROLLED_BACK','ROLLBACK_CONFLICT',
        'RESTORED_RELOAD_FAILED','ROLLBACK_UNKNOWN','SKIPPED_UNSUPPORTED','SKIPPED_SCOPE','EXPIRED','STALE_BASELINE'))
);
CREATE TABLE IF NOT EXISTS terminal_config_attempts (
    id uuid PRIMARY KEY,
    task_id uuid NOT NULL,
    device_id varchar(100) NOT NULL,
    target_key bytea NOT NULL,
    op text NOT NULL,
    command_id uuid NOT NULL UNIQUE,
    original_command_id uuid,
    original_op text GENERATED ALWAYS AS (CASE WHEN original_command_id IS NOT NULL THEN 'apply'::text END) STORED,
    actor_id varchar(50) NOT NULL,
    session_digest bytea NOT NULL,
    idempotency_key uuid NOT NULL,
    request_sha256 bytea NOT NULL,
    state text NOT NULL,
    phase_seq integer NOT NULL DEFAULT 0,
    generation uuid,
    deadline_at timestamptz NOT NULL,
    reserve_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_attempt_target_fk FOREIGN KEY(task_id,device_id) REFERENCES terminal_config_targets(task_id,device_id) ON DELETE RESTRICT,
    CONSTRAINT tc_attempt_command_uq UNIQUE(task_id,device_id,command_id,op),
    CONSTRAINT tc_attempt_original_fk FOREIGN KEY(task_id,device_id,original_command_id,original_op)
        REFERENCES terminal_config_attempts(task_id,device_id,command_id,op) ON DELETE RESTRICT,
    CONSTRAINT tc_attempt_idempotency_uq UNIQUE(task_id,device_id,op,idempotency_key),
    CONSTRAINT tc_attempt_op_ck CHECK ((op='apply' AND original_command_id IS NULL)
        OR (op='rollback' AND original_command_id IS NOT NULL AND original_command_id<>command_id)),
    CONSTRAINT tc_attempt_digest_ck CHECK (octet_length(target_key)=32 AND octet_length(session_digest)=32 AND octet_length(request_sha256)=32),
    CONSTRAINT tc_attempt_shape_ck CHECK (phase_seq>=0 AND deadline_at>created_at AND
        (state NOT IN ('RESERVED','SENT') OR generation IS NOT NULL)
        AND ((state='RESERVED' AND reserve_until IS NOT NULL) OR (state<>'RESERVED' AND reserve_until IS NULL))),
    CONSTRAINT tc_attempt_state_ck CHECK (state IN ('QUEUED','RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED',
        'RELOADED','APPLIED_PENDING_REBOOT','APPLIED','NO_CHANGE','FAILED_BEFORE_WRITE','RELOAD_FAILED','UNKNOWN',
        'ROLLBACK_VALIDATED','RESTORED','ROLLED_BACK','ROLLBACK_CONFLICT','RESTORED_RELOAD_FAILED','ROLLBACK_UNKNOWN',
        'SKIPPED_UNSUPPORTED','SKIPPED_SCOPE','EXPIRED','STALE_BASELINE'))
);
CREATE TABLE IF NOT EXISTS terminal_config_receipts (
    attempt_id uuid NOT NULL REFERENCES terminal_config_attempts(id) ON DELETE RESTRICT,
    seq integer NOT NULL CHECK (seq>0),
    phase text NOT NULL,
    error_code text NOT NULL,
    body_sha256 bytea NOT NULL,
    backup_sha256 bytea,
    target_sha256 bytea,
    observed_sha256 bytea,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(attempt_id,seq),
    CONSTRAINT tc_receipt_digest_ck CHECK (octet_length(body_sha256)=32 AND octet_length(backup_sha256)=32
        AND octet_length(target_sha256)=32 AND octet_length(observed_sha256)=32),
    CONSTRAINT tc_receipt_state_ck CHECK (phase IN ('VALIDATED','BACKED_UP','REPLACED','RELOADED','APPLIED_PENDING_REBOOT',
        'APPLIED','NO_CHANGE','FAILED_BEFORE_WRITE','RELOAD_FAILED','UNKNOWN','ROLLBACK_VALIDATED','RESTORED','ROLLED_BACK',
        'ROLLBACK_CONFLICT','RESTORED_RELOAD_FAILED','ROLLBACK_UNKNOWN','STALE_BASELINE')),
    CONSTRAINT tc_receipt_error_ck CHECK (error_code IN ('UNSPECIFIED','INVALID_COMMAND','UNSUPPORTED','BINDING_DENIED',
        'INTEGRITY_MISMATCH','INVALID_FORMAT','CONTENT_TOO_LARGE','STALE_BASELINE','CONFLICT','EXPIRED','IO_FAILED',
        'RELOAD_FAILED','UNVERIFIABLE','BACKUP_FAILED'))
);
CREATE TABLE IF NOT EXISTS terminal_config_audit (
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_id uuid NOT NULL REFERENCES terminal_config_tasks(id) ON DELETE RESTRICT,
    device_id varchar(100),
    attempt_id uuid REFERENCES terminal_config_attempts(id) ON DELETE RESTRICT,
    actor_kind text NOT NULL,
    actor_id varchar(100) NOT NULL,
    action text NOT NULL,
    reason text NOT NULL,
    before_state text NOT NULL DEFAULT '',
    after_state text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_audit_target_fk FOREIGN KEY(task_id,device_id) REFERENCES terminal_config_targets(task_id,device_id) ON DELETE RESTRICT,
    CONSTRAINT tc_audit_actor_ck CHECK (actor_kind IN ('human','device','system') AND length(actor_id)>0),
    CONSTRAINT tc_audit_action_ck CHECK (action IN ('confirmed','rollback_queued','reserved','sent','delivery_uncertain','blocked',
        'expired','receipt','reconcile') AND char_length(reason)<=280 AND length(after_state)>0)
);

CREATE INDEX IF NOT EXISTS ix_terminal_config_previews_expiry ON terminal_config_previews(expires_at);
CREATE INDEX IF NOT EXISTS ix_terminal_config_targets_device ON terminal_config_targets(device_id,updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_terminal_config_attempts_active ON terminal_config_attempts(device_id,target_key)
    WHERE state IN ('QUEUED','RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED','UNKNOWN','ROLLBACK_VALIDATED','RESTORED','ROLLBACK_UNKNOWN');
CREATE INDEX IF NOT EXISTS ix_terminal_config_attempts_dispatch ON terminal_config_attempts(device_id,deadline_at,id) WHERE state='QUEUED';
CREATE INDEX IF NOT EXISTS ix_terminal_config_audit_task ON terminal_config_audit(task_id,audit_id DESC);

DO $$
DECLARE
    guard_oid oid := to_regprocedure(format('%I.terminal_config_append_only()',current_schema()));
    item record;
BEGIN
    IF guard_oid IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
        WHERE p.oid=guard_oid AND p.prorettype='trigger'::regtype AND l.lanname='plpgsql'
          AND NOT p.prosecdef AND NOT p.proretset AND p.provolatile='v' AND p.proconfig=ARRAY['search_path=pg_catalog']
          AND btrim(regexp_replace(p.prosrc,'\s+',' ','g'))=
              'BEGIN RAISE EXCEPTION ''terminal configuration ledger is append only'' USING ERRCODE=''42501''; END'
    ) THEN
        RAISE EXCEPTION 'incompatible configuration ledger trigger function' USING ERRCODE='42P16';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('terminal_config_receipts','tc_receipts_append_only',27),
        ('terminal_config_receipts','tc_receipts_no_truncate',34),
        ('terminal_config_audit','tc_audit_append_only',27),
        ('terminal_config_audit','tc_audit_no_truncate',34)
    ) AS expected(relation,name,events)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_trigger t
            WHERE t.tgrelid=to_regclass(format('%I.%I',current_schema(),item.relation)) AND t.tgname=item.name
              AND (t.tgfoid IS DISTINCT FROM guard_oid OR t.tgtype<>item.events OR t.tgenabled<>'O'
                   OR t.tgisinternal OR t.tgnargs<>0 OR t.tgqual IS NOT NULL OR t.tgattr::text<>'' OR t.tgconstraint<>0
                   OR t.tgoldtable IS NOT NULL OR t.tgnewtable IS NOT NULL)
        ) THEN
            RAISE EXCEPTION 'incompatible configuration ledger trigger %', item.name USING ERRCODE='42P16';
        END IF;
    END LOOP;
END
$$;

CREATE TABLE IF NOT EXISTS terminal_config_attempt_authority (
    attempt_id uuid PRIMARY KEY REFERENCES terminal_config_attempts(id) ON DELETE CASCADE,
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256)=32)
);

CREATE OR REPLACE FUNCTION terminal_config_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'terminal configuration ledger is append only' USING ERRCODE='42501';
END
$$;
CREATE OR REPLACE TRIGGER tc_receipts_append_only BEFORE UPDATE OR DELETE ON terminal_config_receipts
    FOR EACH ROW EXECUTE FUNCTION terminal_config_append_only();
CREATE OR REPLACE TRIGGER tc_receipts_no_truncate BEFORE TRUNCATE ON terminal_config_receipts
    FOR EACH STATEMENT EXECUTE FUNCTION terminal_config_append_only();
CREATE OR REPLACE TRIGGER tc_audit_append_only BEFORE UPDATE OR DELETE ON terminal_config_audit
    FOR EACH ROW EXECUTE FUNCTION terminal_config_append_only();
CREATE OR REPLACE TRIGGER tc_audit_no_truncate BEFORE TRUNCATE ON terminal_config_audit
    FOR EACH STATEMENT EXECUTE FUNCTION terminal_config_append_only();
REVOKE ALL ON terminal_config_audit, terminal_config_receipts FROM PUBLIC;
REVOKE ALL ON SEQUENCE terminal_config_audit_audit_id_seq FROM PUBLIC;

-- Check the owning namespace and each physical column, including nullability.
-- IF NOT EXISTS must not treat similarly named legacy objects as a migration.
DO $$
DECLARE
    item record; actual text; constraints integer; idx regclass;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('terminal_config_previews', 'id:uuid!,actor_id:varchar(50)!,session_digest:bytea!,request_sha256:bytea!,snapshot:jsonb!,expires_at:timestamptz!,used_at:timestamptz,task_id:uuid,created_at:timestamptz!',4),
        ('terminal_config_tasks', 'id:uuid!,origin_preview_id:uuid!,actor_id:varchar(50)!,idempotency_key:uuid!,request_sha256:bytea!,kind:text!,profile_id:uuid,profile_revision:bigint,template_id:uuid,template_revision:bigint,spec:jsonb!,reason:text!,created_at:timestamptz!',8),
        ('terminal_config_targets', 'task_id:uuid!,device_id:varchar(100)!,scope_snapshot:jsonb!,baseline_sha256:bytea,target_sha256:bytea,backup_sha256:bytea,state:text!,row_version:bigint!,updated_at:timestamptz!,rollback_until:timestamptz',5),
        ('terminal_config_attempts', 'id:uuid!,task_id:uuid!,device_id:varchar(100)!,target_key:bytea!,op:text!,command_id:uuid!,original_command_id:uuid,original_op:texts,actor_id:varchar(50)!,session_digest:bytea!,idempotency_key:uuid!,request_sha256:bytea!,state:text!,phase_seq:integer!,generation:uuid,deadline_at:timestamptz!,reserve_until:timestamptz,created_at:timestamptz!,updated_at:timestamptz!',10),
        ('terminal_config_receipts', 'attempt_id:uuid!,seq:integer!,phase:text!,error_code:text!,body_sha256:bytea!,backup_sha256:bytea,target_sha256:bytea,observed_sha256:bytea,received_at:timestamptz!',6),
        ('terminal_config_audit', 'audit_id:bigint!a,task_id:uuid!,device_id:varchar(100),attempt_id:uuid,actor_kind:text!,actor_id:varchar(100)!,action:text!,reason:text!,before_state:text!,after_state:text!,occurred_at:timestamptz!',6)
    ) AS t(name,columns,checks)
    LOOP
        SELECT string_agg(a.attname||':'||
            replace(replace(format_type(a.atttypid,a.atttypmod),'character varying','varchar'),'timestamp with time zone','timestamptz')
            || CASE WHEN a.attnotnull THEN '!' ELSE '' END || a.attidentity::text || a.attgenerated::text,',' ORDER BY a.attnum)
        INTO actual FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
        WHERE c.relnamespace=current_schema()::regnamespace AND c.relname=item.name
          AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped;
        SELECT count(*) INTO constraints FROM pg_constraint
        WHERE conrelid=to_regclass(format('%I.%I',current_schema(),item.name)) AND contype<>'n' AND convalidated;
        IF actual IS DISTINCT FROM item.columns OR constraints<>item.checks THEN
            RAISE EXCEPTION 'incompatible configuration table %', item.name USING ERRCODE='42P16';
        END IF;
    END LOOP;
    -- PostgreSQL 18.3's canonical descriptors of the constraints and defaults
    -- in this migration. Changing a named CHECK/FK/default without changing
    -- column shape or object count must fail the full initializer transaction.
    SELECT encode(sha256(convert_to(string_agg(entry,E'\n' ORDER BY entry COLLATE "C"),'UTF8')),'hex') INTO actual
    FROM (
      SELECT 'constraint:'||rel.relname||':'||c.conname||':'||pg_get_constraintdef(c.oid,false) AS entry
        FROM pg_constraint c JOIN pg_class rel ON rel.oid=c.conrelid
       WHERE rel.relnamespace=current_schema()::regnamespace AND rel.relname IN
          ('terminal_config_previews','terminal_config_tasks','terminal_config_targets','terminal_config_attempts',
           'terminal_config_receipts','terminal_config_audit') AND c.contype<>'n'
      UNION ALL
      SELECT 'default:'||rel.relname||':'||a.attname||':'||pg_get_expr(def.adbin,def.adrelid,false)
        FROM pg_attrdef def JOIN pg_class rel ON rel.oid=def.adrelid JOIN pg_attribute a
          ON a.attrelid=def.adrelid AND a.attnum=def.adnum
       WHERE rel.relnamespace=current_schema()::regnamespace AND rel.relname IN
          ('terminal_config_previews','terminal_config_tasks','terminal_config_targets','terminal_config_attempts',
           'terminal_config_receipts','terminal_config_audit')
    ) catalog;
    IF actual IS DISTINCT FROM 'fb8b091b3e6311b9149c20d82b7d53de4221a4b079a66c3f30870351d9cb8af5' THEN
        RAISE EXCEPTION 'incompatible configuration constraint or default' USING ERRCODE='42P16';
    END IF;
    IF pg_get_serial_sequence(format('%I.terminal_config_audit',current_schema()),'audit_id')::regclass IS DISTINCT FROM
        to_regclass(format('%I.terminal_config_audit_audit_id_seq',current_schema())) THEN
        RAISE EXCEPTION 'incompatible configuration audit identity' USING ERRCODE='42P16';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('ix_terminal_config_previews_expiry','terminal_config_previews',false,'6','0',NULL),
        ('ix_terminal_config_targets_device','terminal_config_targets',false,'2 9','0 3',NULL),
        ('uq_terminal_config_attempts_active','terminal_config_attempts',true,'3 4','0 0','active'),
        ('ix_terminal_config_attempts_dispatch','terminal_config_attempts',false,'3 16 1','0 0 0','queued'),
        ('ix_terminal_config_audit_task','terminal_config_audit',false,'2 1','0 3',NULL)
    ) AS t(name,relation,is_unique,keys,sortflags,predicate)
    LOOP
        idx := to_regclass(format('%I.%I',current_schema(),item.name));
        IF NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
            JOIN pg_am am ON am.oid=c.relam
            WHERE i.indexrelid=idx AND i.indisvalid AND i.indisready AND am.amname='btree'
            AND i.indrelid=to_regclass(format('%I.%I',current_schema(),item.relation))
            AND i.indisunique=item.is_unique AND i.indkey::text=item.keys AND i.indoption::text=item.sortflags
            AND CASE item.predicate WHEN 'queued' THEN pg_get_expr(i.indpred,i.indrelid)='(state = ''QUEUED''::text)'
                WHEN 'active' THEN pg_get_expr(i.indpred,i.indrelid)=
                  '(state = ANY (ARRAY[''QUEUED''::text, ''RESERVED''::text, ''SENT''::text, ''VALIDATED''::text, ''BACKED_UP''::text, ''REPLACED''::text, ''UNKNOWN''::text, ''ROLLBACK_VALIDATED''::text, ''RESTORED''::text, ''ROLLBACK_UNKNOWN''::text]))'
                ELSE i.indpred IS NULL END) THEN
            RAISE EXCEPTION 'incompatible configuration index %', item.name USING ERRCODE='42P16';
        END IF;
    END LOOP;
END
$$;
