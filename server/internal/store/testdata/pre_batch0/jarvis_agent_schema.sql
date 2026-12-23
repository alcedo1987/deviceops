
CREATE TABLE IF NOT EXISTS jarvis_agent_threads (
    id uuid PRIMARY KEY,
    owner_user_id varchar(50) NOT NULL,
    owner_created_at timestamptz NOT NULL,
    create_request_id uuid NOT NULL,
    create_request_sha bytea NOT NULL CHECK (octet_length(create_request_sha)=32),
    title text NOT NULL DEFAULT '' CHECK (octet_length(title)<=256),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision>0),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    archived_at timestamptz,
    deleted_at timestamptz,
    CHECK (deleted_at IS NULL OR archived_at IS NOT NULL),
    UNIQUE (owner_user_id,owner_created_at,create_request_id)
);
CREATE INDEX IF NOT EXISTS jarvis_agent_thread_bucket
    ON jarvis_agent_threads(owner_user_id,owner_created_at,(archived_at IS NOT NULL),updated_at DESC,id DESC)
    WHERE deleted_at IS NULL;
CREATE TABLE IF NOT EXISTS jarvis_agent_thread_targets (
    thread_id uuid NOT NULL REFERENCES jarvis_agent_threads(id) ON DELETE RESTRICT,
    device_id varchar(100) NOT NULL,
    PRIMARY KEY (thread_id,device_id)
);
CREATE TABLE IF NOT EXISTS jarvis_agent_runs (
    id uuid PRIMARY KEY,
    thread_id uuid NOT NULL REFERENCES jarvis_agent_threads(id) ON DELETE RESTRICT,
    request_id uuid NOT NULL,
    request_sha bytea NOT NULL CHECK (octet_length(request_sha)=32),
    intent text NOT NULL CHECK (intent IN ('read_only','draft_recovery')),
    target_device_id varchar(100),
    initiating_session_sha bytea NOT NULL CHECK (octet_length(initiating_session_sha)=32),
    initiating_session_expires_at timestamptz NOT NULL,
    stage smallint NOT NULL DEFAULT 1 CHECK (stage BETWEEN 1 AND 5),
    state text NOT NULL CHECK (state IN ('QUEUED','INVESTIGATING','INTERRUPTED',
        'WAITING_GO','RESUME_READY','REVIEWING','COMPLETED','CANCELLED','TIMED_OUT','FAILED','HOLD')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision>0),
    last_seq bigint NOT NULL DEFAULT 0 CHECK (last_seq>=0),
    deadline timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (intent<>'draft_recovery' OR target_device_id IS NOT NULL),
    UNIQUE (thread_id,request_id),
    UNIQUE (id,thread_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS jarvis_agent_one_live_run ON jarvis_agent_runs(thread_id)
    WHERE state IN ('QUEUED','INVESTIGATING','INTERRUPTED','WAITING_GO','RESUME_READY','REVIEWING','HOLD');
CREATE TABLE IF NOT EXISTS rbac_jarvis_run_authority (
    run_id uuid PRIMARY KEY REFERENCES jarvis_agent_runs(id) ON DELETE RESTRICT,
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256)=32)
);

CREATE TABLE IF NOT EXISTS jarvis_agent_messages (
    thread_id uuid NOT NULL REFERENCES jarvis_agent_threads(id) ON DELETE RESTRICT,
    run_id uuid NOT NULL,
    ordinal smallint NOT NULL CHECK (ordinal>0),
    sender text NOT NULL CHECK (sender IN ('human','assistant')),
    body text NOT NULL CHECK (octet_length(body)<=32768),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id,ordinal),
    FOREIGN KEY (run_id,thread_id) REFERENCES jarvis_agent_runs(id,thread_id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS jarvis_agent_checkpoints (
    run_id uuid NOT NULL REFERENCES jarvis_agent_runs(id) ON DELETE RESTRICT,
    revision bigint NOT NULL CHECK (revision>0),
    stage smallint NOT NULL CHECK (stage BETWEEN 1 AND 5),
    schema_version smallint NOT NULL CHECK (schema_version=1),
    state jsonb NOT NULL CHECK (jsonb_typeof(state)='object' AND octet_length(state::text)<=65536),
    state_sha bytea NOT NULL CHECK (octet_length(state_sha)=32),
    request_sha bytea NOT NULL CHECK (octet_length(request_sha)=32),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id,revision)
);
CREATE TABLE IF NOT EXISTS jarvis_agent_governance_links (
    run_id uuid PRIMARY KEY REFERENCES jarvis_agent_runs(id) ON DELETE RESTRICT,
    incident_id uuid REFERENCES jarvis_incidents(id) ON DELETE RESTRICT,
    recovery_id uuid UNIQUE REFERENCES jarvis_recovery_jobs(id) ON DELETE RESTRICT,
    canary_id uuid REFERENCES jarvis_canary_plans(id) ON DELETE RESTRICT,
    shadow_id uuid REFERENCES jarvis_shadow_events(id) ON DELETE RESTRICT,
    interrupt_revision bigint,
    FOREIGN KEY (run_id,interrupt_revision)
        REFERENCES jarvis_agent_checkpoints(run_id,revision) ON DELETE RESTRICT,
    UNIQUE (run_id,recovery_id,interrupt_revision),
    CHECK ((recovery_id IS NULL) = (interrupt_revision IS NULL)),
    CHECK (num_nonnulls(incident_id,recovery_id,canary_id,shadow_id)>0)
);
CREATE UNIQUE INDEX IF NOT EXISTS jarvis_agent_origin_incident
    ON jarvis_agent_governance_links(incident_id) WHERE recovery_id IS NOT NULL AND incident_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS jarvis_agent_stream_events (
    run_id uuid NOT NULL REFERENCES jarvis_agent_runs(id) ON DELETE RESTRICT,
    seq bigint NOT NULL CHECK (seq>0),
    event_type text NOT NULL CHECK (event_type IN
      ('run','step','delta','message','checkpoint','action','terminal')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload)='object' AND octet_length(payload::text)<=32768),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id,seq)
);
-- 与 Agent 会话/运行/检查点无外键，健康事务只需要原 dispatch 行。
CREATE TABLE IF NOT EXISTS jarvis_agent_resume_outbox (
    job_id uuid PRIMARY KEY REFERENCES jarvis_recovery_dispatches(job_id) ON DELETE RESTRICT,
    verified_evidence_sha bytea NOT NULL CHECK (octet_length(verified_evidence_sha)=32),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processed_at timestamptz NULL
);
CREATE INDEX IF NOT EXISTS jarvis_agent_resume_outbox_pending
    ON jarvis_agent_resume_outbox (created_at,job_id) WHERE processed_at IS NULL;

CREATE TABLE IF NOT EXISTS jarvis_agent_work (
    run_id uuid NOT NULL REFERENCES jarvis_agent_runs(id) ON DELETE RESTRICT,
    generation bigint NOT NULL CHECK (generation>0),
    kind text NOT NULL CHECK (kind IN ('investigate','resume')),
    resume_job_id uuid,
    interrupt_revision bigint,
    verified_evidence_sha bytea CHECK (octet_length(verified_evidence_sha)=32),
    event_sha bytea NOT NULL CHECK (octet_length(event_sha)=32),
    worker_id text,
    fence bigint NOT NULL DEFAULT 0 CHECK (fence>=0),
    epoch uuid,
    available_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_until timestamptz,
    completed_at timestamptz,
    PRIMARY KEY (run_id,generation),
    UNIQUE (run_id,kind),
    UNIQUE (resume_job_id),
    FOREIGN KEY (run_id,resume_job_id,interrupt_revision)
        REFERENCES jarvis_agent_governance_links(run_id,recovery_id,interrupt_revision) ON DELETE RESTRICT,
    FOREIGN KEY (run_id,interrupt_revision)
        REFERENCES jarvis_agent_checkpoints(run_id,revision) ON DELETE RESTRICT,
    CHECK ((kind='investigate' AND generation=1) OR (kind='resume' AND generation=2)),
    CHECK ((kind='resume') = (resume_job_id IS NOT NULL)),
    CHECK ((kind='resume') = (interrupt_revision IS NOT NULL)),
    CHECK ((kind='resume') = (verified_evidence_sha IS NOT NULL)),
    CHECK ((worker_id IS NULL AND epoch IS NULL AND lease_until IS NULL AND (fence=0 OR completed_at IS NOT NULL))
        OR (worker_id IS NOT NULL AND epoch IS NOT NULL AND lease_until IS NOT NULL AND fence>0))
);
CREATE INDEX IF NOT EXISTS jarvis_agent_ready_work
    ON jarvis_agent_work (available_at,run_id,generation) WHERE completed_at IS NULL;

-- IF NOT EXISTS alone accepts drift. Pin PostgreSQL's catalog descriptors for
-- the 9 Agent relations and their RBAC fence, including validated constraints, defaults, indexes
-- and the internal foreign-key triggers. Also reject incoming Agent FKs from
-- any other relation and all user triggers. This catches drift atomically.
DO $$
DECLARE
    names text[] := ARRAY[
        'jarvis_agent_threads','jarvis_agent_thread_targets','jarvis_agent_runs',
        'jarvis_agent_messages','jarvis_agent_checkpoints','jarvis_agent_governance_links',
        'jarvis_agent_stream_events','jarvis_agent_resume_outbox','jarvis_agent_work','rbac_jarvis_run_authority'];
    namespace oid := current_schema()::regnamespace;
    actual text;
BEGIN
    WITH relations AS MATERIALIZED (
        SELECT oid,relname,relkind,relpersistence,relrowsecurity,relforcerowsecurity,relispartition
          FROM pg_class WHERE relnamespace=namespace AND relname=ANY(names)
    ), entries AS (
        SELECT 'table:'||relname||':'||relkind::text||':'||relpersistence::text||':'||relrowsecurity||':'||relforcerowsecurity||':'||relispartition AS entry
          FROM relations
        UNION ALL
        SELECT 'column:'||r.relname||':'||a.attnum||':'||a.attname||':'||format_type(a.atttypid,a.atttypmod)||':'||
               a.attnotnull||':'||a.attidentity::text||':'||a.attgenerated::text||':'||a.attisdropped||':'||a.attcollation::regcollation||':'||
               COALESCE(pg_get_expr(d.adbin,d.adrelid,false),'')
          FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid AND a.attnum>0
          LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
        UNION ALL
        SELECT 'constraint:'||r.relname||':'||c.conname||':'||
               c.convalidated||':'||c.condeferrable||':'||c.condeferred||':'||c.conislocal||':'||
               pg_get_constraintdef(c.oid,false)
          FROM relations r JOIN pg_constraint c ON c.conrelid=r.oid
        UNION ALL
        SELECT 'index:'||r.relname||':'||i.indisvalid||':'||i.indisready||':'||i.indislive||':'||
               i.indisprimary||':'||i.indimmediate||':'||replace(pg_get_indexdef(i.indexrelid),' ON '||quote_ident(current_schema())||'.',' ON ')
          FROM relations r JOIN pg_index i ON i.indrelid=r.oid
        UNION ALL
        SELECT 'outgoing-trigger:'||r.relname||':'||t.tgisinternal||':'||t.tgtype||':'||t.tgenabled::text||':'||
               t.tgfoid::regprocedure||':'||COALESCE(c.conname,'')||':'||
               t.tgnargs||':'||t.tgdeferrable||':'||t.tginitdeferred||':'||
               COALESCE(pg_get_expr(t.tgqual,t.tgrelid,false),'')
          FROM relations r JOIN pg_trigger t ON t.tgrelid=r.oid
          LEFT JOIN pg_constraint c ON c.oid=t.tgconstraint
        UNION ALL
        SELECT 'outbound-fk-trigger:'||r.relname||':'||c.conname||':'||t.tgisinternal||':'||t.tgtype||':'||
               t.tgenabled::text||':'||t.tgfoid::regprocedure||':'||t.tgdeferrable||':'||t.tginitdeferred
          FROM relations r JOIN pg_constraint c ON c.conrelid=r.oid AND c.contype='f'
          JOIN pg_trigger t ON t.tgconstraint=c.oid AND t.tgrelid=c.confrelid
    )
    SELECT encode(sha256(convert_to(string_agg(entry,E'\n' ORDER BY entry COLLATE "C"),'UTF8')),'hex')
      INTO actual FROM entries;
    IF actual IS DISTINCT FROM '2a6d7f5c0a90429f5a31053bef14845e131a102d3677cae83fc0916aaaf82330' THEN
        RAISE EXCEPTION 'incompatible Jarvis Agent catalog' USING ERRCODE='42P16', DETAIL=actual;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_constraint c JOIN pg_class target ON target.oid=c.confrelid
        LEFT JOIN pg_class source ON source.oid=c.conrelid
        WHERE c.contype='f' AND target.relnamespace=namespace AND target.relname=ANY(names)
          AND (source.relnamespace IS DISTINCT FROM namespace OR NOT source.relname=ANY(names))) THEN
        RAISE EXCEPTION 'unexpected reference to Jarvis Agent ledger' USING ERRCODE='42P16';
    END IF;
END
$$;

REVOKE ALL ON jarvis_agent_threads,jarvis_agent_thread_targets,jarvis_agent_runs,jarvis_agent_messages,
    jarvis_agent_checkpoints,jarvis_agent_governance_links,jarvis_agent_stream_events,jarvis_agent_resume_outbox,
    jarvis_agent_work,rbac_jarvis_run_authority FROM PUBLIC;
