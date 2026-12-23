-- Establish the jarvis baseline and its constraints in a new database.

CREATE TABLE jarvis.recovery_jobs (
    id UUID PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id),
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

CREATE INDEX jarvis_recovery_device ON jarvis.recovery_jobs(device_id, created_at DESC, id DESC);

CREATE TABLE jarvis.catalog_tracks (
    track TEXT PRIMARY KEY,
    high_sequence BIGINT NOT NULL DEFAULT 0 CHECK (high_sequence >= 0)
);

CREATE TABLE jarvis.catalog_signers (
    track TEXT NOT NULL REFERENCES jarvis.catalog_tracks(track),
    key_id TEXT NOT NULL,
    public_key BYTEA NOT NULL CHECK (octet_length(public_key)=32),
    purpose TEXT NOT NULL CHECK (purpose IN ('publisher','observer')),
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (track, key_id),
    CHECK (valid_until > valid_from)
);

CREATE TABLE jarvis.catalog_entries (
    track TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    key_id TEXT NOT NULL,
    file_id UUID NOT NULL REFERENCES delivery.files(file_id),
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
    FOREIGN KEY (track, key_id) REFERENCES jarvis.catalog_signers(track, key_id)
);

CREATE TABLE jarvis.canary_plans (
    id UUID PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES delivery.release_tasks(task_id),
    batch_id UUID NOT NULL REFERENCES delivery.release_batches(batch_id),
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
    FOREIGN KEY (track, sequence) REFERENCES jarvis.catalog_entries(track, sequence),
    FOREIGN KEY (track, rollback_sequence) REFERENCES jarvis.catalog_entries(track, sequence),
    CHECK (sequence > rollback_sequence)
);

ALTER TABLE jarvis.canary_plans ADD COLUMN title TEXT NOT NULL DEFAULT ''
    CHECK (octet_length(title) <= 256);

CREATE INDEX jarvis_canary_task ON jarvis.canary_plans(task_id, created_at DESC);

CREATE TABLE jarvis.shadow_rules (
    id UUID PRIMARY KEY,
    project_id VARCHAR(64) REFERENCES fleet.projects(id),
    label_key TEXT,
    label_value TEXT,
    name TEXT NOT NULL,
    predicate TEXT NOT NULL CHECK (predicate IN ('DEVICE_ACTIVITY_STALE','DEVICE_ERROR','UNRESOLVED_ALERT')),
    window_seconds INTEGER NOT NULL CHECK (window_seconds BETWEEN 60 AND 604800),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE jarvis.shadow_rules ADD CONSTRAINT jarvis_shadow_rule_scope_shape
    CHECK ((label_key IS NULL) = (label_value IS NULL)
        AND (project_id IS NOT NULL OR label_key IS NULL)
        AND (project_id IS NULL OR length(btrim(project_id::text)) > 0)
        AND (label_key IS NULL OR length(btrim(label_key)) > 0)
        AND (label_value IS NULL OR length(btrim(label_value)) > 0));

CREATE TABLE jarvis.shadow_events (
    id UUID PRIMARY KEY,
    rule_id UUID NOT NULL REFERENCES jarvis.shadow_rules(id),
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id),
    state TEXT NOT NULL CHECK (state IN ('NEEDS_EVIDENCE','ACTIONABLE','RESOLVED')),
    evidence JSONB NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT NOT NULL,
    recovery_id UUID UNIQUE REFERENCES jarvis.recovery_jobs(id)
);

CREATE UNIQUE INDEX jarvis_shadow_active ON jarvis.shadow_events(rule_id,device_id) WHERE state <> 'RESOLVED';

CREATE INDEX jarvis_shadow_device ON jarvis.shadow_events(device_id, updated_at DESC);

CREATE TABLE jarvis.incidents (
    id UUID PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    recovery_id UUID REFERENCES jarvis.recovery_jobs(id),
    canary_id UUID REFERENCES jarvis.canary_plans(id),
    shadow_id UUID REFERENCES jarvis.shadow_events(id),
    revision INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX jarvis_incidents_device ON jarvis.incidents(device_id, created_at DESC, id DESC);

CREATE TABLE jarvis.recovery_dispatches (
    job_id UUID PRIMARY KEY REFERENCES jarvis.recovery_jobs(id),
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id),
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

CREATE UNIQUE INDEX jarvis_reboot_single_unresolved ON jarvis.recovery_dispatches(device_id)
    WHERE state IN ('QUEUED','EFFECT_UNKNOWN','SCHEDULED');

CREATE TABLE jarvis.threads (
    id uuid PRIMARY KEY,
    owner_user_id varchar(50) NOT NULL,
    owner_created_at timestamptz NOT NULL,
    create_request_id uuid NOT NULL,
    create_request_sha bytea NOT NULL CHECK (octet_length(create_request_sha)=32),
    title text NOT NULL DEFAULT '' CHECK (octet_length(title)<=256),
    pinned boolean NOT NULL DEFAULT false,
    next_ordinal bigint NOT NULL DEFAULT 1 CHECK (next_ordinal > 0),
    context_summary text,
    compacted_up_to_ordinal bigint NOT NULL DEFAULT 0,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision>0),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    archived_at timestamptz,
    deleted_at timestamptz,
    CHECK (deleted_at IS NULL OR archived_at IS NOT NULL),
    CHECK (compacted_up_to_ordinal >= 0 AND compacted_up_to_ordinal < next_ordinal),
    UNIQUE (owner_user_id,owner_created_at,create_request_id)
);

CREATE INDEX jarvis_agent_thread_bucket
    ON jarvis.threads(owner_user_id,owner_created_at,(archived_at IS NOT NULL),updated_at DESC,id DESC)
    WHERE deleted_at IS NULL;

CREATE TABLE jarvis.thread_targets (
    thread_id uuid NOT NULL REFERENCES jarvis.threads(id) ON DELETE RESTRICT,
    device_id varchar(100) NOT NULL,
    PRIMARY KEY (thread_id,device_id)
);

CREATE TABLE jarvis.runs (
    id uuid PRIMARY KEY,
    thread_id uuid NOT NULL REFERENCES jarvis.threads(id) ON DELETE RESTRICT,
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

CREATE UNIQUE INDEX jarvis_agent_one_live_run ON jarvis.runs(thread_id)
    WHERE state IN ('QUEUED','INVESTIGATING','INTERRUPTED','WAITING_GO','RESUME_READY','REVIEWING','HOLD');

CREATE TABLE jarvis.run_authority (
    run_id uuid PRIMARY KEY REFERENCES jarvis.runs(id) ON DELETE RESTRICT,
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256)=32)
);

CREATE TABLE jarvis.turns (
    id uuid PRIMARY KEY,
    thread_id uuid NOT NULL REFERENCES jarvis.threads(id) ON DELETE RESTRICT,
    ordinal bigint NOT NULL CHECK (ordinal > 0),
    parent_ordinal bigint CHECK (parent_ordinal > 0 AND parent_ordinal < ordinal),
    request_id uuid NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    turn_kind text NOT NULL CHECK (turn_kind IN ('query','remote_select','ops_run','clarify','system')),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','completed','failed')),
    user_input text NOT NULL DEFAULT '',
    normalized_query jsonb,
    dataset_id text,
    result_payload jsonb,
    observed_at timestamptz,
    run_id uuid,
    actor_authz_version bigint NOT NULL CHECK (actor_authz_version > 0),
    token_usage jsonb,
    meta jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at timestamptz,
    UNIQUE (thread_id, ordinal),
    UNIQUE (thread_id, request_id),
    FOREIGN KEY (thread_id, parent_ordinal) REFERENCES jarvis.turns(thread_id, ordinal) ON DELETE RESTRICT,
    FOREIGN KEY (run_id, thread_id) REFERENCES jarvis.runs(id, thread_id) ON DELETE RESTRICT,
    CHECK ((status = 'pending') = (completed_at IS NULL)),
    CHECK (run_id IS NULL OR turn_kind = 'ops_run'),
    CONSTRAINT turns_result_payload_bounds CHECK (
        result_payload IS NULL OR (
            jsonb_typeof(result_payload) = 'object'
            AND octet_length(result_payload::text) <= 131072
            AND CASE WHEN result_payload ? 'rows'
                THEN CASE WHEN jsonb_typeof(result_payload->'rows') = 'array'
                    THEN jsonb_array_length(result_payload->'rows') <= 100 ELSE false END
                ELSE true END
        )
    )
);

CREATE TABLE jarvis.query_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    entry text NOT NULL CHECK (entry IN ('buddy','console','mcp')),
    user_id varchar(50) NOT NULL,
    query_id uuid NOT NULL,
    dataset_id text,
    action text NOT NULL,
    result_status text NOT NULL,
    elapsed_ms integer NOT NULL CHECK (elapsed_ms >= 0),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX query_audit_query_id ON jarvis.query_audit(query_id);
CREATE INDEX query_audit_created_at ON jarvis.query_audit(created_at);

CREATE FUNCTION jarvis.prevent_query_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'Jarvis query audit is append-only' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER query_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON jarvis.query_audit
    FOR EACH STATEMENT EXECUTE FUNCTION jarvis.prevent_query_audit_mutation();

CREATE TABLE jarvis.messages (
    thread_id uuid NOT NULL REFERENCES jarvis.threads(id) ON DELETE RESTRICT,
    run_id uuid NOT NULL,
    ordinal smallint NOT NULL CHECK (ordinal>0),
    sender text NOT NULL CHECK (sender IN ('human','assistant')),
    body text NOT NULL CHECK (octet_length(body)<=32768),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id,ordinal),
    FOREIGN KEY (run_id,thread_id) REFERENCES jarvis.runs(id,thread_id) ON DELETE RESTRICT
);

CREATE TABLE jarvis.checkpoints (
    run_id uuid NOT NULL REFERENCES jarvis.runs(id) ON DELETE RESTRICT,
    revision bigint NOT NULL CHECK (revision>0),
    stage smallint NOT NULL CHECK (stage BETWEEN 1 AND 5),
    schema_version smallint NOT NULL CHECK (schema_version=1),
    state jsonb NOT NULL CHECK (jsonb_typeof(state)='object' AND octet_length(state::text)<=65536),
    state_sha bytea NOT NULL CHECK (octet_length(state_sha)=32),
    request_sha bytea NOT NULL CHECK (octet_length(request_sha)=32),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id,revision)
);

CREATE TABLE jarvis.governance_links (
    run_id uuid PRIMARY KEY REFERENCES jarvis.runs(id) ON DELETE RESTRICT,
    incident_id uuid REFERENCES jarvis.incidents(id) ON DELETE RESTRICT,
    recovery_id uuid UNIQUE REFERENCES jarvis.recovery_jobs(id) ON DELETE RESTRICT,
    canary_id uuid REFERENCES jarvis.canary_plans(id) ON DELETE RESTRICT,
    shadow_id uuid REFERENCES jarvis.shadow_events(id) ON DELETE RESTRICT,
    interrupt_revision bigint,
    FOREIGN KEY (run_id,interrupt_revision)
        REFERENCES jarvis.checkpoints(run_id,revision) ON DELETE RESTRICT,
    UNIQUE (run_id,recovery_id,interrupt_revision),
    CHECK ((recovery_id IS NULL) = (interrupt_revision IS NULL)),
    CHECK (num_nonnulls(incident_id,recovery_id,canary_id,shadow_id)>0)
);

CREATE UNIQUE INDEX jarvis_agent_origin_incident
    ON jarvis.governance_links(incident_id) WHERE recovery_id IS NOT NULL AND incident_id IS NOT NULL;

CREATE TABLE jarvis.stream_events (
    run_id uuid NOT NULL REFERENCES jarvis.runs(id) ON DELETE RESTRICT,
    seq bigint NOT NULL CHECK (seq>0),
    event_type text NOT NULL CHECK (event_type IN
      ('run','step','delta','message','checkpoint','action','terminal')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload)='object' AND octet_length(payload::text)<=32768),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id,seq)
);

CREATE TABLE jarvis.resume_outbox (
    job_id uuid PRIMARY KEY REFERENCES jarvis.recovery_dispatches(job_id) ON DELETE RESTRICT,
    verified_evidence_sha bytea NOT NULL CHECK (octet_length(verified_evidence_sha)=32),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processed_at timestamptz NULL
);

CREATE INDEX jarvis_agent_resume_outbox_pending
    ON jarvis.resume_outbox (created_at,job_id) WHERE processed_at IS NULL;

CREATE TABLE jarvis.work (
    run_id uuid NOT NULL REFERENCES jarvis.runs(id) ON DELETE RESTRICT,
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
        REFERENCES jarvis.governance_links(run_id,recovery_id,interrupt_revision) ON DELETE RESTRICT,
    FOREIGN KEY (run_id,interrupt_revision)
        REFERENCES jarvis.checkpoints(run_id,revision) ON DELETE RESTRICT,
    CHECK ((kind='investigate' AND generation=1) OR (kind='resume' AND generation=2)),
    CHECK ((kind='resume') = (resume_job_id IS NOT NULL)),
    CHECK ((kind='resume') = (interrupt_revision IS NOT NULL)),
    CHECK ((kind='resume') = (verified_evidence_sha IS NOT NULL)),
    CHECK ((worker_id IS NULL AND epoch IS NULL AND lease_until IS NULL AND (fence=0 OR completed_at IS NOT NULL))
        OR (worker_id IS NOT NULL AND epoch IS NOT NULL AND lease_until IS NOT NULL AND fence>0))
);

CREATE INDEX jarvis_agent_ready_work
    ON jarvis.work (available_at,run_id,generation) WHERE completed_at IS NULL;
