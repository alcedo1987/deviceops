
-- C-4 has an isolated namespace. Device and actor references are historical;
-- deleting those rows must not erase the ledger or retained object metadata.
CREATE TABLE IF NOT EXISTS terminal_file_listings (
    listing_id uuid PRIMARY KEY,
    command_id uuid NOT NULL UNIQUE,
    actor_id text NOT NULL,
    device_id text NOT NULL,
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    scope_provenance jsonb NOT NULL CHECK (jsonb_typeof(scope_provenance) = 'object'),
    status text NOT NULL CHECK (status IN ('queued','reading','ready','failed','expired')),
    q text NOT NULL DEFAULT '' CHECK (char_length(q) <= 100),
    created_at timestamptz NOT NULL,
    dispatch_deadline_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    dispatched_at timestamptz,
    stream_generation uuid,
    truncated boolean NOT NULL DEFAULT false,
    error_code text CHECK (char_length(error_code) <= 64),
    CHECK (dispatch_deadline_at > created_at AND dispatch_deadline_at <= created_at+interval '20 seconds'),
    CHECK (expires_at >= dispatch_deadline_at),
    CHECK ((dispatched_at IS NULL) = (stream_generation IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_terminal_file_active_listing_device ON terminal_file_listings(device_id)
    WHERE status IN ('queued','reading');
CREATE INDEX IF NOT EXISTS ix_terminal_file_listings_expiry ON terminal_file_listings(status,expires_at);

CREATE TABLE IF NOT EXISTS terminal_file_listing_entries (
    listing_id uuid NOT NULL REFERENCES terminal_file_listings(listing_id) ON DELETE CASCADE,
    entry_id text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255 AND strpos(name,'/')=0 AND strpos(name,chr(92))=0 AND name !~ '[[:cntrl:]]' AND name NOT IN ('.','..')),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    modified_at timestamptz NOT NULL,
    PRIMARY KEY(listing_id,entry_id)
);

CREATE TABLE IF NOT EXISTS terminal_file_pull_jobs (
    pull_id uuid PRIMARY KEY,
    command_id uuid NOT NULL UNIQUE,
    listing_id uuid NOT NULL UNIQUE,
    device_id text NOT NULL,
    actor_id text NOT NULL,
    actor_display text NOT NULL,
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    org_provenance jsonb NOT NULL CHECK (jsonb_typeof(org_provenance) = 'object'),
    policy_name_snapshot text NOT NULL CHECK (char_length(policy_name_snapshot) BETWEEN 1 AND 60),
    encoding text NOT NULL CHECK (encoding IN ('raw','zip')),
    reason text NOT NULL CHECK (reason=btrim(reason) AND char_length(reason) BETWEEN 1 AND 240),
    stage text NOT NULL CHECK (stage IN ('sent','packing','uploading','ready','failed','expired')),
    stage_version bigint NOT NULL CHECK (stage_version > 0),
    last_receipt_seq integer NOT NULL DEFAULT 0 CHECK(last_receipt_seq BETWEEN 0 AND 3),
    max_bytes bigint NOT NULL CHECK (max_bytes BETWEEN 1 AND 104857600),
    expected_size_bytes bigint CHECK (expected_size_bytes BETWEEN 0 AND max_bytes),
    expected_sha256 bytea CHECK (octet_length(expected_sha256)=32),
    artifact_size_bytes bigint CHECK (artifact_size_bytes BETWEEN 0 AND max_bytes),
    artifact_sha256 bytea CHECK (octet_length(artifact_sha256)=32),
    manifest jsonb CHECK (jsonb_typeof(manifest)='array' AND jsonb_array_length(manifest) BETWEEN 1 AND 50),
    object_key uuid UNIQUE,
    object_identity text CHECK (char_length(object_identity) BETWEEN 1 AND 256),
    error_code text CHECK (char_length(error_code) <= 64),
    created_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL,
    retention_hours integer NOT NULL DEFAULT 24 CHECK (retention_hours BETWEEN 1 AND 168),
    dispatched_at timestamptz,
    packing_at timestamptz,
    uploading_at timestamptz,
    ready_at timestamptz,
    failed_at timestamptz,
    expired_at timestamptz,
    expires_at timestamptz,
    deleted_at timestamptz,
    CONSTRAINT terminal_file_pull_jobs_deadline_ck CHECK(deadline_at > created_at AND deadline_at <= created_at+interval '8 minutes'),
    CONSTRAINT terminal_file_pull_jobs_expected_ck CHECK ((expected_size_bytes IS NULL)=(expected_sha256 IS NULL)
        AND (expected_sha256 IS NULL)=(manifest IS NULL)),
    CONSTRAINT terminal_file_pull_jobs_ready_ck CHECK (
        stage<>'ready' OR (object_key IS NOT NULL AND object_identity IS NOT NULL AND artifact_size_bytes IS NOT NULL
            AND artifact_sha256 IS NOT NULL AND ready_at IS NOT NULL AND expires_at IS NOT NULL AND expires_at > ready_at
            AND expected_size_bytes IS NOT NULL AND artifact_size_bytes=expected_size_bytes AND artifact_sha256=expected_sha256)
    ),
    CONSTRAINT terminal_file_pull_jobs_deleted_ck CHECK (deleted_at IS NULL OR stage IN ('ready','failed','expired'))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_terminal_file_active_pull_device ON terminal_file_pull_jobs(device_id)
    WHERE stage IN ('sent','packing','uploading') AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_terminal_file_active_pull_actor ON terminal_file_pull_jobs(actor_id)
    WHERE stage IN ('sent','packing','uploading') AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_visible ON terminal_file_pull_jobs(created_at DESC,pull_id DESC)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_device ON terminal_file_pull_jobs(device_id,created_at DESC,pull_id DESC);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_expiry ON terminal_file_pull_jobs(stage,expires_at,deadline_at)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS terminal_file_pull_grants (
    grant_id uuid PRIMARY KEY,
    pull_id uuid NOT NULL UNIQUE REFERENCES terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    attempt_id uuid NOT NULL UNIQUE,
    device_id text NOT NULL,
    max_bytes bigint NOT NULL CHECK (max_bytes BETWEEN 1 AND 104857600),
    credential_digest bytea NOT NULL UNIQUE CHECK (octet_length(credential_digest)=32),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    claimed_at timestamptz,
    settled_at timestamptz,
    state text NOT NULL CHECK (state IN ('issued','in_use','consumed','revoked','expired')),
    CONSTRAINT terminal_file_pull_grants_ttl_ck CHECK (expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'),
    CONSTRAINT terminal_file_pull_grants_state_ck CHECK (
        (state<>'in_use' OR (claimed_at IS NOT NULL AND settled_at IS NULL))
        AND (state<>'consumed' OR (claimed_at IS NOT NULL AND settled_at IS NOT NULL)))
);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_grants_expiry ON terminal_file_pull_grants(expires_at)
    WHERE state IN ('issued','in_use');

CREATE TABLE IF NOT EXISTS terminal_file_pull_job_entries (
    pull_id uuid NOT NULL REFERENCES terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    entry_id text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255 AND strpos(name,'/')=0 AND strpos(name,chr(92))=0 AND name !~ '[[:cntrl:]]' AND name NOT IN ('.','..')),
    size_bytes bigint NOT NULL CHECK(size_bytes>=0),
    modified_at timestamptz NOT NULL,
    PRIMARY KEY(pull_id,entry_id)
);
CREATE TABLE IF NOT EXISTS terminal_file_pull_idempotency (
    actor_id text NOT NULL,
    operation text NOT NULL CHECK(operation IN ('listing','pull')),
    idempotency_key_digest bytea NOT NULL CHECK(octet_length(idempotency_key_digest)=32),
    request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32),
    object_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
    PRIMARY KEY(actor_id,operation,idempotency_key_digest)
);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_idempotency_expiry ON terminal_file_pull_idempotency(expires_at);

CREATE TABLE IF NOT EXISTS terminal_file_pull_dispatch (
    command_id uuid PRIMARY KEY,
    kind text NOT NULL CHECK(kind IN ('list','pull')),
    listing_id uuid,
    pull_id uuid,
    device_id text NOT NULL,
    queued_at timestamptz NOT NULL,
    reserved_at timestamptz,
    stream_generation uuid,
    state text NOT NULL CHECK(state IN ('queued','reserved','sent','delivery_uncertain','blocked')),
    CHECK ((kind='list' AND listing_id IS NOT NULL AND pull_id IS NULL)
        OR (kind='pull' AND listing_id IS NULL AND pull_id IS NOT NULL)),
    CHECK ((reserved_at IS NULL)=(stream_generation IS NULL))
);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_dispatch_device ON terminal_file_pull_dispatch(device_id,queued_at,command_id)
    WHERE state='queued';

CREATE TABLE IF NOT EXISTS terminal_file_pull_receipts (
    command_id uuid NOT NULL REFERENCES terminal_file_pull_dispatch(command_id) ON DELETE RESTRICT,
    seq integer NOT NULL CHECK(seq BETWEEN 1 AND 3),
    typed_digest bytea NOT NULL CHECK(octet_length(typed_digest)=32),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(command_id,seq)
);

CREATE TABLE IF NOT EXISTS terminal_file_pull_audit (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    listing_id uuid,
    pull_id uuid,
    source_device_id text NOT NULL,
    actor_type text NOT NULL CHECK(actor_type IN ('human','device','system')),
    actor_id text NOT NULL,
    action text NOT NULL CHECK(action IN ('listing_requested','listing_ready','listing_failed','listing_expired',
        'pull_requested','dispatch_reserved','dispatched','dispatch_blocked','delivery_uncertain',
        'packing','upload_prepared','upload_claimed','upload_acknowledged','ready','failed','expired','deleted',
        'read_authorized','read_complete','read_cancelled','read_unavailable','cleanup_complete','cleanup_retry')),
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK(policy_revision>0),
    stage_before text CHECK(char_length(stage_before)<=20),
    stage_after text CHECK(char_length(stage_after)<=20),
    reason_summary text CHECK(char_length(reason_summary)<=240),
    fact jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(fact)='object' AND octet_length(fact::text)<=2048),
    CHECK(listing_id IS NOT NULL OR pull_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_audit_pull ON terminal_file_pull_audit(pull_id,event_id);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_audit_device ON terminal_file_pull_audit(source_device_id,event_id);

CREATE OR REPLACE FUNCTION prevent_terminal_file_pull_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'terminal file pull audit is append-only' USING ERRCODE='55000';
END;
$$;
CREATE OR REPLACE TRIGGER terminal_file_pull_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON terminal_file_pull_audit
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_terminal_file_pull_audit_mutation();
REVOKE UPDATE, DELETE, TRUNCATE ON terminal_file_pull_audit FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON terminal_file_pull_audit FROM CURRENT_USER;

CREATE TABLE IF NOT EXISTS terminal_file_pull_gc (
    object_key uuid PRIMARY KEY,
    pull_id uuid NOT NULL REFERENCES terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    due_at timestamptz NOT NULL,
    state text NOT NULL CHECK(state IN ('queued','leased','complete')),
    lease_id uuid,
    leased_until timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
    last_error_code text CHECK(char_length(last_error_code)<=64),
    finished_at timestamptz,
    CHECK((state='leased')=(lease_id IS NOT NULL AND leased_until IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_gc_due ON terminal_file_pull_gc(state,due_at,leased_until);

CREATE TABLE IF NOT EXISTS terminal_file_pull_read_leases (
    attempt_id uuid PRIMARY KEY,
    object_key uuid NOT NULL,
    pull_id uuid NOT NULL REFERENCES terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    actor_id text NOT NULL,
    purpose text NOT NULL CHECK(purpose IN ('preview','download')),
    expires_at timestamptz NOT NULL,
    finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_read_object ON terminal_file_pull_read_leases(object_key,expires_at)
    WHERE finished_at IS NULL;
