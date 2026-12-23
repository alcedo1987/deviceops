-- Drafts do not allocate conversation turns and do not dispatch commands.
CREATE TABLE jarvis.action_drafts (
    id uuid PRIMARY KEY,
    thread_id uuid NOT NULL REFERENCES jarvis.threads(id) ON DELETE RESTRICT,
    source_ordinal bigint CHECK (source_ordinal > 0 AND source_ordinal <= after_ordinal),
    after_ordinal bigint NOT NULL CHECK (after_ordinal >= 0),
    creator_id varchar(50) NOT NULL,
    creator_generation timestamptz NOT NULL,
    session_id uuid NOT NULL,
    request_id uuid NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    requested_target_id varchar(100) NOT NULL CHECK (length(requested_target_id) > 0),
    supersedes_draft_id uuid,
    action text NOT NULL CHECK (action = 'controlled_reboot'),
    risk text NOT NULL CHECK (risk = 'R1'),
    schema_version smallint NOT NULL CHECK (schema_version = 1),
    state text NOT NULL CHECK (state IN ('PLANNING','DRAFTED','REJECTED','FAILED','EXPIRED','CANCELLED',
        'SUPERSEDED','AWAITING_APPROVAL','CONFIRMING','DISPATCHED','UNKNOWN_NEEDS_RECONCILE','SETTLED')),
    reason_code text CHECK (reason_code ~ '^[A-Z][A-Z_0-9]{0,63}$'),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    planning_expires_at timestamptz NOT NULL CHECK (planning_expires_at = created_at + interval '30 seconds'),
    frozen_at timestamptz,
    expires_at timestamptz,
    proposal_expires_at timestamptz,
    snapshot bytea CHECK (octet_length(snapshot) BETWEEN 1 AND 16384),
    snapshot_sha256 bytea CHECK (octet_length(snapshot_sha256) = 32),
    proposal bytea CHECK (octet_length(proposal) BETWEEN 1 AND 8192),
    proposal_sha256 bytea CHECK (octet_length(proposal_sha256) = 32),
    authority_sha256 bytea CHECK (octet_length(authority_sha256) = 32),
    used_at timestamptz,
    UNIQUE (thread_id, request_id),
    UNIQUE (thread_id, id),
    UNIQUE (id, requested_target_id),
    FOREIGN KEY (thread_id, source_ordinal) REFERENCES jarvis.turns(thread_id, ordinal) ON DELETE RESTRICT,
    FOREIGN KEY (thread_id, supersedes_draft_id) REFERENCES jarvis.action_drafts(thread_id, id) ON DELETE RESTRICT,
    CHECK (supersedes_draft_id IS DISTINCT FROM id),
    CHECK (
        (frozen_at IS NULL AND num_nonnulls(expires_at, proposal_expires_at, snapshot, snapshot_sha256,
            proposal, proposal_sha256, authority_sha256) = 0)
        OR (frozen_at IS NOT NULL AND frozen_at >= created_at AND frozen_at < planning_expires_at
            AND num_nonnulls(expires_at, proposal_expires_at, snapshot, snapshot_sha256,
                proposal, proposal_sha256, authority_sha256) = 7
            AND expires_at = frozen_at + interval '5 minutes'
            AND proposal_expires_at = frozen_at + interval '7 minutes'
            AND snapshot_sha256 = sha256(snapshot) AND proposal_sha256 = sha256(proposal))),
    CHECK (state <> 'PLANNING' OR (revision = 1 AND frozen_at IS NULL AND reason_code IS NULL)),
    CHECK (state NOT IN ('DRAFTED','SUPERSEDED','AWAITING_APPROVAL','CONFIRMING','DISPATCHED','UNKNOWN_NEEDS_RECONCILE','SETTLED')
        OR frozen_at IS NOT NULL),
    CHECK ((state IN ('DISPATCHED','UNKNOWN_NEEDS_RECONCILE','SETTLED')) = (used_at IS NOT NULL)),
    CHECK (used_at IS NULL OR (used_at >= frozen_at AND used_at < expires_at))
);

CREATE INDEX action_drafts_waterline ON jarvis.action_drafts(thread_id, after_ordinal DESC);
CREATE INDEX action_drafts_thread_order ON jarvis.action_drafts(thread_id, created_at DESC, id DESC);
CREATE INDEX action_drafts_expiry ON jarvis.action_drafts(state, expires_at) WHERE state IN ('DRAFTED','AWAITING_APPROVAL');
CREATE INDEX action_drafts_planning_expiry ON jarvis.action_drafts(planning_expires_at) WHERE state = 'PLANNING';

CREATE TABLE jarvis.action_draft_targets (
    draft_id uuid PRIMARY KEY,
    ordinal smallint NOT NULL CHECK (ordinal = 1),
    device_id varchar(100) NOT NULL,
    display_name text NOT NULL CHECK (octet_length(display_name) BETWEEN 1 AND 800),
    platform varchar(32) NOT NULL CHECK (length(platform) > 0),
    project_id varchar(64) NOT NULL CHECK (length(project_id) > 0),
    org_node_id char(64) NOT NULL CHECK (org_node_id ~ '^[0-9a-f]{64}$'),
    enrollment_id bigint NOT NULL CHECK (enrollment_id > 0),
    enrollment_generation timestamptz NOT NULL,
    FOREIGN KEY (draft_id, device_id) REFERENCES jarvis.action_drafts(id, requested_target_id) ON DELETE RESTRICT
);

CREATE TABLE jarvis.action_draft_receipts (
    draft_id uuid NOT NULL REFERENCES jarvis.action_drafts(id) ON DELETE RESTRICT,
    operation text NOT NULL CHECK (operation IN ('cancel','confirm')),
    actor_generation timestamptz NOT NULL,
    idempotency_key text NOT NULL CHECK (octet_length(idempotency_key) BETWEEN 1 AND 128),
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    result_revision bigint NOT NULL CHECK (result_revision > 1),
    code text NOT NULL,
    action text NOT NULL CHECK (action = 'controlled_reboot'),
    recovery_job_id uuid REFERENCES jarvis.recovery_jobs(id) ON DELETE RESTRICT,
    command_id uuid UNIQUE REFERENCES jarvis.recovery_dispatches(command_id) ON DELETE RESTRICT,
    gate_generation bigint CHECK (gate_generation > 0),
    queued_at timestamptz,
    dispatch_expires_at timestamptz,
    PRIMARY KEY (draft_id, operation, actor_generation, idempotency_key),
    UNIQUE (draft_id, operation),
    UNIQUE (recovery_job_id),
    CHECK (
        (operation = 'cancel' AND code = 'CANCELLED'
            AND num_nonnulls(recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at) = 0)
        OR (operation = 'confirm' AND code = 'DISPATCHED'
            AND num_nonnulls(recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at) = 5
            AND dispatch_expires_at > queued_at
            AND dispatch_expires_at <= queued_at + interval '2 minutes'))
);

CREATE FUNCTION jarvis.check_action_draft_receipt_dispatch() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.operation = 'confirm' AND NOT EXISTS (
        SELECT FROM jarvis.recovery_dispatches d WHERE d.job_id = NEW.recovery_job_id
            AND d.command_id = NEW.command_id AND d.queued_at = NEW.queued_at
            AND d.expires_at = NEW.dispatch_expires_at
    ) THEN
        RAISE EXCEPTION 'draft receipt requires the matching recovery dispatch' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER action_draft_receipt_matches_dispatch
    BEFORE INSERT ON jarvis.action_draft_receipts
    FOR EACH ROW EXECUTE FUNCTION jarvis.check_action_draft_receipt_dispatch();

CREATE TABLE jarvis.action_draft_events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    thread_id uuid NOT NULL,
    draft_id uuid NOT NULL,
    source_ordinal bigint,
    actor_id varchar(50),
    reviewer_id varchar(50),
    snapshot_sha256 bytea CHECK (octet_length(snapshot_sha256) = 32),
    authority_sha256 bytea CHECK (octet_length(authority_sha256) = 32),
    from_state text CHECK (from_state IN ('PLANNING','DRAFTED','REJECTED','FAILED','EXPIRED','CANCELLED',
        'SUPERSEDED','AWAITING_APPROVAL','CONFIRMING','DISPATCHED','UNKNOWN_NEEDS_RECONCILE','SETTLED')),
    to_state text NOT NULL CHECK (to_state IN ('PLANNING','DRAFTED','REJECTED','FAILED','EXPIRED','CANCELLED',
        'SUPERSEDED','AWAITING_APPROVAL','CONFIRMING','DISPATCHED','UNKNOWN_NEEDS_RECONCILE','SETTLED')),
    reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z_0-9]{0,63}$'),
    recovery_job_id uuid,
    command_id uuid,
    reconciled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (thread_id, draft_id) REFERENCES jarvis.action_drafts(thread_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (thread_id, source_ordinal) REFERENCES jarvis.turns(thread_id, ordinal) ON DELETE RESTRICT
);

CREATE INDEX action_draft_events_history ON jarvis.action_draft_events(draft_id, created_at, event_id);

CREATE FUNCTION jarvis.action_draft_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'draft ledger is append only' USING ERRCODE='42501';
END
$$;

CREATE TRIGGER action_draft_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON jarvis.action_draft_events
    FOR EACH STATEMENT EXECUTE FUNCTION jarvis.action_draft_append_only();
CREATE TRIGGER action_draft_receipts_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON jarvis.action_draft_receipts
    FOR EACH STATEMENT EXECUTE FUNCTION jarvis.action_draft_append_only();

CREATE FUNCTION jarvis.check_action_draft_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'PLANNING' THEN
            RAISE EXCEPTION 'a draft must be reserved before freezing' USING ERRCODE='23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT (
        (OLD.state = 'PLANNING' AND NEW.state IN ('DRAFTED','REJECTED','FAILED','EXPIRED','CANCELLED'))
        OR (OLD.state = 'DRAFTED' AND NEW.state IN ('EXPIRED','CANCELLED','SUPERSEDED','AWAITING_APPROVAL','CONFIRMING'))
        OR (OLD.state = 'AWAITING_APPROVAL' AND NEW.state IN ('REJECTED','CANCELLED','EXPIRED','CONFIRMING'))
        OR (OLD.state = 'CONFIRMING' AND NEW.state IN ('DISPATCHED','REJECTED','FAILED','EXPIRED','UNKNOWN_NEEDS_RECONCILE'))
        OR (OLD.state = 'DISPATCHED' AND NEW.state IN ('UNKNOWN_NEEDS_RECONCILE','SETTLED'))
        OR (OLD.state = 'UNKNOWN_NEEDS_RECONCILE' AND NEW.state IN ('DISPATCHED','SETTLED'))
    ) OR NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'invalid draft state transition' USING ERRCODE='23514';
    END IF;
    IF (OLD.frozen_at IS NOT NULL OR NEW.state <> 'DRAFTED')
       AND ROW(NEW.frozen_at,NEW.expires_at,NEW.proposal_expires_at,NEW.snapshot,NEW.snapshot_sha256,NEW.proposal,
               NEW.proposal_sha256,NEW.authority_sha256) IS DISTINCT FROM
           ROW(OLD.frozen_at,OLD.expires_at,OLD.proposal_expires_at,OLD.snapshot,OLD.snapshot_sha256,OLD.proposal,
               OLD.proposal_sha256,OLD.authority_sha256) THEN
        RAISE EXCEPTION 'frozen draft material is immutable' USING ERRCODE='23514';
    END IF;
    IF (OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at)
       OR (NEW.state = 'DRAFTED' AND NOT EXISTS (SELECT FROM jarvis.action_draft_targets WHERE draft_id = NEW.id)) THEN
        RAISE EXCEPTION 'invalid draft freeze or consumption' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER action_drafts_state BEFORE INSERT OR UPDATE ON jarvis.action_drafts
    FOR EACH ROW EXECUTE FUNCTION jarvis.check_action_draft_transition();

-- Runtime gets no UPDATE on frozen columns. This narrowly scoped write
-- establishes originals once; table checks and the trigger validate the edge.
CREATE FUNCTION jarvis.freeze_action_draft(p_id uuid, p_session_id uuid, p_frozen_at timestamptz,
    p_snapshot bytea, p_proposal bytea, p_authority_sha256 bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    UPDATE jarvis.action_drafts SET state='DRAFTED',revision=revision+1,
        frozen_at=p_frozen_at,expires_at=p_frozen_at+interval '5 minutes',
        proposal_expires_at=p_frozen_at+interval '7 minutes',
        snapshot=p_snapshot,snapshot_sha256=sha256(p_snapshot),
        proposal=p_proposal,proposal_sha256=sha256(p_proposal),authority_sha256=p_authority_sha256
    WHERE id=p_id AND session_id=p_session_id AND state='PLANNING' AND revision=1
        AND p_frozen_at<=clock_timestamp();
    RETURN FOUND;
END
$$;

-- 3B will install the authoritative approval reference and authenticated leases.
CREATE TABLE jarvis.action_draft_runtime_gate (
    action text PRIMARY KEY CHECK (action = 'controlled_reboot'),
    preview_enabled boolean NOT NULL DEFAULT false,
    handoff_enabled boolean NOT NULL DEFAULT false,
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    approval_proof_ref uuid,
    CHECK (NOT handoff_enabled OR (preview_enabled AND approval_proof_ref IS NOT NULL))
);

INSERT INTO jarvis.action_draft_runtime_gate(action) VALUES ('controlled_reboot');

CREATE TABLE jarvis.action_draft_online_leases (
    device_id varchar(100) NOT NULL REFERENCES fleet.devices(id) ON DELETE RESTRICT,
    channel text NOT NULL CHECK (channel = 'jarvis_recovery'),
    stream_generation uuid NOT NULL,
    enrollment_id bigint NOT NULL REFERENCES fleet.device_enrollments(id) ON DELETE RESTRICT,
    enrollment_generation timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, channel)
);

REVOKE ALL ON jarvis.action_drafts, jarvis.action_draft_targets, jarvis.action_draft_receipts,
    jarvis.action_draft_events, jarvis.action_draft_runtime_gate, jarvis.action_draft_online_leases FROM PUBLIC;
REVOKE ALL ON FUNCTION jarvis.check_action_draft_receipt_dispatch(), jarvis.action_draft_append_only(),
    jarvis.check_action_draft_transition(), jarvis.freeze_action_draft(uuid,uuid,timestamptz,bytea,bytea,bytea) FROM PUBLIC;

GRANT SELECT, INSERT ON jarvis.action_drafts, jarvis.action_draft_targets, jarvis.action_draft_receipts,
    jarvis.action_draft_events TO deviceops_app;
GRANT UPDATE (state, reason_code, revision) ON jarvis.action_drafts TO deviceops_app;
GRANT EXECUTE ON FUNCTION jarvis.freeze_action_draft(uuid,uuid,timestamptz,bytea,bytea,bytea) TO deviceops_app;
GRANT SELECT ON jarvis.action_draft_runtime_gate, jarvis.action_draft_online_leases TO deviceops_app;
