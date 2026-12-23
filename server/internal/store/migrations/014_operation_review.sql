-- Serialize the authority upgrade with existing RBAC management and admission.
SELECT pg_advisory_xact_lock(x'44564f5053303031'::bigint);

ALTER TABLE iam.rbac_actions DROP CONSTRAINT rbac_actions_reserved_check;
DO $activate$
DECLARE
    activated integer;
BEGIN
    UPDATE iam.rbac_actions SET resource_kind='agent',custom_assignable=true,reserved=false,side_effect_kind='control'
    WHERE action IN (
        'operation.reboot.draft.create','operation.reboot.review.decide',
        'operation.software_release.draft.create','operation.software_release.review.decide',
        'operation.ota_upgrade.draft.create','operation.ota_upgrade.review.decide',
        'operation.config_file_deploy.draft.create','operation.config_file_deploy.review.decide',
        'operation.review_policy.manage','agent.action_draft.approve'
    );
    GET DIAGNOSTICS activated = ROW_COUNT;
    IF activated <> 10 THEN
        RAISE EXCEPTION '014 requires the ten 013 operation actions';
    END IF;
END
$activate$;
ALTER TABLE iam.rbac_actions ADD CONSTRAINT rbac_actions_reserved_check
    CHECK (NOT reserved OR (
        NOT custom_assignable AND action NOT IN (
            'operation.reboot.draft.create','operation.reboot.review.decide',
            'operation.software_release.draft.create','operation.software_release.review.decide',
            'operation.ota_upgrade.draft.create','operation.ota_upgrade.review.decide',
            'operation.config_file_deploy.draft.create','operation.config_file_deploy.review.decide',
            'operation.review_policy.manage','agent.action_draft.approve'
        )
    ));

CREATE OR REPLACE FUNCTION iam.check_rbac_role_action_sod() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM iam.rbac_role_actions a JOIN iam.rbac_role_actions b ON b.role_id = a.role_id
        WHERE a.role_id = NEW.role_id AND (a.action, b.action) IN (
            ('ota.apply.request','ota.apply.approve'),
            ('ota.reboot.request','ota.reboot.approve'),
            ('ota.recover.request','ota.recover.approve'),
            ('operation.reboot.draft.create','operation.reboot.review.decide'),
            ('operation.software_release.draft.create','operation.software_release.review.decide'),
            ('operation.ota_upgrade.draft.create','operation.ota_upgrade.review.decide'),
            ('operation.config_file_deploy.draft.create','operation.config_file_deploy.review.decide'),
            ('agent.action_draft.create','agent.action_draft.approve'),
            ('agent.action_draft.confirm','agent.action_draft.approve')
        )
    ) THEN
        RAISE EXCEPTION 'role cannot both request and approve the same operation stage'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_role_actions_sod';
    END IF;
    RETURN NULL;
END
$$;

INSERT INTO iam.rbac_role_actions(role_id,action)
SELECT id,'operation.review_policy.manage' FROM iam.rbac_roles WHERE builtin_key='superadmin'
ON CONFLICT (role_id,action) DO NOTHING;

WITH version AS (
    UPDATE iam.rbac_authority SET authz_version = authz_version + 1 WHERE id = 1 RETURNING authz_version
)
INSERT INTO iam.rbac_audit(actor_user_id,operation,subject_ref,request_id,request_sha256,policy_version,before_state,after_state)
SELECT 'system:migration:014','rbac.operation_review.migrate','authority',gen_random_uuid(),
       sha256(convert_to('014_operation_review','UTF8')),authz_version,
       jsonb_build_object('authz_version',authz_version - 1),
       jsonb_build_object('authz_version',authz_version,'superadmin_action','operation.review_policy.manage')
FROM version;

-- A restored or re-registered device ID is a new instance even if the caller
-- supplies an old UUID. Existing broad device INSERT is left compatible.
ALTER TABLE fleet.devices ADD COLUMN instance_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE fleet.devices ADD CONSTRAINT fleet_devices_instance_unique UNIQUE(instance_id);
CREATE FUNCTION fleet.guard_operation_device_instance() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.instance_id := gen_random_uuid();
    ELSIF NEW.instance_id IS DISTINCT FROM OLD.instance_id OR NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION 'device identity is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_device_instance_guard
    BEFORE INSERT OR UPDATE OF id,instance_id ON fleet.devices
    FOR EACH ROW EXECUTE FUNCTION fleet.guard_operation_device_instance();

CREATE TABLE ops.operation_policy_versions (
    policy_version bigint PRIMARY KEY CHECK (policy_version > 0),
    published_by varchar(50) REFERENCES iam.users(id) ON DELETE RESTRICT,
    reason text NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 1024),
    policy_sha256 bytea NOT NULL CHECK (octet_length(policy_sha256) = 32),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((policy_version = 1) = (published_by IS NULL))
);

CREATE TABLE ops.operation_policy_head (
    id smallint PRIMARY KEY CHECK (id = 1),
    policy_version bigint NOT NULL REFERENCES ops.operation_policy_versions ON DELETE RESTRICT
);

CREATE TABLE ops.operation_policy_defaults (
    policy_version bigint NOT NULL REFERENCES ops.operation_policy_versions ON DELETE RESTRICT,
    kind text NOT NULL CHECK (kind IN ('reboot','software_release','ota_upgrade','config_file_deploy')),
    enabled boolean NOT NULL,
    mode text NOT NULL CHECK (mode IN ('direct','self_confirm','dual_review')),
    PRIMARY KEY(policy_version,kind)
);

CREATE TABLE ops.operation_protection_sets (
    policy_version bigint NOT NULL REFERENCES ops.operation_policy_versions ON DELETE RESTRICT,
    id uuid NOT NULL,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 256),
    PRIMARY KEY(policy_version,id),
    UNIQUE(policy_version,name)
);

-- These are historical snapshots. In particular, deleting a fleet row must
-- neither destroy evidence nor be blocked by an old policy version.
CREATE TABLE ops.operation_protection_members (
    policy_version bigint NOT NULL,
    set_id uuid NOT NULL,
    device_id varchar(100) NOT NULL CHECK (device_id <> ''),
    instance_id uuid NOT NULL,
    PRIMARY KEY(policy_version,set_id,device_id),
    FOREIGN KEY(policy_version,set_id)
        REFERENCES ops.operation_protection_sets(policy_version,id) ON DELETE RESTRICT
);
CREATE INDEX operation_protection_members_target ON ops.operation_protection_members(policy_version,device_id);

CREATE TABLE ops.operation_policy_rules (
    policy_version bigint NOT NULL,
    id uuid NOT NULL,
    kind text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('direct','self_confirm','dual_review')),
    threshold integer NOT NULL CHECK (threshold > 0),
    scope text NOT NULL CHECK (scope IN ('global','device_node','specific_protected_devices')),
    node_id char(64),
    include_descendants boolean NOT NULL DEFAULT false,
    protection_set_id uuid,
    PRIMARY KEY(policy_version,id),
    FOREIGN KEY(policy_version,kind) REFERENCES ops.operation_policy_defaults ON DELETE RESTRICT,
    FOREIGN KEY(policy_version,protection_set_id) REFERENCES ops.operation_protection_sets ON DELETE RESTRICT,
    CHECK (
        (scope = 'global' AND node_id IS NULL AND protection_set_id IS NULL AND NOT include_descendants)
        OR (scope = 'device_node' AND node_id IS NOT NULL AND node_id ~ '^[0-9a-f]{64}$' AND protection_set_id IS NULL)
        OR (scope = 'specific_protected_devices' AND node_id IS NULL AND protection_set_id IS NOT NULL AND NOT include_descendants)
    )
);
CREATE INDEX operation_policy_rules_match ON ops.operation_policy_rules(policy_version,kind,scope,node_id);

CREATE TABLE ops.operation_protection_generations (
    kind text NOT NULL CHECK (kind IN ('reboot','software_release','ota_upgrade','config_file_deploy')),
    device_id varchar(100) NOT NULL CHECK (device_id <> ''),
    generation bigint NOT NULL CHECK (generation > 0),
    PRIMARY KEY(kind,device_id)
);

CREATE TABLE ops.operation_event_head (
    id smallint PRIMARY KEY CHECK (id = 1),
    operation_event_version bigint NOT NULL CHECK (operation_event_version > 0)
);

INSERT INTO ops.operation_policy_versions(policy_version,reason,policy_sha256)
VALUES (1,'Factory default',
    sha256(convert_to('operation-policy/v1;reboot=direct;software_release,ota_upgrade,config_file_deploy=self_confirm;all-enabled;global-N>=5=dual_review','UTF8')));
INSERT INTO ops.operation_policy_defaults(policy_version,kind,enabled,mode) VALUES
    (1,'reboot',true,'direct'),
    (1,'software_release',true,'self_confirm'),
    (1,'ota_upgrade',true,'self_confirm'),
    (1,'config_file_deploy',true,'self_confirm');
INSERT INTO ops.operation_policy_rules(policy_version,id,kind,mode,threshold,scope) VALUES
    (1,'b9feb3b4-68a0-4c9b-8001-000000000001','reboot','dual_review',5,'global'),
    (1,'b9feb3b4-68a0-4c9b-8001-000000000002','software_release','dual_review',5,'global'),
    (1,'b9feb3b4-68a0-4c9b-8001-000000000003','ota_upgrade','dual_review',5,'global'),
    (1,'b9feb3b4-68a0-4c9b-8001-000000000004','config_file_deploy','dual_review',5,'global');
INSERT INTO ops.operation_policy_head(id,policy_version) VALUES (1,1);
INSERT INTO ops.operation_event_head(id,operation_event_version) VALUES (1,1);

CREATE FUNCTION ops.operation_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'operation review evidence is immutable' USING ERRCODE = '42501';
END
$$;

CREATE FUNCTION ops.guard_operation_policy_append() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (SELECT FROM ops.operation_policy_head h WHERE h.id=1 AND h.policy_version >= NEW.policy_version) THEN
        RAISE EXCEPTION 'operation policy version has been published' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION ops.guard_operation_policy_head() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.policy_version <> OLD.policy_version + 1 OR (SELECT count(*)
        FROM ops.operation_policy_defaults WHERE policy_version=NEW.policy_version) <> 4 THEN
        RAISE EXCEPTION 'operation policy must publish one complete version' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_policy_head_complete BEFORE UPDATE ON ops.operation_policy_head
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_policy_head();

CREATE FUNCTION ops.guard_operation_version_step() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_TABLE_NAME = 'operation_event_head' THEN
        IF NEW.operation_event_version <> OLD.operation_event_version + 1 THEN
            RAISE EXCEPTION 'invalid operation event version' USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.generation <> OLD.generation + 1 THEN
        RAISE EXCEPTION 'invalid operation protection generation' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_event_head_step BEFORE UPDATE ON ops.operation_event_head
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_version_step();
CREATE TRIGGER operation_protection_generation_step BEFORE UPDATE ON ops.operation_protection_generations
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_version_step();

CREATE TABLE ops.operation_requests (
    id uuid PRIMARY KEY,
    source text NOT NULL CHECK (source IN ('native','agent_draft')),
    kind text NOT NULL,
    verb text NOT NULL CHECK (verb ~ '^[a-z][a-z0-9_.]{1,63}$'),
    initiator_user_id varchar(50) NOT NULL REFERENCES iam.users(id) ON DELETE RESTRICT,
    initiator_session_id uuid NOT NULL,
    initiator_generation timestamptz NOT NULL CHECK (isfinite(initiator_generation)),
    initiator_authority_sha256 bytea NOT NULL CHECK (octet_length(initiator_authority_sha256) = 32),
    policy_version bigint NOT NULL,
    policy_mode text NOT NULL CHECK (policy_mode IN ('direct','self_confirm','dual_review')),
    effective_mode text NOT NULL CHECK (effective_mode IN ('direct','self_confirm','dual_review')),
    emergency_generation bigint NOT NULL CHECK (emergency_generation >= 0),
    target_count integer NOT NULL CHECK (target_count BETWEEN 1 AND 4096),
    targets_sha256 bytea NOT NULL CHECK (octet_length(targets_sha256) = 32),
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 16777216),
    snapshot_sha256 bytea NOT NULL CHECK (snapshot_sha256 = sha256(snapshot)),
    review_expires_at timestamptz NOT NULL CHECK (isfinite(review_expires_at)),
    dispatch_expires_at timestamptz NOT NULL CHECK (isfinite(dispatch_expires_at)),
    state text NOT NULL CHECK (state IN ('awaiting_confirmation','awaiting_review','authorized','queued',
        'in_progress','completed','partially_completed','failed','outcome_unknown','rejected','withdrawn','expired','invalidated')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    reason_code text NOT NULL DEFAULT '' CHECK (reason_code = '' OR reason_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    thread_id uuid REFERENCES jarvis.threads(id) ON DELETE RESTRICT,
    source_ordinal bigint CHECK (source_ordinal > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    creation_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    UNIQUE(id,initiator_user_id,effective_mode,snapshot_sha256),
    UNIQUE(id,kind),
    UNIQUE(id,verb),
    FOREIGN KEY(policy_version,kind) REFERENCES ops.operation_policy_defaults ON DELETE RESTRICT,
    FOREIGN KEY(thread_id,source_ordinal) REFERENCES jarvis.turns(thread_id,ordinal) ON DELETE RESTRICT,
    CHECK ((kind='reboot' AND verb IN ('reboot.device','reboot.batch','reboot.recovery','reboot.controlled'))
        OR (kind='software_release' AND verb IN ('release.start','release.resume','release.attend_install'))
        OR (kind='ota_upgrade' AND (verb='ota.stage'
            OR (verb IN ('ota.apply','ota.reboot','ota.recover') AND effective_mode='dual_review')))
        OR (kind='config_file_deploy' AND verb='config.confirm')),
    CONSTRAINT operation_requests_source_shape CHECK ((source = 'native' AND thread_id IS NULL AND source_ordinal IS NULL)
        OR (source = 'agent_draft' AND thread_id IS NOT NULL AND (verb = 'reboot.controlled' OR source_ordinal IS NOT NULL))),
    CHECK (policy_mode = effective_mode OR effective_mode = 'dual_review'
        OR (policy_mode = 'direct' AND effective_mode = 'self_confirm')),
    CHECK (review_expires_at > created_at AND dispatch_expires_at > created_at),
    CHECK (review_expires_at <= created_at + CASE
        WHEN effective_mode <> 'dual_review' THEN interval '5 minutes'
        WHEN kind IN ('reboot','config_file_deploy') THEN interval '30 minutes'
        ELSE interval '2 hours' END)
);
CREATE INDEX operation_requests_mine ON ops.operation_requests(initiator_user_id,created_at DESC,id DESC);
CREATE INDEX operation_requests_pending ON ops.operation_requests(kind,review_expires_at,id)
    WHERE state IN ('awaiting_review','awaiting_confirmation');

CREATE TABLE ops.operation_targets (
    request_id uuid NOT NULL REFERENCES ops.operation_requests(id) ON DELETE RESTRICT,
    device_id varchar(100) NOT NULL CHECK (device_id <> ''),
    instance_id uuid NOT NULL,
    protection_generation bigint NOT NULL CHECK (protection_generation >= 0),
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 131072),
    PRIMARY KEY(request_id,device_id),
    CHECK ((convert_from(snapshot,'UTF8')::jsonb #>> '{Policy,DeviceID}') IS NOT DISTINCT FROM device_id
        AND (convert_from(snapshot,'UTF8')::jsonb #>> '{Policy,InstanceID}') IS NOT DISTINCT FROM instance_id::text
        AND (convert_from(snapshot,'UTF8')::jsonb ->> 'ProtectionGeneration') IS NOT DISTINCT FROM protection_generation::text)
);
CREATE INDEX operation_targets_device ON ops.operation_targets(device_id,instance_id,request_id);

CREATE TABLE ops.operation_decisions (
    request_id uuid PRIMARY KEY,
    initiator_user_id varchar(50) NOT NULL,
    effective_mode text NOT NULL,
    snapshot_sha256 bytea NOT NULL CHECK (octet_length(snapshot_sha256) = 32),
    decider_user_id varchar(50) NOT NULL REFERENCES iam.users(id) ON DELETE RESTRICT,
    decider_session_id uuid NOT NULL,
    decider_generation timestamptz NOT NULL CHECK (isfinite(decider_generation)),
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256) = 32),
    decision text NOT NULL CHECK (decision IN ('approve','reject')),
    reason text NOT NULL CHECK (octet_length(reason) <= 1024 AND (decision <> 'reject' OR btrim(reason) <> '')),
    policy_version bigint NOT NULL REFERENCES ops.operation_policy_versions ON DELETE RESTRICT,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(decided_at)),
    decision_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    FOREIGN KEY(request_id,initiator_user_id,effective_mode,snapshot_sha256)
        REFERENCES ops.operation_requests(id,initiator_user_id,effective_mode,snapshot_sha256) ON DELETE RESTRICT,
    CONSTRAINT operation_decision_sod CHECK (
        (effective_mode = 'dual_review' AND decider_user_id <> initiator_user_id)
        OR (effective_mode = 'self_confirm' AND decider_user_id = initiator_user_id AND decision = 'approve')
    )
);

CREATE TABLE ops.operation_permits (
    request_id uuid NOT NULL,
    verb text NOT NULL,
    device_id varchar(100) NOT NULL,
    effect_slot text NOT NULL CHECK (octet_length(effect_slot) BETWEEN 1 AND 256),
    state text NOT NULL CHECK (state IN ('queued','claimed','cancelled','succeeded','failed','unknown')),
    PRIMARY KEY(request_id,verb,device_id,effect_slot),
    FOREIGN KEY(request_id,device_id) REFERENCES ops.operation_targets ON DELETE RESTRICT,
    FOREIGN KEY(request_id,verb) REFERENCES ops.operation_requests(id,verb) ON DELETE RESTRICT
);
CREATE INDEX operation_permits_queued ON ops.operation_permits(device_id,request_id)
    WHERE state='queued';

-- Future domain adapters can bind actual domain records with real foreign keys.
-- A request can bind multiple concrete records, but a binding has exactly one
-- referenced record, whose domain must match the request.
CREATE TABLE ops.operation_domain_bindings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id uuid NOT NULL,
    kind text NOT NULL,
    command_id uuid REFERENCES ops.commands(command_id) ON DELETE RESTRICT,
    recovery_job_id uuid REFERENCES jarvis.recovery_jobs(id) ON DELETE RESTRICT,
    recovery_command_id uuid REFERENCES jarvis.recovery_dispatches(command_id) ON DELETE RESTRICT,
    release_task_id uuid REFERENCES delivery.release_tasks(task_id) ON DELETE RESTRICT,
    release_batch_id uuid REFERENCES delivery.release_batches(batch_id) ON DELETE RESTRICT,
    ota_job_id uuid REFERENCES delivery.terminal_ota_jobs(job_id) ON DELETE RESTRICT,
    ota_approval_id uuid REFERENCES delivery.terminal_ota_approvals(approval_id) ON DELETE RESTRICT,
    ota_attempt_id uuid REFERENCES delivery.terminal_ota_attempts(attempt_id) ON DELETE RESTRICT,
    config_task_id uuid REFERENCES ops.terminal_config_tasks(id) ON DELETE RESTRICT,
    config_attempt_id uuid REFERENCES ops.terminal_config_attempts(id) ON DELETE RESTRICT,
    FOREIGN KEY(request_id,kind) REFERENCES ops.operation_requests(id,kind) ON DELETE RESTRICT,
    UNIQUE NULLS NOT DISTINCT(request_id,command_id,recovery_job_id,recovery_command_id,release_task_id,
        release_batch_id,ota_job_id,ota_approval_id,ota_attempt_id,config_task_id,config_attempt_id),
    CHECK (num_nonnulls(command_id,recovery_job_id,recovery_command_id,release_task_id,release_batch_id,
        ota_job_id,ota_approval_id,ota_attempt_id,config_task_id,config_attempt_id) = 1),
    CHECK ((kind = 'reboot' AND num_nonnulls(command_id,recovery_job_id,recovery_command_id) = 1)
        OR (kind = 'software_release' AND num_nonnulls(command_id,release_task_id,release_batch_id) = 1)
        OR (kind = 'ota_upgrade' AND num_nonnulls(ota_job_id,ota_approval_id,ota_attempt_id) = 1)
        OR (kind = 'config_file_deploy' AND num_nonnulls(config_task_id,config_attempt_id) = 1))
);
CREATE UNIQUE INDEX operation_bind_command_once ON ops.operation_domain_bindings(command_id) WHERE command_id IS NOT NULL;
CREATE UNIQUE INDEX operation_bind_recovery_command_once ON ops.operation_domain_bindings(recovery_command_id) WHERE recovery_command_id IS NOT NULL;
CREATE UNIQUE INDEX operation_bind_ota_approval_once ON ops.operation_domain_bindings(ota_approval_id) WHERE ota_approval_id IS NOT NULL;
CREATE UNIQUE INDEX operation_bind_config_attempt_once ON ops.operation_domain_bindings(config_attempt_id) WHERE config_attempt_id IS NOT NULL;

CREATE TABLE ops.operation_audit (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id uuid REFERENCES ops.operation_requests(id) ON DELETE RESTRICT,
    policy_version bigint NOT NULL REFERENCES ops.operation_policy_versions ON DELETE RESTRICT,
    actor_user_id varchar(50) REFERENCES iam.users(id) ON DELETE RESTRICT,
    event text NOT NULL CHECK (octet_length(event) BETWEEN 1 AND 80),
    from_state text,
    to_state text,
    reason text NOT NULL DEFAULT '' CHECK (octet_length(reason) <= 1024),
    detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (request_id IS NOT NULL OR actor_user_id IS NOT NULL)
);
CREATE INDEX operation_audit_request ON ops.operation_audit(request_id,occurred_at,id);
CREATE INDEX operation_audit_policy ON ops.operation_audit(policy_version,occurred_at,id) WHERE request_id IS NULL;

CREATE TABLE ops.operation_receipts (
    actor_user_id varchar(50) NOT NULL REFERENCES iam.users(id) ON DELETE RESTRICT,
    verb text NOT NULL CHECK (octet_length(verb) BETWEEN 1 AND 80),
    scope_key text NOT NULL CHECK (octet_length(scope_key) BETWEEN 1 AND 256),
    idempotency_key uuid NOT NULL,
    input_sha256 bytea NOT NULL CHECK (octet_length(input_sha256) = 32),
    request_id uuid REFERENCES ops.operation_requests(id) ON DELETE RESTRICT,
    policy_version bigint REFERENCES ops.operation_policy_versions ON DELETE RESTRICT,
    result bytea NOT NULL CHECK (octet_length(result) BETWEEN 1 AND 16777216),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(actor_user_id,verb,scope_key,idempotency_key),
    CHECK (request_id IS NOT NULL OR policy_version IS NOT NULL)
);

CREATE FUNCTION ops.guard_operation_request_state() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.revision = 1 AND (
            (NEW.effective_mode = 'direct' AND NEW.state = 'authorized')
            OR (NEW.effective_mode = 'self_confirm' AND NEW.state = 'awaiting_confirmation')
            OR (NEW.effective_mode = 'dual_review' AND NEW.state = 'awaiting_review')
        ) THEN
            NEW.creation_xid := pg_current_xact_id();
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'invalid initial operation state' USING ERRCODE = '23514';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['state','revision','reason_code'])
        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state','revision','reason_code']) THEN
        RAISE EXCEPTION 'operation snapshot is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.revision <> OLD.revision + 1 OR NOT (
        (OLD.state = 'awaiting_confirmation' AND NEW.state IN ('authorized','withdrawn','expired','invalidated'))
        OR (OLD.state = 'awaiting_review' AND NEW.state IN ('authorized','rejected','withdrawn','expired','invalidated'))
        OR (OLD.state = 'authorized' AND NEW.state IN ('queued','expired','invalidated','withdrawn','failed'))
        OR (OLD.state = 'queued' AND NEW.state IN ('in_progress','expired','invalidated','withdrawn','failed'))
        OR (OLD.state = 'in_progress' AND (
            NEW.state IN ('completed','partially_completed','failed','outcome_unknown')
            OR (NEW.state = 'in_progress' AND OLD.reason_code = '' AND NEW.reason_code <> '')))
        OR (OLD.state = 'outcome_unknown' AND NEW.state IN ('completed','partially_completed','failed'))
    ) THEN
        RAISE EXCEPTION 'invalid operation state transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_requests_state BEFORE INSERT OR UPDATE ON ops.operation_requests
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_request_state();

CREATE FUNCTION ops.guard_operation_target_append() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM ops.operation_requests WHERE id=NEW.request_id
        AND revision=1 AND creation_xid=pg_current_xact_id()) THEN
        RAISE EXCEPTION 'operation target set has been sealed' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_targets_sealed BEFORE INSERT ON ops.operation_targets
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_target_append();

-- Run once for the initial request rather than once per target. The target
-- append guard and the prohibition on UPDATE/DELETE seal later transactions.
CREATE FUNCTION ops.check_operation_targets() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    actual_count bigint;
    actual_digest bytea;
BEGIN
    SELECT count(*), sha256(convert_to(string_agg(encode(sha256(snapshot),'hex'),'' ORDER BY device_id COLLATE "C"),'UTF8'))
    INTO actual_count,actual_digest FROM ops.operation_targets WHERE request_id=NEW.id;
    IF actual_count <> NEW.target_count OR actual_digest IS DISTINCT FROM NEW.targets_sha256 THEN
        RAISE EXCEPTION 'operation target count or digest does not match its snapshot' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER operation_requests_targets AFTER INSERT ON ops.operation_requests
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ops.check_operation_targets();

CREATE FUNCTION ops.guard_operation_decision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    request ops.operation_requests%ROWTYPE;
BEGIN
    SELECT * INTO STRICT request FROM ops.operation_requests WHERE id=NEW.request_id FOR NO KEY UPDATE;
    IF request.state NOT IN ('awaiting_confirmation','awaiting_review')
       OR NEW.decided_at < request.created_at OR NEW.decided_at >= request.review_expires_at
       OR NEW.decided_at > clock_timestamp() OR request.review_expires_at <= clock_timestamp()
       OR (request.effective_mode = 'self_confirm'
           AND (NEW.decider_session_id <> request.initiator_session_id
                OR NEW.decider_generation <> request.initiator_generation)) THEN
        RAISE EXCEPTION 'operation decision does not match the live request' USING ERRCODE = '23514';
    END IF;
    NEW.decision_xid := pg_current_xact_id();
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_decisions_pending BEFORE INSERT ON ops.operation_decisions
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_decision();

CREATE FUNCTION ops.check_operation_decision_state() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    request_key uuid;
    request ops.operation_requests%ROWTYPE;
    recorded_decision text;
BEGIN
    IF TG_TABLE_NAME = 'operation_requests' THEN
        request_key := NEW.id;
    ELSE
        request_key := NEW.request_id;
    END IF;
    SELECT * INTO STRICT request FROM ops.operation_requests WHERE id=request_key;
    SELECT decision INTO recorded_decision FROM ops.operation_decisions WHERE request_id=request_key;
    IF (request.state IN ('awaiting_confirmation','awaiting_review') AND recorded_decision IS NOT NULL)
       OR (request.state = 'rejected' AND recorded_decision IS DISTINCT FROM 'reject')
       OR (recorded_decision = 'reject' AND request.state <> 'rejected')
       OR (request.effective_mode <> 'direct'
           AND request.state IN ('authorized','queued','in_progress','completed','partially_completed','failed','outcome_unknown')
           AND recorded_decision IS DISTINCT FROM 'approve') THEN
        RAISE EXCEPTION 'operation state and decision disagree' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER operation_requests_decision AFTER INSERT OR UPDATE ON ops.operation_requests
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ops.check_operation_decision_state();
CREATE CONSTRAINT TRIGGER operation_decisions_state AFTER INSERT ON ops.operation_decisions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ops.check_operation_decision_state();

CREATE FUNCTION ops.guard_operation_permit() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    request ops.operation_requests%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.request_id,NEW.verb,NEW.device_id,NEW.effect_slot) IS DISTINCT FROM
            (OLD.request_id,OLD.verb,OLD.device_id,OLD.effect_slot) OR NOT (
                (OLD.state = 'queued' AND NEW.state IN ('claimed','cancelled'))
                OR (OLD.state = 'claimed' AND NEW.state IN ('succeeded','failed','unknown'))
                OR (OLD.state = 'unknown' AND NEW.state IN ('succeeded','failed'))
            ) THEN
            RAISE EXCEPTION 'invalid operation permit transition' USING ERRCODE = '23514';
        END IF;
        IF NEW.state <> 'claimed' THEN RETURN NEW; END IF;
    ELSIF NEW.state <> 'queued' THEN
        RAISE EXCEPTION 'operation permits must start queued' USING ERRCODE = '23514';
    END IF;
    SELECT * INTO STRICT request FROM ops.operation_requests WHERE id=NEW.request_id FOR NO KEY UPDATE;
    IF request.state NOT IN ('authorized','queued','in_progress')
       OR request.reason_code <> '' OR request.dispatch_expires_at <= clock_timestamp()
       OR (request.effective_mode <> 'direct' AND NOT EXISTS (
           SELECT FROM ops.operation_decisions d WHERE d.request_id=request.id AND d.decision='approve'
       )) THEN
        RAISE EXCEPTION 'operation is not authorized for this permit' USING ERRCODE = '23514';
    END IF;
    IF NOT COALESCE((convert_from(request.snapshot,'UTF8')::jsonb #> '{Operation,Evidence,Slots}')
        @> jsonb_build_array(jsonb_build_object('DeviceID',NEW.device_id,'Slot',NEW.effect_slot)),false) THEN
        RAISE EXCEPTION 'operation permit is outside the frozen effect slots'
            USING ERRCODE = '23514', CONSTRAINT = 'operation_permit_frozen_slot';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER operation_permits_state BEFORE INSERT OR UPDATE ON ops.operation_permits
    FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_permit();

DO $operation_guards$
DECLARE
    relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['operation_policy_defaults','operation_policy_rules',
        'operation_protection_sets','operation_protection_members'] LOOP
        EXECUTE format('CREATE TRIGGER operation_policy_append BEFORE INSERT ON ops.%I '
            'FOR EACH ROW EXECUTE FUNCTION ops.guard_operation_policy_append()',relation);
    END LOOP;
    FOREACH relation IN ARRAY ARRAY['operation_policy_versions','operation_policy_defaults',
        'operation_policy_rules','operation_protection_sets','operation_protection_members',
        'operation_targets','operation_decisions','operation_domain_bindings','operation_audit','operation_receipts'] LOOP
        EXECUTE format('CREATE TRIGGER operation_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON ops.%I '
            'FOR EACH STATEMENT EXECUTE FUNCTION ops.operation_immutable()',relation);
    END LOOP;
    FOREACH relation IN ARRAY ARRAY['operation_policy_head','operation_protection_generations',
        'operation_event_head','operation_requests','operation_permits'] LOOP
        EXECUTE format('CREATE TRIGGER operation_no_remove BEFORE DELETE OR TRUNCATE ON ops.%I '
            'FOR EACH STATEMENT EXECUTE FUNCTION ops.operation_immutable()',relation);
    END LOOP;
END
$operation_guards$;

-- The reporting role has no usage on ops and no review data or function
-- grants. Runtime can append evidence or update explicitly mutable fields.
GRANT SELECT ON ops.operation_policy_head,ops.operation_event_head TO deviceops_app;
GRANT SELECT,INSERT ON ops.operation_policy_versions,ops.operation_policy_defaults,ops.operation_policy_rules,
    ops.operation_protection_sets,ops.operation_protection_members,ops.operation_protection_generations,
    ops.operation_requests,ops.operation_targets,ops.operation_decisions,ops.operation_permits,
    ops.operation_domain_bindings,ops.operation_audit,ops.operation_receipts TO deviceops_app;
GRANT UPDATE(policy_version) ON ops.operation_policy_head TO deviceops_app;
GRANT UPDATE(operation_event_version) ON ops.operation_event_head TO deviceops_app;
GRANT UPDATE(generation) ON ops.operation_protection_generations TO deviceops_app;
GRANT UPDATE(state,revision,reason_code) ON ops.operation_requests TO deviceops_app;
GRANT UPDATE(state) ON ops.operation_permits TO deviceops_app;

-- Keep 011/012 originals and their existing R1 path. Unnamed multi-column
-- checks are located by their expressions instead of server-generated suffixes.
DO $draft_checks$
DECLARE
    timing_check text;
    receipt_check text;
BEGIN
    SELECT conname INTO STRICT timing_check FROM pg_constraint WHERE
        conrelid='jarvis.action_drafts'::regclass AND contype='c'
        AND pg_get_constraintdef(oid) LIKE '%proposal_expires_at = (frozen_at +%';
    EXECUTE format('ALTER TABLE jarvis.action_drafts DROP CONSTRAINT %I',timing_check);

    SELECT conname INTO STRICT receipt_check FROM pg_constraint WHERE
        conrelid='jarvis.action_draft_receipts'::regclass AND contype='c'
        AND pg_get_constraintdef(oid) LIKE '%num_nonnulls(recovery_job_id, command_id, gate_generation%';
    EXECUTE format('ALTER TABLE jarvis.action_draft_receipts DROP CONSTRAINT %I',receipt_check);
END
$draft_checks$;

ALTER TABLE jarvis.action_drafts
    DROP CONSTRAINT action_drafts_risk_check,
    ADD CONSTRAINT action_drafts_risk_check CHECK (risk IN ('R1','R2')),
    ADD COLUMN operation_request_id uuid UNIQUE REFERENCES ops.operation_requests(id) ON DELETE RESTRICT,
    ADD COLUMN operation_gate_generation bigint CHECK (operation_gate_generation > 0),
    ADD COLUMN operation_lease_generation uuid,
    ADD CONSTRAINT action_drafts_operation_link UNIQUE(id,operation_request_id),
    ADD CONSTRAINT action_drafts_freeze_contract CHECK (
        (frozen_at IS NULL AND num_nonnulls(expires_at,proposal_expires_at,snapshot,snapshot_sha256,
            proposal,proposal_sha256,authority_sha256,operation_request_id,operation_gate_generation,operation_lease_generation) = 0)
        OR (frozen_at IS NOT NULL AND frozen_at >= created_at AND frozen_at < planning_expires_at
            AND num_nonnulls(expires_at,proposal_expires_at,snapshot,snapshot_sha256,proposal,proposal_sha256,authority_sha256) = 7
            AND snapshot_sha256 = sha256(snapshot) AND proposal_sha256 = sha256(proposal)
            AND (
                (risk = 'R1' AND expires_at = frozen_at + interval '5 minutes'
                    AND proposal_expires_at = frozen_at + interval '7 minutes'
                    AND operation_gate_generation IS NULL AND operation_lease_generation IS NULL)
                OR (risk = 'R2' AND num_nonnulls(operation_request_id,operation_gate_generation,operation_lease_generation) = 3
                    AND expires_at > frozen_at AND expires_at <= frozen_at + interval '30 minutes'
                    AND proposal_expires_at >= expires_at AND proposal_expires_at <= expires_at + interval '2 minutes')
            ))
    );

ALTER TABLE jarvis.action_draft_receipts
    DROP CONSTRAINT action_draft_receipts_operation_check,
    ADD CONSTRAINT action_draft_receipts_operation_check CHECK (operation IN ('cancel','confirm','submit_review','approve')),
    ADD COLUMN operation_request_id uuid,
    ADD CONSTRAINT action_draft_receipt_work_order
        FOREIGN KEY(draft_id,operation_request_id) REFERENCES jarvis.action_drafts(id,operation_request_id) ON DELETE RESTRICT,
    ADD CONSTRAINT action_draft_receipt_effect CHECK (
        (operation = 'cancel' AND code = 'CANCELLED'
            AND num_nonnulls(recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at) = 0)
        OR (operation = 'submit_review' AND code = 'AWAITING_APPROVAL' AND operation_request_id IS NOT NULL
            AND num_nonnulls(recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at) = 0)
        OR (operation IN ('confirm','approve') AND code = 'DISPATCHED'
            AND (operation = 'confirm' OR operation_request_id IS NOT NULL)
            AND num_nonnulls(recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at) = 5
            AND dispatch_expires_at > queued_at AND dispatch_expires_at <= queued_at + interval '2 minutes')
    );

CREATE OR REPLACE FUNCTION jarvis.check_action_draft_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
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
    ) OR NEW.revision <> OLD.revision + 1
      OR (NEW.risk = 'R2' AND OLD.state = 'DRAFTED' AND NEW.state = 'CONFIRMING') THEN
        RAISE EXCEPTION 'invalid draft state transition' USING ERRCODE='23514';
    END IF;
    IF NEW.risk IS DISTINCT FROM OLD.risk OR (
        (OLD.frozen_at IS NOT NULL OR NEW.state <> 'DRAFTED')
        AND ROW(NEW.frozen_at,NEW.expires_at,NEW.proposal_expires_at,NEW.snapshot,NEW.snapshot_sha256,
                NEW.proposal,NEW.proposal_sha256,NEW.authority_sha256,NEW.operation_request_id,
                NEW.operation_gate_generation,NEW.operation_lease_generation) IS DISTINCT FROM
            ROW(OLD.frozen_at,OLD.expires_at,OLD.proposal_expires_at,OLD.snapshot,OLD.snapshot_sha256,
                OLD.proposal,OLD.proposal_sha256,OLD.authority_sha256,OLD.operation_request_id,
                OLD.operation_gate_generation,OLD.operation_lease_generation)
    ) THEN
        RAISE EXCEPTION 'frozen draft material is immutable' USING ERRCODE='23514';
    END IF;
    IF (OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at)
       OR (NEW.state = 'DRAFTED' AND NOT EXISTS (SELECT FROM jarvis.action_draft_targets WHERE draft_id=NEW.id)) THEN
        RAISE EXCEPTION 'invalid draft freeze or consumption' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION jarvis.freeze_action_draft(p_id uuid, p_session_id uuid, p_frozen_at timestamptz,
    p_snapshot bytea, p_proposal bytea, p_authority_sha256 bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE jarvis.action_drafts SET state='DRAFTED',revision=revision+1,
        frozen_at=p_frozen_at,expires_at=p_frozen_at+interval '5 minutes',
        proposal_expires_at=p_frozen_at+interval '7 minutes',
        snapshot=p_snapshot,snapshot_sha256=sha256(p_snapshot),
        proposal=p_proposal,proposal_sha256=sha256(p_proposal),authority_sha256=p_authority_sha256
    WHERE id=p_id AND session_id=p_session_id AND risk='R1' AND state='PLANNING' AND revision=1
        AND p_frozen_at<=clock_timestamp();
    RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION jarvis.consume_action_draft(p_id uuid, p_session_id uuid, p_q timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE jarvis.action_drafts SET state='DISPATCHED',used_at=p_q,revision=revision+1
    WHERE id=p_id AND session_id=p_session_id AND risk='R1' AND state='CONFIRMING' AND used_at IS NULL
        AND p_q >= frozen_at AND p_q < expires_at AND p_q <= clock_timestamp();
    RETURN FOUND;
END
$$;

-- Internal R2 helpers are callable only by the two owner-defined writes.
CREATE FUNCTION jarvis.operation_review_browser_session(p_user varchar,p_generation timestamptz,p_session uuid)
RETURNS boolean LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT FROM iam.users u JOIN iam.auth_tokens a ON a.user_id=u.id
      WHERE u.id=p_user AND u.created_at=p_generation AND u.principal_kind='human'
        AND u.service_target='' AND u.rbac_disabled_at IS NULL
        AND a.session_id=p_session AND a.session_kind='browser' AND a.share_scope IS NULL AND a.credential_version=1
        AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp())
$$;

-- Revalidate the recorded enrollment, device instance, gate, and stream in the
-- domain lock order. The Store validates the permission scopes and baseline.
CREATE FUNCTION jarvis.operation_review_handoff_current(p_id uuid,p_request uuid,p_gate bigint,p_stream uuid)
RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    target jarvis.action_draft_targets%ROWTYPE;
    enrollment_token varchar;
    lease_expiry timestamptz;
BEGIN
    SELECT * INTO target FROM jarvis.action_draft_targets WHERE draft_id=p_id;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT device_token INTO enrollment_token FROM fleet.device_enrollments
    WHERE id=target.enrollment_id AND device_id=target.device_id AND status='active'
        AND approved_at=target.enrollment_generation AND revoked_at IS NULL AND device_token<>''
    FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM FROM fleet.devices d JOIN ops.operation_targets t ON t.device_id=d.id AND t.instance_id=d.instance_id
    WHERE d.id=target.device_id AND d.token=enrollment_token AND t.request_id=p_request FOR SHARE OF d;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM FROM jarvis.action_draft_runtime_gate
    WHERE action='controlled_reboot' AND preview_enabled AND handoff_enabled AND generation=p_gate FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT expires_at INTO lease_expiry FROM jarvis.action_draft_online_leases
    WHERE device_id=target.device_id AND channel='jarvis_recovery' AND stream_generation=p_stream
        AND enrollment_id=target.enrollment_id AND enrollment_generation=target.enrollment_generation
    FOR SHARE;
    RETURN FOUND AND lease_expiry>clock_timestamp();
END
$$;

CREATE FUNCTION jarvis.freeze_action_draft_for_review(p_id uuid,p_session uuid,p_request uuid,
    p_snapshot bytea,p_proposal bytea,p_authority_sha256 bytea,p_gate bigint,p_stream uuid,p_proposal_expires_at timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    draft jarvis.action_drafts%ROWTYPE;
    request ops.operation_requests%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock_shared(x'44564f5053303031'::bigint);
    SELECT * INTO draft FROM jarvis.action_drafts WHERE id=p_id AND session_id=p_session AND risk='R2'
        AND state='PLANNING' AND revision=1;
    IF NOT FOUND OR NOT jarvis.operation_review_handoff_current(p_id,p_request,p_gate,p_stream) THEN RETURN false; END IF;
    SELECT * INTO request FROM ops.operation_requests WHERE id=p_request AND source='agent_draft'
        AND kind='reboot' AND verb='reboot.controlled' AND effective_mode='dual_review'
        AND state='awaiting_review' AND creation_xid=pg_current_xact_id()
        AND target_count=1 AND thread_id=draft.thread_id
        AND source_ordinal IS NOT DISTINCT FROM draft.source_ordinal AND initiator_user_id=draft.creator_id
        AND initiator_session_id=draft.session_id AND initiator_generation=draft.creator_generation
    FOR NO KEY UPDATE;
    IF NOT FOUND OR request.review_expires_at<=clock_timestamp()
       OR p_proposal_expires_at < request.review_expires_at
       OR p_proposal_expires_at > request.review_expires_at + interval '2 minutes'
       OR NOT jarvis.operation_review_browser_session(draft.creator_id,draft.creator_generation,p_session)
       OR NOT EXISTS (SELECT FROM iam.rbac_authority WHERE id=1 AND NOT emergency_read_only)
       OR NOT EXISTS (SELECT FROM jarvis.threads t WHERE t.id=draft.thread_id AND t.owner_user_id=draft.creator_id
            AND t.owner_created_at=draft.creator_generation AND t.archived_at IS NULL AND t.deleted_at IS NULL)
    THEN RETURN false; END IF;

    UPDATE jarvis.action_drafts SET state='DRAFTED',revision=revision+1,
        frozen_at=request.created_at,expires_at=request.review_expires_at,proposal_expires_at=p_proposal_expires_at,
        snapshot=p_snapshot,snapshot_sha256=sha256(p_snapshot),proposal=p_proposal,proposal_sha256=sha256(p_proposal),
        authority_sha256=p_authority_sha256,operation_request_id=request.id,
        operation_gate_generation=p_gate,operation_lease_generation=p_stream
    WHERE id=p_id AND session_id=p_session AND risk='R2' AND state='PLANNING' AND revision=1
        AND request.created_at>=created_at AND request.created_at<planning_expires_at
        AND clock_timestamp()<planning_expires_at;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE jarvis.action_drafts SET state='AWAITING_APPROVAL',revision=revision+1
    WHERE id=p_id AND state='DRAFTED' AND operation_request_id=p_request;
    RETURN FOUND;
END
$$;

CREATE FUNCTION jarvis.consume_approved_action_draft(p_id uuid,p_request uuid,p_reviewer_session uuid,
    p_request_sha256 bytea,p_draft_sha256 bytea,p_q timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    draft jarvis.action_drafts%ROWTYPE;
    request ops.operation_requests%ROWTYPE;
    approval ops.operation_decisions%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock_shared(x'44564f5053303031'::bigint);
    SELECT * INTO draft FROM jarvis.action_drafts WHERE id=p_id AND operation_request_id=p_request
        AND risk='R2' AND state='AWAITING_APPROVAL' AND used_at IS NULL AND snapshot_sha256=p_draft_sha256;
    IF NOT FOUND OR NOT jarvis.operation_review_handoff_current(p_id,p_request,
        draft.operation_gate_generation,draft.operation_lease_generation) THEN RETURN false; END IF;

    SELECT * INTO request FROM ops.operation_requests WHERE id=p_request AND source='agent_draft'
        AND kind='reboot' AND verb='reboot.controlled' AND effective_mode='dual_review'
        AND state='authorized' AND snapshot_sha256=p_request_sha256 AND initiator_user_id=draft.creator_id
        AND initiator_session_id=draft.session_id AND initiator_generation=draft.creator_generation
        AND thread_id=draft.thread_id AND source_ordinal IS NOT DISTINCT FROM draft.source_ordinal
        AND review_expires_at=draft.expires_at
    FOR NO KEY UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;

    SELECT * INTO approval FROM ops.operation_decisions WHERE request_id=p_request AND decision='approve'
        AND effective_mode='dual_review' AND snapshot_sha256=p_request_sha256
        AND decision_xid=pg_current_xact_id()
        AND decider_session_id=p_reviewer_session AND decider_user_id<>draft.creator_id;
    IF NOT FOUND OR p_q IS NULL OR p_q<approval.decided_at OR p_q>=draft.expires_at OR p_q>clock_timestamp()
       OR draft.expires_at<=clock_timestamp() OR request.dispatch_expires_at<=clock_timestamp()
       OR NOT jarvis.operation_review_browser_session(draft.creator_id,draft.creator_generation,draft.session_id)
       OR NOT jarvis.operation_review_browser_session(approval.decider_user_id,approval.decider_generation,p_reviewer_session)
       OR NOT EXISTS (SELECT FROM iam.rbac_authority WHERE id=1 AND NOT emergency_read_only)
       OR NOT EXISTS (SELECT FROM jarvis.threads t WHERE t.id=draft.thread_id AND t.owner_user_id=draft.creator_id
            AND t.owner_created_at=draft.creator_generation AND t.archived_at IS NULL AND t.deleted_at IS NULL)
    THEN RETURN false; END IF;

    UPDATE jarvis.action_drafts SET state='CONFIRMING',revision=revision+1
    WHERE id=p_id AND operation_request_id=p_request AND state='AWAITING_APPROVAL' AND used_at IS NULL;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE jarvis.action_drafts SET state='DISPATCHED',used_at=p_q,revision=revision+1
    WHERE id=p_id AND operation_request_id=p_request AND state='CONFIRMING' AND used_at IS NULL;
    RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION jarvis.check_action_draft_receipt_dispatch() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.operation IN ('confirm','approve') AND NOT EXISTS (
        SELECT FROM jarvis.recovery_dispatches d WHERE d.job_id=NEW.recovery_job_id
            AND d.command_id=NEW.command_id AND d.queued_at=NEW.queued_at AND d.expires_at=NEW.dispatch_expires_at
    ) THEN
        RAISE EXCEPTION 'draft receipt requires the matching recovery dispatch' USING ERRCODE='23503';
    END IF;
    IF NEW.operation = 'confirm' AND NOT EXISTS (
        SELECT FROM jarvis.action_drafts d WHERE d.id=NEW.draft_id AND d.risk='R1'
            AND d.operation_request_id IS NOT DISTINCT FROM NEW.operation_request_id
    ) THEN
        RAISE EXCEPTION 'legacy confirmation receipt requires an R1 draft' USING ERRCODE='23503';
    END IF;
    IF NEW.operation = 'submit_review' AND NOT EXISTS (
        SELECT FROM jarvis.action_drafts d JOIN ops.operation_requests r ON r.id=d.operation_request_id
        WHERE d.id=NEW.draft_id AND r.id=NEW.operation_request_id AND d.risk='R2'
          AND d.state='AWAITING_APPROVAL' AND r.state='awaiting_review'
          AND d.creator_generation=NEW.actor_generation AND d.revision=NEW.result_revision
    ) THEN
        RAISE EXCEPTION 'submission receipt requires its pending R2 draft' USING ERRCODE='23503';
    END IF;
    IF NEW.operation = 'approve' AND NOT EXISTS (
        SELECT FROM jarvis.action_drafts d
        JOIN ops.operation_decisions a ON a.request_id=d.operation_request_id AND a.decision='approve'
        JOIN jarvis.recovery_jobs j ON j.id=NEW.recovery_job_id AND j.created_by=d.creator_id AND j.approved_by=a.decider_user_id
        JOIN jarvis.recovery_dispatches h ON h.command_id=NEW.command_id AND h.job_id=j.id AND h.dispatcher_id=d.creator_id
        WHERE d.id=NEW.draft_id AND d.operation_request_id=NEW.operation_request_id AND d.risk='R2'
          AND d.state='DISPATCHED' AND a.decider_generation=NEW.actor_generation
          AND d.revision=NEW.result_revision AND d.operation_gate_generation=NEW.gate_generation
          AND h.device_id=d.requested_target_id AND h.proposal_sha=encode(d.proposal_sha256,'hex')
    ) THEN
        RAISE EXCEPTION 'approval receipt requires the R2 decision and matching recovery dispatch' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END
$$;

-- A visible R2 submission or consumption always has its append-only receipt.
-- The approve receipt trigger above requires the matching Recovery dispatch and
-- preserves the original dispatcher separately from the approving account.
CREATE FUNCTION jarvis.check_operation_draft_receipts() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM jarvis.action_draft_receipts
        WHERE draft_id=NEW.id AND operation_request_id=NEW.operation_request_id AND operation='submit_review')
       OR (NEW.used_at IS NOT NULL AND NOT EXISTS (SELECT FROM jarvis.action_draft_receipts
        WHERE draft_id=NEW.id AND operation_request_id=NEW.operation_request_id AND operation='approve')) THEN
        RAISE EXCEPTION 'R2 draft transition requires its same-transaction receipt' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER action_draft_operation_receipts AFTER UPDATE ON jarvis.action_drafts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.risk='R2' AND
        ((OLD.frozen_at IS NULL AND NEW.frozen_at IS NOT NULL) OR (OLD.used_at IS NULL AND NEW.used_at IS NOT NULL)))
    EXECUTE FUNCTION jarvis.check_operation_draft_receipts();

REVOKE ALL ON FUNCTION fleet.guard_operation_device_instance(),
    ops.operation_immutable(),ops.guard_operation_policy_append(),ops.guard_operation_policy_head(),
    ops.guard_operation_version_step(),ops.guard_operation_request_state(),ops.guard_operation_target_append(),
    ops.check_operation_targets(),ops.guard_operation_decision(),ops.check_operation_decision_state(),
    ops.guard_operation_permit(),jarvis.check_operation_draft_receipts(),
    jarvis.operation_review_browser_session(varchar,timestamptz,uuid),
    jarvis.operation_review_handoff_current(uuid,uuid,bigint,uuid),
    jarvis.freeze_action_draft_for_review(uuid,uuid,uuid,bytea,bytea,bytea,bigint,uuid,timestamptz),
    jarvis.consume_approved_action_draft(uuid,uuid,uuid,bytea,bytea,timestamptz) FROM PUBLIC,deviceops_ro;
GRANT EXECUTE ON FUNCTION
    jarvis.freeze_action_draft_for_review(uuid,uuid,uuid,bytea,bytea,bytea,bigint,uuid,timestamptz),
    jarvis.consume_approved_action_draft(uuid,uuid,uuid,bytea,bytea,timestamptz) TO deviceops_app;
