-- Introduce explicit roles before enabling any new delivery path.
SELECT pg_advisory_xact_lock(x'44564f5053303031'::bigint);

ALTER TABLE iam.users ADD COLUMN rbac_revision bigint NOT NULL DEFAULT 1 CHECK (rbac_revision > 0);
ALTER TABLE iam.rbac_roles ADD COLUMN description text NOT NULL DEFAULT '' CHECK (octet_length(description) <= 512);
ALTER TABLE iam.rbac_role_actions ADD COLUMN grant_generation uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE iam.rbac_actions
    ADD COLUMN reserved boolean NOT NULL DEFAULT false,
    ADD COLUMN side_effect_kind text NOT NULL DEFAULT 'read'
        CHECK (side_effect_kind IN ('read', 'control', 'dispatch', 'emergency_stop', 'mixed'));
ALTER TABLE iam.rbac_authority ADD COLUMN emergency_read_only boolean NOT NULL DEFAULT false;

DO $protected_subject$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.users) AND NOT EXISTS (
        SELECT 1 FROM iam.users
        WHERE id = 'user-admin' AND principal_kind = 'human' AND service_target = ''
          AND role = 'admin' AND scope_mode = 'global' AND rbac_disabled_at IS NULL
    ) THEN
        RAISE EXCEPTION '013 requires the active user-admin bootstrap identity in a nonempty account store'
            USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM iam.rbac_roles WHERE builtin_key = 'admin' AND retired_at IS NULL
    ) THEN
        RAISE EXCEPTION '013 requires the active administrator role from the 002 seed'
            USING ERRCODE = '23514';
    END IF;
END
$protected_subject$;

-- Project roots are always bindable. A non-root path must be dictionary-valid,
-- registered under its canonical stable ID, and belong to this same project.
CREATE VIEW reporting.organization_bindable_paths_v WITH (security_barrier = true) AS
SELECT p.project_id, p.project_name, canonical.node_id, p.path_keys, p.path_values, true AS policy_bindable
FROM reporting.organization_paths_v p
CROSS JOIN LATERAL (
    SELECT reporting.organization_node_id(p.project_id, p.path_keys, p.path_values) AS node_id
) canonical
WHERE cardinality(p.path_keys) = 0 OR EXISTS (
    SELECT 1 FROM fleet.project_organization_paths r
    WHERE r.project_id = p.project_id AND r.node_id = canonical.node_id
      AND r.path = (SELECT jsonb_agg(jsonb_build_object('key', node.key, 'value', node.value) ORDER BY node.ordinal)
                    FROM unnest(p.path_keys,p.path_values) WITH ORDINALITY AS node(key,value,ordinal))
);

-- An old restricted account was fenced by both its node and its label grants.
-- Retain an explicit node only when a fixed component of the bindable path
-- implies one of those labels independently of current or future membership.
DELETE FROM iam.rbac_bindings b
USING iam.users u, iam.rbac_roles r
WHERE u.id = b.user_id AND r.id = b.role_id AND b.selector <> 'legacy_current'
  AND (
      u.principal_kind <> 'human' OR u.service_target <> '' OR u.rbac_disabled_at IS NOT NULL OR r.retired_at IS NOT NULL
      OR r.builtin_key = 'admin'
      OR NOT EXISTS (
          SELECT 1 FROM iam.rbac_bindings old JOIN iam.rbac_roles prior ON prior.id = old.role_id
          WHERE old.user_id = u.id AND old.selector = 'legacy_current'
            AND prior.builtin_key = u.role AND prior.retired_at IS NULL
      )
      OR (u.role = 'viewer' AND EXISTS (
          SELECT 1 FROM iam.rbac_role_actions ra JOIN iam.rbac_actions a ON a.action = ra.action
          WHERE ra.role_id = r.id AND a.custom_assignable AND a.action <> 'ota.read'
            AND NOT EXISTS (
                SELECT 1 FROM iam.rbac_role_actions va JOIN iam.rbac_roles viewer ON viewer.id = va.role_id
                WHERE viewer.builtin_key = 'viewer' AND va.action = a.action
            )
      ))
      OR (b.selector = 'device_node' AND NOT EXISTS (
          SELECT 1
          FROM reporting.organization_bindable_paths_v p
          WHERE p.project_id = b.project_id AND p.node_id = b.node_id
            AND (u.scope_mode = 'global' OR EXISTS (
                SELECT 1 FROM unnest(p.path_keys, p.path_values) AS path(key, value)
                JOIN iam.user_label_grants g ON g.user_id = u.id AND g.key = path.key
                 AND g.value IN ('', path.value)
            ))
      ))
      -- 012 admitted a separately provisioned global binding only for an
      -- OTA-only custom role. An otherwise dormant row must not become live.
      OR (b.selector = 'global' AND (
          u.scope_mode <> 'global' OR r.builtin_key IS NOT NULL
          OR NOT EXISTS (SELECT 1 FROM iam.rbac_role_actions ra WHERE ra.role_id = r.id)
          OR EXISTS (
              SELECT 1 FROM iam.rbac_role_actions ra JOIN iam.rbac_actions a ON a.action = ra.action
              WHERE ra.role_id = r.id AND (a.resource_kind <> 'ota' OR NOT a.custom_assignable OR a.action NOT IN (
                  'ota.read','ota.artifact.publish','ota.artifact.revoke','ota.job.preview','ota.job.create','ota.stop',
                  'ota.apply.request','ota.apply.approve','ota.reboot.request','ota.reboot.approve',
                  'ota.recover.request','ota.recover.approve'
              ))
          )
      ))
  );

-- Convert only verifiable old global accounts with a matching seeded binding.
-- An additional old administrator receives the reduced operator template.
INSERT INTO iam.rbac_bindings (user_id, role_id, selector)
SELECT u.id, ordinary.id, 'global'
FROM iam.users u
JOIN iam.rbac_bindings old ON old.user_id = u.id AND old.selector = 'legacy_current'
JOIN iam.rbac_roles prior ON prior.id = old.role_id AND prior.builtin_key = u.role AND prior.retired_at IS NULL
JOIN iam.rbac_roles ordinary ON ordinary.builtin_key = CASE WHEN u.role = 'admin' THEN 'operator' ELSE u.role END
                            AND ordinary.retired_at IS NULL
WHERE u.id <> 'user-admin' AND u.principal_kind = 'human' AND u.service_target = ''
  AND u.scope_mode = 'global' AND u.rbac_disabled_at IS NULL
ON CONFLICT (user_id, role_id, selector, project_id, node_id, descendants) DO NOTHING;

DELETE FROM iam.rbac_bindings WHERE selector = 'legacy_current';
-- Keep old storage addressable by untouched adapters until 4B. Its values
-- can no longer grant anything to an ordinary human.
UPDATE iam.users SET role = 'viewer', scope_mode = 'restricted'
WHERE id <> 'user-admin' AND principal_kind = 'human'
  AND (role <> 'viewer' OR scope_mode <> 'restricted');
DELETE FROM iam.user_label_grants;
DROP INDEX iam.rbac_bindings_legacy_user_uq;
ALTER TABLE iam.rbac_bindings DROP CONSTRAINT rbac_bindings_selector_check;
ALTER TABLE iam.rbac_bindings DROP CONSTRAINT rbac_bindings_check;
ALTER TABLE iam.rbac_bindings
    ADD CONSTRAINT rbac_bindings_selector_check CHECK (selector IN ('global', 'device_node')),
    ADD CONSTRAINT rbac_bindings_scope_shape CHECK (
        (selector = 'device_node' AND project_id <> '' AND node_id ~ '^[0-9a-f]{64}$')
        OR (selector = 'global' AND project_id = '' AND node_id = '' AND NOT descendants)
    );
CREATE INDEX rbac_bindings_role_idx ON iam.rbac_bindings(role_id);

-- Older links did not have an issuer authority snapshot.
DELETE FROM iam.auth_tokens WHERE share_scope IS NOT NULL;

DELETE FROM iam.rbac_role_actions WHERE action IN ('device.firmware.legacy', 'remote_desktop.credential.manage');
DELETE FROM iam.rbac_actions WHERE action IN ('device.firmware.legacy', 'remote_desktop.credential.manage');

UPDATE iam.rbac_actions
SET side_effect_kind = CASE
    WHEN action IN ('device.reboot','release.create','config.confirm','agent.action_draft.confirm',
                    'ota.apply.approve','ota.reboot.approve','ota.recover.approve') THEN 'dispatch'
    WHEN action IN ('config.rollback','ota.stop') THEN 'emergency_stop'
    WHEN action = 'release.lifecycle' THEN 'mixed'
    ELSE 'control'
END
WHERE action IN (
    'device.reboot','release.create','config.confirm','agent.action_draft.confirm',
    'ota.apply.approve','ota.reboot.approve','ota.recover.approve','config.rollback','ota.stop','release.lifecycle',
    'device.tag.write','file.upload','file.metadata.write','catalog.write','membership.manage','role.manage',
    'enrollment.approve','enrollment.manage','remote_desktop.session.manage','account.password.change',
    'account.session.revoke','terminal_file.create','terminal_file.delete','terminal_policy.write',
    'setup.issue','setup.approve','setup.kit.upload','config.preview','agent.thread.write','agent.run.cancel',
    'agent.action_draft.create','agent.action_draft.cancel','agent.action_draft.approve','governance.recovery.write',
    'governance.catalog.write','governance.canary.write','governance.shadow.write','governance.incident.write',
    'mole.process.manage','ota.artifact.publish','ota.artifact.revoke','ota.job.create',
    'ota.apply.request','ota.reboot.request','ota.recover.request'
);
UPDATE iam.rbac_actions SET custom_assignable = true
WHERE action IN ('agent.action_draft.create','agent.action_draft.read','agent.action_draft.confirm','agent.action_draft.cancel');

INSERT INTO iam.rbac_actions(action,resource_kind,custom_assignable,reserved,side_effect_kind)
SELECT 'operation.' || kind || suffix, 'agent', false, true, 'control'
FROM unnest(ARRAY['reboot','software_release','ota_upgrade','config_file_deploy']) AS kinds(kind)
CROSS JOIN unnest(ARRAY['.draft.create','.review.decide']) AS suffixes(suffix)
UNION ALL VALUES
    ('operation.review_policy.manage','agent',false,true,'control'),
    ('agent.action_draft.approve','agent',false,true,'control')
ON CONFLICT (action) DO UPDATE SET resource_kind = EXCLUDED.resource_kind,
    custom_assignable = EXCLUDED.custom_assignable, reserved = EXCLUDED.reserved,
    side_effect_kind = EXCLUDED.side_effect_kind;

ALTER TABLE iam.rbac_actions ADD CONSTRAINT rbac_actions_reserved_check
    CHECK (
        reserved = (action = 'agent.action_draft.approve' OR action LIKE 'operation.%')
        AND (NOT reserved OR NOT custom_assignable)
    );

-- Ensure that fresh and upgraded installations can manage IAM before any
-- ordinary role is created. The runtime seed verifies the full current matrix.
INSERT INTO iam.rbac_actions(action,resource_kind,custom_assignable,side_effect_kind)
VALUES ('role.manage','global',false,'control'), ('membership.manage','global',false,'control'),
       ('membership.read','global',false,'read'), ('org.read','global',false,'read'),
       ('rbac.audit.read','global',false,'read'), ('catalog.read','global',false,'read'),
       ('catalog.write','global',false,'control'), ('device.organization.read','device',true,'read'),
       ('device.read','device',true,'read'), ('device.monitor.read','device',true,'read'),
       ('release.read','release',true,'read'), ('device.reboot','device',true,'dispatch'),
       ('release.create','release',true,'dispatch'), ('release.lifecycle','release',true,'mixed')
ON CONFLICT (action) DO NOTHING;

DELETE FROM iam.rbac_role_actions ra USING iam.rbac_roles r, iam.rbac_actions a
WHERE ra.role_id = r.id AND ra.action = a.action
  AND (a.reserved OR (r.builtin_key IS DISTINCT FROM 'admin' AND NOT a.custom_assignable)
      OR (r.builtin_key = 'admin' AND a.resource_kind = 'ota')
      OR (r.builtin_key IS DISTINCT FROM 'admin' AND a.action LIKE 'agent.action_draft.%'));

INSERT INTO iam.rbac_role_actions(role_id,action)
SELECT r.id,a.action FROM iam.rbac_roles r CROSS JOIN iam.rbac_actions a
WHERE r.builtin_key = 'admin' AND a.action IN (
    'role.manage','membership.manage','membership.read','org.read','rbac.audit.read',
    'catalog.read','catalog.write','device.organization.read'
)
ON CONFLICT (role_id,action) DO NOTHING;

-- Seed ordinary defaults once, by the two fixed rows originally inserted in
-- 002. Future edits or retirement are never reconciled by application startup.
INSERT INTO iam.rbac_role_actions(role_id,action)
SELECT r.id, a.action FROM iam.rbac_roles r CROSS JOIN iam.rbac_actions a
WHERE r.builtin_key IN ('operator','viewer') AND r.retired_at IS NULL
  AND (a.action IN ('device.read','device.monitor.read','device.organization.read','release.read')
       OR (r.builtin_key = 'operator' AND a.action IN ('device.reboot','release.create','release.lifecycle')))
ON CONFLICT (role_id,action) DO NOTHING;

ALTER TABLE iam.rbac_roles DROP CONSTRAINT rbac_roles_builtin_key_check;
UPDATE iam.rbac_roles SET builtin_key = CASE WHEN builtin_key = 'admin' THEN 'superadmin' ELSE NULL END
WHERE builtin_key IS NOT NULL;
ALTER TABLE iam.rbac_roles ADD CONSTRAINT rbac_roles_builtin_key_check
    CHECK (builtin_key IS NULL OR (builtin_key = 'superadmin' AND retired_at IS NULL));

INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
SELECT u.id,r.id,'global' FROM iam.users u CROSS JOIN iam.rbac_roles r
WHERE u.id='user-admin' AND r.builtin_key='superadmin'
ON CONFLICT (user_id,role_id,selector,project_id,node_id,descendants) DO NOTHING;

DO $validate_actions$
BEGIN
    IF EXISTS (
        SELECT 1 FROM iam.rbac_role_actions a
        JOIN iam.rbac_role_actions b ON b.role_id = a.role_id
        WHERE (a.action, b.action) IN (
            ('ota.apply.request','ota.apply.approve'), ('ota.reboot.request','ota.reboot.approve'),
            ('ota.recover.request','ota.recover.approve')
        )
    ) THEN
        RAISE EXCEPTION '013 requires existing OTA roles to separate request and approval'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_role_actions_sod';
    END IF;
END
$validate_actions$;

-- A write to a grant takes the common role lock before any other transaction
-- can edit the same role. The no-op update also forces snapshot-isolated
-- concurrent writers to retry instead of validating stale snapshots.
CREATE FUNCTION iam.lock_rbac_role_action() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    grant_role uuid;
    protected boolean;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'replace a changed role grant with delete and insert'
            USING ERRCODE = '23514';
    END IF;
    grant_role := CASE WHEN TG_OP = 'DELETE' THEN OLD.role_id ELSE NEW.role_id END;
    UPDATE iam.rbac_roles SET revision = revision WHERE id = grant_role
    RETURNING builtin_key IS NOT NULL INTO protected;
    IF TG_OP = 'DELETE' THEN
        IF protected THEN
            RAISE EXCEPTION 'superadministrator actions are protected'
                USING ERRCODE = '23514', CONSTRAINT = 'rbac_protected_superadmin';
        END IF;
        RETURN OLD;
    END IF;
    IF EXISTS (
        SELECT 1 FROM iam.rbac_actions a WHERE a.action = NEW.action
          AND (a.reserved OR (NOT protected AND NOT a.custom_assignable)
               OR (protected AND a.resource_kind = 'ota'))
    ) THEN
        RAISE EXCEPTION 'action cannot be assigned to this role'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_role_actions_assignable';
    END IF;
    -- A delete and an identical regrant must never reuse its prior generation.
    NEW.grant_generation := gen_random_uuid();
    RETURN NEW;
END
$$;
CREATE TRIGGER rbac_role_actions_lock BEFORE INSERT OR UPDATE OR DELETE ON iam.rbac_role_actions
    FOR EACH ROW EXECUTE FUNCTION iam.lock_rbac_role_action();

CREATE FUNCTION iam.check_rbac_role_action_sod() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM iam.rbac_role_actions a JOIN iam.rbac_role_actions b ON b.role_id = a.role_id
        WHERE a.role_id = NEW.role_id AND (a.action, b.action) IN (
            ('ota.apply.request','ota.apply.approve'), ('ota.reboot.request','ota.reboot.approve'),
            ('ota.recover.request','ota.recover.approve'),
            ('operation.reboot.draft.create','operation.reboot.review.decide'),
            ('operation.software_release.draft.create','operation.software_release.review.decide'),
            ('operation.ota_upgrade.draft.create','operation.ota_upgrade.review.decide'),
            ('operation.config_file_deploy.draft.create','operation.config_file_deploy.review.decide')
        )
    ) THEN
        RAISE EXCEPTION 'role cannot both request and approve the same operation stage'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_role_actions_sod';
    END IF;
    RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER rbac_role_actions_sod AFTER INSERT ON iam.rbac_role_actions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.check_rbac_role_action_sod();

CREATE FUNCTION iam.protect_rbac_superadmin_role() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.builtin_key = 'superadmin' THEN
            RAISE EXCEPTION 'superadministrator role is protected'
                USING ERRCODE = '23514', CONSTRAINT = 'rbac_protected_superadmin';
        END IF;
        RETURN OLD;
    END IF;
    IF (OLD.builtin_key = 'superadmin' OR NEW.builtin_key = 'superadmin') AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'superadministrator role is protected'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_protected_superadmin';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER rbac_superadmin_role BEFORE UPDATE OR DELETE ON iam.rbac_roles
    FOR EACH ROW EXECUTE FUNCTION iam.protect_rbac_superadmin_role();

CREATE FUNCTION iam.protect_rbac_binding() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'replace a changed role binding with delete and insert' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM iam.rbac_roles WHERE id = OLD.role_id AND builtin_key = 'superadmin') THEN
            RAISE EXCEPTION 'superadministrator binding is protected'
                USING ERRCODE = '23514', CONSTRAINT = 'rbac_protected_superadmin';
        END IF;
        RETURN OLD;
    END IF;
    IF EXISTS (SELECT 1 FROM iam.rbac_roles WHERE id = NEW.role_id AND builtin_key = 'superadmin') AND
       (NEW.user_id <> 'user-admin' OR NEW.selector <> 'global' OR NOT EXISTS (
            SELECT 1 FROM iam.users WHERE id = NEW.user_id AND principal_kind = 'human'
              AND service_target = '' AND rbac_disabled_at IS NULL
        )) THEN
        RAISE EXCEPTION 'superadministrator requires the protected active global binding'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_protected_superadmin';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER rbac_binding_protection BEFORE INSERT OR UPDATE OR DELETE ON iam.rbac_bindings
    FOR EACH ROW EXECUTE FUNCTION iam.protect_rbac_binding();

CREATE FUNCTION iam.protect_rbac_superadmin_subject() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' OR ROW(NEW.id,NEW.principal_kind,NEW.service_target,NEW.rbac_disabled_at,NEW.role,NEW.scope_mode,NEW.created_at)
                      IS DISTINCT FROM ROW(OLD.id,OLD.principal_kind,OLD.service_target,OLD.rbac_disabled_at,OLD.role,OLD.scope_mode,OLD.created_at) THEN
        RAISE EXCEPTION 'superadministrator subject is protected'
            USING ERRCODE = '23514', CONSTRAINT = 'rbac_protected_superadmin';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER rbac_superadmin_subject BEFORE UPDATE OR DELETE ON iam.users
    FOR EACH ROW WHEN (OLD.id = 'user-admin') EXECUTE FUNCTION iam.protect_rbac_superadmin_subject();

REVOKE UPDATE, DELETE, TRUNCATE ON iam.rbac_actions FROM PUBLIC, deviceops_app, deviceops_ro;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON iam.rbac_authority FROM PUBLIC, deviceops_app, deviceops_ro;
GRANT UPDATE (authz_version) ON iam.rbac_authority TO deviceops_app;

-- Recheck the live protected browser actor on the owning transaction; app
-- callers can neither toggle the bit directly nor omit the version and audit.
CREATE FUNCTION iam.set_rbac_emergency_read_only(
    p_actor_id varchar, p_session_hash varchar, p_expected_version bigint, p_enabled boolean,
    p_request_id uuid, p_request_sha256 bytea
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    current_version bigint;
    current_value boolean;
BEGIN
    PERFORM pg_advisory_xact_lock(x'44564f5053303031'::bigint);
    SELECT authz_version, emergency_read_only INTO STRICT current_version, current_value
    FROM iam.rbac_authority WHERE id = 1 FOR UPDATE;
    IF p_actor_id IS DISTINCT FROM 'user-admin' OR NOT EXISTS (
        SELECT 1 FROM iam.auth_tokens t
        JOIN iam.users u ON u.id = t.user_id
        JOIN iam.rbac_bindings b ON b.user_id = u.id AND b.selector = 'global'
        JOIN iam.rbac_roles r ON r.id = b.role_id AND r.builtin_key = 'superadmin' AND r.retired_at IS NULL
        WHERE u.id = p_actor_id AND u.principal_kind = 'human' AND u.service_target = ''
          AND u.rbac_disabled_at IS NULL AND t.token_hash = p_session_hash AND t.credential_version = 1
          AND t.session_kind = 'browser' AND t.share_scope IS NULL AND t.revoked_at IS NULL
          AND t.expires_at > clock_timestamp()
          AND (SELECT count(*) FROM iam.rbac_role_actions a
               WHERE a.role_id = r.id AND a.action IN ('role.manage','membership.manage')) = 2
    ) THEN
        RAISE EXCEPTION 'the protected browser actor is required' USING ERRCODE = '42501';
    END IF;
    IF p_enabled IS NULL OR p_request_id IS NULL OR octet_length(p_request_sha256) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'invalid emergency read-only request' USING ERRCODE = '22023';
    END IF;
    IF current_version IS DISTINCT FROM p_expected_version THEN
        RAISE EXCEPTION 'authorization version changed' USING ERRCODE = '40001';
    END IF;
    IF current_value = p_enabled THEN
        RETURN current_version;
    END IF;
    UPDATE iam.rbac_authority SET emergency_read_only = p_enabled, authz_version = authz_version + 1
    WHERE id = 1 RETURNING authz_version INTO current_version;
    INSERT INTO iam.rbac_audit(actor_user_id,operation,subject_ref,request_id,request_sha256,policy_version,before_state,after_state)
    VALUES (p_actor_id,'rbac.emergency_read_only.set','authority',p_request_id,p_request_sha256,current_version,
            jsonb_build_object('emergency_read_only',current_value),jsonb_build_object('emergency_read_only',p_enabled));
    RETURN current_version;
END
$$;
REVOKE ALL ON FUNCTION iam.set_rbac_emergency_read_only(varchar,varchar,bigint,boolean,uuid,bytea)
    FROM PUBLIC, deviceops_ro;
GRANT EXECUTE ON FUNCTION iam.set_rbac_emergency_read_only(varchar,varchar,bigint,boolean,uuid,bytea) TO deviceops_app;

WITH version AS (
    UPDATE iam.rbac_authority SET authz_version = authz_version + 1 WHERE id = 1 RETURNING authz_version
)
INSERT INTO iam.rbac_audit(actor_user_id,operation,subject_ref,request_id,request_sha256,policy_version,after_state)
SELECT 'system:migration:013','rbac.explicit_roles.migrate','authority',gen_random_uuid(),
       sha256(convert_to('013_rbac_effective_roles','UTF8')),authz_version,
       jsonb_build_object('binding_count',(SELECT count(*) FROM iam.rbac_bindings))
FROM version;

-- The delivery hook is deliberately absent in 4A. This row will be written
-- atomically with an authorized command by the 4B owner.
CREATE TABLE ops.command_authority (
    command_id uuid PRIMARY KEY REFERENCES ops.commands(command_id) ON DELETE CASCADE,
    origin_kind text NOT NULL CHECK (origin_kind IN ('human','maintenance')),
    actor_user_id varchar(50) NOT NULL CHECK (actor_user_id <> ''),
    actor_generation timestamptz NOT NULL,
    session_id uuid,
    action text NOT NULL REFERENCES iam.rbac_actions(action) ON DELETE RESTRICT,
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256) = 32),
    authz_version bigint NOT NULL CHECK (authz_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > created_at),
    settlement_state text NOT NULL DEFAULT 'pending'
        CHECK (settlement_state IN ('pending','claimed','revoked','effect_unknown','settled')),
    settled_at timestamptz,
    CHECK (origin_kind <> 'human' OR session_id IS NOT NULL)
);
CREATE INDEX command_authority_actor_idx ON ops.command_authority(actor_user_id, command_id);

-- The private token hash stays in IAM. The token remains unusable as an
-- authority source until the 4B signer and reader use this projection.
CREATE TABLE iam.dashboard_share_authority (
    token_hash varchar(64) PRIMARY KEY REFERENCES iam.auth_tokens(token_hash) ON DELETE CASCADE,
    issuer_user_id varchar(50) NOT NULL CHECK (issuer_user_id <> ''),
    issuer_generation timestamptz NOT NULL,
    module_action text NOT NULL REFERENCES iam.rbac_actions(action) ON DELETE RESTRICT,
    target_ref text NOT NULL CHECK (octet_length(target_ref) BETWEEN 1 AND 1024),
    global_scope boolean NOT NULL,
    node_selectors jsonb NOT NULL CHECK (
        jsonb_typeof(node_selectors) = 'array' AND octet_length(node_selectors::text) <= 65536
    ),
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256) = 32),
    authz_version bigint NOT NULL CHECK (authz_version > 0),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);
CREATE INDEX dashboard_share_authority_issuer_idx ON iam.dashboard_share_authority(issuer_user_id, module_action)
    WHERE revoked_at IS NULL;

REVOKE ALL ON ops.command_authority, iam.dashboard_share_authority FROM PUBLIC, deviceops_ro;
GRANT SELECT, INSERT ON ops.command_authority, iam.dashboard_share_authority TO deviceops_app;
GRANT UPDATE (settlement_state, settled_at) ON ops.command_authority TO deviceops_app;
GRANT UPDATE (revoked_at) ON iam.dashboard_share_authority TO deviceops_app;

-- The query compiler supplies trusted selectors in the same authorization
-- snapshot. Report readers can test only the bounded selector and task contract.
CREATE FUNCTION reporting.device_node_contains(
    p_project_id text, p_path_keys text[], p_path_values text[], p_descendants boolean, p_device_id text
) RETURNS boolean
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog
BEGIN ATOMIC
    SELECT EXISTS (
        SELECT 1
        FROM reporting.organization_bindable_paths_v p
        JOIN reporting.device_organization_memberships_v m ON m.project_id = p.project_id
        WHERE p.project_id = p_project_id AND p.path_keys = p_path_keys AND p.path_values = p_path_values
          AND m.device_id = p_device_id
          AND (
              (NOT p_descendants AND m.path_keys = p.path_keys AND m.path_values = p.path_values)
              OR (p_descendants AND m.path_keys[1:cardinality(p.path_keys)] = p.path_keys
                                AND m.path_values[1:cardinality(p.path_values)] = p.path_values)
          )
    );
END;

CREATE FUNCTION reporting.jarvis_release_task_visible_v2(
    p_task_id uuid, p_global boolean, p_node_selectors jsonb
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
BEGIN ATOMIC
    WITH supplied AS MATERIALIZED (
        SELECT value AS selector
        FROM jsonb_array_elements(CASE
            WHEN jsonb_typeof(p_node_selectors) = 'array' AND octet_length(p_node_selectors::text) <= 65536
                THEN p_node_selectors
            ELSE '[]'::jsonb
        END)
    ), selected AS MATERIALIZED (
        SELECT p.project_id,p.path_keys,p.path_values,(s.selector->'descendants' = 'true'::jsonb) AS descendants
        FROM supplied s JOIN reporting.organization_bindable_paths_v p
          ON s.selector->'project_id' = to_jsonb(p.project_id)
         AND s.selector->'path_keys' = to_jsonb(p.path_keys)
         AND s.selector->'path_values' = to_jsonb(p.path_values)
        WHERE s.selector->'descendants' IN ('false'::jsonb,'true'::jsonb)
          AND CASE WHEN jsonb_typeof(s.selector) = 'object'
                THEN (s.selector - ARRAY['project_id','path_keys','path_values','descendants']) = '{}'::jsonb
                ELSE false
              END
    )
    SELECT coalesce(
        p_global IS NOT NULL AND jsonb_typeof(p_node_selectors) = 'array'
        AND octet_length(p_node_selectors::text) <= 65536
        AND (SELECT count(*) FROM selected) = (SELECT count(*) FROM supplied)
        AND (p_global OR EXISTS (SELECT 1 FROM selected))
        AND EXISTS (
            SELECT 1 FROM delivery.release_tasks t
            LEFT JOIN delivery.files f ON f.file_id = t.file_id
            WHERE t.task_id = p_task_id
              AND (t.file_id IS NULL OR CASE f.scope_mode
                   WHEN 'legacy_global' THEN p_global
                   WHEN 'global_shared' THEN true
                   WHEN 'restricted' THEN
                       (p_global OR EXISTS (
                           SELECT 1 FROM selected s
                           CROSS JOIN LATERAL unnest(s.path_keys,s.path_values) AS path(key,value)
                           WHERE path.key = f.scope_key AND path.value = f.scope_value
                       )) AND EXISTS (
                           SELECT 1 FROM fleet.label_keys k
                           WHERE k.key = f.scope_key AND k.kind = 'dimension'
                             AND (NOT k.controlled OR EXISTS (
                                 SELECT 1 FROM fleet.label_values v WHERE v.key = k.key AND v.value = f.scope_value
                             ))
                       )
                   ELSE false END)
              AND ((p_global AND f.scope_mode IS DISTINCT FROM 'restricted') OR EXISTS (
                   SELECT 1 FROM delivery.release_batches b
                   JOIN delivery.release_batch_devices m ON m.batch_id = b.batch_id
                   WHERE b.task_id = t.task_id
              ))
              AND NOT EXISTS (
                   SELECT 1 FROM delivery.release_batches b
                   JOIN delivery.release_batch_devices m ON m.batch_id = b.batch_id
                   WHERE b.task_id = t.task_id AND (
                       (NOT p_global AND NOT EXISTS (
                           SELECT 1 FROM selected s
                           WHERE reporting.device_node_contains(s.project_id,s.path_keys,s.path_values,s.descendants,m.device_id)
                       ))
                       OR (f.scope_mode = 'restricted' AND NOT EXISTS (
                           SELECT 1 FROM fleet.device_labels l
                           WHERE l.device_id = m.device_id AND l.key = f.scope_key AND l.value = f.scope_value
                       ))
                   )
              )
        ), false);
END;

CREATE FUNCTION reporting.jarvis_release_task_visible_v2(
    p_task_id uuid, p_global boolean, p_project_id text, p_path_keys text[], p_path_values text[], p_descendants boolean
) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog
BEGIN ATOMIC
    SELECT reporting.jarvis_release_task_visible_v2(p_task_id,p_global,
        CASE WHEN p_global THEN '[]'::jsonb ELSE jsonb_build_array(jsonb_build_object(
            'project_id',p_project_id,'path_keys',p_path_keys,'path_values',p_path_values,
            'descendants',p_descendants
        )) END
    );
END;

REVOKE ALL ON reporting.organization_bindable_paths_v FROM PUBLIC;
GRANT SELECT ON reporting.organization_bindable_paths_v TO deviceops_app, deviceops_ro;
REVOKE ALL ON FUNCTION reporting.device_node_contains(text,text[],text[],boolean,text),
    reporting.jarvis_release_task_visible_v2(uuid,boolean,jsonb),
    reporting.jarvis_release_task_visible_v2(uuid,boolean,text,text[],text[],boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reporting.device_node_contains(text,text[],text[],boolean,text),
    reporting.jarvis_release_task_visible_v2(uuid,boolean,jsonb),
    reporting.jarvis_release_task_visible_v2(uuid,boolean,text,text[],text[],boolean)
    TO deviceops_app, deviceops_ro;

-- A 012-era proof and queue generation must never activate a 013 control.
-- Close both switches and invalidate the prior generation even if already off.
DROP TRIGGER action_draft_gate_generation ON jarvis.action_draft_runtime_gate;
UPDATE jarvis.action_draft_runtime_gate SET preview_enabled = false, handoff_enabled = false,
    approval_proof_ref = NULL, generation = generation + 1
WHERE action = 'controlled_reboot';
ALTER TABLE jarvis.action_draft_runtime_gate DROP CONSTRAINT action_draft_gate_proof_fk;
ALTER TABLE jarvis.action_draft_runtime_gate DROP CONSTRAINT action_draft_runtime_gate_check;
ALTER TABLE jarvis.action_draft_runtime_gate
    ADD CONSTRAINT action_draft_runtime_gate_switch_check CHECK (NOT handoff_enabled OR preview_enabled),
    ADD CONSTRAINT action_draft_runtime_gate_proof_closed CHECK (approval_proof_ref IS NULL);

CREATE OR REPLACE FUNCTION jarvis.advance_action_draft_gate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.action <> OLD.action OR NEW.generation <> OLD.generation THEN
        RAISE EXCEPTION 'the draft gate generation is managed by its transition' USING ERRCODE = '23514';
    END IF;
    IF ROW(NEW.preview_enabled,NEW.handoff_enabled) IS DISTINCT FROM ROW(OLD.preview_enabled,OLD.handoff_enabled) THEN
        NEW.generation := OLD.generation + 1;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER action_draft_gate_generation BEFORE UPDATE ON jarvis.action_draft_runtime_gate
    FOR EACH ROW EXECUTE FUNCTION jarvis.advance_action_draft_gate();

DROP FUNCTION jarvis.register_action_draft_dual_proof(uuid,bigint,text,jsonb,text,timestamptz);
DROP FUNCTION jarvis.set_action_draft_gate(boolean,boolean,uuid);

CREATE FUNCTION jarvis.set_action_draft_gate(p_preview_enabled boolean, p_handoff_enabled boolean) RETURNS bigint
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    next_generation bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(x'44564f5053303031'::bigint);
    UPDATE jarvis.action_draft_runtime_gate SET preview_enabled = p_preview_enabled,
        handoff_enabled = p_handoff_enabled
    WHERE action = 'controlled_reboot' RETURNING generation INTO STRICT next_generation;
    RETURN next_generation;
END
$$;

REVOKE ALL ON FUNCTION jarvis.set_action_draft_gate(boolean,boolean) FROM PUBLIC, deviceops_app, deviceops_ro;
REVOKE ALL ON jarvis.action_draft_dual_proofs FROM PUBLIC, deviceops_app, deviceops_ro;
