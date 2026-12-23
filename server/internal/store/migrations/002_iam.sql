-- Establish the iam baseline and its constraints in a new database.

CREATE TABLE iam.users (
    id VARCHAR(50) PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(200) NOT NULL,   -- bcrypt
    role VARCHAR(20) NOT NULL DEFAULT 'viewer',  -- viewer/operator/admin
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE iam.users ADD COLUMN scope_mode text NOT NULL DEFAULT 'restricted'
    CHECK (scope_mode IN ('restricted', 'global'));

ALTER TABLE iam.users ADD COLUMN principal_kind text NOT NULL DEFAULT 'human'
    CHECK (principal_kind IN ('human', 'service'));

ALTER TABLE iam.users ADD COLUMN service_target text NOT NULL DEFAULT '';

CREATE TABLE iam.auth_tokens (
    token_hash VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL REFERENCES iam.users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_auth_tokens_user_id ON iam.auth_tokens(user_id);

ALTER TABLE iam.auth_tokens ADD COLUMN credential_version SMALLINT;

ALTER TABLE iam.auth_tokens ADD COLUMN share_scope jsonb;

ALTER TABLE iam.auth_tokens ADD CONSTRAINT auth_tokens_version_fence
    CHECK (credential_version IS NOT NULL AND credential_version = 1);

CREATE TABLE iam.user_label_grants (
    user_id VARCHAR(50) NOT NULL REFERENCES iam.users(id) ON DELETE CASCADE,
    key VARCHAR(64) NOT NULL,
    value VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, key, value)
);

ALTER TABLE iam.auth_tokens ADD COLUMN session_id uuid;

ALTER TABLE iam.auth_tokens ADD COLUMN session_kind text;

ALTER TABLE iam.auth_tokens ADD COLUMN client_summary varchar(80);

ALTER TABLE iam.auth_tokens ADD COLUMN client_ip_prefix inet;

ALTER TABLE iam.auth_tokens ADD COLUMN last_seen_at timestamptz;

ALTER TABLE iam.auth_tokens ADD COLUMN revoked_at timestamptz;

ALTER TABLE iam.auth_tokens ADD CONSTRAINT auth_tokens_session_shape_ck CHECK (
    (session_id IS NULL AND session_kind IS NULL AND client_summary IS NULL
     AND client_ip_prefix IS NULL AND last_seen_at IS NULL AND revoked_at IS NULL)
    OR
    (session_id IS NOT NULL AND share_scope IS NULL AND session_kind IS NOT NULL
     AND session_kind IN ('browser', 'cli', 'legacy_human'))
);

ALTER TABLE iam.auth_tokens ADD CONSTRAINT auth_tokens_revocation_fence_ck CHECK (
    revoked_at IS NULL OR (session_id IS NOT NULL AND expires_at <= revoked_at)
);

ALTER TABLE iam.auth_tokens ADD CONSTRAINT auth_tokens_client_ip_prefix_ck CHECK (
    client_ip_prefix IS NULL OR (
        client_ip_prefix = network(client_ip_prefix)::inet
        AND ((family(client_ip_prefix) = 4 AND masklen(client_ip_prefix) = 24)
            OR (family(client_ip_prefix) = 6 AND masklen(client_ip_prefix) = 48))
    )
);

CREATE UNIQUE INDEX uq_auth_tokens_session_id
    ON iam.auth_tokens (session_id) WHERE session_id IS NOT NULL;

CREATE INDEX ix_auth_tokens_self_sessions
    ON iam.auth_tokens (user_id, created_at DESC, session_id DESC)
    WHERE credential_version = 1 AND share_scope IS NULL
      AND session_id IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE iam.account_security_rate_limits (
    user_id varchar(50) PRIMARY KEY REFERENCES iam.users(id) ON DELETE CASCADE,
    window_started_at timestamptz NOT NULL,
    attempts smallint NOT NULL CHECK (attempts BETWEEN 1 AND 5)
);

CREATE TABLE iam.account_security_audit_events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    actor_user_id varchar(50) NOT NULL CHECK (actor_user_id <> ''),
    action text NOT NULL,
    outcome text NOT NULL,
    source_session_id uuid,
    target_session_id uuid,
    revoked_count integer,
    request_id uuid,
    CONSTRAINT account_security_audit_event_shape_ck CHECK (
        (action = 'password_changed' AND outcome = 'succeeded'
         AND target_session_id IS NOT NULL AND revoked_count IS NOT NULL AND revoked_count >= 0)
        OR
        (action = 'password_rejected' AND outcome = 'rejected'
         AND target_session_id IS NULL AND revoked_count IS NULL)
        OR
        (action = 'session_revoked' AND outcome = 'succeeded'
         AND target_session_id IS NOT NULL AND revoked_count IS NOT NULL AND revoked_count = 1)
    )
);

CREATE INDEX ix_account_security_audit_actor_time
    ON iam.account_security_audit_events (actor_user_id, occurred_at DESC, event_id DESC);

CREATE FUNCTION iam.prevent_account_security_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'account security audit is append-only' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER account_security_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON iam.account_security_audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION iam.prevent_account_security_audit_mutation();

ALTER TABLE iam.users ADD COLUMN rbac_disabled_at timestamptz;

CREATE TABLE iam.rbac_authority (
    id smallint PRIMARY KEY CHECK (id = 1),
    authz_version bigint NOT NULL DEFAULT 1 CHECK (authz_version > 0)
);

INSERT INTO iam.rbac_authority(id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE iam.org_units (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id uuid REFERENCES iam.org_units(id) ON DELETE RESTRICT,
    name varchar(128) NOT NULL CHECK (name <> '' AND name = btrim(name)),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    retired_at timestamptz,
    CHECK (parent_id IS DISTINCT FROM id)
);

CREATE UNIQUE INDEX org_units_active_sibling_name_uq
    ON iam.org_units(parent_id, lower(name)) NULLS NOT DISTINCT WHERE retired_at IS NULL;

CREATE TABLE iam.org_unit_members (
    user_id varchar(50) PRIMARY KEY REFERENCES iam.users(id) ON DELETE CASCADE,
    org_unit_id uuid NOT NULL REFERENCES iam.org_units(id) ON DELETE RESTRICT
);

CREATE INDEX org_unit_members_unit_idx ON iam.org_unit_members(org_unit_id, user_id);

CREATE TABLE iam.rbac_roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name varchar(128) NOT NULL CHECK (name <> '' AND name = btrim(name)),
    builtin_key text UNIQUE CHECK (builtin_key IN ('admin', 'operator', 'viewer')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    retired_at timestamptz
);

CREATE UNIQUE INDEX rbac_roles_active_name_uq
    ON iam.rbac_roles(lower(name)) WHERE retired_at IS NULL;

INSERT INTO iam.rbac_roles(name, builtin_key)
    VALUES ('管理员', 'admin'), ('操作员', 'operator'), ('查看者', 'viewer')
    ON CONFLICT (builtin_key) DO NOTHING;

CREATE TABLE iam.rbac_actions (
    action text PRIMARY KEY CHECK (action ~ '^[a-z][a-z0-9_.]*$'),
    resource_kind text NOT NULL,
    custom_assignable boolean NOT NULL
);

CREATE TABLE iam.rbac_role_actions (
    role_id uuid NOT NULL REFERENCES iam.rbac_roles(id) ON DELETE RESTRICT,
    action text NOT NULL REFERENCES iam.rbac_actions(action) ON DELETE RESTRICT,
    PRIMARY KEY (role_id, action)
);

CREATE TABLE iam.rbac_bindings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id varchar(50) NOT NULL REFERENCES iam.users(id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES iam.rbac_roles(id) ON DELETE RESTRICT,
    selector text NOT NULL CHECK (selector IN ('legacy_current','device_node','global')),
    project_id varchar(64) NOT NULL DEFAULT '',
    node_id varchar(64) NOT NULL DEFAULT '',
    descendants boolean NOT NULL DEFAULT false,
    CHECK ((selector = 'device_node' AND project_id <> '' AND node_id ~ '^[0-9a-f]{64}$')
        OR (selector IN ('legacy_current','global') AND project_id = '' AND node_id = '' AND NOT descendants)),
    UNIQUE (user_id, role_id, selector, project_id, node_id, descendants)
);

CREATE UNIQUE INDEX rbac_bindings_legacy_user_uq
    ON iam.rbac_bindings(user_id) WHERE selector = 'legacy_current';

CREATE TABLE iam.rbac_org_defaults (
    org_unit_id uuid NOT NULL REFERENCES iam.org_units(id) ON DELETE RESTRICT,
    role_id uuid NOT NULL REFERENCES iam.rbac_roles(id) ON DELETE RESTRICT,
    project_id varchar(64) NOT NULL CHECK (project_id <> ''),
    node_id varchar(64) NOT NULL CHECK (node_id ~ '^[0-9a-f]{64}$'),
    descendants boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_unit_id, role_id, project_id, node_id, descendants)
);

CREATE TABLE iam.rbac_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor_user_id varchar(50) NOT NULL,
    operation text NOT NULL,
    subject_ref text NOT NULL,
    request_id uuid NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    before_state jsonb,
    after_state jsonb
);

CREATE INDEX rbac_audit_request_idx
    ON iam.rbac_audit(actor_user_id, operation, request_id);

CREATE FUNCTION iam.prevent_rbac_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'RBAC audit is append-only' USING ERRCODE='55000';
END;
$$;

CREATE TRIGGER rbac_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON iam.rbac_audit
    FOR EACH STATEMENT EXECUTE FUNCTION iam.prevent_rbac_audit_mutation();

CREATE TABLE iam.rbac_idempotency (
    actor_user_id varchar(50) NOT NULL REFERENCES iam.users(id) ON DELETE CASCADE,
    operation text NOT NULL CHECK (operation <> ''),
    request_id uuid NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    response_status smallint NOT NULL CHECK (response_status IN (200,201)),
    response_body jsonb NOT NULL CHECK (jsonb_typeof(response_body) = 'object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (actor_user_id, operation, request_id)
);
