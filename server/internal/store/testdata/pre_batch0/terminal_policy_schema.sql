
-- Phase 2 Wave 1b. Policy identities survive soft deletion, while the live
-- organization references are detached and preserved in the audit snapshot.
CREATE TABLE IF NOT EXISTS terminal_file_pull_policies (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    platform text NOT NULL CHECK (platform IN ('windows','linux','android','macos')),
    org_node_id char(64),
    org_project_id varchar(64) REFERENCES projects(id) ON DELETE RESTRICT,
    org_path_node_id char(64),
    path text NOT NULL CHECK (char_length(path) BETWEEN 1 AND 1024),
    comparable_path text COLLATE "C" NOT NULL CHECK (char_length(comparable_path) BETWEEN 1 AND 1024),
    extensions text[] NOT NULL CHECK (cardinality(extensions) BETWEEN 1 AND 32 AND array_position(extensions,NULL) IS NULL),
    max_mb smallint NOT NULL CHECK (max_mb BETWEEN 1 AND 100),
    retention_hours smallint NOT NULL DEFAULT 24 CHECK (retention_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_file_pull_policies_org_fk FOREIGN KEY (org_project_id,org_path_node_id)
        REFERENCES project_organization_paths(project_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT terminal_file_pull_policies_org_shape_ck CHECK (
        (org_node_id IS NULL AND org_project_id IS NULL AND org_path_node_id IS NULL)
        OR (deleted_at IS NULL AND org_node_id IS NOT NULL AND org_node_id ~ '^[0-9a-f]{64}$'
            AND org_project_id IS NOT NULL AND (org_path_node_id IS NULL OR org_path_node_id = org_node_id))),
    CONSTRAINT terminal_file_pull_policies_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_terminal_file_pull_policy_live_path
    ON terminal_file_pull_policies(platform,org_node_id,comparable_path) NULLS NOT DISTINCT WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_terminal_file_pull_policy_org
    ON terminal_file_pull_policies(org_project_id,org_path_node_id) WHERE deleted_at IS NULL AND org_project_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS terminal_app_config_profiles (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    platform text NOT NULL CHECK (platform IN ('windows','linux','android','macos')),
    org_node_id char(64),
    org_project_id varchar(64) REFERENCES projects(id) ON DELETE RESTRICT,
    org_path_node_id char(64),
    root text NOT NULL CHECK (char_length(root) BETWEEN 1 AND 1024),
    paths text[] NOT NULL CHECK (cardinality(paths) BETWEEN 1 AND 64 AND array_position(paths,NULL) IS NULL),
    services text[] NOT NULL DEFAULT '{}' CHECK (cardinality(services) <= 32 AND array_position(services,NULL) IS NULL),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_app_config_profiles_org_fk FOREIGN KEY (org_project_id,org_path_node_id)
        REFERENCES project_organization_paths(project_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT terminal_app_config_profiles_org_shape_ck CHECK (
        (deleted_at IS NOT NULL AND org_node_id IS NULL AND org_project_id IS NULL AND org_path_node_id IS NULL)
        OR (deleted_at IS NULL AND org_node_id IS NOT NULL AND org_node_id ~ '^[0-9a-f]{64}$'
            AND org_project_id IS NOT NULL AND (org_path_node_id IS NULL OR org_path_node_id = org_node_id))),
    CONSTRAINT terminal_app_config_profiles_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);
CREATE INDEX IF NOT EXISTS ix_terminal_app_config_profile_org
    ON terminal_app_config_profiles(org_project_id,org_path_node_id) WHERE deleted_at IS NULL AND org_project_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS terminal_parameter_definitions (
    key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{1,63}$' AND key NOT IN ('constructor','prototype','__proto__')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    control_type text NOT NULL CHECK (control_type IN ('range','number','boolean','time','select','text')),
    default_value jsonb NOT NULL CHECK (default_value <> 'null'::jsonb),
    min_value numeric,
    max_value numeric,
    options text[] NOT NULL DEFAULT '{}',
    platforms text[] NOT NULL CHECK (cardinality(platforms) BETWEEN 1 AND 4
        AND array_position(platforms,NULL) IS NULL AND platforms <@ ARRAY['windows','linux','android','macos']),
    min_agent_version text NOT NULL CHECK (min_agent_version ~ '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$'),
    builtin boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_parameter_definition_default_ck CHECK (
        (control_type IN ('range','number') AND jsonb_typeof(default_value)='number')
        OR (control_type='boolean' AND jsonb_typeof(default_value)='boolean')
        OR (control_type IN ('time','select','text') AND jsonb_typeof(default_value)='string')
    ),
    CONSTRAINT terminal_parameter_definition_bounds_ck CHECK (
        (control_type IN ('range','number') AND min_value IS NOT NULL AND max_value IS NOT NULL
            AND min_value NOT IN ('NaN'::numeric,'Infinity'::numeric,'-Infinity'::numeric)
            AND max_value NOT IN ('NaN'::numeric,'Infinity'::numeric,'-Infinity'::numeric) AND min_value < max_value)
        OR (control_type NOT IN ('range','number') AND min_value IS NULL AND max_value IS NULL)
    ),
    CONSTRAINT terminal_parameter_definition_options_ck CHECK (array_position(options,NULL) IS NULL AND (
        (control_type='select' AND cardinality(options) BETWEEN 1 AND 20) OR
        (control_type<>'select' AND cardinality(options)=0)
    )),
    CONSTRAINT terminal_parameter_definition_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);

CREATE TABLE IF NOT EXISTS terminal_parameter_templates (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_parameter_template_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);
CREATE TABLE IF NOT EXISTS terminal_parameter_template_values (
    template_id uuid NOT NULL REFERENCES terminal_parameter_templates(id) ON DELETE RESTRICT,
    parameter_key text NOT NULL REFERENCES terminal_parameter_definitions(key) ON DELETE RESTRICT,
    value jsonb NOT NULL CHECK (value <> 'null'::jsonb),
    PRIMARY KEY (template_id,parameter_key)
);
CREATE INDEX IF NOT EXISTS ix_terminal_parameter_template_values_parameter
    ON terminal_parameter_template_values(parameter_key,template_id);

CREATE TABLE IF NOT EXISTS terminal_policy_audit (
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_user_id varchar(50) NOT NULL,
    actor_display text NOT NULL CHECK (char_length(actor_display) BETWEEN 1 AND 100),
    actor_kind text NOT NULL CHECK (actor_kind IN ('human','system')),
    module text NOT NULL CHECK (module IN ('pull','apps','params','templates')),
    object_key text NOT NULL CHECK (char_length(object_key) BETWEEN 1 AND 64),
    action text NOT NULL CHECK (action IN ('create','update','enable','disable','delete','seed')),
    revision bigint NOT NULL CHECK (revision >= 1),
    reason text NOT NULL CHECK (reason=btrim(reason) AND char_length(reason) BETWEEN 1 AND 280),
    summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 240),
    before_state jsonb CHECK (jsonb_typeof(before_state)='object'),
    after_state jsonb CHECK (jsonb_typeof(after_state)='object'),
    CONSTRAINT uq_terminal_policy_audit_revision UNIQUE (module,object_key,revision)
);
CREATE INDEX IF NOT EXISTS ix_terminal_policy_audit_module
    ON terminal_policy_audit(module,audit_id DESC);

CREATE OR REPLACE FUNCTION prevent_terminal_policy_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'terminal policy audit is append-only' USING ERRCODE = '55000';
END;
$$;
CREATE OR REPLACE TRIGGER terminal_policy_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON terminal_policy_audit
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_terminal_policy_audit_mutation();
REVOKE UPDATE, DELETE, TRUNCATE ON terminal_policy_audit FROM PUBLIC;

WITH seeds(key,name,control_type,default_value,min_value,max_value,options,min_agent_version) AS (
    VALUES
      ('screen_brightness','屏幕亮度','range','70'::jsonb,0,100,ARRAY[]::text[],'1.16.0'),
      ('volume_level','系统音量','range','45'::jsonb,0,100,ARRAY[]::text[],'1.16.0'),
      ('auto_reboot_enabled','定时自动重启','boolean','false'::jsonb,NULL,NULL,ARRAY[]::text[],'1.16.0'),
      ('auto_reboot_time','重启时间点','time','"03:00"'::jsonb,NULL,NULL,ARRAY[]::text[],'1.16.0'),
      ('screen_timeout_sec','屏幕休眠时间','number','300'::jsonb,15,3600,ARRAY[]::text[],'1.20.0'),
      ('agent_log_level','Agent 日志级别','select','"info"'::jsonb,NULL,NULL,ARRAY['debug','info','warn','error'],'1.20.0'),
      ('heartbeat_interval_sec','心跳上报周期','number','60'::jsonb,10,600,ARRAY[]::text[],'1.21.0')
), inserted AS (
    INSERT INTO terminal_parameter_definitions
        (key,name,control_type,default_value,min_value,max_value,options,platforms,min_agent_version,
         builtin,enabled,revision,created_by,updated_by)
    SELECT key,name,control_type,default_value,min_value,max_value,options,ARRAY['android','linux','macos','windows'],
           min_agent_version,true,true,1,'system','system'
    FROM seeds ORDER BY key ON CONFLICT (key) DO NOTHING
    RETURNING key,name,control_type,enabled,revision,platforms,min_agent_version
)
INSERT INTO terminal_policy_audit
    (actor_user_id,actor_display,actor_kind,module,object_key,action,revision,reason,summary,after_state)
SELECT 'system','系统迁移','system','params',key,'seed',revision,'内置基础参数',
       '初始化参数 · ' || name,
       jsonb_build_object('key',key,'control_type',control_type,'enabled',enabled,'revision',revision,
                          'platforms',platforms,'min_agent_version',min_agent_version)
FROM inserted ORDER BY key;
