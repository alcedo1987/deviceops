-- C-6. Resolve tables through the configured schema, like the legacy users table.
ALTER TABLE users ADD COLUMN IF NOT EXISTS rbac_disabled_at timestamptz;
CREATE TABLE IF NOT EXISTS rbac_authority (
    id smallint PRIMARY KEY CHECK (id = 1),
    authz_version bigint NOT NULL DEFAULT 1 CHECK (authz_version > 0)
);
INSERT INTO rbac_authority(id) VALUES (1) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS org_units (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id uuid REFERENCES org_units(id) ON DELETE RESTRICT,
    name varchar(128) NOT NULL CHECK (name <> '' AND name = btrim(name)),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    retired_at timestamptz,
    CHECK (parent_id IS DISTINCT FROM id)
);
CREATE UNIQUE INDEX IF NOT EXISTS org_units_active_sibling_name_uq
    ON org_units(parent_id, lower(name)) NULLS NOT DISTINCT WHERE retired_at IS NULL;
CREATE TABLE IF NOT EXISTS org_unit_members (
    user_id varchar(50) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_unit_id uuid NOT NULL REFERENCES org_units(id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS org_unit_members_unit_idx ON org_unit_members(org_unit_id, user_id);
CREATE TABLE IF NOT EXISTS rbac_roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name varchar(128) NOT NULL CHECK (name <> '' AND name = btrim(name)),
    builtin_key text UNIQUE CHECK (builtin_key IN ('admin', 'operator', 'viewer')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    retired_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS rbac_roles_active_name_uq
    ON rbac_roles(lower(name)) WHERE retired_at IS NULL;
INSERT INTO rbac_roles(name, builtin_key)
    VALUES ('管理员', 'admin'), ('操作员', 'operator'), ('查看者', 'viewer')
    ON CONFLICT (builtin_key) DO NOTHING;
CREATE TABLE IF NOT EXISTS rbac_actions (
    action text PRIMARY KEY CHECK (action ~ '^[a-z][a-z0-9_.]*$'),
    resource_kind text NOT NULL,
    custom_assignable boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS rbac_role_actions (
    role_id uuid NOT NULL REFERENCES rbac_roles(id) ON DELETE RESTRICT,
    action text NOT NULL REFERENCES rbac_actions(action) ON DELETE RESTRICT,
    PRIMARY KEY (role_id, action)
);
CREATE TABLE IF NOT EXISTS rbac_bindings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id varchar(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES rbac_roles(id) ON DELETE RESTRICT,
    selector text NOT NULL CHECK (selector IN ('legacy_current','device_node','global')),
    project_id varchar(64) NOT NULL DEFAULT '',
    node_id varchar(64) NOT NULL DEFAULT '',
    descendants boolean NOT NULL DEFAULT false,
    CHECK ((selector = 'device_node' AND project_id <> '' AND node_id ~ '^[0-9a-f]{64}$')
        OR (selector IN ('legacy_current','global') AND project_id = '' AND node_id = '' AND NOT descendants)),
    UNIQUE (user_id, role_id, selector, project_id, node_id, descendants)
);
CREATE UNIQUE INDEX IF NOT EXISTS rbac_bindings_legacy_user_uq
    ON rbac_bindings(user_id) WHERE selector = 'legacy_current';
CREATE TABLE IF NOT EXISTS rbac_org_defaults (
    org_unit_id uuid NOT NULL REFERENCES org_units(id) ON DELETE RESTRICT,
    role_id uuid NOT NULL REFERENCES rbac_roles(id) ON DELETE RESTRICT,
    project_id varchar(64) NOT NULL CHECK (project_id <> ''),
    node_id varchar(64) NOT NULL CHECK (node_id ~ '^[0-9a-f]{64}$'),
    descendants boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_unit_id, role_id, project_id, node_id, descendants)
);
CREATE TABLE IF NOT EXISTS rbac_audit (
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
CREATE INDEX IF NOT EXISTS rbac_audit_request_idx
    ON rbac_audit(actor_user_id, operation, request_id);
CREATE OR REPLACE FUNCTION prevent_rbac_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'RBAC audit is append-only' USING ERRCODE='55000';
END;
$$;
CREATE OR REPLACE TRIGGER rbac_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON rbac_audit
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_rbac_audit_mutation();
REVOKE UPDATE, DELETE, TRUNCATE ON rbac_audit FROM PUBLIC;
CREATE TABLE IF NOT EXISTS rbac_idempotency (
    actor_user_id varchar(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    operation text NOT NULL CHECK (operation <> ''),
    request_id uuid NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    response_status smallint NOT NULL CHECK (response_status IN (200,201)),
    response_body jsonb NOT NULL CHECK (jsonb_typeof(response_body) = 'object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (actor_user_id, operation, request_id)
);

-- Existing same-named objects are accepted only if they implement the
-- migration contract. This runs inside the combined initializer transaction.
DO $rbac_shape$
DECLARE
    namespace oid := current_schema()::regnamespace;
    item record;
    actual text;
    actual_constraints integer;
    relation_oid oid;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
        WHERE c.relnamespace=namespace AND c.relname='users' AND c.relkind='r'
          AND a.attname='rbac_disabled_at' AND NOT a.attisdropped
          AND a.atttypid='timestamptz'::regtype AND a.atttypmod=-1
          AND NOT a.attnotnull AND a.attidentity='' AND a.attgenerated='' AND NOT a.atthasdef
    ) THEN
        RAISE EXCEPTION 'incompatible RBAC column users.rbac_disabled_at' USING ERRCODE='42P16';
    END IF;

    FOR item IN SELECT * FROM (VALUES
        ('rbac_authority','id:smallint!,authz_version:bigint!',3),
        ('org_units','id:uuid!,parent_id:uuid,name:varchar(128)!,revision:bigint!,retired_at:timestamptz',5),
        ('org_unit_members','user_id:varchar(50)!,org_unit_id:uuid!',3),
        ('rbac_roles','id:uuid!,name:varchar(128)!,builtin_key:text,revision:bigint!,retired_at:timestamptz',5),
        ('rbac_actions','action:text!,resource_kind:text!,custom_assignable:boolean!',2),
        ('rbac_role_actions','role_id:uuid!,action:text!',3),
        ('rbac_bindings','id:uuid!,user_id:varchar(50)!,role_id:uuid!,selector:text!,project_id:varchar(64)!,node_id:varchar(64)!,descendants:boolean!',6),
        ('rbac_org_defaults','org_unit_id:uuid!,role_id:uuid!,project_id:varchar(64)!,node_id:varchar(64)!,descendants:boolean!',5),
        ('rbac_audit','id:bigint!a,occurred_at:timestamptz!,actor_user_id:varchar(50)!,operation:text!,subject_ref:text!,request_id:uuid!,request_sha256:bytea!,policy_version:bigint!,before_state:jsonb,after_state:jsonb',3),
        ('rbac_idempotency','actor_user_id:varchar(50)!,operation:text!,request_id:uuid!,request_sha256:bytea!,response_status:smallint!,response_body:jsonb!,created_at:timestamptz!',6)
    ) AS expected(relation,columns,constraints)
    LOOP
        SELECT c.oid INTO relation_oid FROM pg_class c
        WHERE c.relnamespace=namespace AND c.relname=item.relation
          AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition AND NOT c.relrowsecurity;
        SELECT string_agg(a.attname||':'||
            replace(replace(format_type(a.atttypid,a.atttypmod),'character varying','varchar'),'timestamp with time zone','timestamptz')
            || CASE WHEN a.attnotnull THEN '!' ELSE '' END || a.attidentity::text || a.attgenerated::text,',' ORDER BY a.attnum)
        INTO actual FROM pg_attribute a WHERE a.attrelid=relation_oid AND a.attnum>0 AND NOT a.attisdropped;
        SELECT count(*) INTO actual_constraints FROM pg_constraint c WHERE c.conrelid=relation_oid AND c.contype<>'n';
        IF actual IS DISTINCT FROM item.columns OR actual_constraints<>item.constraints OR EXISTS (
            SELECT 1 FROM pg_constraint c WHERE c.conrelid=relation_oid AND NOT c.convalidated
        ) THEN
            RAISE EXCEPTION 'incompatible RBAC table %', item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('rbac_authority','p','1'), ('org_units','p','1'), ('org_unit_members','p','1'),
        ('rbac_roles','p','1'), ('rbac_roles','u','3'), ('rbac_actions','p','1'), ('rbac_role_actions','p','1 2'),
        ('rbac_bindings','p','1'), ('rbac_bindings','u','2 3 4 5 6 7'), ('rbac_org_defaults','p','1 2 3 4 5'),
        ('rbac_audit','p','1'), ('rbac_idempotency','p','1 2 3')
    ) AS expected(relation,kind,keys)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid
            JOIN pg_index i ON i.indexrelid=c.conindid
            WHERE t.relnamespace=namespace AND t.relname=item.relation AND c.contype::text=item.kind
              AND array_to_string(c.conkey,' ')=item.keys AND NOT c.condeferrable
              AND i.indrelid=t.oid AND i.indisunique AND i.indisvalid AND i.indisready AND i.indimmediate
              AND i.indisprimary=(item.kind='p') AND NOT i.indnullsnotdistinct
              AND i.indkey::text=item.keys AND i.indpred IS NULL AND i.indexprs IS NULL
        ) THEN
            RAISE EXCEPTION 'incompatible RBAC key on % (%:%)', item.relation,item.kind,item.keys USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('org_units',2,'org_units','r'),
        ('org_unit_members',1,'users','c'), ('org_unit_members',2,'org_units','r'),
        ('rbac_role_actions',1,'rbac_roles','r'), ('rbac_role_actions',2,'rbac_actions','r'),
        ('rbac_bindings',2,'users','c'), ('rbac_bindings',3,'rbac_roles','r'),
        ('rbac_org_defaults',1,'org_units','r'), ('rbac_org_defaults',2,'rbac_roles','r'),
        ('rbac_idempotency',1,'users','c')
    ) AS expected(relation,source_column,referenced_relation,delete_action)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid
            JOIN pg_class target ON target.oid=c.confrelid
            WHERE t.relnamespace=namespace AND t.relname=item.relation AND c.contype='f'
              AND target.relnamespace=namespace AND target.relname=item.referenced_relation
              AND c.conkey=ARRAY[item.source_column::smallint] AND c.confkey=ARRAY[1::smallint]
              AND NOT c.condeferrable AND c.confmatchtype='s' AND c.confupdtype='a'
              AND c.confdeltype::text=item.delete_action
        ) THEN
            RAISE EXCEPTION 'incompatible RBAC foreign key on % (%)', item.relation,item.source_column USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('org_units_active_sibling_name_uq','org_units',true,true,'2 0','0 0','(retired_at IS NULL)','lower((name)::text)'),
        ('org_unit_members_unit_idx','org_unit_members',false,false,'2 1','0 0',NULL,NULL),
        ('rbac_roles_active_name_uq','rbac_roles',true,false,'0','0','(retired_at IS NULL)','lower((name)::text)'),
        ('rbac_bindings_legacy_user_uq','rbac_bindings',true,false,'2','0',$expr$(selector = 'legacy_current'::text)$expr$,NULL),
        ('rbac_audit_request_idx','rbac_audit',false,false,'3 4 6','0 0 0',NULL,NULL)
    ) AS expected(name,relation,is_unique,nulls_not_distinct,keys,ordering,predicate,expression)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_index i JOIN pg_class idx ON idx.oid=i.indexrelid
            JOIN pg_class t ON t.oid=i.indrelid JOIN pg_am am ON am.oid=idx.relam
            WHERE idx.relnamespace=namespace AND idx.relname=item.name
              AND t.relnamespace=namespace AND t.relname=item.relation AND am.amname='btree'
              AND i.indisvalid AND i.indisready AND i.indimmediate AND NOT i.indisprimary
              AND i.indisunique=item.is_unique AND i.indnullsnotdistinct=item.nulls_not_distinct
              AND i.indkey::text=item.keys AND i.indoption::text=item.ordering
              AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM item.predicate
              AND pg_get_expr(i.indexprs,i.indrelid) IS NOT DISTINCT FROM item.expression
        ) THEN
            RAISE EXCEPTION 'incompatible RBAC index %', item.name USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('rbac_authority','(id=1)'),
        ('rbac_authority','(authz_version>0)'),
        ('rbac_audit','(octet_length(request_sha256)=32)'),
        ('rbac_audit','(policy_version>0)'),
        ('rbac_idempotency',$expr$(operation<>''::text)$expr$),
        ('rbac_idempotency','(octet_length(request_sha256)=32)'),
        ('rbac_idempotency','(response_status=ANY(ARRAY[200,201]))'),
        ('rbac_idempotency',$expr$(jsonb_typeof(response_body)='object'::text)$expr$)
    ) AS expected(relation,expression)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid
            WHERE t.relnamespace=namespace AND t.relname=item.relation AND c.contype='c' AND NOT c.connoinherit
              AND replace(replace(regexp_replace(pg_get_expr(c.conbin,c.conrelid),'\s+','','g'),'::smallint',''),'::integer','')=item.expression
        ) THEN
            RAISE EXCEPTION 'incompatible RBAC check on %', item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    IF pg_get_serial_sequence(format('%I.rbac_audit',current_schema()),'id')::regclass IS DISTINCT FROM
        to_regclass(format('%I.rbac_audit_id_seq',current_schema())) THEN
        RAISE EXCEPTION 'incompatible RBAC audit identity' USING ERRCODE='42P16';
    END IF;
END
$rbac_shape$;
