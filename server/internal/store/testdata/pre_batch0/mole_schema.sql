-- M-2 stores typed latest snapshots only. The configured store schema is public
-- in deployment and an isolated namespace in PostgreSQL tests.
CREATE TABLE IF NOT EXISTS mole_device_profiles (
    device_id varchar(100) PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    profile_revision integer NOT NULL CHECK (profile_revision > 0),
    enrollment_id bigint NOT NULL,
    enrollment_approved_at timestamptz NOT NULL,
    process_mode smallint NOT NULL CHECK (process_mode BETWEEN 0 AND 2),
    required_peripheral_mask smallint NOT NULL CHECK (required_peripheral_mask BETWEEN 0 AND 7)
);
CREATE TABLE IF NOT EXISTS mole_profile_aliases (
    device_id varchar(100) NOT NULL REFERENCES mole_device_profiles(device_id) ON DELETE CASCADE,
    app_alias_id smallint NOT NULL CHECK (app_alias_id BETWEEN 1 AND 32767),
    PRIMARY KEY (device_id, app_alias_id)
);
CREATE TABLE IF NOT EXISTS mole_profile_audit (
    event_id uuid PRIMARY KEY,
    device_id varchar(100) NOT NULL,
    actor_user_id varchar(50) NOT NULL,
    old_revision integer NOT NULL CHECK (old_revision >= 0),
    new_revision integer NOT NULL CONSTRAINT mole_audit_revision_check CHECK (new_revision > old_revision),
    old_mode smallint NOT NULL CHECK (old_mode BETWEEN 0 AND 2),
    new_mode smallint NOT NULL CHECK (new_mode BETWEEN 0 AND 2),
    changed_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS mole_latest (
    device_id varchar(100) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    group_kind smallint NOT NULL CHECK (group_kind BETWEEN 1 AND 4),
    PRIMARY KEY (device_id, group_kind),
    enrollment_id bigint NOT NULL REFERENCES device_enrollments(id) ON DELETE CASCADE,
    enrollment_approved_at timestamptz NOT NULL,
    profile_revision integer NOT NULL CONSTRAINT mole_latest_profile_revision_check CHECK (profile_revision >= 0 AND (group_kind <> 4 OR profile_revision > 0)),
    sampled_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    purge_after timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    availability smallint NOT NULL CHECK (availability BETWEEN 1 AND 4),
    peripheral_availability smallint CHECK (peripheral_availability BETWEEN 1 AND 4),
    cpu_bp smallint CHECK (cpu_bp BETWEEN 0 AND 10000),
    memory_bp smallint CHECK (memory_bp BETWEEN 0 AND 10000),
    disk_bp smallint CHECK (disk_bp BETWEEN 0 AND 10000),
    managed_count smallint CHECK (managed_count BETWEEN 0 AND 20),
    power_source smallint CHECK (power_source BETWEEN 1 AND 3),
    battery_bucket smallint CHECK (battery_bucket BETWEEN 1 AND 6),
    battery_health smallint CHECK (battery_health BETWEEN 1 AND 3),
    lock_state smallint CHECK (lock_state BETWEEN 1 AND 3),
    assist_state smallint CHECK (assist_state BETWEEN 1 AND 3),
    CONSTRAINT mole_sample_time CHECK (sampled_at BETWEEN received_at - interval '120 seconds' AND received_at + interval '5 seconds'),
    CONSTRAINT mole_retention CHECK (purge_after = received_at + interval '23 hours' AND expires_at = received_at + interval '24 hours'),
    CONSTRAINT mole_resource_shape CHECK ((group_kind = 1 AND availability = 1) = (num_nonnulls(cpu_bp,memory_bp,disk_bp) > 0)),
    CONSTRAINT mole_desktop_shape CHECK (
        CASE WHEN group_kind = 3 AND availability = 1 THEN num_nonnulls(lock_state,assist_state) BETWEEN 1 AND 2
             ELSE num_nonnulls(lock_state,assist_state) = 0 END),
    CONSTRAINT mole_power_shape CHECK (
        ((group_kind = 2) = (peripheral_availability IS NOT NULL)) AND
        (CASE WHEN group_kind = 2 AND availability = 1 THEN num_nonnulls(power_source,battery_bucket,battery_health) BETWEEN 1 AND 3
              ELSE num_nonnulls(power_source,battery_bucket,battery_health) = 0 END)),
    CONSTRAINT mole_no_battery_shape CHECK (
        battery_bucket IS DISTINCT FROM 5 OR (battery_health IS NULL AND power_source IS DISTINCT FROM 2)),
    CONSTRAINT mole_process_shape CHECK ((group_kind = 4 AND availability = 1) = (managed_count IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS mole_latest_peripherals (
    device_id varchar(100) NOT NULL,
    group_kind smallint NOT NULL DEFAULT 2 CHECK (group_kind = 2),
    class_code smallint NOT NULL CHECK (class_code BETWEEN 1 AND 3),
    count smallint CHECK (count BETWEEN 0 AND 20),
    check_result smallint NOT NULL CHECK (check_result BETWEEN 1 AND 5),
    PRIMARY KEY (device_id, group_kind, class_code),
    FOREIGN KEY (device_id, group_kind) REFERENCES mole_latest(device_id, group_kind) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mole_latest_processes (
    device_id varchar(100) NOT NULL,
    group_kind smallint NOT NULL DEFAULT 4 CHECK (group_kind = 4),
    app_alias_id smallint NOT NULL CHECK (app_alias_id BETWEEN 1 AND 32767),
    rank smallint NOT NULL CHECK (rank BETWEEN 1 AND 20),
    process_state smallint NOT NULL CHECK (process_state BETWEEN 1 AND 3),
    cpu_bucket smallint CHECK (cpu_bucket BETWEEN 1 AND 4),
    rss_bucket smallint CHECK (rss_bucket BETWEEN 1 AND 4),
    PRIMARY KEY (device_id, group_kind, app_alias_id),
    UNIQUE (device_id, rank),
    FOREIGN KEY (device_id, group_kind) REFERENCES mole_latest(device_id, group_kind) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS mole_profile_audit_device_idx ON mole_profile_audit(device_id, changed_at, event_id);
CREATE INDEX IF NOT EXISTS mole_latest_purge_idx ON mole_latest(purge_after, device_id, group_kind);

-- Refuse same-named incompatible objects instead of silently trusting
-- CREATE IF NOT EXISTS. Use the schema owning the existing devices relation.
DO $mole_shape$
DECLARE
    ns oid := current_schema()::regnamespace;
    spec record;
    relation_oid oid;
    actual text;
    expected_expr text;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        ('mole_device_profiles','device_id:varchar(100)!,profile_revision:integer!,enrollment_id:bigint!,enrollment_approved_at:timestamptz!,process_mode:smallint!,required_peripheral_mask:smallint!',5),
        ('mole_profile_aliases','device_id:varchar(100)!,app_alias_id:smallint!',3),
        ('mole_profile_audit','event_id:uuid!,device_id:varchar(100)!,actor_user_id:varchar(50)!,old_revision:integer!,new_revision:integer!,old_mode:smallint!,new_mode:smallint!,changed_at:timestamptz!',5),
        ('mole_latest','device_id:varchar(100)!,group_kind:smallint!,enrollment_id:bigint!,enrollment_approved_at:timestamptz!,profile_revision:integer!,sampled_at:timestamptz!,received_at:timestamptz!,purge_after:timestamptz!,expires_at:timestamptz!,content_sha256:bytea!,availability:smallint!,peripheral_availability:smallint,cpu_bp:smallint,memory_bp:smallint,disk_bp:smallint,managed_count:smallint,power_source:smallint,battery_bucket:smallint,battery_health:smallint,lock_state:smallint,assist_state:smallint',24),
        ('mole_latest_peripherals','device_id:varchar(100)!,group_kind:smallint!2,class_code:smallint!,count:smallint,check_result:smallint!',6),
        ('mole_latest_processes','device_id:varchar(100)!,group_kind:smallint!4,app_alias_id:smallint!,rank:smallint!,process_state:smallint!,cpu_bucket:smallint,rss_bucket:smallint',9)
    ) AS expected(relation, columns, constraint_count)
    LOOP
        SELECT c.oid INTO relation_oid FROM pg_class c WHERE c.relnamespace=ns AND c.relname=spec.relation
            AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition AND NOT c.relrowsecurity;
        SELECT string_agg(a.attname||':'||
            replace(replace(format_type(a.atttypid,a.atttypmod),'character varying','varchar'),'timestamp with time zone','timestamptz')
            || CASE WHEN a.attnotnull THEN '!' ELSE '' END || a.attidentity::text || a.attgenerated::text
            || CASE WHEN a.atthasdef THEN coalesce(regexp_replace(pg_get_expr(d.adbin,d.adrelid),'[''()]|::smallint','','g'),'?') ELSE '' END,
            ',' ORDER BY a.attnum)
        INTO actual FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
        WHERE a.attrelid=relation_oid AND a.attnum>0 AND NOT a.attisdropped;
        IF actual IS DISTINCT FROM spec.columns OR
           (SELECT count(*) FROM pg_constraint c WHERE c.conrelid=relation_oid AND c.contype<>'n')<>spec.constraint_count
           OR EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conrelid=relation_oid AND NOT c.convalidated) THEN
            RAISE EXCEPTION 'incompatible Mole table %', spec.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR spec IN SELECT * FROM (VALUES
        ('mole_device_profiles','p','1'), ('mole_profile_aliases','p','1 2'), ('mole_profile_audit','p','1'),
        ('mole_latest','p','1 2'), ('mole_latest_peripherals','p','1 2 3'),
        ('mole_latest_processes','p','1 2 3'), ('mole_latest_processes','u','1 4')
    ) AS expected(relation,kind,keys)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_index i ON i.indexrelid=c.conindid
            WHERE t.relnamespace=ns AND t.relname=spec.relation AND c.contype::text=spec.kind
                AND array_to_string(c.conkey,' ')=spec.keys AND NOT c.condeferrable
                AND i.indrelid=t.oid AND i.indisunique AND i.indisvalid AND i.indisready AND i.indimmediate
                AND i.indisprimary=(spec.kind='p') AND NOT i.indnullsnotdistinct
                AND i.indkey::text=spec.keys AND i.indpred IS NULL AND i.indexprs IS NULL
        ) THEN
            RAISE EXCEPTION 'incompatible Mole key on %', spec.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR spec IN SELECT * FROM (VALUES
        ('mole_device_profiles','1','devices','1'), ('mole_profile_aliases','1','mole_device_profiles','1'),
        ('mole_latest','1','devices','1'), ('mole_latest','3','device_enrollments','1'),
        ('mole_latest_peripherals','1 2','mole_latest','1 2'), ('mole_latest_processes','1 2','mole_latest','1 2')
    ) AS expected(relation,keys,parent,parent_keys)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_class ref ON ref.oid=c.confrelid
            WHERE t.relnamespace=ns AND t.relname=spec.relation AND c.contype='f'
                AND ref.relnamespace=ns AND ref.relname=spec.parent
                AND array_to_string(c.conkey,' ')=spec.keys AND array_to_string(c.confkey,' ')=spec.parent_keys
                AND NOT c.condeferrable AND c.confmatchtype='s' AND c.confupdtype='a' AND c.confdeltype='c'
        ) THEN
            RAISE EXCEPTION 'incompatible Mole foreign key on %', spec.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR spec IN SELECT * FROM (VALUES
        ('mole_profile_audit_device_idx','mole_profile_audit','2 8 1'),
        ('mole_latest_purge_idx','mole_latest','8 1 2')
    ) AS expected(name,relation,keys)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_index i JOIN pg_class idx ON idx.oid=i.indexrelid
            JOIN pg_class t ON t.oid=i.indrelid JOIN pg_am am ON am.oid=idx.relam
            WHERE idx.relnamespace=ns AND idx.relname=spec.name AND t.relnamespace=ns AND t.relname=spec.relation
                AND am.amname='btree' AND i.indisvalid AND i.indisready AND NOT i.indisunique
                AND i.indkey::text=spec.keys AND i.indoption::text='0 0 0'
                AND i.indpred IS NULL AND i.indexprs IS NULL
        ) THEN
            RAISE EXCEPTION 'incompatible Mole index %', spec.name USING ERRCODE='42P16';
        END IF;
    END LOOP;
    -- Parse the expected predicates on the same relation before comparing,
    -- as in the setup migration. The probe never validates or scans data.
    FOR spec IN SELECT * FROM (VALUES
        ('mole_device_profiles','mole_device_profiles_profile_revision_check','profile_revision > 0'),
        ('mole_device_profiles','mole_device_profiles_process_mode_check','process_mode BETWEEN 0 AND 2'),
        ('mole_device_profiles','mole_device_profiles_required_peripheral_mask_check','required_peripheral_mask BETWEEN 0 AND 7'),
        ('mole_profile_aliases','mole_profile_aliases_app_alias_id_check','app_alias_id BETWEEN 1 AND 32767'),
        ('mole_profile_audit','mole_profile_audit_old_revision_check','old_revision >= 0'),
        ('mole_profile_audit','mole_audit_revision_check','new_revision > old_revision'),
        ('mole_profile_audit','mole_profile_audit_old_mode_check','old_mode BETWEEN 0 AND 2'),
        ('mole_profile_audit','mole_profile_audit_new_mode_check','new_mode BETWEEN 0 AND 2'),
        ('mole_latest','mole_latest_group_kind_check','group_kind BETWEEN 1 AND 4'),
        ('mole_latest','mole_latest_profile_revision_check','profile_revision >= 0 AND (group_kind <> 4 OR profile_revision > 0)'),
        ('mole_latest','mole_latest_content_sha256_check','octet_length(content_sha256) = 32'),
        ('mole_latest','mole_latest_availability_check','availability BETWEEN 1 AND 4'),
        ('mole_latest','mole_latest_peripheral_availability_check','peripheral_availability BETWEEN 1 AND 4'),
        ('mole_latest','mole_latest_cpu_bp_check','cpu_bp BETWEEN 0 AND 10000'),
        ('mole_latest','mole_latest_memory_bp_check','memory_bp BETWEEN 0 AND 10000'),
        ('mole_latest','mole_latest_disk_bp_check','disk_bp BETWEEN 0 AND 10000'),
        ('mole_latest','mole_latest_managed_count_check','managed_count BETWEEN 0 AND 20'),
        ('mole_latest','mole_latest_power_source_check','power_source BETWEEN 1 AND 3'),
        ('mole_latest','mole_latest_battery_bucket_check','battery_bucket BETWEEN 1 AND 6'),
        ('mole_latest','mole_latest_battery_health_check','battery_health BETWEEN 1 AND 3'),
        ('mole_latest','mole_latest_lock_state_check','lock_state BETWEEN 1 AND 3'),
        ('mole_latest','mole_latest_assist_state_check','assist_state BETWEEN 1 AND 3'),
        ('mole_latest','mole_sample_time',
            $expr$sampled_at BETWEEN received_at - interval '120 seconds' AND received_at + interval '5 seconds'$expr$),
        ('mole_latest','mole_retention',
            $expr$purge_after = received_at + interval '23 hours' AND expires_at = received_at + interval '24 hours'$expr$),
        ('mole_latest','mole_resource_shape','(group_kind = 1 AND availability = 1) = (num_nonnulls(cpu_bp,memory_bp,disk_bp) > 0)'),
        ('mole_latest','mole_desktop_shape',
            'CASE WHEN group_kind = 3 AND availability = 1 THEN num_nonnulls(lock_state,assist_state) BETWEEN 1 AND 2 ELSE num_nonnulls(lock_state,assist_state) = 0 END'),
        ('mole_latest','mole_power_shape',
            '((group_kind = 2) = (peripheral_availability IS NOT NULL)) AND (CASE WHEN group_kind = 2 AND availability = 1 THEN num_nonnulls(power_source,battery_bucket,battery_health) BETWEEN 1 AND 3 ELSE num_nonnulls(power_source,battery_bucket,battery_health) = 0 END)'),
        ('mole_latest','mole_no_battery_shape','battery_bucket IS DISTINCT FROM 5 OR (battery_health IS NULL AND power_source IS DISTINCT FROM 2)'),
        ('mole_latest','mole_process_shape','(group_kind = 4 AND availability = 1) = (managed_count IS NOT NULL)'),
        ('mole_latest_peripherals','mole_latest_peripherals_group_kind_check','group_kind = 2'),
        ('mole_latest_peripherals','mole_latest_peripherals_class_code_check','class_code BETWEEN 1 AND 3'),
        ('mole_latest_peripherals','mole_latest_peripherals_count_check','count BETWEEN 0 AND 20'),
        ('mole_latest_peripherals','mole_latest_peripherals_check_result_check','check_result BETWEEN 1 AND 5'),
        ('mole_latest_processes','mole_latest_processes_group_kind_check','group_kind = 4'),
        ('mole_latest_processes','mole_latest_processes_app_alias_id_check','app_alias_id BETWEEN 1 AND 32767'),
        ('mole_latest_processes','mole_latest_processes_rank_check','rank BETWEEN 1 AND 20'),
        ('mole_latest_processes','mole_latest_processes_process_state_check','process_state BETWEEN 1 AND 3'),
        ('mole_latest_processes','mole_latest_processes_cpu_bucket_check','cpu_bucket BETWEEN 1 AND 4'),
        ('mole_latest_processes','mole_latest_processes_rss_bucket_check','rss_bucket BETWEEN 1 AND 4')
    ) AS checks(relation, name, predicate)
    LOOP
        SELECT c.oid INTO relation_oid FROM pg_class c WHERE c.relnamespace=ns AND c.relname=spec.relation;
        SELECT pg_get_expr(c.conbin,c.conrelid) INTO actual FROM pg_constraint c
        WHERE c.conrelid=relation_oid AND c.conname=spec.name AND c.contype='c' AND NOT c.connoinherit;
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT mole_migration_probe_ck CHECK (%s) NOT VALID',relation_oid::regclass,spec.predicate);
        SELECT pg_get_expr(c.conbin,c.conrelid) INTO expected_expr FROM pg_constraint c
        WHERE c.conrelid=relation_oid AND c.conname='mole_migration_probe_ck';
        IF actual IS DISTINCT FROM expected_expr THEN
            RAISE EXCEPTION 'incompatible Mole check %.%',spec.relation,spec.name USING ERRCODE='42P16';
        END IF;
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT mole_migration_probe_ck',relation_oid::regclass);
    END LOOP;
END
$mole_shape$;

-- Device ownership and credential transitions invalidate process consent
-- transactionally. Include both label changes and the registered C-1 target.
-- A change of credential/epoch additionally invalidates all older groups.
CREATE OR REPLACE FUNCTION mole_reset_device_state(target_id varchar, clear_all boolean)
RETURNS void LANGUAGE plpgsql SET search_path FROM CURRENT AS $mole_reset$
BEGIN
    UPDATE mole_device_profiles SET
        profile_revision = LEAST(profile_revision::bigint + 1, 2147483647),
        process_mode = 0
    WHERE device_id=target_id AND process_mode<>0;
    DELETE FROM mole_profile_aliases WHERE device_id=target_id;
    DELETE FROM mole_latest WHERE device_id=target_id AND (clear_all OR group_kind=4);
END
$mole_reset$;

CREATE OR REPLACE FUNCTION mole_label_change() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $mole_label$
BEGIN
    IF TG_OP='INSERT' THEN
        PERFORM mole_reset_device_state(NEW.device_id,false);
    ELSIF TG_OP='DELETE' THEN
        PERFORM mole_reset_device_state(OLD.device_id,false);
    ELSIF ROW(NEW.device_id,NEW.key,NEW.value) IS DISTINCT FROM ROW(OLD.device_id,OLD.key,OLD.value) THEN
        PERFORM mole_reset_device_state(OLD.device_id,false);
        IF NEW.device_id<>OLD.device_id THEN
            PERFORM mole_reset_device_state(NEW.device_id,false);
        END IF;
    END IF;
    RETURN NULL;
END
$mole_label$;

CREATE OR REPLACE FUNCTION mole_enrollment_change() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $mole_enroll$
BEGIN
    IF TG_OP='DELETE' THEN
        PERFORM mole_reset_device_state(OLD.device_id,true);
    ELSIF ROW(NEW.status,NEW.device_token,NEW.approved_at,NEW.installer_key_id)
            IS DISTINCT FROM ROW(OLD.status,OLD.device_token,OLD.approved_at,OLD.installer_key_id) THEN
        PERFORM mole_reset_device_state(NEW.device_id,true);
    ELSIF ROW(NEW.target_org_project_id,NEW.target_org_labels)
            IS DISTINCT FROM ROW(OLD.target_org_project_id,OLD.target_org_labels) THEN
        PERFORM mole_reset_device_state(NEW.device_id,false);
    END IF;
    RETURN NULL;
END
$mole_enroll$;

CREATE OR REPLACE FUNCTION mole_device_token_change() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $mole_token$
BEGIN
    PERFORM mole_reset_device_state(NEW.id,true);
    RETURN NULL;
END
$mole_token$;

CREATE OR REPLACE TRIGGER mole_labels_reset_state
-- Do not make the trigger depend on the type of device_labels.device_id.
-- The preceding legacy migration widens that column on startup.
AFTER INSERT OR DELETE OR UPDATE ON device_labels
FOR EACH ROW EXECUTE FUNCTION mole_label_change();

CREATE OR REPLACE TRIGGER mole_enrollment_reset_state
AFTER DELETE OR UPDATE OF status,device_token,approved_at,installer_key_id,target_org_project_id,target_org_labels ON device_enrollments
FOR EACH ROW EXECUTE FUNCTION mole_enrollment_change();

CREATE OR REPLACE TRIGGER mole_token_reset_state
AFTER UPDATE OF token ON devices
FOR EACH ROW WHEN (OLD.token IS DISTINCT FROM NEW.token) EXECUTE FUNCTION mole_device_token_change();

CREATE OR REPLACE FUNCTION mole_profile_audit_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $mole_audit$
BEGIN
    RAISE EXCEPTION 'Mole profile audit is append-only' USING ERRCODE='55000';
END
$mole_audit$;

CREATE OR REPLACE TRIGGER mole_profile_audit_no_rewrite
BEFORE UPDATE OR DELETE OR TRUNCATE ON mole_profile_audit
FOR EACH STATEMENT EXECUTE FUNCTION mole_profile_audit_append_only();

-- Remove any PUBLIC privileges supplied by deployment defaults or existing grants.
REVOKE ALL PRIVILEGES ON TABLE mole_device_profiles, mole_profile_aliases, mole_profile_audit,
    mole_latest, mole_latest_peripherals, mole_latest_processes FROM PUBLIC;
