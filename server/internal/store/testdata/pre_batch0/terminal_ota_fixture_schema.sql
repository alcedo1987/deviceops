-- The fixture inventory is deliberately disconnected from general health and
-- platform claims. W3d routing cannot promote production/native devices.
CREATE TABLE IF NOT EXISTS terminal_ota_fixture_devices (
  device_id VARCHAR(100) PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  profile_id UUID NOT NULL, profile_revision BIGINT NOT NULL,
  enrollment_id BIGINT NOT NULL, enrollment_approved_at TIMESTAMPTZ NOT NULL,
  enrollment_token_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_6 CHECK (octet_length(enrollment_token_sha256)=32),
  installed_version TEXT NOT NULL, boot_ref BYTEA NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_8 CHECK (octet_length(boot_ref)=32),
  observed_at TIMESTAMPTZ NOT NULL, free_bytes BIGINT NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_10 CHECK (free_bytes >= 0),
  externally_powered BOOLEAN NOT NULL, is_idle BOOLEAN NOT NULL,
  certificate_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_13 CHECK (octet_length(certificate_sha256)=32),
  FOREIGN KEY (profile_id,profile_revision) REFERENCES terminal_ota_profiles
);

-- Inspect existing current-namespace shape before enabling any OTA table access.
DO $ota_shape$
DECLARE
    ns oid := current_schema()::regnamespace;
    item record;
    found_oid oid;
    actual text;
    expected_expr text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_fixture_devices','device_id:varchar(100)!,profile_id:uuid!,profile_revision:bigint!,enrollment_id:bigint!,enrollment_approved_at:timestamptz!,enrollment_token_sha256:bytea!,installed_version:text!,boot_ref:bytea!,observed_at:timestamptz!,free_bytes:bigint!,externally_powered:boolean!,is_idle:boolean!,certificate_sha256:bytea!',7)
    ) AS expected(relation,columns,checks)
    LOOP
        SELECT t.oid INTO found_oid FROM pg_class t WHERE t.relnamespace=ns AND t.relname=item.relation
            AND t.relkind='r' AND t.relpersistence='p' AND NOT t.relispartition AND NOT t.relrowsecurity;
        SELECT string_agg(a.attname||':'||
            replace(replace(format_type(a.atttypid,a.atttypmod),'character varying','varchar'),'timestamp with time zone','timestamptz')
            ||CASE WHEN a.attnotnull THEN '!' ELSE '' END||a.attidentity::text||a.attgenerated::text
            ||CASE WHEN a.atthasdef THEN 'd' ELSE '' END,',' ORDER BY a.attnum)
        INTO actual FROM pg_attribute a WHERE a.attrelid=found_oid AND a.attnum>0 AND NOT a.attisdropped;
        IF actual IS DISTINCT FROM item.columns OR
            (SELECT count(*) FROM pg_constraint c WHERE c.conrelid=found_oid AND c.contype<>'n')<>item.checks OR
            EXISTS(SELECT FROM pg_constraint c WHERE c.conrelid=found_oid AND NOT c.convalidated)
        THEN
            RAISE EXCEPTION 'incompatible OTA table %', item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_fixture_devices','p','1')
    ) AS expected(relation,kind,columns)
    LOOP
        IF NOT EXISTS(
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_index i ON i.indexrelid=c.conindid
            WHERE t.relnamespace=ns AND t.relname=item.relation AND c.contype::text=item.kind
                AND array_to_string(c.conkey,' ')=item.columns AND NOT c.condeferrable
                AND i.indrelid=t.oid AND i.indisunique AND i.indisvalid AND i.indisready
                AND i.indisprimary=(item.kind='p') AND NOT i.indnullsnotdistinct
                AND i.indkey::text=item.columns AND i.indpred IS NULL AND i.indexprs IS NULL
        ) THEN
            RAISE EXCEPTION 'incompatible OTA key on %',item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_fixture_devices','1','devices','id','c'),
        ('terminal_ota_fixture_devices','2 3','terminal_ota_profiles','profile_id,revision','a')
    ) AS expected(relation,columns,parent,parent_columns,delete_action)
    LOOP
        IF NOT EXISTS(
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_class p ON p.oid=c.confrelid
            WHERE t.relnamespace=ns AND t.relname=item.relation AND c.contype='f'
                AND p.relnamespace=ns AND p.relname=item.parent AND array_to_string(c.conkey,' ')=item.columns
                AND (SELECT string_agg(a.attname,',' ORDER BY k.ord)
                    FROM unnest(c.confkey) WITH ORDINALITY AS k(num,ord)
                    JOIN pg_attribute a ON a.attrelid=p.oid AND a.attnum=k.num)=item.parent_columns
                AND NOT c.condeferrable AND c.confmatchtype='s' AND c.confupdtype='a' AND c.confdeltype::text=item.delete_action
        ) THEN
            RAISE EXCEPTION 'incompatible OTA foreign key on %',item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_fixture_devices','terminal_ota_fixture_devices_ck_6','octet_length(enrollment_token_sha256)=32'),
        ('terminal_ota_fixture_devices','terminal_ota_fixture_devices_ck_8','octet_length(boot_ref)=32'),
        ('terminal_ota_fixture_devices','terminal_ota_fixture_devices_ck_10','free_bytes >= 0'),
        ('terminal_ota_fixture_devices','terminal_ota_fixture_devices_ck_13','octet_length(certificate_sha256)=32')
    ) AS expected(relation,name,predicate)
    LOOP
        SELECT t.oid INTO found_oid FROM pg_class t WHERE t.relnamespace=ns AND t.relname=item.relation;
        SELECT pg_get_expr(c.conbin,c.conrelid) INTO actual FROM pg_constraint c
        WHERE c.conrelid=found_oid AND c.conname=item.name AND c.contype='c' AND NOT c.connoinherit;
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT terminal_ota_migration_probe CHECK (%s) NOT VALID',
            found_oid::regclass,item.predicate);
        SELECT pg_get_expr(c.conbin,c.conrelid) INTO expected_expr FROM pg_constraint c
        WHERE c.conrelid=found_oid AND c.conname='terminal_ota_migration_probe';
        IF actual IS DISTINCT FROM expected_expr THEN
            RAISE EXCEPTION 'incompatible OTA check %.%',item.relation,item.name USING ERRCODE='42P16';
        END IF;
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT terminal_ota_migration_probe',found_oid::regclass);
    END LOOP;
END
$ota_shape$;

REVOKE ALL ON TABLE terminal_ota_fixture_devices FROM PUBLIC;
