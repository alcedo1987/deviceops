-- The database owner provisions roles on first install. Operators manage the
-- role login method and credentials separately from schema migrations.
DO $roles$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['deviceops_migrator', 'deviceops_app', 'deviceops_ro'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
            BEGIN
                EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', role_name);
            EXCEPTION WHEN duplicate_object OR unique_violation THEN
                -- Another database in this PostgreSQL cluster provisioned it.
                NULL;
            END;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = role_name
                AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
            RAISE EXCEPTION 'DeviceOps role % has elevated PostgreSQL privileges', role_name;
        END IF;
    END LOOP;
    IF pg_catalog.pg_has_role('deviceops_app', 'deviceops_migrator', 'MEMBER')
        OR pg_catalog.pg_has_role('deviceops_app', 'pg_write_all_data', 'MEMBER') THEN
        RAISE EXCEPTION 'deviceops_app inherits privileges that can bypass schema or audit grants';
    END IF;
    IF pg_catalog.pg_has_role('deviceops_ro', 'deviceops_migrator', 'MEMBER')
        OR pg_catalog.pg_has_role('deviceops_ro', 'deviceops_app', 'MEMBER')
        OR pg_catalog.pg_has_role('deviceops_ro', 'pg_read_all_data', 'MEMBER')
        OR pg_catalog.pg_has_role('deviceops_ro', 'pg_write_all_data', 'MEMBER') THEN
        RAISE EXCEPTION 'deviceops_ro inherits privileges outside the reporting projections';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'deviceops_ro'
            AND 'default_transaction_read_only=on' = ANY(rolconfig)) THEN
        ALTER ROLE deviceops_ro SET default_transaction_read_only TO on;
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO deviceops_migrator, deviceops_app, deviceops_ro', current_database());
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END;
$roles$;

CREATE SCHEMA iam AUTHORIZATION deviceops_migrator;
CREATE SCHEMA fleet AUTHORIZATION deviceops_migrator;
CREATE SCHEMA ops AUTHORIZATION deviceops_migrator;
CREATE SCHEMA delivery AUTHORIZATION deviceops_migrator;
CREATE SCHEMA telemetry AUTHORIZATION deviceops_migrator;
CREATE SCHEMA jarvis AUTHORIZATION deviceops_migrator;
CREATE SCHEMA reporting AUTHORIZATION deviceops_migrator;

CREATE TABLE public.deviceops_schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    name text NOT NULL UNIQUE,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE public.deviceops_schema_migrations OWNER TO deviceops_migrator;
REVOKE ALL ON public.deviceops_schema_migrations FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO deviceops_migrator, deviceops_app;
GRANT SELECT ON public.deviceops_schema_migrations TO deviceops_app;

GRANT USAGE ON SCHEMA iam, fleet, ops, delivery, telemetry, jarvis, reporting TO deviceops_app;
GRANT USAGE ON SCHEMA reporting TO deviceops_ro;
