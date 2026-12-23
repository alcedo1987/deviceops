-- Install as a trusted private-LAB bootstrap role after the normal schema
-- migrations, before any protected listener is started. Application roles
-- must never own these tables, the schema, or the verifier.
CREATE SCHEMA recovery_boundary;
REVOKE ALL ON SCHEMA recovery_boundary FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_boundary TO deviceops_lab_app;

CREATE TABLE recovery_boundary.binding (
    singleton boolean PRIMARY KEY CHECK (singleton),
    witness text NOT NULL CHECK (witness ~ '^/private/tmp/deviceops-recovery-witness\.[A-Za-z0-9]+/floor\.json$'),
    minimum_epoch bigint NOT NULL CHECK (minimum_epoch>0),
    journal text NOT NULL CHECK (journal ~ '^/private/tmp/deviceops-e2e\.[A-Za-z0-9]+/(mac/)?recovery-journal$')
);
REVOKE ALL ON recovery_boundary.binding FROM PUBLIC, deviceops_lab_app;

-- The owner reads this snapshot when writes are quiesced. Maps are keyed by
-- individual identities, so unrelated rows cannot make up a missing floor.
CREATE FUNCTION recovery_boundary.floor() RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT jsonb_build_object(
      'target', (SELECT enrollment FROM public.s4_profile WHERE singleton AND profile='lab-demo-recovery'),
      'oid', (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
      'boot', to_char(pg_postmaster_start_time() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US'),
      'parents', (SELECT coalesce(jsonb_object_agg(id,ver),'{}') FROM public.s4_parent),
      'fences', (SELECT coalesce(jsonb_object_agg(id,fence),'{}') FROM public.s4_op),
      'spent', (SELECT coalesce(jsonb_object_agg(id,jsonb_build_array(claim,claimed_at,claim_fence,generation)),'{}')
                FROM public.s4_op WHERE claim<>''),
      'stops', (SELECT coalesce(jsonb_object_agg(target,to_char(stopped_at AT TIME ZONE 'UTC',
                 'YYYY-MM-DD HH24:MI:SS.US')),'{}') FROM lab_recovery.stops),
      'originals', (SELECT coalesce(jsonb_object_agg(id||':'||seq,
                     jsonb_build_array(encode(sha256(wire),'hex'),first_at,encode(digest,'hex'))),'{}')
                    FROM public.s4_report)
    )
$$;
REVOKE ALL ON FUNCTION recovery_boundary.floor() FROM PUBLIC, deviceops_lab_app;

CREATE FUNCTION recovery_boundary.allowed(require_writer boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    b recovery_boundary.binding%ROWTYPE;
    w jsonb;
    actual jsonb;
    j record;
    artifact bytea;
BEGIN
    SELECT * INTO STRICT b FROM recovery_boundary.binding;
    w := pg_read_file(b.witness,0,1048577)::jsonb;
    IF octet_length(w::text)>1048576 OR w->>'schema' IS DISTINCT FROM 'recovery-boundary.v1'
        OR w->>'epoch' IS NULL OR w->>'epoch' !~ '^[1-9][0-9]{0,17}$'
        OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses')<>''
        OR current_database()<>'deviceops_e2e'
        OR current_setting('fsync')<>'on' OR current_setting('synchronous_commit')<>'on' THEN
        RETURN false;
    END IF;
    actual := recovery_boundary.floor();
    IF actual->>'target' IS NULL OR actual->'target' IS DISTINCT FROM w->'target'
        OR (w->>'epoch')::bigint<b.minimum_epoch THEN
        RETURN false;
    END IF;
    IF require_writer AND (session_user<>'deviceops_lab_app'
        OR current_setting('deviceops.recovery_epoch',true) IS DISTINCT FROM w->>'epoch'
        OR actual->'oid' IS DISTINCT FROM w->'oid'
        OR actual->'boot' IS DISTINCT FROM w->'boot') THEN
        RETURN false;
    END IF;
    IF jsonb_typeof(w->'parents') IS DISTINCT FROM 'object'
        OR jsonb_typeof(w->'fences') IS DISTINCT FROM 'object'
        OR jsonb_typeof(w->'spent') IS DISTINCT FROM 'object'
        OR jsonb_typeof(w->'stops') IS DISTINCT FROM 'object'
        OR jsonb_typeof(w->'originals') IS DISTINCT FROM 'object'
        OR jsonb_typeof(w->'journal') IS DISTINCT FROM 'object'
        OR EXISTS (SELECT FROM jsonb_each_text(w->'parents') p(key,ver)
                   WHERE actual->'parents'->>p.key IS NULL OR (actual->'parents'->>p.key)::bigint<p.ver::bigint)
        OR EXISTS (SELECT FROM jsonb_each_text(w->'fences') f(key,fence)
                   WHERE actual->'fences'->>f.key IS NULL OR (actual->'fences'->>f.key)::bigint<f.fence::bigint)
        OR NOT ((actual->'spent') @> (w->'spent') AND (actual->'stops') @> (w->'stops')
                AND (actual->'originals') @> (w->'originals'))
        OR EXISTS (SELECT FROM public.s4_report r WHERE sha256(r.wire) IS DISTINCT FROM r.digest) THEN
        RETURN false;
    END IF;
    -- Every witnessed Claim must still have the observed local durable
    -- Claim bytes. After a lost ACK the pending report is still original R.
    IF EXISTS (SELECT FROM jsonb_each(w->'spent') s(key,value)
               WHERE w->'journal'->s.key->>'claim' IS NULL)
       OR EXISTS (SELECT FROM jsonb_each(w->'originals') r(key,value)
         WHERE split_part(r.key,':',2)='1'
         AND (w->'journal'->split_part(r.key,':',1)->>'r') IS DISTINCT FROM r.value->>0) THEN
        RETURN false;
    END IF;
    FOR j IN SELECT * FROM jsonb_each(w->'journal') LOOP
        IF j.key !~ '^[a-f0-9]{64}$' OR j.value->>'claim' IS NULL
           OR j.value->>'claim' !~ '^[a-f0-9]{64}$' THEN
            RETURN false;
        END IF;
        artifact := pg_read_binary_file(b.journal||'/'||j.key||'/claim.pb',0,32769,true);
        IF artifact IS NULL OR octet_length(artifact)>32768
           OR encode(sha256(artifact),'hex')<>j.value->>'claim' THEN
            RETURN false;
        END IF;
        IF j.value->>'r' IS NOT NULL THEN
            artifact := pg_read_binary_file(b.journal||'/'||j.key||'/accepted-report.pb',0,32769,true);
            IF artifact IS NULL THEN
                artifact := pg_read_binary_file(b.journal||'/'||j.key||'/report.pb',0,32769,true);
            END IF;
            IF artifact IS NULL OR octet_length(artifact)>32768
               OR encode(sha256(artifact),'hex')<>j.value->>'r' THEN
                RETURN false;
            END IF;
        END IF;
    END LOOP;
    RETURN true;
EXCEPTION WHEN OTHERS THEN
    RETURN false;
END
$$;
REVOKE ALL ON FUNCTION recovery_boundary.allowed(boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION recovery_boundary.allowed(boolean) TO deviceops_lab_app;

CREATE FUNCTION recovery_boundary.require_writer() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP='TRUNCATE' OR NOT recovery_boundary.allowed(true) THEN
        RAISE EXCEPTION 'protected recovery writer not admitted' USING ERRCODE='25006';
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION recovery_boundary.require_writer() FROM PUBLIC;

CREATE FUNCTION recovery_boundary.preserve_original() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'protected recovery original is immutable' USING ERRCODE='25006';
    END IF;
    IF to_jsonb(OLD) IS DISTINCT FROM to_jsonb(NEW) THEN
        RAISE EXCEPTION 'protected recovery original is immutable' USING ERRCODE='25006';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION recovery_boundary.preserve_original() FROM PUBLIC;

ALTER SCHEMA lab_recovery OWNER TO CURRENT_USER;
REVOKE CREATE ON SCHEMA lab_recovery FROM PUBLIC, deviceops_lab_app;
GRANT USAGE ON SCHEMA lab_recovery TO deviceops_lab_app;

DO $$
DECLARE rel regclass;
BEGIN
    FOREACH rel IN ARRAY ARRAY[
      'public.s4_profile'::regclass,'public.s4_device','public.s4_snapshot','public.s4_target',
      'public.s4_parent','public.s4_op','public.s4_outbox','public.s4_report',
      'public.s4_conflict','public.s4_lane','lab_recovery.jobs','lab_recovery.stops',
      'lab_recovery.plan_attempts'
    ] LOOP
        EXECUTE format('ALTER TABLE %s OWNER TO %I',rel,current_user);
        EXECUTE format('REVOKE ALL ON %s FROM PUBLIC, deviceops_lab_app',rel);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO deviceops_lab_app',rel);
        EXECUTE format('CREATE TRIGGER boundary_admit BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON %s
            FOR EACH STATEMENT EXECUTE FUNCTION recovery_boundary.require_writer()',rel);
        EXECUTE format('CREATE CONSTRAINT TRIGGER boundary_commit AFTER INSERT OR UPDATE OR DELETE ON %s
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION recovery_boundary.require_writer()',rel);
    END LOOP;
END
$$;
CREATE TRIGGER preserve_original BEFORE UPDATE OR DELETE ON public.s4_report
    FOR EACH ROW EXECUTE FUNCTION recovery_boundary.preserve_original();
CREATE TRIGGER preserve_original BEFORE UPDATE OR DELETE ON lab_recovery.stops
    FOR EACH ROW EXECUTE FUNCTION recovery_boundary.preserve_original();
