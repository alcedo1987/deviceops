-- Approval is separate from the app role that confirms and claims a draft.
CREATE FUNCTION jarvis.valid_action_draft_dual_coverage(p_evidence jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
    SELECT CASE WHEN jsonb_typeof(p_evidence) = 'object' THEN (
        SELECT count(*) = 6 AND bool_and(key ~ '^(GET|POST) /api/v1/ops/jarvis/agent/'
            AND value = '{"allow":true,"deny":true}'::jsonb)
        FROM jsonb_each(p_evidence)
    ) ELSE false END
$$;

CREATE TABLE jarvis.action_draft_dual_proofs (
    proof_id uuid PRIMARY KEY,
    family text NOT NULL CHECK (family = 'agent_action_draft'),
    mode text NOT NULL CHECK (mode = 'dual'),
    authz_version bigint NOT NULL CHECK (authz_version > 0),
    routes_fingerprint text NOT NULL CHECK (routes_fingerprint ~ '^[0-9a-f]{64}$'),
    coverage_evidence jsonb NOT NULL CONSTRAINT action_draft_dual_proofs_coverage_evidence_check
        CHECK (octet_length(coverage_evidence::text) <= 8192 AND jarvis.valid_action_draft_dual_coverage(coverage_evidence)),
    approved_by text NOT NULL CHECK (octet_length(approved_by) BETWEEN 1 AND 100
        AND approved_by = btrim(approved_by) AND approved_by !~ '[[:cntrl:]]'),
    approved_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > approved_at)
);

CREATE TRIGGER action_draft_dual_proofs_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON jarvis.action_draft_dual_proofs
    FOR EACH STATEMENT EXECUTE FUNCTION jarvis.action_draft_append_only();

-- The provisional 011 reference predated any proof ledger. Clear only such
-- unbound values, preserving an independently enabled preview switch.
UPDATE jarvis.action_draft_runtime_gate SET handoff_enabled=false,approval_proof_ref=NULL,generation=generation+1
WHERE handoff_enabled OR approval_proof_ref IS NOT NULL;

ALTER TABLE jarvis.action_draft_runtime_gate ADD CONSTRAINT action_draft_gate_proof_fk
    FOREIGN KEY (approval_proof_ref) REFERENCES jarvis.action_draft_dual_proofs(proof_id) ON DELETE RESTRICT;

-- Prevent any reuse of a committed handoff generation, including after a close
-- and reopen with the same proof. Locking readers contend on this singleton.
CREATE FUNCTION jarvis.advance_action_draft_gate() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.action <> OLD.action OR NEW.generation <> OLD.generation THEN
        RAISE EXCEPTION 'the draft gate generation is managed by its transition' USING ERRCODE='23514';
    END IF;
    IF ROW(NEW.preview_enabled, NEW.handoff_enabled, NEW.approval_proof_ref) IS DISTINCT FROM
        ROW(OLD.preview_enabled, OLD.handoff_enabled, OLD.approval_proof_ref) THEN
        NEW.generation := OLD.generation + 1;
    END IF;
    IF NEW.handoff_enabled AND NOT EXISTS (
        SELECT FROM jarvis.action_draft_dual_proofs p CROSS JOIN iam.rbac_authority a
        WHERE p.proof_id = NEW.approval_proof_ref AND a.id = 1 AND p.authz_version = a.authz_version
            AND p.approved_at <= clock_timestamp() AND p.expires_at > clock_timestamp()
    ) THEN
        RAISE EXCEPTION 'the draft gate requires a current dual proof' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER action_draft_gate_generation BEFORE UPDATE ON jarvis.action_draft_runtime_gate
    FOR EACH ROW EXECUTE FUNCTION jarvis.advance_action_draft_gate();
CREATE TRIGGER action_draft_gate_no_reset BEFORE DELETE OR TRUNCATE ON jarvis.action_draft_runtime_gate
    FOR EACH STATEMENT EXECUTE FUNCTION jarvis.action_draft_append_only();

-- These two functions are operational entry points for the migration/owner
-- identity. Mode configuration and the runtime role cannot install a proof.
CREATE FUNCTION jarvis.register_action_draft_dual_proof(p_proof_id uuid, p_authz_version bigint,
    p_routes_fingerprint text, p_coverage_evidence jsonb, p_approved_by text, p_expires_at timestamptz) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock_shared(x'44564f5053303031'::bigint);
    IF NOT EXISTS (SELECT FROM iam.rbac_authority WHERE id=1 AND authz_version=p_authz_version) THEN
        RAISE EXCEPTION 'the draft proof authorization version is no longer current' USING ERRCODE='23514';
    END IF;
    INSERT INTO jarvis.action_draft_dual_proofs(proof_id,family,mode,authz_version,routes_fingerprint,
        coverage_evidence,approved_by,approved_at,expires_at)
    VALUES(p_proof_id,'agent_action_draft','dual',p_authz_version,p_routes_fingerprint,
        p_coverage_evidence,p_approved_by,clock_timestamp(),p_expires_at);
    RETURN p_proof_id;
END
$$;

CREATE FUNCTION jarvis.set_action_draft_gate(p_preview_enabled boolean, p_handoff_enabled boolean,
    p_proof_id uuid) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE next_generation bigint;
BEGIN
    PERFORM pg_advisory_xact_lock_shared(x'44564f5053303031'::bigint);
    UPDATE jarvis.action_draft_runtime_gate SET preview_enabled=p_preview_enabled,
        handoff_enabled=p_handoff_enabled,approval_proof_ref=p_proof_id
    WHERE action='controlled_reboot' RETURNING generation INTO STRICT next_generation;
    RETURN next_generation;
END
$$;

-- These narrow reads let the app take row locks without granting an UPDATE
-- privilege on either the gate or the lease table.
CREATE FUNCTION jarvis.lock_action_draft_gate() RETURNS SETOF jarvis.action_draft_runtime_gate
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT * FROM jarvis.action_draft_runtime_gate WHERE action='controlled_reboot' FOR SHARE
$$;

CREATE FUNCTION jarvis.lock_action_draft_online_lease(p_device_id varchar) RETURNS SETOF jarvis.action_draft_online_leases
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT * FROM jarvis.action_draft_online_leases
    WHERE device_id=p_device_id AND channel='jarvis_recovery' FOR SHARE
$$;

CREATE FUNCTION jarvis.consume_action_draft(p_id uuid, p_session_id uuid, p_q timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    UPDATE jarvis.action_drafts SET state='DISPATCHED',used_at=p_q,revision=revision+1
    WHERE id=p_id AND session_id=p_session_id AND state='CONFIRMING' AND used_at IS NULL
        AND p_q >= frozen_at AND p_q < expires_at AND p_q <= clock_timestamp();
    RETURN FOUND;
END
$$;

CREATE FUNCTION jarvis.write_action_draft_online_lease(p_device_id varchar, p_stream_generation uuid,
    p_device_token text, p_open boolean) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    enrolled_id bigint;
    enrolled_generation timestamptz;
    q timestamptz;
BEGIN
    -- Enrollment then fleet device is the global device lock order. approved_at
    -- is the enrollment generation captured in a frozen Draft target.
    SELECT id,approved_at INTO enrolled_id,enrolled_generation FROM fleet.device_enrollments
    WHERE device_id=p_device_id AND status='active' AND revoked_at IS NULL AND approved_at IS NOT NULL
        AND device_token<>'' AND device_token=p_device_token FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM FROM fleet.devices WHERE id=p_device_id AND token=p_device_token FOR SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- Lock the current generation before taking the short lease's clock.
    PERFORM FROM jarvis.action_draft_online_leases WHERE device_id=p_device_id AND channel='jarvis_recovery' FOR UPDATE;
    q := clock_timestamp();
    IF p_open THEN
        INSERT INTO jarvis.action_draft_online_leases(device_id,channel,stream_generation,enrollment_id,
            enrollment_generation,expires_at)
        VALUES(p_device_id,'jarvis_recovery',p_stream_generation,enrolled_id,enrolled_generation,q+interval '15 seconds')
        ON CONFLICT(device_id,channel) DO UPDATE SET stream_generation=EXCLUDED.stream_generation,
            enrollment_id=EXCLUDED.enrollment_id,enrollment_generation=EXCLUDED.enrollment_generation,
            expires_at=EXCLUDED.expires_at;
    ELSE
        UPDATE jarvis.action_draft_online_leases SET expires_at=q+interval '15 seconds'
        WHERE device_id=p_device_id AND channel='jarvis_recovery' AND stream_generation=p_stream_generation
            AND enrollment_id=enrolled_id AND enrollment_generation=enrolled_generation AND expires_at>q;
    END IF;
    RETURN FOUND;
END
$$;

CREATE FUNCTION jarvis.open_action_draft_online_lease(p_device_id varchar, p_stream_generation uuid,
    p_device_token text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jarvis.write_action_draft_online_lease(p_device_id,p_stream_generation,p_device_token,true)
$$;

CREATE FUNCTION jarvis.renew_action_draft_online_lease(p_device_id varchar, p_stream_generation uuid,
    p_device_token text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jarvis.write_action_draft_online_lease(p_device_id,p_stream_generation,p_device_token,false)
$$;

CREATE FUNCTION jarvis.release_action_draft_online_lease(p_device_id varchar, p_stream_generation uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    DELETE FROM jarvis.action_draft_online_leases
    WHERE device_id=p_device_id AND channel='jarvis_recovery' AND stream_generation=p_stream_generation;
    RETURN FOUND;
END
$$;

REVOKE ALL ON jarvis.action_draft_dual_proofs FROM PUBLIC, deviceops_ro;
REVOKE ALL ON FUNCTION jarvis.valid_action_draft_dual_coverage(jsonb),jarvis.advance_action_draft_gate(),
    jarvis.register_action_draft_dual_proof(uuid,bigint,text,jsonb,text,timestamptz),
    jarvis.set_action_draft_gate(boolean,boolean,uuid),jarvis.lock_action_draft_gate(),
    jarvis.lock_action_draft_online_lease(varchar),jarvis.consume_action_draft(uuid,uuid,timestamptz),
    jarvis.write_action_draft_online_lease(varchar,uuid,text,boolean),
    jarvis.open_action_draft_online_lease(varchar,uuid,text),jarvis.renew_action_draft_online_lease(varchar,uuid,text),
    jarvis.release_action_draft_online_lease(varchar,uuid) FROM PUBLIC, deviceops_ro;

GRANT SELECT ON jarvis.action_draft_dual_proofs TO deviceops_app;
GRANT EXECUTE ON FUNCTION jarvis.lock_action_draft_gate(),jarvis.lock_action_draft_online_lease(varchar),
    jarvis.consume_action_draft(uuid,uuid,timestamptz),jarvis.open_action_draft_online_lease(varchar,uuid,text),
    jarvis.renew_action_draft_online_lease(varchar,uuid,text),jarvis.release_action_draft_online_lease(varchar,uuid) TO deviceops_app;
