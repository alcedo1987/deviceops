-- Release cancellation needs a durable fence even for a pre-5B task that
-- has no operation request, binding, or audit history.
ALTER TABLE delivery.release_tasks
    ADD COLUMN dispatch_generation bigint NOT NULL DEFAULT 0
    CONSTRAINT release_dispatch_generation_nonnegative CHECK (dispatch_generation >= 0);

-- A C-2 preview must be bound before either the config task or its attempts
-- exists. The old five-minute deadline is the sole admission window. The FK
-- and one-time transition keep the old preview from being reused after review.
ALTER TABLE ops.terminal_config_previews
    ADD COLUMN operation_request_id uuid UNIQUE
        REFERENCES ops.operation_requests(id) ON DELETE RESTRICT;

CREATE FUNCTION ops.guard_terminal_config_review_preview() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    r ops.operation_requests%ROWTYPE;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.operation_request_id IS NOT NULL THEN
            RAISE EXCEPTION 'C-2 preview must exist before review binding' USING ERRCODE = '23514';
        END IF;
        IF NEW.snapshot->>'kind' = 'business_config' AND NEW.used_at IS NOT NULL THEN
            RAISE EXCEPTION 'unbound C-2 business preview cannot be consumed'
                USING ERRCODE = '23514', CONSTRAINT = 'guard_terminal_config_review_preview';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.operation_request_id IS NOT NULL THEN
        IF NEW.operation_request_id IS DISTINCT FROM OLD.operation_request_id
            OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
            OR NEW.snapshot IS DISTINCT FROM OLD.snapshot
            OR NEW.request_sha256 IS DISTINCT FROM OLD.request_sha256
            OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
            OR NEW.session_digest IS DISTINCT FROM OLD.session_digest
            OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'bound C-2 preview is immutable' USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.operation_request_id IS NOT NULL THEN
        SELECT * INTO STRICT r FROM ops.operation_requests WHERE id=NEW.operation_request_id;
        IF OLD.used_at IS NOT NULL OR NEW.used_at IS NOT NULL OR clock_timestamp() >= OLD.expires_at
            OR OLD.snapshot->>'kind' IS DISTINCT FROM 'business_config'
            OR NEW.snapshot IS DISTINCT FROM OLD.snapshot
            OR NEW.request_sha256 IS DISTINCT FROM OLD.request_sha256
            OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
            OR NEW.session_digest IS DISTINCT FROM OLD.session_digest
            OR NEW.created_at IS DISTINCT FROM OLD.created_at
            OR r.kind <> 'config_file_deploy' OR r.verb <> 'config.confirm'
            OR r.initiator_user_id <> OLD.actor_id
            OR NOT EXISTS (SELECT FROM iam.auth_tokens t
                WHERE t.session_id=r.initiator_session_id AND t.user_id=OLD.actor_id
                  AND t.token_hash=encode(OLD.session_digest,'hex'))
            OR pg_catalog.convert_from(r.snapshot,'UTF8')::jsonb #>> '{Operation,Spec,ObjectID}'
                IS DISTINCT FROM OLD.id::text
            OR (r.effective_mode='dual_review' AND (NEW.expires_at IS DISTINCT FROM r.review_expires_at
                OR NEW.expires_at > r.created_at+interval '30 minutes'))
            OR (r.effective_mode<>'dual_review' AND NEW.expires_at IS DISTINCT FROM OLD.expires_at) THEN
            RAISE EXCEPTION 'invalid C-2 preview review binding' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.snapshot->>'kind' = 'business_config' OR NEW.snapshot->>'kind' = 'business_config' THEN
        IF NEW.used_at IS DISTINCT FROM OLD.used_at
            OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
            OR (NEW.snapshot->>'kind') IS DISTINCT FROM (OLD.snapshot->>'kind') THEN
            RAISE EXCEPTION 'unbound C-2 business preview cannot change consumption, deadline, or kind'
                USING ERRCODE = '23514', CONSTRAINT = 'guard_terminal_config_review_preview';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER guard_terminal_config_review_preview
    BEFORE INSERT OR UPDATE ON ops.terminal_config_previews FOR EACH ROW
    EXECUTE FUNCTION ops.guard_terminal_config_review_preview();

REVOKE ALL ON FUNCTION ops.guard_terminal_config_review_preview() FROM PUBLIC, deviceops_ro;
