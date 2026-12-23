
-- Phase 2 Wave 1a: keep the version-1 credential fence and the old INSERT shape.
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS session_id uuid;
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS session_kind text;
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS client_summary varchar(80);
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS client_ip_prefix inet;
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS last_seen_at timestamptz;
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'auth_tokens'::regclass AND conname = 'auth_tokens_session_shape_ck') THEN
        ALTER TABLE auth_tokens ADD CONSTRAINT auth_tokens_session_shape_ck CHECK (
            (session_id IS NULL AND session_kind IS NULL AND client_summary IS NULL
             AND client_ip_prefix IS NULL AND last_seen_at IS NULL AND revoked_at IS NULL)
            OR
            (session_id IS NOT NULL AND share_scope IS NULL AND session_kind IS NOT NULL
             AND session_kind IN ('browser', 'cli', 'legacy_human'))
        );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'auth_tokens'::regclass AND conname = 'auth_tokens_revocation_fence_ck') THEN
        -- An older binary only knows the expiration predicate.
        ALTER TABLE auth_tokens ADD CONSTRAINT auth_tokens_revocation_fence_ck CHECK (
            revoked_at IS NULL OR (session_id IS NOT NULL AND expires_at <= revoked_at)
        );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid = 'auth_tokens'::regclass AND conname = 'auth_tokens_client_ip_prefix_ck') THEN
        ALTER TABLE auth_tokens ADD CONSTRAINT auth_tokens_client_ip_prefix_ck CHECK (
            client_ip_prefix IS NULL OR (
                client_ip_prefix = network(client_ip_prefix)::inet
                AND ((family(client_ip_prefix) = 4 AND masklen(client_ip_prefix) = 24)
                    OR (family(client_ip_prefix) = 6 AND masklen(client_ip_prefix) = 48))
            )
        );
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_tokens_session_id
    ON auth_tokens (session_id) WHERE session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_auth_tokens_self_sessions
    ON auth_tokens (user_id, created_at DESC, session_id DESC)
    WHERE credential_version = 1 AND share_scope IS NULL
      AND session_id IS NOT NULL AND revoked_at IS NULL;

UPDATE auth_tokens AS t
SET session_id = gen_random_uuid(), session_kind = 'legacy_human'
FROM users AS u
WHERE u.id = t.user_id AND u.principal_kind = 'human'
  AND t.credential_version = 1 AND t.share_scope IS NULL
  AND t.session_id IS NULL AND t.expires_at > statement_timestamp();

CREATE TABLE IF NOT EXISTS account_security_rate_limits (
    user_id varchar(50) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    window_started_at timestamptz NOT NULL,
    attempts smallint NOT NULL CHECK (attempts BETWEEN 1 AND 5)
);

-- No FK to live users/sessions: removing either may not remove the audit trail.
CREATE TABLE IF NOT EXISTS account_security_audit_events (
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
CREATE INDEX IF NOT EXISTS ix_account_security_audit_actor_time
    ON account_security_audit_events (actor_user_id, occurred_at DESC, event_id DESC);

CREATE OR REPLACE FUNCTION prevent_account_security_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'account security audit is append-only' USING ERRCODE = '55000';
END;
$$;
CREATE OR REPLACE TRIGGER account_security_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON account_security_audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_account_security_audit_mutation();
REVOKE UPDATE, DELETE, TRUNCATE ON account_security_audit_events FROM PUBLIC;
