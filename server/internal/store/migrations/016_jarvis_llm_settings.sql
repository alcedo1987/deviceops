-- Console-managed LLM and Embedding runtime configuration for Jarvis.
-- API keys are stored only as application-layer AES-256-GCM ciphertext;
-- deviceops_ro receives no grants on these tables.
CREATE TABLE jarvis.llm_settings (
    id smallint PRIMARY KEY CHECK (id = 1),
    planner_enabled boolean NOT NULL DEFAULT false,
    planner_provider text NOT NULL DEFAULT '' CHECK (octet_length(planner_provider) <= 64),
    planner_base_url text NOT NULL DEFAULT '' CHECK (octet_length(planner_base_url) <= 512),
    planner_model text NOT NULL DEFAULT '' CHECK (octet_length(planner_model) <= 256),
    planner_api_key_enc bytea CHECK (planner_api_key_enc IS NULL OR octet_length(planner_api_key_enc) BETWEEN 28 AND 8192),
    planner_api_key_hint text NOT NULL DEFAULT '' CHECK (octet_length(planner_api_key_hint) <= 32),
    embedding_enabled boolean NOT NULL DEFAULT false,
    embedding_provider text NOT NULL DEFAULT '' CHECK (octet_length(embedding_provider) <= 64),
    embedding_base_url text NOT NULL DEFAULT '' CHECK (octet_length(embedding_base_url) <= 512),
    embedding_model text NOT NULL DEFAULT '' CHECK (octet_length(embedding_model) <= 256),
    embedding_api_key_enc bytea CHECK (embedding_api_key_enc IS NULL OR octet_length(embedding_api_key_enc) BETWEEN 28 AND 8192),
    embedding_api_key_hint text NOT NULL DEFAULT '' CHECK (octet_length(embedding_api_key_hint) <= 32),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_by varchar(50) NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO jarvis.llm_settings (id) VALUES (1);

CREATE TABLE jarvis.llm_settings_audit (
    id bigserial PRIMARY KEY,
    actor_id varchar(50) NOT NULL CHECK (octet_length(actor_id) BETWEEN 1 AND 50),
    actor_username text NOT NULL DEFAULT '' CHECK (octet_length(actor_username) <= 128),
    action text NOT NULL CHECK (action IN ('update', 'test_planner', 'test_embedding')),
    summary jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX llm_settings_audit_created_idx ON jarvis.llm_settings_audit (created_at DESC, id DESC);

CREATE FUNCTION jarvis.llm_settings_audit_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'llm_settings_audit is append only' USING ERRCODE = '42501';
END
$$;

CREATE TRIGGER llm_settings_audit_no_mutate
    BEFORE UPDATE OR DELETE OR TRUNCATE ON jarvis.llm_settings_audit
    FOR EACH STATEMENT EXECUTE FUNCTION jarvis.llm_settings_audit_append_only();

REVOKE ALL ON jarvis.llm_settings, jarvis.llm_settings_audit FROM PUBLIC, deviceops_ro;
REVOKE ALL ON SEQUENCE jarvis.llm_settings_audit_id_seq FROM PUBLIC, deviceops_ro;
REVOKE ALL ON FUNCTION jarvis.llm_settings_audit_append_only() FROM PUBLIC, deviceops_app, deviceops_ro;

GRANT SELECT, UPDATE ON jarvis.llm_settings TO deviceops_app;
GRANT SELECT, INSERT ON jarvis.llm_settings_audit TO deviceops_app;
GRANT USAGE, SELECT ON SEQUENCE jarvis.llm_settings_audit_id_seq TO deviceops_app;
