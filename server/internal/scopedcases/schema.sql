CREATE SCHEMA IF NOT EXISTS recovery_cases;
CREATE TABLE IF NOT EXISTS recovery_cases.gate (
 singleton boolean PRIMARY KEY CHECK(singleton), revision bigint NOT NULL CHECK(revision>=0)
);
INSERT INTO recovery_cases.gate VALUES(true,0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS recovery_cases.access (
 subject text NOT NULL REFERENCES public.users(id) ON DELETE CASCADE, namespace text NOT NULL,
 purpose text NOT NULL CHECK(purpose IN ('view','service-read','publish','review','withdraw')),
 PRIMARY KEY(subject,namespace,purpose)
);
CREATE TABLE IF NOT EXISTS recovery_cases.targets (
 target text PRIMARY KEY REFERENCES public.devices(id) ON DELETE CASCADE,
 namespace text NOT NULL, label_key text NOT NULL, label_value text NOT NULL,
 profile text NOT NULL, os text NOT NULL, capability text NOT NULL,
 enrollment_sha text NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_cases.sources (
 namespace text NOT NULL, id text NOT NULL, sha text NOT NULL, expires_at timestamptz NOT NULL,
 retired boolean NOT NULL DEFAULT false, PRIMARY KEY(namespace,id,sha)
);
CREATE TABLE IF NOT EXISTS recovery_cases.items (
 namespace text NOT NULL, id text NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 label_key text NOT NULL, label_value text NOT NULL,
 profile text NOT NULL, os_min bigint NOT NULL, os_max bigint NOT NULL, version_text text NOT NULL,
 runtime_min integer NOT NULL, runtime_max integer NOT NULL, capability text NOT NULL,
 terms text NOT NULL, search tsvector GENERATED ALWAYS AS (to_tsvector('simple',terms)) STORED,
 title text NOT NULL, evidence text NOT NULL, basis text NOT NULL, limitation text NOT NULL,
 counterexample text NOT NULL, expected text NOT NULL, hint text NOT NULL,
 source_id text NOT NULL, source_sha text NOT NULL, expires_at timestamptz NOT NULL,
 publisher text NOT NULL, reviewer text NOT NULL CHECK(publisher<>reviewer),
 PRIMARY KEY(namespace,id,revision),
 FOREIGN KEY(namespace,source_id,source_sha) REFERENCES recovery_cases.sources(namespace,id,sha)
);
CREATE INDEX IF NOT EXISTS recovery_case_search ON recovery_cases.items USING gin(search);
CREATE TABLE IF NOT EXISTS recovery_cases.heads (
 namespace text NOT NULL, id text NOT NULL, revision bigint NOT NULL, withdrawn boolean NOT NULL,
 PRIMARY KEY(namespace,id),
 FOREIGN KEY(namespace,id,revision) REFERENCES recovery_cases.items(namespace,id,revision)
);
CREATE TABLE IF NOT EXISTS recovery_cases.tombstones (
 namespace text NOT NULL, id text NOT NULL, revision bigint NOT NULL, mutation_revision bigint NOT NULL,
 actor text NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(namespace,id,revision),
 FOREIGN KEY(namespace,id,revision) REFERENCES recovery_cases.items(namespace,id,revision)
);
