CREATE SCHEMA IF NOT EXISTS release_review;

-- Provisioned by the isolated authority. No browser or worker mutation API.
CREATE TABLE IF NOT EXISTS release_review.scopes (
    id text PRIMARY KEY,
    environment text NOT NULL CHECK (environment IN ('offline','lab')),
    tenant text NOT NULL, track text NOT NULL, profile text NOT NULL,
    key_id text NOT NULL,
    publisher bytea NOT NULL UNIQUE CHECK (octet_length(publisher)=32),
    edge bytea NOT NULL CHECK (octet_length(edge)=32),
    observer bytea NOT NULL CHECK (octet_length(observer)=32),
    valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL CHECK (valid_until>valid_from),
    label_key text NOT NULL CHECK (label_key<>''),
    label_value text NOT NULL CHECK (label_value<>''),
    floor bigint NOT NULL DEFAULT 0 CHECK (floor BETWEEN 0 AND 9007199254740991),
    floor_sha text NOT NULL DEFAULT '' CHECK ((floor=0 AND floor_sha='') OR (floor>0 AND floor_sha ~ '^[0-9a-f]{64}$')),
    UNIQUE(environment,tenant,track,profile),
    CHECK (publisher<>edge AND publisher<>observer AND edge<>observer)
);

CREATE TABLE IF NOT EXISTS release_review.catalog (
    id text NOT NULL, revision bigint NOT NULL CHECK (revision>0),
    scope_id text NOT NULL REFERENCES release_review.scopes(id),
    sequence bigint NOT NULL CHECK (sequence>0),
    sha text NOT NULL CHECK (sha ~ '^[0-9a-f]{64}$'),
    original bytea NOT NULL CHECK (octet_length(original) BETWEEN 1 AND 65536),
    signature bytea NOT NULL CHECK (octet_length(signature)=64),
    PRIMARY KEY(id,revision), UNIQUE(scope_id,sha)
);
CREATE INDEX IF NOT EXISTS release_review_catalog_scope ON release_review.catalog(scope_id,sequence);

CREATE TABLE IF NOT EXISTS release_review.withdrawals (
    scope_id text NOT NULL REFERENCES release_review.scopes(id),
    kind text NOT NULL CHECK (kind IN ('manifest','key','plan')),
    ref text NOT NULL,
    withdrawn_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope_id,kind,ref)
);

CREATE TABLE IF NOT EXISTS release_review.plans (
    id text NOT NULL, revision bigint NOT NULL CHECK (revision>0),
    scope_id text NOT NULL REFERENCES release_review.scopes(id),
    sha text NOT NULL CHECK (sha ~ '^[0-9a-f]{64}$'),
    original bytea NOT NULL CHECK (octet_length(original) BETWEEN 1 AND 32768),
    envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 65536),
    operations jsonb NOT NULL DEFAULT '[]' CHECK (
        jsonb_typeof(operations)='array' AND jsonb_array_length(operations)<=256 AND octet_length(operations::text)<=524288),
    PRIMARY KEY(id,revision)
);
CREATE INDEX IF NOT EXISTS release_review_plans_scope ON release_review.plans(scope_id);

-- The live private authority fences regressions. A restored copy of the
-- entire database cannot prove it owns the latest floor (P0-04 F05).
CREATE OR REPLACE FUNCTION release_review.guard_scope() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'release review scope is retained';
    END IF;
    IF NEW.floor<OLD.floor OR (NEW.floor=OLD.floor AND NEW.floor_sha<>OLD.floor_sha)
      OR (NEW.id,NEW.environment,NEW.tenant,NEW.track,NEW.profile,NEW.key_id,NEW.publisher,NEW.edge,NEW.observer,
          NEW.label_key,NEW.label_value,NEW.valid_from,NEW.valid_until)
        IS DISTINCT FROM
         (OLD.id,OLD.environment,OLD.tenant,OLD.track,OLD.profile,OLD.key_id,OLD.publisher,OLD.edge,OLD.observer,
          OLD.label_key,OLD.label_value,OLD.valid_from,OLD.valid_until) THEN
        RAISE EXCEPTION 'release review scope or floor regression';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS release_review_guard_scope ON release_review.scopes;
CREATE TRIGGER release_review_guard_scope BEFORE UPDATE OR DELETE ON release_review.scopes
FOR EACH ROW EXECUTE FUNCTION release_review.guard_scope();

CREATE OR REPLACE FUNCTION release_review.retain_evidence() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'release review evidence is retained';
END;
$$;
DROP TRIGGER IF EXISTS release_review_retain_withdrawal ON release_review.withdrawals;
CREATE TRIGGER release_review_retain_withdrawal BEFORE UPDATE OR DELETE ON release_review.withdrawals
FOR EACH ROW EXECUTE FUNCTION release_review.retain_evidence();
DROP TRIGGER IF EXISTS release_review_retain_catalog ON release_review.catalog;
CREATE TRIGGER release_review_retain_catalog BEFORE UPDATE OR DELETE ON release_review.catalog
FOR EACH ROW EXECUTE FUNCTION release_review.retain_evidence();
CREATE OR REPLACE FUNCTION release_review.guard_plan() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'release review plan is retained';
    END IF;
    IF TG_OP='UPDATE' THEN
        IF (NEW.id,NEW.revision,NEW.scope_id,NEW.sha,NEW.original,NEW.envelope)
           IS DISTINCT FROM (OLD.id,OLD.revision,OLD.scope_id,OLD.sha,OLD.original,OLD.envelope)
           OR NOT NEW.operations @> OLD.operations THEN
            RAISE EXCEPTION 'release review plan or prior evidence changed';
        END IF;
    END IF;
    IF (SELECT count(DISTINCT op->>'Target') FROM jsonb_array_elements(NEW.operations) op)
       <> jsonb_array_length(NEW.operations) THEN
        RAISE EXCEPTION 'release review repeats a target in the ledger';
    END IF;
    PERFORM FROM release_review.scopes WHERE id=NEW.scope_id FOR UPDATE;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS release_review_retain_plan ON release_review.plans;
CREATE TRIGGER release_review_retain_plan BEFORE INSERT OR UPDATE OR DELETE ON release_review.plans
FOR EACH ROW EXECUTE FUNCTION release_review.guard_plan();

CREATE OR REPLACE FUNCTION release_review.lock_scope_write() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    PERFORM FROM release_review.scopes WHERE id=NEW.scope_id FOR UPDATE;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS release_review_catalog_insert ON release_review.catalog;
CREATE TRIGGER release_review_catalog_insert BEFORE INSERT ON release_review.catalog
FOR EACH ROW EXECUTE FUNCTION release_review.lock_scope_write();
DROP TRIGGER IF EXISTS release_review_withdrawal_insert ON release_review.withdrawals;
CREATE TRIGGER release_review_withdrawal_insert BEFORE INSERT ON release_review.withdrawals
FOR EACH ROW EXECUTE FUNCTION release_review.lock_scope_write();
