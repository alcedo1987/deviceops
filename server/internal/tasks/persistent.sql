CREATE TABLE IF NOT EXISTS p104_authority (
    singleton boolean PRIMARY KEY CHECK(singleton),
    epoch text NOT NULL, database_oid bigint NOT NULL,
    boot timestamptz NOT NULL, queue_limit integer NOT NULL CHECK(queue_limit BETWEEN 1 AND 100000),
    last_ms bigint NOT NULL DEFAULT 0, turn bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS p104_stop (
    tenant text PRIMARY KEY, first_at bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS p104_event (
    tenant text NOT NULL, operation text NOT NULL REFERENCES s4_op(id), generation bigint NOT NULL,
    kind text NOT NULL CHECK(kind IN ('wake','ack','offer','hold')), ordinal bigint NOT NULL CHECK(ordinal>0),
    digest bytea NOT NULL CHECK(octet_length(digest)=32), fence bigint NOT NULL CHECK(fence>=0),
    first_at bigint NOT NULL,
    PRIMARY KEY(tenant,operation,generation,kind,ordinal)
);
CREATE UNIQUE INDEX IF NOT EXISTS p104_offer_fence ON p104_event(operation,fence) WHERE kind='offer';
CREATE TABLE IF NOT EXISTS p104_checkpoint (
    operation text PRIMARY KEY REFERENCES s4_op(id), generation bigint NOT NULL,
    event_digest bytea NOT NULL CHECK(octet_length(event_digest)=32),
    epoch text NOT NULL, fence bigint NOT NULL, revision bigint NOT NULL CHECK(revision>0)
);
CREATE INDEX IF NOT EXISTS p104_ready_candidates ON s4_op(tenant,site,enqueued_at,parent,ordinal)
    WHERE state=2 AND NOT held;
CREATE INDEX IF NOT EXISTS p104_held_candidates ON s4_op(tenant,site,enqueued_at,ordinal,id)
    WHERE held AND state IN (2,3);

CREATE INDEX IF NOT EXISTS p104_cancel_candidates ON s4_op(tenant,parent,ordinal)
    WHERE state=2 AND claim='';
