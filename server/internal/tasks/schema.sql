CREATE TABLE IF NOT EXISTS s4_profile (
 singleton boolean PRIMARY KEY CHECK(singleton), profile text NOT NULL, enrollment text NOT NULL
);
CREATE TABLE IF NOT EXISTS s4_device (
 tenant text NOT NULL, device text NOT NULL, generation bigint NOT NULL, capable boolean NOT NULL,
 PRIMARY KEY (tenant,device)
);
CREATE TABLE IF NOT EXISTS s4_snapshot (
 tenant text NOT NULL, id text NOT NULL, digest bytea NOT NULL, total integer NOT NULL,
 PRIMARY KEY(tenant,id)
);
CREATE TABLE IF NOT EXISTS s4_target (
 tenant text NOT NULL, snapshot text NOT NULL, ordinal integer NOT NULL, device text NOT NULL,
 resource text NOT NULL, generation bigint NOT NULL, site text NOT NULL, partition_id text NOT NULL, action bigint NOT NULL,
 PRIMARY KEY(tenant,snapshot,ordinal), FOREIGN KEY(tenant,snapshot) REFERENCES s4_snapshot(tenant,id)
);
CREATE TABLE IF NOT EXISTS s4_parent (
 tenant text NOT NULL, id text NOT NULL, request text NOT NULL, request_hash bytea NOT NULL, snapshot text NOT NULL,
 total integer NOT NULL, cursor integer NOT NULL DEFAULT 0, ver bigint NOT NULL DEFAULT 1,
 cancel_ver bigint, cancel_key text, policy integer NOT NULL, threshold integer NOT NULL,
 deadline bigint NOT NULL, max_active integer NOT NULL, max_site integer NOT NULL, max_partition integer NOT NULL, max_attempts integer NOT NULL,
 PRIMARY KEY(tenant,id), UNIQUE(tenant,request), FOREIGN KEY(tenant,snapshot) REFERENCES s4_snapshot(tenant,id),
 CHECK(cursor BETWEEN 0 AND total)
);
CREATE TABLE IF NOT EXISTS s4_op (
 tenant text NOT NULL, parent text NOT NULL, ordinal integer NOT NULL, child text NOT NULL, id text PRIMARY KEY,
 device text NOT NULL, resource text NOT NULL, generation bigint NOT NULL, site text NOT NULL, partition_id text NOT NULL, action bigint NOT NULL,
 state smallint NOT NULL DEFAULT 2, held boolean NOT NULL DEFAULT false, worker text NOT NULL DEFAULT '',
 fence bigint NOT NULL DEFAULT 0, lease_until bigint NOT NULL DEFAULT 0, attempt integer NOT NULL DEFAULT 0,
 permit_until bigint NOT NULL DEFAULT 0, next_offer bigint NOT NULL DEFAULT 0,
 claim text NOT NULL DEFAULT '', claim_key text NOT NULL DEFAULT '', claim_fence bigint NOT NULL DEFAULT 0, claimed_at bigint NOT NULL DEFAULT 0,
 last_seq bigint NOT NULL DEFAULT 0, quarantined boolean NOT NULL DEFAULT false,
 enqueued_at bigint NOT NULL, first_reserved_at bigint NOT NULL DEFAULT 0,
 UNIQUE(tenant,parent,ordinal), UNIQUE(child), FOREIGN KEY(tenant,parent) REFERENCES s4_parent(tenant,id)
);
CREATE UNIQUE INDEX IF NOT EXISTS s4_one_resource ON s4_op(tenant,device,resource) WHERE held;
CREATE INDEX IF NOT EXISTS s4_op_ready ON s4_op(tenant,site,parent,ordinal) WHERE state=2 AND NOT held;
CREATE INDEX IF NOT EXISTS s4_op_held ON s4_op(tenant,parent,site,partition_id) WHERE held;
CREATE INDEX IF NOT EXISTS s4_op_device ON s4_op(tenant,device) WHERE state=2 AND held;
CREATE TABLE IF NOT EXISTS s4_outbox (id text PRIMARY KEY REFERENCES s4_op(id), published integer NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS s4_report (
 id text NOT NULL REFERENCES s4_op(id), seq bigint NOT NULL, digest bytea NOT NULL,
 effect smallint NOT NULL, first_at bigint NOT NULL, wire bytea NOT NULL, PRIMARY KEY(id,seq)
);
CREATE TABLE IF NOT EXISTS s4_conflict (
 id text NOT NULL, seq bigint NOT NULL, digest bytea NOT NULL, wire bytea NOT NULL, PRIMARY KEY(id,seq,digest),
 FOREIGN KEY(id,seq) REFERENCES s4_report(id,seq)
);
CREATE TABLE IF NOT EXISTS s4_lane (
 tenant text NOT NULL, site text NOT NULL, served bigint NOT NULL DEFAULT 0, PRIMARY KEY(tenant,site)
);

CREATE INDEX IF NOT EXISTS s4_conflicted_resource ON s4_op(tenant,device,resource) WHERE quarantined;
