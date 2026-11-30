package postgres

// All SQL objects are private to this driver in a dedicated store database.
// Decimal counters cover the complete uint64 domain, including epochs above
// MaxInt64. Every Go conversion and increment is checked before publication.
const schemaDDL = `
CREATE SCHEMA IF NOT EXISTS plug_postgres;
CREATE TABLE IF NOT EXISTS plug_postgres.meta (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 store_id text NOT NULL, incarnation text NOT NULL,
 schema_version bigint NOT NULL CHECK (schema_version = 1),
 head numeric(20,0) NOT NULL CHECK (head BETWEEN 0 AND 18446744073709551615),
 history_floor numeric(20,0) NOT NULL CHECK (history_floor BETWEEN 0 AND head)
);
CREATE TABLE IF NOT EXISTS plug_postgres.lease (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 epoch numeric(20,0) NOT NULL CHECK (epoch BETWEEN 0 AND 18446744073709551615),
 owner text NOT NULL, holder text NOT NULL, expires timestamptz NOT NULL
);
-- Publication protects ownership, while the reserved heartbeat connection
-- may update expiry. PostgreSQL treats these unique-index columns as the row
-- key: KEY SHARE blocks Release/takeover, but permits expiry-only updates.
CREATE UNIQUE INDEX IF NOT EXISTS lease_ownership
 ON plug_postgres.lease(singleton,epoch,owner);
CREATE TABLE IF NOT EXISTS plug_postgres.locks (key bytea PRIMARY KEY);
CREATE TABLE IF NOT EXISTS plug_postgres.records (
 key bytea PRIMARY KEY, ref bytea NOT NULL, kind text NOT NULL,
 revision numeric(20,0) NOT NULL, body bytea, deleted boolean NOT NULL,
 version_count numeric(20,0) NOT NULL
);
-- Current-head Query pages only live records. These partial indexes preserve
-- key order for both the unfiltered and kind-filtered keyset predicates while
-- remaining additive for databases created by the main schema.
CREATE INDEX IF NOT EXISTS records_live_key
 ON plug_postgres.records(key) WHERE NOT deleted;
CREATE INDEX IF NOT EXISTS records_live_kind_key
 ON plug_postgres.records(kind,key) WHERE NOT deleted;
CREATE TABLE IF NOT EXISTS plug_postgres.versions (
 key bytea NOT NULL, revision numeric(20,0) NOT NULL,
 is_base boolean NOT NULL, value bytea NOT NULL, query_fields jsonb,
 PRIMARY KEY (key, revision)
);
CREATE TABLE IF NOT EXISTS plug_postgres.states (
 key bytea NOT NULL, revision numeric(20,0) NOT NULL, value bytea NOT NULL,
 PRIMARY KEY (key, revision)
);
CREATE TABLE IF NOT EXISTS plug_postgres.blobs (
 hash text PRIMARY KEY, revision numeric(20,0) NOT NULL, value bytea NOT NULL
);
-- Keep large native restore values in independently readable chunks. A
-- streamed value has no legacy row; older readers therefore fail closed.
CREATE TABLE IF NOT EXISTS plug_postgres.stream_blobs (
 hash text PRIMARY KEY, revision numeric(20,0) NOT NULL, size bigint NOT NULL CHECK (size >= 0)
);
CREATE TABLE IF NOT EXISTS plug_postgres.blob_chunks (
 hash text NOT NULL REFERENCES plug_postgres.stream_blobs(hash) ON DELETE CASCADE,
 ordinal integer NOT NULL CHECK (ordinal >= 0), value bytea NOT NULL,
 PRIMARY KEY (hash, ordinal)
);
CREATE TABLE IF NOT EXISTS plug_postgres.changesets (
 revision numeric(20,0) PRIMARY KEY, value bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS plug_postgres.receipts (
 scope bytea PRIMARY KEY, revision numeric(20,0) NOT NULL,
 expires timestamptz NOT NULL, value bytea NOT NULL,
 finalized boolean NOT NULL DEFAULT false, post bytea
);
CREATE TABLE IF NOT EXISTS plug_postgres.checkpoints (
 key bytea PRIMARY KEY,
 generation numeric(20,0) NOT NULL CHECK (generation BETWEEN 1 AND 18446744073709551615),
 payload bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS plug_postgres.core_sessions (
 id text PRIMARY KEY CHECK (char_length(id)=32), token_digest bytea NOT NULL,
 principal_kind text NOT NULL CHECK (principal_kind='user'), principal_id text NOT NULL,
 expires_at timestamptz NOT NULL, revoked boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS core_sessions_active_expiry
 ON plug_postgres.core_sessions(revoked, expires_at);
CREATE TABLE IF NOT EXISTS plug_postgres.allocator_states (
 prefix text PRIMARY KEY, data bytea NOT NULL
);

-- Representation does not imply coverage. initialize never inserts a marker:
-- pre-index stores remain unbuilt until a complete typed publication.
CREATE TABLE IF NOT EXISTS plug_postgres.hierarchy_index_coverage (
 incarnation text NOT NULL,
 branch numeric(20,0) NOT NULL CHECK (branch BETWEEN 0 AND 18446744073709551615),
 format integer NOT NULL CHECK (format = 1),
 built_from numeric(20,0) NOT NULL CHECK (built_from BETWEEN 0 AND 18446744073709551615),
 certified_through numeric(20,0) NOT NULL CHECK (certified_through BETWEEN built_from AND 18446744073709551615),
 state text NOT NULL CHECK (state IN ('unbuilt','ready')),
 PRIMARY KEY (incarnation, branch)
);
CREATE TABLE IF NOT EXISTS plug_postgres.hierarchy_source_current (
 incarnation text NOT NULL,
 branch numeric(20,0) NOT NULL CHECK (branch BETWEEN 0 AND 18446744073709551615),
 child_key bytea NOT NULL, parent_key bytea,
 ref bytea NOT NULL, kind text NOT NULL CHECK (kind = 'bead'),
 revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
 body bytea,
 PRIMARY KEY (incarnation, branch, child_key),
 CHECK (parent_key IS NULL OR parent_key <> child_key)
);
CREATE INDEX IF NOT EXISTS hierarchy_source_current_parent
 ON plug_postgres.hierarchy_source_current(incarnation, branch, parent_key, child_key)
 WHERE parent_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS plug_postgres.hierarchy_source_history (
 incarnation text NOT NULL,
 branch numeric(20,0) NOT NULL CHECK (branch BETWEEN 0 AND 18446744073709551615),
 child_key bytea NOT NULL, parent_key bytea,
 start_revision numeric(20,0) NOT NULL CHECK (start_revision BETWEEN 0 AND 18446744073709551615),
 end_revision numeric(20,0) CHECK (end_revision > start_revision AND end_revision <= 18446744073709551615),
 ref bytea NOT NULL, kind text NOT NULL CHECK (kind = 'bead'),
 revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND start_revision),
 body bytea,
 PRIMARY KEY (incarnation, branch, child_key, start_revision),
 CHECK (parent_key IS NULL OR parent_key <> child_key)
);
CREATE INDEX IF NOT EXISTS hierarchy_source_history_parent
 ON plug_postgres.hierarchy_source_history(incarnation, branch, parent_key, child_key, start_revision)
 WHERE parent_key IS NOT NULL;

-- This format certifies complete typed outgoing Links, independently of Parent.
-- Source rows distinguish an explicit empty list from unknown metadata. Kind
-- bytes include custom values; only the separate guard selector limits kinds.
CREATE TABLE IF NOT EXISTS plug_postgres.graph_link_index_coverage (
 incarnation text NOT NULL,
 branch numeric(20,0) NOT NULL CHECK (branch BETWEEN 0 AND 18446744073709551615),
 format integer NOT NULL CHECK (format = 1),
 built_from numeric(20,0) NOT NULL CHECK (built_from BETWEEN 0 AND 18446744073709551615),
 certified_through numeric(20,0) NOT NULL CHECK (certified_through BETWEEN built_from AND 18446744073709551615),
 state text NOT NULL CHECK (state IN ('unbuilt','ready')),
 PRIMARY KEY (incarnation, branch)
);
CREATE TABLE IF NOT EXISTS plug_postgres.graph_link_source_current (
 incarnation text NOT NULL,
 branch numeric(20,0) NOT NULL CHECK (branch BETWEEN 0 AND 18446744073709551615),
 source_key bytea NOT NULL, ref bytea NOT NULL,
 kind text NOT NULL CHECK (kind = 'bead'),
 revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
 body bytea,
 PRIMARY KEY (incarnation, branch, source_key)
);
CREATE TABLE IF NOT EXISTS plug_postgres.graph_link_current (
 incarnation text NOT NULL, branch numeric(20,0) NOT NULL,
 source_key bytea NOT NULL, link_kind bytea NOT NULL CHECK (octet_length(link_kind) BETWEEN 1 AND 32),
 target_key bytea NOT NULL,
 PRIMARY KEY (incarnation, branch, source_key, link_kind, target_key),
 FOREIGN KEY (incarnation, branch, source_key)
  REFERENCES plug_postgres.graph_link_source_current(incarnation, branch, source_key) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS graph_link_current_incoming
 ON plug_postgres.graph_link_current(incarnation, branch, target_key, link_kind, source_key);
CREATE TABLE IF NOT EXISTS plug_postgres.graph_link_source_history (
 incarnation text NOT NULL,
 branch numeric(20,0) NOT NULL CHECK (branch BETWEEN 0 AND 18446744073709551615),
 source_key bytea NOT NULL,
 start_revision numeric(20,0) NOT NULL CHECK (start_revision BETWEEN 0 AND 18446744073709551615),
 end_revision numeric(20,0) CHECK (end_revision > start_revision AND end_revision <= 18446744073709551615),
 ref bytea NOT NULL, kind text NOT NULL CHECK (kind = 'bead'),
 revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND start_revision),
 body bytea,
 PRIMARY KEY (incarnation, branch, source_key, start_revision)
);
CREATE TABLE IF NOT EXISTS plug_postgres.graph_link_history (
 incarnation text NOT NULL, branch numeric(20,0) NOT NULL,
 source_key bytea NOT NULL, start_revision numeric(20,0) NOT NULL,
 link_kind bytea NOT NULL CHECK (octet_length(link_kind) BETWEEN 1 AND 32), target_key bytea NOT NULL,
 PRIMARY KEY (incarnation, branch, source_key, start_revision, link_kind, target_key),
 FOREIGN KEY (incarnation, branch, source_key, start_revision)
  REFERENCES plug_postgres.graph_link_source_history(incarnation, branch, source_key, start_revision) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS graph_link_history_incoming
 ON plug_postgres.graph_link_history(incarnation, branch, target_key, link_kind, source_key, start_revision);
CREATE TABLE IF NOT EXISTS plug_postgres.edge_property_epochs (
 incarnation TEXT NOT NULL, generation numeric(20,0) NOT NULL, through_revision numeric(20,0) NOT NULL,
 relation_through numeric(20,0) NOT NULL, ontology_digest TEXT NOT NULL, definitions_digest TEXT NOT NULL, publication_digest TEXT NOT NULL DEFAULT '', catalog bytea NOT NULL, providers bytea NOT NULL,
 PRIMARY KEY (incarnation,generation), CHECK(through_revision>=generation)
);
ALTER TABLE plug_postgres.edge_property_epochs ADD COLUMN IF NOT EXISTS publication_digest TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS plug_postgres.edge_property_endpoints (
 incarnation TEXT NOT NULL,generation numeric(20,0) NOT NULL,anchor_key bytea NOT NULL,admission bytea NOT NULL,
 PRIMARY KEY(incarnation,generation,anchor_key),
 FOREIGN KEY (incarnation,generation) REFERENCES plug_postgres.edge_property_epochs(incarnation,generation)
);
CREATE TABLE IF NOT EXISTS plug_postgres.edge_property_facts (
 incarnation TEXT NOT NULL, generation numeric(20,0) NOT NULL, namespace bytea NOT NULL, anchor_key bytea NOT NULL,
 start_revision numeric(20,0) NOT NULL, end_revision numeric(20,0), bucket_hash bytea NOT NULL, bucket bytea NOT NULL,
 source_id bytea NOT NULL, target_id bytea NOT NULL,
 FOREIGN KEY (incarnation,generation) REFERENCES plug_postgres.edge_property_epochs(incarnation,generation)
);
CREATE INDEX IF NOT EXISTS edge_property_anchor ON plug_postgres.edge_property_facts(incarnation,generation,namespace,anchor_key)
 WHERE end_revision IS NULL;
CREATE INDEX IF NOT EXISTS edge_property_source ON plug_postgres.edge_property_facts(incarnation,generation,bucket_hash,source_id,target_id,start_revision);
CREATE INDEX IF NOT EXISTS edge_property_target ON plug_postgres.edge_property_facts(incarnation,generation,bucket_hash,target_id,source_id,start_revision);

CREATE TABLE IF NOT EXISTS plug_postgres.scope_ready_scopes (
 incarnation TEXT NOT NULL, generation numeric(20,0) NOT NULL, scope_key bytea NOT NULL,
 member_count INTEGER NOT NULL, max_depth INTEGER NOT NULL,
 PRIMARY KEY (incarnation,generation,scope_key),
 FOREIGN KEY (incarnation,generation) REFERENCES plug_postgres.edge_property_epochs(incarnation,generation) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS plug_postgres.scope_ready_epochs (
 incarnation TEXT NOT NULL, generation numeric(20,0) NOT NULL, source_id TEXT NOT NULL,
 closure_through numeric(20,0) NOT NULL, rank_through numeric(20,0) NOT NULL,
 PRIMARY KEY (incarnation,generation),
 FOREIGN KEY (incarnation,generation) REFERENCES plug_postgres.edge_property_epochs(incarnation,generation) ON DELETE CASCADE,
 CHECK(closure_through>=generation AND rank_through>=generation)
);
CREATE TABLE IF NOT EXISTS plug_postgres.scope_ready_live_order (
 incarnation TEXT NOT NULL, generation numeric(20,0) NOT NULL, scope_key bytea NOT NULL,
 order_key bytea, member_id bytea NOT NULL, member_type bytea NOT NULL,
 default_excluded INTEGER NOT NULL, dynamic INTEGER NOT NULL DEFAULT 0, lease_until text,
 PRIMARY KEY (incarnation,generation,scope_key,member_id),
 FOREIGN KEY (incarnation,generation,scope_key) REFERENCES plug_postgres.scope_ready_scopes(incarnation,generation,scope_key) ON DELETE CASCADE,
 CHECK(dynamic IN (0,1))
);
CREATE INDEX IF NOT EXISTS scope_ready_live_page
 ON plug_postgres.scope_ready_live_order(incarnation,generation,scope_key,order_key,member_id,member_type,default_excluded)
 WHERE order_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS scope_ready_live_group
 ON plug_postgres.scope_ready_live_order(incarnation,generation,scope_key,default_excluded,member_type)
 WHERE order_key IS NOT NULL;
-- Sparse grant probes bind a fixed scope and member set. Keep the probe
-- lookup scope-local and covering so PostgreSQL can use an index-only scan.
CREATE INDEX IF NOT EXISTS scope_ready_live_member
 ON plug_postgres.scope_ready_live_order(incarnation,generation,scope_key,member_id)
 INCLUDE (order_key,member_type,default_excluded)
 WHERE order_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS scope_ready_live_dynamic
 ON plug_postgres.scope_ready_live_order(incarnation,generation,scope_key)
 WHERE dynamic<>0;
CREATE INDEX IF NOT EXISTS scope_ready_live_lease
 ON plug_postgres.scope_ready_live_order(incarnation,generation,scope_key,lease_until)
 WHERE lease_until IS NOT NULL;

`

// allocator_states is intentionally additive to schema version 1. initialize
// executes schemaDDL for every open, so an existing version-1 database gains
// the durable allocator table without rewriting any existing data.
