-- Purpose: Initial PostgreSQL schema and mandatory Row-Level Security (RLS) migration for GeometerDB.
-- Architectural layer: crates/geometerdb-sql (PostgreSQL RLS persistence migration).
--
-- Security model (PostgreSQL Row-Level Security):
--   1. `memory_app` is a non-owner, non-superuser, NOBYPASSRLS application role.
--   2. Every tenant-scoped table enables BOTH `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
--   3. Every policy binds `tenant_id = current_setting('memory.tenant_id')` in both `USING` and `WITH CHECK`.
--   4. Every query in `crates/geometerdb-sql/src/pg.rs` runs inside an explicit transaction beginning with
--      `SELECT set_config('memory.tenant_id', $1, true)` (transaction-local binding; never session-level SET).
--   5. Least-privilege grants: zero `DELETE` grants; `audit_chain` and `taxonomies` are strictly append-only;
--      `experience_log` restricts `UPDATE` strictly to erasure-scrubbing columns (`details_json`, `erased`).

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'memory_app') THEN
    CREATE ROLE memory_app LOGIN PASSWORD 'memory_app_dev_only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS; -- local development default; override via Helm/KMS secret in production
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO memory_app;

-- Global schema migration ledger (metadata only; not a tenant-scoped data table)
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at_ms BIGINT NOT NULL
);
GRANT SELECT ON schema_migrations TO memory_app;

-- 1. Compiled taxonomy snapshots (immutable per tenant + snapshot digest)
CREATE TABLE IF NOT EXISTS taxonomies (
  tenant_id TEXT NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  skeleton_json TEXT NOT NULL,
  node_count BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, taxonomy_snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_taxonomies_tenant_created
  ON taxonomies (tenant_id, created_at DESC);

-- 2. Branch-level ACL grants anchored to ETC PrefixCodes
CREATE TABLE IF NOT EXISTS acl_grants (
  tenant_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  branch_prefix_hex TEXT NOT NULL,
  branch_label TEXT NOT NULL,
  effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
  max_sensitivity INTEGER NOT NULL CHECK (max_sensitivity BETWEEN 0 AND 4),
  operations_json TEXT NOT NULL,
  roles_json TEXT NOT NULL,
  allowed_planes_json TEXT NOT NULL,
  allowed_blocks_json TEXT NOT NULL,
  subject_scope TEXT,
  revoked_at BIGINT,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_acl_grants_tenant_principal
  ON acl_grants (tenant_id, principal_id, revoked_at);

-- 3. Canonical entities with deterministic alias resolution and taxonomy placement
CREATE TABLE IF NOT EXISTS entities (
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  canonical_name TEXT NOT NULL,
  aliases_json TEXT NOT NULL,
  taxonomy_node_uuid TEXT,
  branch_prefix_hex TEXT,
  entity_kind TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_name
  ON entities (tenant_id, canonical_name);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_branch
  ON entities (tenant_id, branch_prefix_hex);

-- 4. Bitemporal EAVT facts table ([valid_from, valid_to) x [recorded_at, superseded_at))
CREATE TABLE IF NOT EXISTS facts_eavt (
  tenant_id TEXT NOT NULL,
  fact_id TEXT NOT NULL,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  entity_id TEXT NOT NULL,
  predicate TEXT NOT NULL,
  value_json TEXT,
  value_cipher BYTEA,
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  episode_id TEXT,
  episode_sha256 TEXT,
  span_start BIGINT,
  span_end BIGINT,
  extractor_id TEXT,
  confidence DOUBLE PRECISION NOT NULL,
  valid_from BIGINT NOT NULL,
  valid_to BIGINT NOT NULL,
  recorded_at BIGINT NOT NULL,
  superseded_at BIGINT NOT NULL,
  fact_digest TEXT NOT NULL,
  erased BOOLEAN NOT NULL DEFAULT FALSE,
  search_text TEXT,
  PRIMARY KEY (tenant_id, fact_id)
);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_active_lookup
  ON facts_eavt (tenant_id, entity_id, predicate, plane, superseded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_subject
  ON facts_eavt (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_branch
  ON facts_eavt (tenant_id, branch_prefix_hex);

-- 5. Bitemporal associative graph edges for PPR & relational traversal
CREATE TABLE IF NOT EXISTS associative_edges (
  tenant_id TEXT NOT NULL,
  edge_id TEXT NOT NULL,
  src_entity_id TEXT NOT NULL,
  dst_entity_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  weight DOUBLE PRECISION NOT NULL,
  fact_id TEXT,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  valid_from BIGINT NOT NULL,
  valid_to BIGINT NOT NULL,
  recorded_at BIGINT NOT NULL,
  superseded_at BIGINT NOT NULL,
  erased BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (tenant_id, edge_id)
);

CREATE INDEX IF NOT EXISTS idx_associative_edges_src_dst
  ON associative_edges (tenant_id, src_entity_id, dst_entity_id, superseded_at);

CREATE INDEX IF NOT EXISTS idx_associative_edges_subject
  ON associative_edges (tenant_id, subject_id);

-- 6. Append-only operational experience log (UPDATE restricted solely to erasure scrubbing)
CREATE TABLE IF NOT EXISTS experience_log (
  tenant_id TEXT NOT NULL,
  experience_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  guard_code TEXT,
  receipt_digest TEXT,
  subject_id TEXT,
  branch_prefix_hex TEXT,
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  details_json TEXT,
  recorded_at BIGINT NOT NULL,
  erased BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (tenant_id, experience_id)
);

CREATE INDEX IF NOT EXISTS idx_experience_log_session
  ON experience_log (tenant_id, session_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_experience_log_agent
  ON experience_log (tenant_id, agent_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_experience_log_subject
  ON experience_log (tenant_id, subject_id);

-- 7. Ingested source episodes (tenant-scoped SHA-256 uniqueness prevents cross-tenant dedup oracle)
CREATE TABLE IF NOT EXISTS episodes (
  tenant_id TEXT NOT NULL,
  episode_id TEXT NOT NULL,
  episode_sha256 TEXT NOT NULL,
  source_uri TEXT NOT NULL,
  content_type TEXT NOT NULL,
  content_text TEXT,
  content_cipher BYTEA,
  subject_ids_json TEXT NOT NULL,
  branch_prefix_hex TEXT,
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  recorded_at BIGINT NOT NULL,
  erased BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (tenant_id, episode_id),
  UNIQUE (tenant_id, episode_sha256)
);

-- 8. Quarantine queue for contradictions, taxonomy edge mutations, and unverified proposals
CREATE TABLE IF NOT EXISTS quarantine (
  tenant_id TEXT NOT NULL,
  quarantine_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('contradiction', 'taxonomy_edge', 'proposal')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
  guard_code TEXT NOT NULL,
  proposed_fact_json TEXT NOT NULL,
  existing_fact_id TEXT,
  existing_value_json TEXT,
  proposed_parent_uuid TEXT,
  proposed_child_uuid TEXT,
  proposed_relation TEXT,
  solely_semantic BOOLEAN NOT NULL DEFAULT FALSE,
  episode_sha256 TEXT,
  span_start BIGINT,
  span_end BIGINT,
  extractor_id TEXT,
  branch_prefix_hex TEXT,
  created_at BIGINT NOT NULL,
  decided_at BIGINT,
  decided_by TEXT,
  decision_note TEXT,
  subject_id TEXT,
  erased BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (tenant_id, quarantine_id)
);

CREATE INDEX IF NOT EXISTS idx_quarantine_tenant_status
  ON quarantine (tenant_id, status, created_at DESC);

-- 9. Per-subject cryptographic erasure key epochs (opaque wrapped_key bytes)
CREATE TABLE IF NOT EXISTS subject_keys (
  tenant_id TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  key_epoch BIGINT NOT NULL,
  wrapped_key BYTEA,
  status TEXT NOT NULL CHECK (status IN ('active', 'destroyed')),
  created_at BIGINT NOT NULL,
  destroyed_at BIGINT,
  PRIMARY KEY (tenant_id, subject_id, key_epoch)
);

CREATE INDEX IF NOT EXISTS idx_subject_keys_tenant_status
  ON subject_keys (tenant_id, status, subject_id);

-- 10. Tamper-evident append-only audit receipt hash chain
CREATE TABLE IF NOT EXISTS audit_chain (
  tenant_id TEXT NOT NULL,
  seq BIGINT NOT NULL,
  receipt_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  receipt_hash TEXT NOT NULL,
  prev_receipt_hash TEXT,
  envelope_json TEXT NOT NULL,
  recorded_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, seq),
  UNIQUE (tenant_id, receipt_id),
  UNIQUE (tenant_id, receipt_hash)
);

-- ============================================================================
-- Mandatory Row-Level Security (FORCE ROW LEVEL SECURITY on core tables)
-- ============================================================================

-- 1. taxonomies
ALTER TABLE taxonomies ENABLE ROW LEVEL SECURITY;
ALTER TABLE taxonomies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON taxonomies;
CREATE POLICY tenant_isolation ON taxonomies USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT ON taxonomies TO memory_app;

-- 2. acl_grants
ALTER TABLE acl_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE acl_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON acl_grants;
CREATE POLICY tenant_isolation ON acl_grants USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON acl_grants TO memory_app;

-- 3. entities
ALTER TABLE entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE entities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON entities;
CREATE POLICY tenant_isolation ON entities USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON entities TO memory_app;

-- 4. facts_eavt
ALTER TABLE facts_eavt ENABLE ROW LEVEL SECURITY;
ALTER TABLE facts_eavt FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON facts_eavt;
CREATE POLICY tenant_isolation ON facts_eavt USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON facts_eavt TO memory_app;

-- 5. associative_edges
ALTER TABLE associative_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE associative_edges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON associative_edges;
CREATE POLICY tenant_isolation ON associative_edges USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON associative_edges TO memory_app;

-- 6. experience_log (append-only except narrow erasure scrubbing columns)
ALTER TABLE experience_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE experience_log FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON experience_log;
CREATE POLICY tenant_isolation ON experience_log USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT ON experience_log TO memory_app;
GRANT UPDATE (details_json, erased) ON experience_log TO memory_app;

-- 7. episodes
ALTER TABLE episodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE episodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON episodes;
CREATE POLICY tenant_isolation ON episodes USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON episodes TO memory_app;

-- 8. quarantine
ALTER TABLE quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE quarantine FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON quarantine;
CREATE POLICY tenant_isolation ON quarantine USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON quarantine TO memory_app;

-- 9. subject_keys
ALTER TABLE subject_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE subject_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON subject_keys;
CREATE POLICY tenant_isolation ON subject_keys USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON subject_keys TO memory_app;

-- 10. audit_chain (strictly append-only; zero UPDATE or DELETE grants)
ALTER TABLE audit_chain ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chain FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON audit_chain;
CREATE POLICY tenant_isolation ON audit_chain USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT ON audit_chain TO memory_app;

-- ============================================================================
-- GeometerDB Phase 1–3 Scoped Indexes, Incremental Snapshots, Actions & Tasks
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_subject_time
  ON facts_eavt (tenant_id, subject_id, erased, superseded_at, valid_from, valid_to, recorded_at);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_branch_time
  ON facts_eavt (tenant_id, erased, superseded_at, branch_prefix_hex text_pattern_ops, valid_from, valid_to, recorded_at);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_global_policy
  ON facts_eavt (tenant_id, superseded_at, branch_prefix_hex text_pattern_ops, valid_from, valid_to, recorded_at)
  WHERE subject_id IS NULL AND erased = FALSE;

CREATE INDEX IF NOT EXISTS idx_edges_tenant_src_time
  ON associative_edges (tenant_id, src_entity_id, erased, superseded_at, recorded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_edges_tenant_dst_time
  ON associative_edges (tenant_id, dst_entity_id, erased, superseded_at, recorded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_branch_id
  ON entities (tenant_id, branch_prefix_hex text_pattern_ops, entity_id);

-- 13. acl_revisions
CREATE TABLE IF NOT EXISTS acl_revisions (
  tenant_id TEXT PRIMARY KEY,
  acl_revision BIGINT NOT NULL DEFAULT 0,
  updated_at BIGINT NOT NULL
);
ALTER TABLE acl_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE acl_revisions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON acl_revisions;
CREATE POLICY tenant_isolation ON acl_revisions USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON acl_revisions TO memory_app;

-- 14. snapshot_buckets
CREATE TABLE IF NOT EXISTS snapshot_buckets (
  tenant_id TEXT NOT NULL,
  bucket_id INTEGER NOT NULL CHECK (bucket_id BETWEEN 0 AND 255),
  fact_digests_json TEXT NOT NULL,
  bucket_digest TEXT NOT NULL,
  active_count BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, bucket_id)
);
ALTER TABLE snapshot_buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_buckets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON snapshot_buckets;
CREATE POLICY tenant_isolation ON snapshot_buckets USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON snapshot_buckets TO memory_app;

-- 15. snapshot_log (append-only)
CREATE TABLE IF NOT EXISTS snapshot_log (
  tenant_id TEXT NOT NULL,
  snapshot_seq BIGINT NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  incremental_root TEXT NOT NULL,
  active_fact_count BIGINT NOT NULL,
  recorded_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, snapshot_seq)
);
CREATE INDEX IF NOT EXISTS idx_snapshot_log_tenant_recorded
  ON snapshot_log (tenant_id, recorded_at DESC, snapshot_seq DESC);
ALTER TABLE snapshot_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_log FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON snapshot_log;
CREATE POLICY tenant_isolation ON snapshot_log USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT ON snapshot_log TO memory_app;

-- 16. action_commits (append-only)
CREATE TABLE IF NOT EXISTS action_commits (
  tenant_id TEXT NOT NULL,
  receipt_id TEXT NOT NULL,
  context_receipt_id TEXT NOT NULL,
  context_receipt_hash TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  action_kind TEXT NOT NULL,
  target_entity_ids_json TEXT NOT NULL,
  acl_revision_prepared BIGINT NOT NULL,
  acl_revision_committed BIGINT NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  outcome TEXT NOT NULL,
  external_commit_ref TEXT,
  abort_reason TEXT,
  envelope_json TEXT NOT NULL,
  context_envelope_json TEXT,
  committed_at_ms BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, receipt_id)
);
CREATE INDEX IF NOT EXISTS idx_action_commits_tenant_time
  ON action_commits (tenant_id, committed_at_ms DESC);
ALTER TABLE action_commits ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_commits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON action_commits;
CREATE POLICY tenant_isolation ON action_commits USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT ON action_commits TO memory_app;

-- 17. prepared_actions (durable action preparation & idempotent commit state)
CREATE TABLE IF NOT EXISTS prepared_actions (
  tenant_id TEXT NOT NULL,
  prepared_action_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  action_kind TEXT NOT NULL,
  target_entity_ids_json TEXT NOT NULL,
  args_digest TEXT,
  context_receipt_id TEXT NOT NULL,
  context_receipt_hash TEXT NOT NULL,
  context_envelope_json TEXT,
  acl_revision_prepared BIGINT NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  memory_snapshot_id TEXT NOT NULL,
  preconditions_json TEXT NOT NULL,
  valid_until_ms BIGINT NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  status TEXT NOT NULL,
  action_receipt_id TEXT,
  created_at_ms BIGINT NOT NULL,
  finalized_at_ms BIGINT,
  PRIMARY KEY (tenant_id, prepared_action_id),
  UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_prepared_actions_tenant_subject
  ON prepared_actions (tenant_id, delegated_subject_id);
ALTER TABLE prepared_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE prepared_actions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON prepared_actions;
CREATE POLICY tenant_isolation ON prepared_actions USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON prepared_actions TO memory_app;

-- 18. agent_tasks
CREATE TABLE IF NOT EXISTS agent_tasks (
  tenant_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  base_snapshot_id TEXT NOT NULL,
  base_acl_revision BIGINT NOT NULL,
  status TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  closed_at BIGINT,
  PRIMARY KEY (tenant_id, task_id)
);
ALTER TABLE agent_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_tasks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON agent_tasks;
CREATE POLICY tenant_isolation ON agent_tasks USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON agent_tasks TO memory_app;

-- 18. task_proposals
CREATE TABLE IF NOT EXISTS task_proposals (
  tenant_id TEXT NOT NULL,
  proposal_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  predicate TEXT NOT NULL,
  value_json TEXT NOT NULL,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  episode_sha256 TEXT NOT NULL,
  span_start BIGINT,
  span_end BIGINT,
  extractor_id TEXT,
  confidence DOUBLE PRECISION NOT NULL,
  touches_guarded_predicate BOOLEAN NOT NULL DEFAULT FALSE,
  referenced_fact_ids_json TEXT NOT NULL,
  disposition TEXT NOT NULL,
  reason_code TEXT,
  created_at BIGINT NOT NULL,
  created_fact_id TEXT,
  quarantine_id TEXT,
  erased BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (tenant_id, proposal_id)
);
CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_task
  ON task_proposals (tenant_id, task_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_subject
  ON task_proposals (tenant_id, subject_id);
ALTER TABLE task_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE task_proposals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON task_proposals;
CREATE POLICY tenant_isolation ON task_proposals USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));
GRANT SELECT, INSERT, UPDATE ON task_proposals TO memory_app;
