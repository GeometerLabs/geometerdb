// Purpose: Embedded SQLite and PostgreSQL (+ FORCE ROW LEVEL SECURITY) ordered, versioned DDL definitions for all 17 tenant tables.
// Architectural layer: crates/geometerdb-sql (SQL schema & migrations).

/// Current latest schema version applied by `migrate_sqlite` and `apply_postgres_migrations`.
pub const LATEST_SCHEMA_VERSION: i32 = 4;

/// Canonical list of all 17 tenant-scoped tables in GeometerDB (`schema_migrations` is global metadata, not a tenant data table).
pub const ALL_TENANT_TABLES: [&str; 17] = [
    "taxonomies",
    "acl_grants",
    "entities",
    "facts_eavt",
    "associative_edges",
    "experience_log",
    "episodes",
    "quarantine",
    "subject_keys",
    "audit_chain",
    "acl_revisions",
    "snapshot_buckets",
    "snapshot_log",
    "action_commits",
    "prepared_actions",
    "agent_tasks",
    "task_proposals",
];

/// Standalone PostgreSQL schema + mandatory `FORCE ROW LEVEL SECURITY` migration SQL
/// (loaded verbatim from `migrations/0001_init_postgres_rls.sql` so embedded Rust migrations
/// and Docker/Helm deploy SQL can never diverge).
pub const POSTGRES_SCHEMA_SQL: &str = include_str!("../migrations/0001_init_postgres_rls.sql");

/// PostgreSQL v2 idempotent upgrade migration SQL (`migrations/0002_milestone1_2_upgrade.sql`).
pub const POSTGRES_MIGRATION_V2_SQL: &str =
    include_str!("../migrations/0002_milestone1_2_upgrade.sql");

/// PostgreSQL v3 idempotent upgrade migration SQL (`migrations/0003_action_intent_reconciliation_and_clocks.sql`).
pub const POSTGRES_MIGRATION_V3_SQL: &str =
    include_str!("../migrations/0003_action_intent_reconciliation_and_clocks.sql");

/// PostgreSQL v4 idempotent upgrade migration SQL (`migrations/0004_production_freshness_and_fts.sql`).
pub const POSTGRES_MIGRATION_V4_SQL: &str =
    include_str!("../migrations/0004_production_freshness_and_fts.sql");

/// Ordered, versioned PostgreSQL migrations applied sequentially by `apply_postgres_migrations`.
pub const POSTGRES_MIGRATIONS: &[(i32, &str, &str)] = &[
    (1, "0001_init_postgres_rls", POSTGRES_SCHEMA_SQL),
    (2, "0002_milestone1_2_upgrade", POSTGRES_MIGRATION_V2_SQL),
    (
        3,
        "0003_action_intent_reconciliation_and_clocks",
        POSTGRES_MIGRATION_V3_SQL,
    ),
    (
        4,
        "0004_production_freshness_and_fts",
        POSTGRES_MIGRATION_V4_SQL,
    ),
];

/// SQLite migration v1 (`0001_initial_v0_1_0_alpha`): base 16-table schema and v1 indexes.
/// Contains zero references to columns added in v2/v3 so it always executes safely against
/// an existing v0.1.0-alpha (`efdcebc`) SQLite database.
pub const SQLITE_MIGRATION_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS taxonomies (
  tenant_id TEXT NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  skeleton_json TEXT NOT NULL,
  node_count INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, taxonomy_snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_taxonomies_tenant_created
  ON taxonomies (tenant_id, created_at DESC);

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
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_acl_grants_tenant_principal
  ON acl_grants (tenant_id, principal_id, revoked_at);

CREATE TABLE IF NOT EXISTS entities (
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  canonical_name TEXT NOT NULL,
  aliases_json TEXT NOT NULL,
  taxonomy_node_uuid TEXT,
  branch_prefix_hex TEXT,
  entity_kind TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_name
  ON entities (tenant_id, canonical_name);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_branch
  ON entities (tenant_id, branch_prefix_hex);

CREATE TABLE IF NOT EXISTS facts_eavt (
  tenant_id TEXT NOT NULL,
  fact_id TEXT NOT NULL,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  entity_id TEXT NOT NULL,
  predicate TEXT NOT NULL,
  value_json TEXT,
  value_cipher BLOB,
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  episode_id TEXT,
  episode_sha256 TEXT,
  span_start INTEGER,
  span_end INTEGER,
  extractor_id TEXT,
  confidence REAL NOT NULL,
  valid_from INTEGER NOT NULL,
  valid_to INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL,
  superseded_at INTEGER NOT NULL,
  fact_digest TEXT NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, fact_id)
);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_active_lookup
  ON facts_eavt (tenant_id, entity_id, predicate, plane, superseded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_subject
  ON facts_eavt (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_branch
  ON facts_eavt (tenant_id, branch_prefix_hex);

CREATE TABLE IF NOT EXISTS associative_edges (
  tenant_id TEXT NOT NULL,
  edge_id TEXT NOT NULL,
  src_entity_id TEXT NOT NULL,
  dst_entity_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  weight REAL NOT NULL,
  fact_id TEXT,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  valid_from INTEGER NOT NULL,
  valid_to INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL,
  superseded_at INTEGER NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, edge_id)
);

CREATE INDEX IF NOT EXISTS idx_associative_edges_src_dst
  ON associative_edges (tenant_id, src_entity_id, dst_entity_id, superseded_at);

CREATE INDEX IF NOT EXISTS idx_associative_edges_subject
  ON associative_edges (tenant_id, subject_id);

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
  recorded_at INTEGER NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, experience_id)
);

CREATE INDEX IF NOT EXISTS idx_experience_log_session
  ON experience_log (tenant_id, session_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_experience_log_agent
  ON experience_log (tenant_id, agent_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_experience_log_subject
  ON experience_log (tenant_id, subject_id);

CREATE TABLE IF NOT EXISTS episodes (
  tenant_id TEXT NOT NULL,
  episode_id TEXT NOT NULL,
  episode_sha256 TEXT NOT NULL,
  source_uri TEXT NOT NULL,
  content_type TEXT NOT NULL,
  content_text TEXT,
  content_cipher BLOB,
  subject_ids_json TEXT NOT NULL,
  branch_prefix_hex TEXT,
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  recorded_at INTEGER NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, episode_id),
  UNIQUE (tenant_id, episode_sha256)
);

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
  solely_semantic INTEGER NOT NULL DEFAULT 0,
  episode_sha256 TEXT,
  span_start INTEGER,
  span_end INTEGER,
  extractor_id TEXT,
  branch_prefix_hex TEXT,
  created_at INTEGER NOT NULL,
  decided_at INTEGER,
  decided_by TEXT,
  decision_note TEXT,
  PRIMARY KEY (tenant_id, quarantine_id)
);

CREATE INDEX IF NOT EXISTS idx_quarantine_tenant_status
  ON quarantine (tenant_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS subject_keys (
  tenant_id TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  key_epoch INTEGER NOT NULL,
  wrapped_key BLOB,
  status TEXT NOT NULL CHECK (status IN ('active', 'destroyed')),
  created_at INTEGER NOT NULL,
  destroyed_at INTEGER,
  PRIMARY KEY (tenant_id, subject_id, key_epoch)
);

CREATE INDEX IF NOT EXISTS idx_subject_keys_tenant_status
  ON subject_keys (tenant_id, status, subject_id);

CREATE TABLE IF NOT EXISTS audit_chain (
  tenant_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  receipt_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  receipt_hash TEXT NOT NULL,
  prev_receipt_hash TEXT,
  envelope_json TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, seq),
  UNIQUE (tenant_id, receipt_id),
  UNIQUE (tenant_id, receipt_hash)
);

-- Phase 1: Scoped-read composite indexes (ADR 0002)
CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_subject_time
  ON facts_eavt (tenant_id, subject_id, erased, superseded_at, valid_from, valid_to, recorded_at);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_branch_time
  ON facts_eavt (tenant_id, erased, superseded_at, branch_prefix_hex, valid_from, valid_to, recorded_at);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_global_policy
  ON facts_eavt (tenant_id, superseded_at, branch_prefix_hex, valid_from, valid_to, recorded_at)
  WHERE subject_id IS NULL AND erased = 0;

CREATE INDEX IF NOT EXISTS idx_edges_tenant_src_time
  ON associative_edges (tenant_id, src_entity_id, erased, superseded_at, recorded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_edges_tenant_dst_time
  ON associative_edges (tenant_id, dst_entity_id, erased, superseded_at, recorded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_branch_id
  ON entities (tenant_id, branch_prefix_hex, entity_id);

-- 11. Monotonic per-tenant ACL revision counter (ADR 0002 / ADR 0003)
CREATE TABLE IF NOT EXISTS acl_revisions (
  tenant_id TEXT PRIMARY KEY,
  acl_revision INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

-- 12. Incremental 256-bucket Merkle snapshot state (ADR 0002)
CREATE TABLE IF NOT EXISTS snapshot_buckets (
  tenant_id TEXT NOT NULL,
  bucket_id INTEGER NOT NULL CHECK (bucket_id BETWEEN 0 AND 255),
  fact_digests_json TEXT NOT NULL,
  bucket_digest TEXT NOT NULL,
  active_count INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, bucket_id)
);

-- 13. Versioned snapshot checkpoints (O(1) live root read + historical replay)
CREATE TABLE IF NOT EXISTS snapshot_log (
  tenant_id TEXT NOT NULL,
  snapshot_seq INTEGER NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  incremental_root TEXT NOT NULL,
  active_fact_count INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, snapshot_seq)
);

CREATE INDEX IF NOT EXISTS idx_snapshot_log_tenant_recorded
  ON snapshot_log (tenant_id, recorded_at DESC, snapshot_seq DESC);

-- 14. Action-time precondition commit ledger (ADR 0003)
CREATE TABLE IF NOT EXISTS action_commits (
  tenant_id TEXT NOT NULL,
  receipt_id TEXT NOT NULL,
  context_receipt_id TEXT NOT NULL,
  context_receipt_hash TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  action_kind TEXT NOT NULL,
  target_entity_ids_json TEXT NOT NULL,
  acl_revision_prepared INTEGER NOT NULL,
  acl_revision_committed INTEGER NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  outcome TEXT NOT NULL,
  external_commit_ref TEXT,
  abort_reason TEXT,
  envelope_json TEXT NOT NULL,
  context_envelope_json TEXT,
  committed_at_ms INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_action_commits_tenant_time
  ON action_commits (tenant_id, committed_at_ms DESC);

-- 15. Task-scoped agent write sessions (ADR 0003)
CREATE TABLE IF NOT EXISTS agent_tasks (
  tenant_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  base_snapshot_id TEXT NOT NULL,
  base_acl_revision INTEGER NOT NULL,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  closed_at INTEGER,
  PRIMARY KEY (tenant_id, task_id)
);

-- 16. Task-scoped proposed writes awaiting re-validated merge (ADR 0003)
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
  span_start INTEGER,
  span_end INTEGER,
  extractor_id TEXT,
  confidence REAL NOT NULL,
  touches_guarded_predicate INTEGER NOT NULL DEFAULT 0,
  referenced_fact_ids_json TEXT NOT NULL,
  disposition TEXT NOT NULL,
  reason_code TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, proposal_id)
);

CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_task
  ON task_proposals (tenant_id, task_id, created_at ASC);
"#;

/// SQLite migration v2 (`0002_milestone1_2_actions_erasure_search`): creates `prepared_actions`
/// and v2 subject-scoped indexes after v2 columns have been ensured via `ensure_sqlite_column`.
pub const SQLITE_MIGRATION_V2_TABLES_AND_INDEXES_SQL: &str = r#"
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
  acl_revision_prepared INTEGER NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  memory_snapshot_id TEXT NOT NULL,
  preconditions_json TEXT NOT NULL,
  valid_until_ms INTEGER NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  status TEXT NOT NULL,
  action_receipt_id TEXT,
  created_at_ms INTEGER NOT NULL,
  finalized_at_ms INTEGER,
  PRIMARY KEY (tenant_id, prepared_action_id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_quarantine_tenant_subject
  ON quarantine (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_subject
  ON task_proposals (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_prepared_actions_tenant_subject
  ON prepared_actions (tenant_id, delegated_subject_id);
"#;

/// SQLite migration v3 (`0003_action_intent_reconciliation_and_clocks`): creates v3 indexes on
/// `action_commits` after v3 columns have been ensured via `ensure_sqlite_column`.
pub const SQLITE_MIGRATION_V3_INDEXES_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_action_commits_prepared
  ON action_commits (tenant_id, prepared_action_id);

CREATE INDEX IF NOT EXISTS idx_action_commits_supersedes
  ON action_commits (tenant_id, supersedes_receipt_id);
"#;

/// SQLite migration v4 (`0004_production_freshness_and_fts`): creates v4 freshness index on
/// `facts_eavt (tenant_id, recorded_at DESC)`.
pub const SQLITE_MIGRATION_V4_INDEXES_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_recorded
  ON facts_eavt (tenant_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_superseded
  ON facts_eavt (tenant_id, superseded_at DESC)
  WHERE superseded_at < 9007199254740991;
"#;

/// Complete fresh-install SQLite DDL for all 17 tenant-scoped tables, `schema_migrations`,
/// and all secondary indexes at `LATEST_SCHEMA_VERSION`.
///
/// Note: `SqliteStore::open_file` and `SqliteStore::open_in_memory` always execute ordered
/// versioned migrations (`migrate_sqlite`) rather than running this constant directly, so
/// existing databases from previous releases upgrade cleanly without column-order failures.
pub const SQLITE_SCHEMA_SQL: &str = r#"
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS taxonomies (
  tenant_id TEXT NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  skeleton_json TEXT NOT NULL,
  node_count INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, taxonomy_snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_taxonomies_tenant_created
  ON taxonomies (tenant_id, created_at DESC);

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
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_acl_grants_tenant_principal
  ON acl_grants (tenant_id, principal_id, revoked_at);

CREATE TABLE IF NOT EXISTS entities (
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  canonical_name TEXT NOT NULL,
  aliases_json TEXT NOT NULL,
  taxonomy_node_uuid TEXT,
  branch_prefix_hex TEXT,
  entity_kind TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_name
  ON entities (tenant_id, canonical_name);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_branch
  ON entities (tenant_id, branch_prefix_hex);

CREATE TABLE IF NOT EXISTS facts_eavt (
  tenant_id TEXT NOT NULL,
  fact_id TEXT NOT NULL,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  entity_id TEXT NOT NULL,
  predicate TEXT NOT NULL,
  value_json TEXT,
  value_cipher BLOB,
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  episode_id TEXT,
  episode_sha256 TEXT,
  span_start INTEGER,
  span_end INTEGER,
  extractor_id TEXT,
  confidence REAL NOT NULL,
  valid_from INTEGER NOT NULL,
  valid_to INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL,
  superseded_at INTEGER NOT NULL,
  fact_digest TEXT NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  search_text TEXT,
  PRIMARY KEY (tenant_id, fact_id)
);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_active_lookup
  ON facts_eavt (tenant_id, entity_id, predicate, plane, superseded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_subject
  ON facts_eavt (tenant_id, subject_id);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_branch
  ON facts_eavt (tenant_id, branch_prefix_hex);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_recorded
  ON facts_eavt (tenant_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_superseded
  ON facts_eavt (tenant_id, superseded_at DESC)
  WHERE superseded_at < 9007199254740991;

CREATE TABLE IF NOT EXISTS associative_edges (
  tenant_id TEXT NOT NULL,
  edge_id TEXT NOT NULL,
  src_entity_id TEXT NOT NULL,
  dst_entity_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  weight REAL NOT NULL,
  fact_id TEXT,
  plane TEXT NOT NULL CHECK (plane IN ('world', 'experience', 'observation', 'opinion')),
  authority_tier INTEGER NOT NULL CHECK (authority_tier BETWEEN 0 AND 4),
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  subject_id TEXT,
  branch_prefix_hex TEXT,
  valid_from INTEGER NOT NULL,
  valid_to INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL,
  superseded_at INTEGER NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, edge_id)
);

CREATE INDEX IF NOT EXISTS idx_associative_edges_src_dst
  ON associative_edges (tenant_id, src_entity_id, dst_entity_id, superseded_at);

CREATE INDEX IF NOT EXISTS idx_associative_edges_subject
  ON associative_edges (tenant_id, subject_id);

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
  recorded_at INTEGER NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, experience_id)
);

CREATE INDEX IF NOT EXISTS idx_experience_log_session
  ON experience_log (tenant_id, session_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_experience_log_agent
  ON experience_log (tenant_id, agent_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_experience_log_subject
  ON experience_log (tenant_id, subject_id);

CREATE TABLE IF NOT EXISTS episodes (
  tenant_id TEXT NOT NULL,
  episode_id TEXT NOT NULL,
  episode_sha256 TEXT NOT NULL,
  source_uri TEXT NOT NULL,
  content_type TEXT NOT NULL,
  content_text TEXT,
  content_cipher BLOB,
  subject_ids_json TEXT NOT NULL,
  branch_prefix_hex TEXT,
  sensitivity INTEGER NOT NULL CHECK (sensitivity BETWEEN 0 AND 4),
  recorded_at INTEGER NOT NULL,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, episode_id),
  UNIQUE (tenant_id, episode_sha256)
);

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
  solely_semantic INTEGER NOT NULL DEFAULT 0,
  episode_sha256 TEXT,
  span_start INTEGER,
  span_end INTEGER,
  extractor_id TEXT,
  branch_prefix_hex TEXT,
  created_at INTEGER NOT NULL,
  decided_at INTEGER,
  decided_by TEXT,
  decision_note TEXT,
  subject_id TEXT,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, quarantine_id)
);

CREATE INDEX IF NOT EXISTS idx_quarantine_tenant_status
  ON quarantine (tenant_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_quarantine_tenant_subject
  ON quarantine (tenant_id, subject_id);

CREATE TABLE IF NOT EXISTS subject_keys (
  tenant_id TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  key_epoch INTEGER NOT NULL,
  wrapped_key BLOB,
  status TEXT NOT NULL CHECK (status IN ('active', 'destroyed')),
  created_at INTEGER NOT NULL,
  destroyed_at INTEGER,
  PRIMARY KEY (tenant_id, subject_id, key_epoch)
);

CREATE INDEX IF NOT EXISTS idx_subject_keys_tenant_status
  ON subject_keys (tenant_id, status, subject_id);

CREATE TABLE IF NOT EXISTS audit_chain (
  tenant_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  receipt_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  receipt_hash TEXT NOT NULL,
  prev_receipt_hash TEXT,
  envelope_json TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, seq),
  UNIQUE (tenant_id, receipt_id),
  UNIQUE (tenant_id, receipt_hash)
);

-- Phase 1: Scoped-read composite indexes (ADR 0002)
CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_subject_time
  ON facts_eavt (tenant_id, subject_id, erased, superseded_at, valid_from, valid_to, recorded_at);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_branch_time
  ON facts_eavt (tenant_id, erased, superseded_at, branch_prefix_hex, valid_from, valid_to, recorded_at);

CREATE INDEX IF NOT EXISTS idx_facts_eavt_tenant_global_policy
  ON facts_eavt (tenant_id, superseded_at, branch_prefix_hex, valid_from, valid_to, recorded_at)
  WHERE subject_id IS NULL AND erased = 0;

CREATE INDEX IF NOT EXISTS idx_edges_tenant_src_time
  ON associative_edges (tenant_id, src_entity_id, erased, superseded_at, recorded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_edges_tenant_dst_time
  ON associative_edges (tenant_id, dst_entity_id, erased, superseded_at, recorded_at, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_entities_tenant_branch_id
  ON entities (tenant_id, branch_prefix_hex, entity_id);

-- 11. Monotonic per-tenant ACL revision counter (ADR 0002 / ADR 0003)
CREATE TABLE IF NOT EXISTS acl_revisions (
  tenant_id TEXT PRIMARY KEY,
  acl_revision INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

-- 12. Incremental 256-bucket Merkle snapshot state (ADR 0002)
CREATE TABLE IF NOT EXISTS snapshot_buckets (
  tenant_id TEXT NOT NULL,
  bucket_id INTEGER NOT NULL CHECK (bucket_id BETWEEN 0 AND 255),
  fact_digests_json TEXT NOT NULL,
  bucket_digest TEXT NOT NULL,
  active_count INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, bucket_id)
);

-- 13. Versioned snapshot checkpoints (O(1) live root read + historical replay)
CREATE TABLE IF NOT EXISTS snapshot_log (
  tenant_id TEXT NOT NULL,
  snapshot_seq INTEGER NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  incremental_root TEXT NOT NULL,
  active_fact_count INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, snapshot_seq)
);

CREATE INDEX IF NOT EXISTS idx_snapshot_log_tenant_recorded
  ON snapshot_log (tenant_id, recorded_at DESC, snapshot_seq DESC);

-- 14. Action-time precondition commit ledger (ADR 0003)
CREATE TABLE IF NOT EXISTS action_commits (
  tenant_id TEXT NOT NULL,
  receipt_id TEXT NOT NULL,
  context_receipt_id TEXT NOT NULL,
  context_receipt_hash TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  action_kind TEXT NOT NULL,
  target_entity_ids_json TEXT NOT NULL,
  acl_revision_prepared INTEGER NOT NULL,
  acl_revision_committed INTEGER NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  outcome TEXT NOT NULL,
  external_commit_ref TEXT,
  abort_reason TEXT,
  envelope_json TEXT NOT NULL,
  context_envelope_json TEXT,
  committed_at_ms INTEGER NOT NULL,
  prepared_action_id TEXT,
  received_at_ms INTEGER,
  executed_at_ms INTEGER,
  clock_source TEXT,
  supersedes_receipt_id TEXT,
  PRIMARY KEY (tenant_id, receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_action_commits_tenant_time
  ON action_commits (tenant_id, committed_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_action_commits_prepared
  ON action_commits (tenant_id, prepared_action_id);

CREATE INDEX IF NOT EXISTS idx_action_commits_supersedes
  ON action_commits (tenant_id, supersedes_receipt_id);

-- 15. Durable prepared-action ledger for atomic idempotent commits & reconciliation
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
  acl_revision_prepared INTEGER NOT NULL,
  taxonomy_snapshot_id TEXT NOT NULL,
  memory_snapshot_id TEXT NOT NULL,
  preconditions_json TEXT NOT NULL,
  valid_until_ms INTEGER NOT NULL,
  source_enforcement_mode TEXT NOT NULL,
  status TEXT NOT NULL,
  action_receipt_id TEXT,
  created_at_ms INTEGER NOT NULL,
  finalized_at_ms INTEGER,
  intent_digest TEXT,
  authorized_facts_json TEXT,
  reconciled_receipt_id TEXT,
  PRIMARY KEY (tenant_id, prepared_action_id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prepared_actions_tenant_subject
  ON prepared_actions (tenant_id, delegated_subject_id);

-- 16. Task-scoped agent write sessions (ADR 0003)
CREATE TABLE IF NOT EXISTS agent_tasks (
  tenant_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  delegated_subject_id TEXT,
  base_snapshot_id TEXT NOT NULL,
  base_acl_revision INTEGER NOT NULL,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  closed_at INTEGER,
  PRIMARY KEY (tenant_id, task_id)
);

-- 17. Task-scoped proposed writes awaiting re-validated merge (ADR 0003)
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
  span_start INTEGER,
  span_end INTEGER,
  extractor_id TEXT,
  confidence REAL NOT NULL,
  touches_guarded_predicate INTEGER NOT NULL DEFAULT 0,
  referenced_fact_ids_json TEXT NOT NULL,
  disposition TEXT NOT NULL,
  reason_code TEXT,
  created_at INTEGER NOT NULL,
  created_fact_id TEXT,
  quarantine_id TEXT,
  erased INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, proposal_id)
);

CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_task
  ON task_proposals (tenant_id, task_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_task_proposals_tenant_subject
  ON task_proposals (tenant_id, subject_id);
"#;
