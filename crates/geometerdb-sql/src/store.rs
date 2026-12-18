// Purpose: `GeometerSqlStore` trait and thread-safe `SqliteStore` implementation for bitemporal EAVT persistence.
// Architectural layer: crates/geometerdb-sql (SQLite persistence backend).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use geometerdb_core::bitemporal::{validate_window, BitemporalError, INFINITY_TS};
use geometerdb_core::incremental_snapshot::{
    bucket_index_for_fact_id, compute_bucket_digest, compute_incremental_snapshot_root,
    empty_bucket_digest, SNAPSHOT_BUCKET_COUNT,
};
use geometerdb_core::receipt::receipt_envelope_hash;
use geometerdb_core::task::{MergeDisposition, TaskStatus};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Row, ToSql, Transaction};
use serde_json::Value;

use crate::models::{
    action_outcome_as_str, action_outcome_from_str, authority_from_i64, clock_source_from_opt_json,
    clock_source_to_opt_json, conditional_write_as_str, conditional_write_from_str, effect_as_str,
    effect_from_str, i64_to_u64, json_contains_subject_id, merge_disposition_as_str,
    merge_disposition_from_str, opt_i64_to_u64, opt_u64_to_i64, plane_from_str,
    prepared_action_matches_intent, sensitivity_from_i64, task_status_as_str, task_status_from_str,
    u64_to_i64, validate_audit_prev_hash, ActionCommitTxOutcome, ActionReconcileTxOutcome,
    AuditChainEntry, FactQueryFilter, PostgresPoolStats, PreparedActionStatus, QuarantineItem,
    QuarantineKind, QuarantineStatus, ScopedFactQuery, SnapshotState, StoreError, StoredAclGrant,
    StoredActionCommit, StoredAgentTask, StoredEdge, StoredEntity, StoredEpisode, StoredExperience,
    StoredFact, StoredPreparedAction, StoredTaskProposal, StoredTaxonomy, SubjectKeyRecord,
    SubjectKeyStatus, SubjectResidualCounts, TaskMergeItemWrite, TenantFreshnessToken,
};
use crate::schema::{
    SQLITE_MIGRATION_V1_SQL, SQLITE_MIGRATION_V2_TABLES_AND_INDEXES_SQL,
    SQLITE_MIGRATION_V3_INDEXES_SQL, SQLITE_MIGRATION_V4_INDEXES_SQL,
};

/// Synchronous persistence interface for GeometerDB's 17 tenant-scoped SQL tables.
pub trait GeometerSqlStore: Send + Sync {
    // 1. Taxonomies
    fn save_taxonomy(&self, record: &StoredTaxonomy) -> Result<(), StoreError>;
    fn get_latest_taxonomy(&self, tenant_id: &str) -> Result<Option<StoredTaxonomy>, StoreError>;

    // 2. ACL Grants
    fn upsert_acl_grant(&self, grant: &StoredAclGrant) -> Result<(), StoreError>;
    fn revoke_acl_grant(
        &self,
        tenant_id: &str,
        rule_id: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError>;
    fn list_acl_grants(
        &self,
        tenant_id: &str,
        principal_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<StoredAclGrant>, StoreError>;

    // 3. Entities
    fn upsert_entity(&self, entity: &StoredEntity) -> Result<(), StoreError>;
    fn get_entity(&self, tenant_id: &str, entity_id: &str) -> Result<Option<StoredEntity>, StoreError>;
    fn list_entities(&self, tenant_id: &str) -> Result<Vec<StoredEntity>, StoreError>;
    fn find_entity_by_alias(
        &self,
        tenant_id: &str,
        alias_or_name: &str,
    ) -> Result<Option<StoredEntity>, StoreError>;

    // 4. Bitemporal Facts (EAVT)
    fn insert_fact(&self, fact: &StoredFact) -> Result<(), StoreError>;
    fn supersede_fact(
        &self,
        tenant_id: &str,
        fact_id: &str,
        superseded_at: i64,
    ) -> Result<bool, StoreError>;
    fn get_active_world_fact(
        &self,
        tenant_id: &str,
        entity_id: &str,
        predicate: &str,
        as_of: i64,
    ) -> Result<Option<StoredFact>, StoreError>;
    fn query_facts(
        &self,
        tenant_id: &str,
        filter: &FactQueryFilter,
    ) -> Result<Vec<StoredFact>, StoreError>;

    /// Trusted local inspection only. Includes superseded versions but never erased rows.
    fn fact_history(&self, _tenant_id: &str, _limit: u32) -> Result<Vec<StoredFact>, StoreError> {
        Err(StoreError::InvalidData("history unavailable for this backend".into()))
    }

    // 5. Associative Edges
    fn insert_edge(&self, edge: &StoredEdge) -> Result<(), StoreError>;
    fn list_edges(
        &self,
        tenant_id: &str,
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError>;

    // 6. Experience Log
    fn append_experience(&self, exp: &StoredExperience) -> Result<(), StoreError>;
    fn list_experience(
        &self,
        tenant_id: &str,
        session_or_agent: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredExperience>, StoreError>;

    // 7. Episodes
    fn insert_episode(&self, ep: &StoredEpisode) -> Result<(), StoreError>;
    fn get_episode(
        &self,
        tenant_id: &str,
        episode_id: &str,
    ) -> Result<Option<StoredEpisode>, StoreError>;
    fn list_episodes(&self, tenant_id: &str) -> Result<Vec<StoredEpisode>, StoreError>;

    // 8. Quarantine
    fn insert_quarantine(&self, item: &QuarantineItem) -> Result<(), StoreError>;
    fn list_quarantine(
        &self,
        tenant_id: &str,
        status: Option<QuarantineStatus>,
    ) -> Result<Vec<QuarantineItem>, StoreError>;
    fn get_quarantine(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
    ) -> Result<Option<QuarantineItem>, StoreError>;
    fn update_quarantine_decision(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
        new_status: QuarantineStatus,
        decided_by: &str,
        decided_at: i64,
        decision_note: Option<&str>,
    ) -> Result<bool, StoreError>;

    // 9. Subject Keys & Cryptographic Erasure Purge
    fn upsert_subject_key(&self, record: &SubjectKeyRecord) -> Result<(), StoreError>;
    fn get_active_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<Option<SubjectKeyRecord>, StoreError>;
    fn destroy_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
        destroyed_at: i64,
    ) -> Result<Option<u64>, StoreError>;
    fn list_destroyed_subjects(&self, tenant_id: &str) -> Result<Vec<String>, StoreError>;
    fn purge_subject_records(&self, tenant_id: &str, subject_id: &str) -> Result<u64, StoreError>;
    fn count_subject_residual_payloads(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<SubjectResidualCounts, StoreError>;

    // 10. Audit Receipt Chain
    fn append_audit_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        kind: &str,
        envelope_json: &Value,
        recorded_at: i64,
    ) -> Result<AuditChainEntry, StoreError>;
    fn latest_audit_hash(&self, tenant_id: &str) -> Result<Option<String>, StoreError>;
    fn list_audit_chain(&self, tenant_id: &str) -> Result<Vec<AuditChainEntry>, StoreError>;
    fn get_receipt_by_id(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<AuditChainEntry>, StoreError>;

    // 11. Phase 1: Scoped Reads, Incremental Snapshots & Monotonic ACL Revision (ADR 0002)
    fn get_fact_by_id(
        &self,
        tenant_id: &str,
        fact_id: &str,
    ) -> Result<Option<StoredFact>, StoreError>;
    fn query_facts_scoped(
        &self,
        tenant_id: &str,
        filter: &ScopedFactQuery,
    ) -> Result<Vec<StoredFact>, StoreError>;
    fn get_entities_by_ids(
        &self,
        tenant_id: &str,
        entity_ids: &[String],
    ) -> Result<Vec<StoredEntity>, StoreError>;
    fn list_entities_in_branch_ranges(
        &self,
        tenant_id: &str,
        ranges: &[(String, String)],
        include_unbranched: bool,
    ) -> Result<Vec<StoredEntity>, StoreError>;
    fn list_edges_for_entities(
        &self,
        tenant_id: &str,
        seed_entity_ids: &[String],
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError>;
    fn get_acl_revision(&self, tenant_id: &str) -> Result<u64, StoreError>;
    fn get_current_snapshot(&self, tenant_id: &str) -> Result<Option<SnapshotState>, StoreError>;
    fn get_snapshot_as_of(
        &self,
        tenant_id: &str,
        recorded_as_of: i64,
    ) -> Result<Option<SnapshotState>, StoreError>;

    // 14. Phase 2: Action-Time Precondition Commit Ledger & Durable Prepared Actions (ADR 0003)
    fn insert_action_commit(&self, commit: &StoredActionCommit) -> Result<(), StoreError>;
    fn get_action_commit(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<StoredActionCommit>, StoreError>;
    fn list_action_commits(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredActionCommit>, StoreError>;
    fn insert_prepared_action(
        &self,
        prepared: &StoredPreparedAction,
    ) -> Result<StoredPreparedAction, StoreError>;
    fn get_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError>;
    fn get_prepared_action_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError>;
    fn commit_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionCommitTxOutcome, StoreError>;
    fn reconcile_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionReconcileTxOutcome, StoreError>;
    fn list_action_commits_for_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Vec<StoredActionCommit>, StoreError>;

    // 15. Phase 3: Task-Scoped Agent Writes & Re-Validated Merge (ADR 0003)
    fn create_task(&self, task: &StoredAgentTask) -> Result<(), StoreError>;
    fn get_task(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Option<StoredAgentTask>, StoreError>;
    fn update_task_status(
        &self,
        tenant_id: &str,
        task_id: &str,
        status: TaskStatus,
        closed_at: Option<i64>,
    ) -> Result<bool, StoreError>;
    fn insert_task_proposal(&self, proposal: &StoredTaskProposal) -> Result<(), StoreError>;
    fn list_task_proposals(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Vec<StoredTaskProposal>, StoreError>;
    fn update_task_proposal_disposition(
        &self,
        tenant_id: &str,
        proposal_id: &str,
        disposition: MergeDisposition,
        reason_code: Option<&str>,
    ) -> Result<bool, StoreError>;
    fn merge_task_atomic(
        &self,
        tenant_id: &str,
        task_id: &str,
        final_status: TaskStatus,
        closed_at: i64,
        items: &[TaskMergeItemWrite],
    ) -> Result<Vec<StoredTaskProposal>, StoreError>;

    // 16. Multi-Tenant Discovery (Index Hydration), Freshness & Schema Versioning
    fn list_tenants(&self) -> Result<Vec<String>, StoreError>;
    fn current_schema_version(&self) -> Result<i32, StoreError>;

    /// Return a lightweight per-tenant freshness token for cross-node index invalidation checks.
    fn tenant_freshness_token(&self, tenant_id: &str) -> Result<TenantFreshnessToken, StoreError> {
        let snap = self.get_current_snapshot(tenant_id)?;
        let destroyed = self.list_destroyed_subjects(tenant_id)?;
        let (snapshot_seq, snapshot_root, latest_fact_recorded_at) = match snap {
            Some(s) => (
                u64::try_from(s.snapshot_seq).unwrap_or(0),
                s.incremental_root,
                s.updated_at,
            ),
            None => (0, String::new(), 0),
        };
        Ok(TenantFreshnessToken {
            snapshot_seq,
            snapshot_root,
            destroyed_subject_count: destroyed.len() as u64,
            latest_fact_recorded_at,
            latest_fact_superseded_at: 0,
        })
    }

    /// Return facts inserted (`recorded_at >= min_recorded_at`) or superseded
    /// (`superseded_at >= min_superseded_at AND superseded_at < INFINITY_TS`) for incremental
    /// multi-replica BM25 synchronization. Returns `Ok(None)` if the backend does not support
    /// incremental deltas (prompting a full tenant re-hydration).
    fn list_fact_deltas_since(
        &self,
        _tenant_id: &str,
        _min_recorded_at: i64,
        _min_superseded_at: i64,
    ) -> Result<Option<Vec<StoredFact>>, StoreError> {
        Ok(None)
    }

    /// Insert a batch of facts in a single transaction (overridden with single-tx batching on
    /// SQLite and PostgreSQL; default loops `insert_fact`).
    fn insert_facts_batch_tx(&self, facts: &[StoredFact]) -> Result<(), StoreError> {
        for f in facts {
            self.insert_fact(f)?;
        }
        Ok(())
    }

    /// Return PostgreSQL connection pool statistics when backed by a pooled Postgres store.
    fn pool_stats(&self) -> Option<PostgresPoolStats> {
        None
    }
}

fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn ensure_sqlite_column(
    tx: &Transaction<'_>,
    table: &str,
    col: &str,
    col_def: &str,
) -> Result<(), StoreError> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = tx.prepare(&pragma)?;
    let existing = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut found = false;
    for item in existing {
        if item? == col {
            found = true;
            break;
        }
    }
    drop(stmt);
    if !found {
        let alter = format!("ALTER TABLE {table} ADD COLUMN {col} {col_def}");
        tx.execute_batch(&alter)?;
    }
    Ok(())
}

/// Apply all pending ordered, versioned SQLite schema migrations (`1 -> 2 -> 3 -> 4`) atomically,
/// upgrading databases from previous releases (including v0.1.0-alpha 16-table SQLite files)
/// without disturbing existing rows.
pub fn migrate_sqlite(conn: &mut Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
           version INTEGER PRIMARY KEY,
           name TEXT NOT NULL,
           applied_at_ms INTEGER NOT NULL
         );",
    )?;

    let applied_versions: BTreeSet<i32> = {
        let mut stmt = conn.prepare("SELECT version FROM schema_migrations")?;
        let rows = stmt.query_map([], |r| r.get::<_, i32>(0))?;
        let mut set = BTreeSet::new();
        for row in rows {
            set.insert(row?);
        }
        set
    };

    if !applied_versions.contains(&1) {
        let tx = conn.transaction()?;
        tx.execute_batch(SQLITE_MIGRATION_V1_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            params![1i32, "0001_initial_v0_1_0_alpha", current_unix_ms()],
        )?;
        tx.commit()?;
    }

    if !applied_versions.contains(&2) {
        let tx = conn.transaction()?;
        ensure_sqlite_column(&tx, "facts_eavt", "search_text", "TEXT")?;
        ensure_sqlite_column(&tx, "quarantine", "subject_id", "TEXT")?;
        ensure_sqlite_column(&tx, "quarantine", "erased", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_sqlite_column(&tx, "task_proposals", "created_fact_id", "TEXT")?;
        ensure_sqlite_column(&tx, "task_proposals", "quarantine_id", "TEXT")?;
        ensure_sqlite_column(&tx, "task_proposals", "erased", "INTEGER NOT NULL DEFAULT 0")?;
        tx.execute_batch(SQLITE_MIGRATION_V2_TABLES_AND_INDEXES_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            params![
                2i32,
                "0002_milestone1_2_actions_erasure_search",
                current_unix_ms()
            ],
        )?;
        tx.commit()?;
    }

    if !applied_versions.contains(&3) {
        let tx = conn.transaction()?;
        ensure_sqlite_column(&tx, "prepared_actions", "intent_digest", "TEXT")?;
        ensure_sqlite_column(&tx, "prepared_actions", "authorized_facts_json", "TEXT")?;
        ensure_sqlite_column(&tx, "prepared_actions", "reconciled_receipt_id", "TEXT")?;
        ensure_sqlite_column(&tx, "action_commits", "prepared_action_id", "TEXT")?;
        ensure_sqlite_column(&tx, "action_commits", "received_at_ms", "INTEGER")?;
        ensure_sqlite_column(&tx, "action_commits", "executed_at_ms", "INTEGER")?;
        ensure_sqlite_column(&tx, "action_commits", "clock_source", "TEXT")?;
        ensure_sqlite_column(&tx, "action_commits", "supersedes_receipt_id", "TEXT")?;
        tx.execute_batch(SQLITE_MIGRATION_V3_INDEXES_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            params![
                3i32,
                "0003_action_intent_reconciliation_and_clocks",
                current_unix_ms()
            ],
        )?;
        tx.commit()?;
    }

    if !applied_versions.contains(&4) {
        let tx = conn.transaction()?;
        tx.execute_batch(SQLITE_MIGRATION_V4_INDEXES_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            params![4i32, "0004_production_freshness_and_fts", current_unix_ms()],
        )?;
        tx.commit()?;
    }

    Ok(())
}

/// Thread-safe embedded SQLite implementation of `GeometerSqlStore` (WAL mode + `foreign_keys = ON`).
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

impl SqliteStore {
    /// Open (or create) a file-backed SQLite database in WAL mode and apply ordered versioned migrations.
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let mut conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        migrate_sqlite(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an isolated in-memory SQLite database initialized via ordered versioned migrations.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        migrate_sqlite(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Return the highest applied migration version recorded in `schema_migrations`, or `0`.
    pub fn current_schema_version(&self) -> Result<i32, StoreError> {
        let conn = self.conn.lock();
        sqlite_current_schema_version(&conn)
    }

    /// Acquire the underlying mutex-guarded SQLite connection for atomic multi-statement workflows.
    pub(crate) fn lock_conn(&self) -> parking_lot::MutexGuard<'_, Connection> {
        self.conn.lock()
    }

    /// Execute a read-only SQLite closure against the underlying connection (used by benchmark baselines).
    pub fn with_connection<R>(&self, f: impl FnOnce(&Connection) -> R) -> R {
        let conn = self.conn.lock();
        f(&conn)
    }

    /// Insert a batch of facts in a single atomic transaction and update incremental snapshot buckets once.
    pub fn insert_facts_batch(&self, facts: &[StoredFact]) -> Result<(), StoreError> {
        if facts.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let mut by_tenant: BTreeMap<String, (Vec<(String, String)>, i64)> = BTreeMap::new();
        for fact in facts {
            insert_fact_raw_with_conn(&tx, fact)?;
            if !fact.erased && fact.superseded_at == INFINITY_TS {
                let entry = by_tenant
                    .entry(fact.tenant_id.clone())
                    .or_insert_with(|| (Vec::new(), fact.recorded_at));
                entry.0.push((fact.fact_id.clone(), fact.fact_digest.clone()));
                if fact.recorded_at > entry.1 {
                    entry.1 = fact.recorded_at;
                }
            }
        }
        for (tenant_id, (added, max_ts)) in by_tenant {
            let added_refs: Vec<(&str, &str)> = added
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            apply_snapshot_delta_with_conn(&tx, &tenant_id, &added_refs, &[], max_ts)?;
        }
        tx.commit()?;
        Ok(())
    }
}

impl GeometerSqlStore for SqliteStore {
    fn save_taxonomy(&self, record: &StoredTaxonomy) -> Result<(), StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let node_count = i64::try_from(record.node_count)
            .map_err(|_| StoreError::InvalidData("node_count exceeds i64::MAX".into()))?;
        tx.execute(
            "INSERT OR IGNORE INTO taxonomies
             (tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.tenant_id,
                record.taxonomy_snapshot_id,
                record.skeleton_json,
                node_count,
                record.created_at,
            ],
        )?;
        apply_snapshot_delta_with_conn(&tx, &record.tenant_id, &[], &[], record.created_at)?;
        tx.commit()?;
        Ok(())
    }

    fn get_latest_taxonomy(&self, tenant_id: &str) -> Result<Option<StoredTaxonomy>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at
             FROM taxonomies
             WHERE tenant_id = ?1
             ORDER BY created_at DESC, taxonomy_snapshot_id DESC
             LIMIT 1",
        )?;
        let row_opt = stmt
            .query_row(params![tenant_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .optional()?;
        match row_opt {
            None => Ok(None),
            Some((tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at)) => {
                let node_count = usize::try_from(node_count)
                    .map_err(|_| StoreError::InvalidData(format!("negative node_count: {node_count}")))?;
                Ok(Some(StoredTaxonomy {
                    tenant_id,
                    taxonomy_snapshot_id,
                    skeleton_json,
                    node_count,
                    created_at,
                }))
            }
        }
    }

    fn upsert_acl_grant(&self, grant: &StoredAclGrant) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        let operations_json = serde_json::to_string(&grant.operations)?;
        let roles_json = serde_json::to_string(&grant.roles)?;
        let allowed_planes_json = serde_json::to_string(&grant.allowed_planes)?;
        let allowed_blocks_json = serde_json::to_string(&grant.allowed_blocks)?;
        conn.execute(
            "INSERT INTO acl_grants (
                tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                effect, max_sensitivity, operations_json, roles_json,
                allowed_planes_json, allowed_blocks_json, subject_scope,
                revoked_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT (tenant_id, rule_id) DO UPDATE SET
                principal_id = excluded.principal_id,
                branch_prefix_hex = excluded.branch_prefix_hex,
                branch_label = excluded.branch_label,
                effect = excluded.effect,
                max_sensitivity = excluded.max_sensitivity,
                operations_json = excluded.operations_json,
                roles_json = excluded.roles_json,
                allowed_planes_json = excluded.allowed_planes_json,
                allowed_blocks_json = excluded.allowed_blocks_json,
                subject_scope = excluded.subject_scope,
                revoked_at = excluded.revoked_at",
            params![
                grant.tenant_id,
                grant.rule_id,
                grant.principal_id,
                grant.branch_prefix_hex,
                grant.branch_label,
                effect_as_str(grant.effect),
                i64::from(grant.max_sensitivity.rank()),
                operations_json,
                roles_json,
                allowed_planes_json,
                allowed_blocks_json,
                grant.subject_scope,
                grant.revoked_at,
                grant.created_at,
            ],
        )?;
        bump_acl_revision_with_conn(&conn, &grant.tenant_id, grant.revoked_at.unwrap_or(grant.created_at))?;
        Ok(())
    }

    fn revoke_acl_grant(
        &self,
        tenant_id: &str,
        rule_id: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock();
        let changed = conn.execute(
            "UPDATE acl_grants
             SET revoked_at = ?1
             WHERE tenant_id = ?2 AND rule_id = ?3 AND revoked_at IS NULL",
            params![revoked_at, tenant_id, rule_id],
        )?;
        if changed > 0 {
            bump_acl_revision_with_conn(&conn, tenant_id, revoked_at)?;
        }
        Ok(changed > 0)
    }

    fn list_acl_grants(
        &self,
        tenant_id: &str,
        principal_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<StoredAclGrant>, StoreError> {
        let conn = self.conn.lock();
        let mut sql = String::from(
            "SELECT tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                    effect, max_sensitivity, operations_json, roles_json,
                    allowed_planes_json, allowed_blocks_json, subject_scope,
                    revoked_at, created_at
             FROM acl_grants
             WHERE tenant_id = ?",
        );
        let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(tenant_id.to_string())];
        if let Some(pid) = principal_id {
            sql.push_str(" AND principal_id = ?");
            bind.push(Box::new(pid.to_string()));
        }
        if !include_revoked {
            sql.push_str(" AND revoked_at IS NULL");
        }
        sql.push_str(" ORDER BY created_at ASC, rule_id ASC");

        let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(refs.as_slice(), decode_acl_grant_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn upsert_entity(&self, entity: &StoredEntity) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        let aliases_json = serde_json::to_string(&entity.aliases)?;
        conn.execute(
            "INSERT INTO entities (
                tenant_id, entity_id, canonical_name, aliases_json,
                taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (tenant_id, entity_id) DO UPDATE SET
                canonical_name = excluded.canonical_name,
                aliases_json = excluded.aliases_json,
                taxonomy_node_uuid = excluded.taxonomy_node_uuid,
                branch_prefix_hex = excluded.branch_prefix_hex,
                entity_kind = excluded.entity_kind",
            params![
                entity.tenant_id,
                entity.entity_id,
                entity.canonical_name,
                aliases_json,
                entity.taxonomy_node_uuid,
                entity.branch_prefix_hex,
                entity.entity_kind,
                entity.created_at,
            ],
        )?;
        Ok(())
    }

    fn get_entity(
        &self,
        tenant_id: &str,
        entity_id: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                    taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
             FROM entities
             WHERE tenant_id = ?1 AND entity_id = ?2",
        )?;
        match stmt
            .query_row(params![tenant_id, entity_id], decode_entity_row)
            .optional()?
        {
            None => Ok(None),
            Some(res) => Ok(Some(res?)),
        }
    }

    fn list_entities(&self, tenant_id: &str) -> Result<Vec<StoredEntity>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                    taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
             FROM entities
             WHERE tenant_id = ?1
             ORDER BY entity_id ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id], decode_entity_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn find_entity_by_alias(
        &self,
        tenant_id: &str,
        alias_or_name: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        let all = self.list_entities(tenant_id)?;
        // First pass: exact case-sensitive match on canonical_name or alias.
        for ent in &all {
            if ent.canonical_name == alias_or_name
                || ent.aliases.iter().any(|a| a == alias_or_name)
            {
                return Ok(Some(ent.clone()));
            }
        }
        // Second pass: case-insensitive match.
        let needle_lc = alias_or_name.to_lowercase();
        for ent in all {
            if ent.canonical_name.to_lowercase() == needle_lc
                || ent.aliases.iter().any(|a| a.to_lowercase() == needle_lc)
            {
                return Ok(Some(ent));
            }
        }
        Ok(None)
    }

    fn insert_fact(&self, fact: &StoredFact) -> Result<(), StoreError> {
        validate_window(&fact.bitemporal_window())?;
        let conn = self.conn.lock();
        insert_fact_with_conn(&conn, fact)
    }

    fn supersede_fact(
        &self,
        tenant_id: &str,
        fact_id: &str,
        superseded_at: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock();
        supersede_fact_with_conn(&conn, tenant_id, fact_id, superseded_at)
    }

    fn get_active_world_fact(
        &self,
        tenant_id: &str,
        entity_id: &str,
        predicate: &str,
        as_of: i64,
    ) -> Result<Option<StoredFact>, StoreError> {
        let conn = self.conn.lock();
        get_active_world_fact_with_conn(&conn, tenant_id, entity_id, predicate, as_of)
    }

    fn fact_history(&self, tenant_id: &str, limit: u32) -> Result<Vec<StoredFact>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased, search_text
             FROM facts_eavt
             WHERE tenant_id = ? AND erased = 0
             ORDER BY recorded_at DESC, fact_id ASC LIMIT ?")?;
        let rows = stmt.query_map(rusqlite::params![tenant_id, limit], decode_fact_row)?;
        rows.map(|r| r?).collect()
    }

    fn query_facts(
        &self,
        tenant_id: &str,
        filter: &FactQueryFilter,
    ) -> Result<Vec<StoredFact>, StoreError> {
        let conn = self.conn.lock();
        let mut sql = String::from(
            "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased, search_text
             FROM facts_eavt
             WHERE tenant_id = ? AND erased = 0
               AND valid_from <= ? AND ? < valid_to",
        );
        let mut bind: Vec<Box<dyn ToSql>> = vec![
            Box::new(tenant_id.to_string()),
            Box::new(filter.as_of),
            Box::new(filter.as_of),
        ];

        match filter.recorded_as_of {
            None => {
                sql.push_str(" AND superseded_at = ?");
                bind.push(Box::new(INFINITY_TS));
            }
            Some(rec_at) => {
                sql.push_str(" AND recorded_at <= ? AND ? < superseded_at");
                bind.push(Box::new(rec_at));
                bind.push(Box::new(rec_at));
            }
        }

        if let Some(ref planes) = filter.planes {
            if planes.is_empty() {
                return Ok(Vec::new());
            }
            let placeholders = vec!["?"; planes.len()].join(", ");
            sql.push_str(&format!(" AND plane IN ({placeholders})"));
            for plane in planes {
                bind.push(Box::new(plane.as_str().to_string()));
            }
        }

        if let Some(min_auth) = filter.min_authority {
            sql.push_str(" AND authority_tier >= ?");
            bind.push(Box::new(i64::from(min_auth.rank())));
        }

        if let Some(ref entity_id) = filter.entity_id {
            sql.push_str(" AND entity_id = ?");
            bind.push(Box::new(entity_id.clone()));
        }

        if let Some(ref predicate) = filter.predicate {
            sql.push_str(" AND predicate = ?");
            bind.push(Box::new(predicate.clone()));
        }

        if let Some(ref subject_id) = filter.subject_id {
            sql.push_str(" AND subject_id = ?");
            bind.push(Box::new(subject_id.clone()));
        }

        if let Some(ref prefix_hex) = filter.branch_prefix_hex {
            if !prefix_hex.is_empty() {
                sql.push_str(" AND branch_prefix_hex IS NOT NULL AND substr(branch_prefix_hex, 1, ?) = ?");
                let len_i64 = i64::try_from(prefix_hex.len())
                    .map_err(|_| StoreError::InvalidData("branch_prefix_hex length overflow".into()))?;
                bind.push(Box::new(len_i64));
                bind.push(Box::new(prefix_hex.clone()));
            }
        }

        sql.push_str(" ORDER BY authority_tier DESC, recorded_at DESC, fact_id ASC");

        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            let lim_i64 = i64::try_from(limit)
                .map_err(|_| StoreError::InvalidData("limit exceeds i64::MAX".into()))?;
            bind.push(Box::new(lim_i64));
        }

        let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(refs.as_slice(), decode_fact_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn insert_edge(&self, edge: &StoredEdge) -> Result<(), StoreError> {
        validate_window(&edge.bitemporal_window())?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO associative_edges (
                tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                valid_from, valid_to, recorded_at, superseded_at, erased
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16, ?17
             )",
            params![
                edge.tenant_id,
                edge.edge_id,
                edge.src_entity_id,
                edge.dst_entity_id,
                edge.relation,
                edge.weight,
                edge.fact_id,
                edge.plane.as_str(),
                i64::from(edge.authority_tier.rank()),
                i64::from(edge.sensitivity.rank()),
                edge.subject_id,
                edge.branch_prefix_hex,
                edge.valid_from,
                edge.valid_to,
                edge.recorded_at,
                edge.superseded_at,
                if edge.erased { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    fn list_edges(
        &self,
        tenant_id: &str,
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        let conn = self.conn.lock();
        let mut sql = String::from(
            "SELECT tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                    fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    valid_from, valid_to, recorded_at, superseded_at, erased
             FROM associative_edges
             WHERE tenant_id = ? AND erased = 0
               AND valid_from <= ? AND ? < valid_to",
        );
        let mut bind: Vec<Box<dyn ToSql>> = vec![
            Box::new(tenant_id.to_string()),
            Box::new(as_of),
            Box::new(as_of),
        ];
        match recorded_as_of {
            None => {
                sql.push_str(" AND superseded_at = ?");
                bind.push(Box::new(INFINITY_TS));
            }
            Some(rec_at) => {
                sql.push_str(" AND recorded_at <= ? AND ? < superseded_at");
                bind.push(Box::new(rec_at));
                bind.push(Box::new(rec_at));
            }
        }
        sql.push_str(" ORDER BY src_entity_id ASC, dst_entity_id ASC, edge_id ASC");

        let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(refs.as_slice(), decode_edge_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn append_experience(&self, exp: &StoredExperience) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        let details_str = exp
            .details_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        conn.execute(
            "INSERT INTO experience_log (
                tenant_id, experience_id, agent_id, session_id, action, outcome,
                guard_code, receipt_digest, subject_id, branch_prefix_hex,
                sensitivity, details_json, recorded_at, erased
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14
             )",
            params![
                exp.tenant_id,
                exp.experience_id,
                exp.agent_id,
                exp.session_id,
                exp.action,
                exp.outcome,
                exp.guard_code,
                exp.receipt_digest,
                exp.subject_id,
                exp.branch_prefix_hex,
                i64::from(exp.sensitivity.rank()),
                details_str,
                exp.recorded_at,
                if exp.erased { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    fn list_experience(
        &self,
        tenant_id: &str,
        session_or_agent: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredExperience>, StoreError> {
        let conn = self.conn.lock();
        let lim_i64 = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidData("limit exceeds i64::MAX".into()))?;
        let mut sql = String::from(
            "SELECT tenant_id, experience_id, agent_id, session_id, action, outcome,
                    guard_code, receipt_digest, subject_id, branch_prefix_hex,
                    sensitivity, details_json, recorded_at, erased
             FROM experience_log
             WHERE tenant_id = ? AND erased = 0",
        );
        let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(tenant_id.to_string())];
        if let Some(key) = session_or_agent {
            sql.push_str(" AND (session_id = ? OR agent_id = ?)");
            bind.push(Box::new(key.to_string()));
            bind.push(Box::new(key.to_string()));
        }
        sql.push_str(" ORDER BY recorded_at DESC, experience_id ASC LIMIT ?");
        bind.push(Box::new(lim_i64));

        let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(refs.as_slice(), decode_experience_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn insert_episode(&self, ep: &StoredEpisode) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        let subject_ids_json = serde_json::to_string(&ep.subject_ids)?;
        conn.execute(
            "INSERT INTO episodes (
                tenant_id, episode_id, episode_sha256, source_uri, content_type,
                content_text, content_cipher, subject_ids_json, branch_prefix_hex,
                sensitivity, recorded_at, erased
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9,
                ?10, ?11, ?12
             )",
            params![
                ep.tenant_id,
                ep.episode_id,
                ep.episode_sha256,
                ep.source_uri,
                ep.content_type,
                ep.content_text,
                ep.content_cipher,
                subject_ids_json,
                ep.branch_prefix_hex,
                i64::from(ep.sensitivity.rank()),
                ep.recorded_at,
                if ep.erased { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    fn get_episode(
        &self,
        tenant_id: &str,
        episode_id: &str,
    ) -> Result<Option<StoredEpisode>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, episode_id, episode_sha256, source_uri, content_type,
                    content_text, content_cipher, subject_ids_json, branch_prefix_hex,
                    sensitivity, recorded_at, erased
             FROM episodes
             WHERE tenant_id = ?1 AND episode_id = ?2",
        )?;
        match stmt
            .query_row(params![tenant_id, episode_id], decode_episode_row)
            .optional()?
        {
            None => Ok(None),
            Some(res) => Ok(Some(res?)),
        }
    }

    fn list_episodes(&self, tenant_id: &str) -> Result<Vec<StoredEpisode>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, episode_id, episode_sha256, source_uri, content_type,
                    content_text, content_cipher, subject_ids_json, branch_prefix_hex,
                    sensitivity, recorded_at, erased
             FROM episodes
             WHERE tenant_id = ?1 AND erased = 0
             ORDER BY recorded_at DESC, episode_id ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id], decode_episode_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn insert_quarantine(&self, item: &QuarantineItem) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        insert_quarantine_with_conn(&conn, item, false)?;
        Ok(())
    }

    fn list_quarantine(
        &self,
        tenant_id: &str,
        status: Option<QuarantineStatus>,
    ) -> Result<Vec<QuarantineItem>, StoreError> {
        let conn = self.conn.lock();
        let mut sql = String::from(
            "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                    proposed_fact_json, existing_fact_id, existing_value_json,
                    proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                    solely_semantic, episode_sha256, span_start, span_end,
                    extractor_id, branch_prefix_hex, created_at,
                    decided_at, decided_by, decision_note, subject_id, erased
             FROM quarantine
             WHERE tenant_id = ? AND erased = 0",
        );
        let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(tenant_id.to_string())];
        if let Some(st) = status {
            sql.push_str(" AND status = ?");
            bind.push(Box::new(st.as_str().to_string()));
        }
        sql.push_str(" ORDER BY created_at DESC, quarantine_id ASC");

        let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(refs.as_slice(), decode_quarantine_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn get_quarantine(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
    ) -> Result<Option<QuarantineItem>, StoreError> {
        let conn = self.conn.lock();
        get_quarantine_with_conn(&conn, tenant_id, quarantine_id)
    }

    fn update_quarantine_decision(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
        new_status: QuarantineStatus,
        decided_by: &str,
        decided_at: i64,
        decision_note: Option<&str>,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock();
        let changed = conn.execute(
            "UPDATE quarantine
             SET status = ?1, decided_by = ?2, decided_at = ?3, decision_note = ?4
             WHERE tenant_id = ?5 AND quarantine_id = ?6 AND status = 'pending'",
            params![
                new_status.as_str(),
                decided_by,
                decided_at,
                decision_note,
                tenant_id,
                quarantine_id,
            ],
        )?;
        Ok(changed > 0)
    }

    fn upsert_subject_key(&self, record: &SubjectKeyRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        let epoch_i64 = u64_to_i64(record.key_epoch, "key_epoch")?;
        conn.execute(
            "INSERT INTO subject_keys (
                tenant_id, subject_id, key_epoch, wrapped_key, status, created_at, destroyed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (tenant_id, subject_id, key_epoch) DO UPDATE SET
                wrapped_key = excluded.wrapped_key,
                status = excluded.status,
                destroyed_at = excluded.destroyed_at",
            params![
                record.tenant_id,
                record.subject_id,
                epoch_i64,
                record.wrapped_key,
                record.status.as_str(),
                record.created_at,
                record.destroyed_at,
            ],
        )?;
        Ok(())
    }

    fn get_active_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<Option<SubjectKeyRecord>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, subject_id, key_epoch, wrapped_key, status, created_at, destroyed_at
             FROM subject_keys
             WHERE tenant_id = ?1 AND subject_id = ?2 AND status = 'active'
             ORDER BY key_epoch DESC
             LIMIT 1",
        )?;
        match stmt
            .query_row(params![tenant_id, subject_id], decode_subject_key_row)
            .optional()?
        {
            None => Ok(None),
            Some(res) => Ok(Some(res?)),
        }
    }

    fn destroy_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
        destroyed_at: i64,
    ) -> Result<Option<u64>, StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let max_epoch: Option<i64> = tx
            .query_row(
                "SELECT MAX(key_epoch) FROM subject_keys
                 WHERE tenant_id = ?1 AND subject_id = ?2 AND status = 'active'",
                params![tenant_id, subject_id],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();

        let Some(epoch_i64) = max_epoch else {
            tx.commit()?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE subject_keys
             SET wrapped_key = NULL, status = 'destroyed', destroyed_at = ?1
             WHERE tenant_id = ?2 AND subject_id = ?3 AND status = 'active'",
            params![destroyed_at, tenant_id, subject_id],
        )?;
        tx.commit()?;
        Ok(Some(i64_to_u64(epoch_i64, "key_epoch")?))
    }

    fn list_destroyed_subjects(&self, tenant_id: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT subject_id
             FROM subject_keys
             WHERE tenant_id = ?1 AND status = 'destroyed'
             ORDER BY subject_id ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    fn purge_subject_records(&self, tenant_id: &str, subject_id: &str) -> Result<u64, StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let mut total: u64 = 0;

        // Capture active subject fact_ids before erasing so incremental snapshot buckets stay exact.
        let erased_live_fact_ids: Vec<(String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT fact_id, recorded_at FROM facts_eavt
                 WHERE tenant_id = ?1 AND subject_id = ?2
                   AND erased = 0 AND superseded_at = ?3",
            )?;
            let rows = stmt.query_map(params![tenant_id, subject_id, INFINITY_TS], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(row?);
            }
            ids
        };

        let n_facts = tx.execute(
            "UPDATE facts_eavt
             SET value_json = NULL, value_cipher = NULL, search_text = NULL, erased = 1
             WHERE tenant_id = ?1 AND subject_id = ?2
               AND (erased = 0 OR value_json IS NOT NULL OR value_cipher IS NOT NULL OR search_text IS NOT NULL)",
            params![tenant_id, subject_id],
        )?;
        total += n_facts as u64;

        let n_edges = tx.execute(
            "UPDATE associative_edges
             SET erased = 1
             WHERE tenant_id = ?1 AND subject_id = ?2 AND erased = 0",
            params![tenant_id, subject_id],
        )?;
        total += n_edges as u64;

        let n_exp = tx.execute(
            "UPDATE experience_log
             SET details_json = NULL, erased = 1
             WHERE tenant_id = ?1 AND subject_id = ?2
               AND (erased = 0 OR details_json IS NOT NULL)",
            params![tenant_id, subject_id],
        )?;
        total += n_exp as u64;

        // Parse episode subject_ids_json accurately so we avoid substring false positives.
        let matching_episode_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT episode_id, subject_ids_json
                 FROM episodes
                 WHERE tenant_id = ?1
                   AND (erased = 0 OR content_text IS NOT NULL OR content_cipher IS NOT NULL)",
            )?;
            let rows = stmt.query_map(params![tenant_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut ids = Vec::new();
            for row in rows {
                let (ep_id, raw_json) = row?;
                let subjects: Vec<String> = serde_json::from_str(&raw_json)?;
                if subjects.iter().any(|s| s == subject_id) {
                    ids.push(ep_id);
                }
            }
            ids
        };

        for ep_id in matching_episode_ids {
            let n_ep = tx.execute(
                "UPDATE episodes
                 SET content_text = NULL, content_cipher = NULL, erased = 1
                 WHERE tenant_id = ?1 AND episode_id = ?2",
                params![tenant_id, ep_id],
            )?;
            total += n_ep as u64;
        }

        // Scrub task_proposals belonging to this subject or to tasks delegated for this subject.
        let n_props = tx.execute(
            "UPDATE task_proposals
             SET value_json = '\"[erased]\"', episode_sha256 = '', reason_code = 'erased', erased = 1
             WHERE tenant_id = ?1
               AND (subject_id = ?2 OR task_id IN (
                    SELECT task_id FROM agent_tasks
                    WHERE tenant_id = ?1 AND delegated_subject_id = ?2
               ))
               AND (erased = 0 OR value_json != '\"[erased]\"' OR episode_sha256 != '' OR COALESCE(reason_code, '') != 'erased')",
            params![tenant_id, subject_id],
        )?;
        total += n_props as u64;

        // Scrub quarantine rows by explicit subject_id OR parsed JSON payload containing subject_id.
        let matching_quarantine_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT quarantine_id, subject_id, proposed_fact_json
                 FROM quarantine
                 WHERE tenant_id = ?1
                   AND (erased = 0 OR proposed_fact_json != '{\"erased\":true}' OR existing_value_json IS NOT NULL)",
            )?;
            let rows = stmt.query_map(params![tenant_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut ids = Vec::new();
            for row in rows {
                let (qid, row_sub, raw_json) = row?;
                let direct_match = row_sub.as_deref() == Some(subject_id);
                let json_match = if direct_match {
                    true
                } else {
                    serde_json::from_str::<Value>(&raw_json)
                        .ok()
                        .is_some_and(|val| json_contains_subject_id(&val, subject_id))
                };
                if json_match {
                    ids.push(qid);
                }
            }
            ids
        };

        for qid in matching_quarantine_ids {
            let n_q = tx.execute(
                "UPDATE quarantine
                 SET proposed_fact_json = '{\"erased\":true}', existing_value_json = NULL, erased = 1
                 WHERE tenant_id = ?1 AND quarantine_id = ?2",
                params![tenant_id, qid],
            )?;
            total += n_q as u64;
        }

        // Scrub prepared_actions delegated to this subject.
        let n_prep = tx.execute(
            "UPDATE prepared_actions
             SET preconditions_json = '[]',
                 context_envelope_json = NULL,
                 authorized_facts_json = NULL,
                 status = 'erased'
             WHERE tenant_id = ?1 AND delegated_subject_id = ?2
               AND (status != 'erased'
                    OR preconditions_json != '[]'
                    OR context_envelope_json IS NOT NULL
                    OR authorized_facts_json IS NOT NULL)",
            params![tenant_id, subject_id],
        )?;
        total += n_prep as u64;

        if !erased_live_fact_ids.is_empty() {
            let max_ts = erased_live_fact_ids
                .iter()
                .map(|(_, ts)| *ts)
                .max()
                .unwrap_or(0);
            let removed_refs: Vec<&str> = erased_live_fact_ids
                .iter()
                .map(|(fid, _)| fid.as_str())
                .collect();
            apply_snapshot_delta_with_conn(&tx, tenant_id, &[], &removed_refs, max_ts)?;
        }

        tx.commit()?;
        Ok(total)
    }

    fn count_subject_residual_payloads(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<SubjectResidualCounts, StoreError> {
        let conn = self.conn.lock();

        let facts: i64 = conn.query_row(
            "SELECT COUNT(*) FROM facts_eavt
             WHERE tenant_id = ?1 AND subject_id = ?2
               AND (erased = 0 OR value_json IS NOT NULL OR value_cipher IS NOT NULL OR search_text IS NOT NULL)",
            params![tenant_id, subject_id],
            |r| r.get(0),
        )?;

        let edges: i64 = conn.query_row(
            "SELECT COUNT(*) FROM associative_edges
             WHERE tenant_id = ?1 AND subject_id = ?2 AND erased = 0",
            params![tenant_id, subject_id],
            |r| r.get(0),
        )?;

        let experience: i64 = conn.query_row(
            "SELECT COUNT(*) FROM experience_log
             WHERE tenant_id = ?1 AND subject_id = ?2
               AND (erased = 0 OR details_json IS NOT NULL)",
            params![tenant_id, subject_id],
            |r| r.get(0),
        )?;

        let mut episodes: u64 = 0;
        {
            let mut stmt = conn.prepare(
                "SELECT subject_ids_json FROM episodes
                 WHERE tenant_id = ?1
                   AND (erased = 0 OR content_text IS NOT NULL OR content_cipher IS NOT NULL)",
            )?;
            let rows = stmt.query_map(params![tenant_id], |r| r.get::<_, String>(0))?;
            for row in rows {
                let raw_json = row?;
                let subjects: Vec<String> = serde_json::from_str(&raw_json)?;
                if subjects.iter().any(|s| s == subject_id) {
                    episodes += 1;
                }
            }
        }

        let task_proposals: i64 = conn.query_row(
            "SELECT COUNT(*) FROM task_proposals
             WHERE tenant_id = ?1
               AND (subject_id = ?2 OR task_id IN (
                    SELECT task_id FROM agent_tasks
                    WHERE tenant_id = ?1 AND delegated_subject_id = ?2
               ))
               AND (erased = 0 OR value_json != '\"[erased]\"' OR episode_sha256 != '' OR COALESCE(reason_code, '') != 'erased')",
            params![tenant_id, subject_id],
            |r| r.get(0),
        )?;

        let mut quarantine: u64 = 0;
        {
            let mut stmt = conn.prepare(
                "SELECT subject_id, proposed_fact_json FROM quarantine
                 WHERE tenant_id = ?1
                   AND (erased = 0 OR proposed_fact_json != '{\"erased\":true}' OR existing_value_json IS NOT NULL)",
            )?;
            let rows = stmt.query_map(params![tenant_id], |r| {
                Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (row_sub, raw_json) = row?;
                let direct_match = row_sub.as_deref() == Some(subject_id);
                let json_match = if direct_match {
                    true
                } else {
                    serde_json::from_str::<Value>(&raw_json)
                        .ok()
                        .is_some_and(|val| json_contains_subject_id(&val, subject_id))
                };
                if json_match {
                    quarantine += 1;
                }
            }
        }

        let prepared_actions: i64 = conn.query_row(
            "SELECT COUNT(*) FROM prepared_actions
             WHERE tenant_id = ?1 AND delegated_subject_id = ?2
               AND (status != 'erased'
                    OR preconditions_json != '[]'
                    OR context_envelope_json IS NOT NULL
                    OR authorized_facts_json IS NOT NULL)",
            params![tenant_id, subject_id],
            |r| r.get(0),
        )?;

        Ok(SubjectResidualCounts {
            facts: i64_to_u64(facts, "facts")?,
            edges: i64_to_u64(edges, "edges")?,
            experience: i64_to_u64(experience, "experience")?,
            episodes,
            task_proposals: i64_to_u64(task_proposals, "task_proposals")?,
            quarantine,
            prepared_actions: i64_to_u64(prepared_actions, "prepared_actions")?,
        })
    }

    fn append_audit_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        kind: &str,
        envelope_json: &Value,
        recorded_at: i64,
    ) -> Result<AuditChainEntry, StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        let latest: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, receipt_hash FROM audit_chain
                 WHERE tenant_id = ?1
                 ORDER BY seq DESC
                 LIMIT 1",
                params![tenant_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let (next_seq_i64, expected_prev) = match latest {
            Some((seq, hash)) => (seq + 1, Some(hash)),
            None => (1, None),
        };

        validate_audit_prev_hash(envelope_json, expected_prev.as_deref())?;
        let receipt_hash = receipt_envelope_hash(envelope_json)?;
        let envelope_str = serde_json::to_string(envelope_json)?;

        tx.execute(
            "INSERT INTO audit_chain (
                tenant_id, seq, receipt_id, kind, receipt_hash,
                prev_receipt_hash, envelope_json, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                tenant_id,
                next_seq_i64,
                receipt_id,
                kind,
                receipt_hash,
                expected_prev,
                envelope_str,
                recorded_at,
            ],
        )?;
        tx.commit()?;

        Ok(AuditChainEntry {
            tenant_id: tenant_id.to_string(),
            seq: i64_to_u64(next_seq_i64, "seq")?,
            receipt_id: receipt_id.to_string(),
            kind: kind.to_string(),
            receipt_hash,
            prev_receipt_hash: expected_prev,
            envelope_json: envelope_json.clone(),
            recorded_at,
        })
    }

    fn latest_audit_hash(&self, tenant_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock();
        let hash: Option<String> = conn
            .query_row(
                "SELECT receipt_hash FROM audit_chain
                 WHERE tenant_id = ?1
                 ORDER BY seq DESC
                 LIMIT 1",
                params![tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(hash)
    }

    fn list_audit_chain(&self, tenant_id: &str) -> Result<Vec<AuditChainEntry>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, seq, receipt_id, kind, receipt_hash,
                    prev_receipt_hash, envelope_json, recorded_at
             FROM audit_chain
             WHERE tenant_id = ?1
             ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id], decode_audit_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn get_receipt_by_id(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<AuditChainEntry>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, seq, receipt_id, kind, receipt_hash,
                    prev_receipt_hash, envelope_json, recorded_at
             FROM audit_chain
             WHERE tenant_id = ?1 AND receipt_id = ?2",
        )?;
        match stmt
            .query_row(params![tenant_id, receipt_id], decode_audit_row)
            .optional()?
        {
            None => Ok(None),
            Some(res) => Ok(Some(res?)),
        }
    }

    // 11. Phase 1: Scoped Reads, Incremental Snapshots & Monotonic ACL Revision

    fn get_fact_by_id(
        &self,
        tenant_id: &str,
        fact_id: &str,
    ) -> Result<Option<StoredFact>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased, search_text
             FROM facts_eavt
             WHERE tenant_id = ?1 AND fact_id = ?2",
        )?;
        match stmt
            .query_row(params![tenant_id, fact_id], decode_fact_row)
            .optional()?
        {
            None => Ok(None),
            Some(res) => Ok(Some(res?)),
        }
    }

    fn query_facts_scoped(
        &self,
        tenant_id: &str,
        filter: &ScopedFactQuery,
    ) -> Result<Vec<StoredFact>, StoreError> {
        let conn = self.conn.lock();

        // Helper that runs a single index-friendly SELECT arm. Splitting `(subject_id = ?)`
        // and `(subject_id IS NULL)` into two O(log N) B-tree index seeks avoids SQLite
        // falling back to a branch-wide scan on `OR`.
        let run_arm = |subject_arm: Option<Option<&str>>| -> Result<Vec<StoredFact>, StoreError> {
            let mut sql = String::from(
                "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                        authority_tier, sensitivity, subject_id, branch_prefix_hex,
                        episode_id, episode_sha256, span_start, span_end, extractor_id,
                        confidence, valid_from, valid_to, recorded_at, superseded_at,
                        fact_digest, erased, search_text
                 FROM facts_eavt",
            );
            // Force the partial global-policy index when querying global rows (`subject_id IS NULL` + `erased = 0`)
            // so SQLite never scans thousands of customer rows sharing the same branch prefix.
            let is_global_policy_arm = matches!(subject_arm, Some(None)) && !filter.include_erased;
            if is_global_policy_arm {
                sql.push_str(" INDEXED BY idx_facts_eavt_tenant_global_policy");
            }
            sql.push_str(" WHERE tenant_id = ?");
            let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(tenant_id.to_string())];

            if !filter.include_erased {
                sql.push_str(" AND erased = 0");
            }

            match subject_arm {
                Some(Some(sub)) => {
                    sql.push_str(" AND subject_id = ?");
                    bind.push(Box::new(sub.to_string()));
                }
                Some(None) => {
                    sql.push_str(" AND subject_id IS NULL");
                }
                None => {}
            }

            sql.push_str(" AND valid_from <= ? AND ? < valid_to");
            bind.push(Box::new(filter.as_of));
            bind.push(Box::new(filter.as_of));

            match filter.recorded_as_of {
                None => {
                    sql.push_str(" AND superseded_at = ?");
                    bind.push(Box::new(INFINITY_TS));
                }
                Some(rec_at) => {
                    sql.push_str(" AND recorded_at <= ? AND ? < superseded_at");
                    bind.push(Box::new(rec_at));
                    bind.push(Box::new(rec_at));
                }
            }

            // When we already narrowed by exact `subject_id = ?`, disable branch index takeover
            // with unary `+branch_prefix_hex` so SQLite stays on `idx_facts_eavt_tenant_subject_time`.
            let branch_col = if matches!(subject_arm, Some(Some(_))) {
                "+branch_prefix_hex"
            } else {
                "branch_prefix_hex"
            };

            if !filter.branch_prefix_ranges.is_empty() {
                let mut clauses = Vec::with_capacity(filter.branch_prefix_ranges.len() + 1);
                for (lo, hi) in &filter.branch_prefix_ranges {
                    clauses.push(format!("({branch_col} >= ? AND {branch_col} < ?)"));
                    bind.push(Box::new(lo.clone()));
                    bind.push(Box::new(hi.clone()));
                }
                if filter.include_unbranched {
                    clauses.push("branch_prefix_hex IS NULL".to_string());
                }
                sql.push_str(&format!(" AND ({})", clauses.join(" OR ")));
            } else if !filter.include_unbranched {
                sql.push_str(" AND branch_prefix_hex IS NOT NULL");
            }

            if let Some(ref entity_ids) = filter.entity_ids {
                if entity_ids.is_empty() {
                    return Ok(Vec::new());
                }
                let placeholders = vec!["?"; entity_ids.len()].join(", ");
                sql.push_str(&format!(" AND entity_id IN ({placeholders})"));
                for eid in entity_ids {
                    bind.push(Box::new(eid.clone()));
                }
            }

            let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare_cached(&sql)?;
            let rows = stmt.query_map(refs.as_slice(), decode_fact_row)?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item??);
            }
            Ok(out)
        };

        let mut out = match (&filter.subject_id, filter.include_global_policies) {
            (Some(sub), true) => {
                let mut combined = run_arm(Some(Some(sub.as_str())))?;
                combined.extend(run_arm(Some(None))?);
                combined
            }
            (Some(sub), false) => run_arm(Some(Some(sub.as_str())))?,
            (None, _) => run_arm(None)?,
        };

        out.sort_by(|a, b| {
            b.authority_tier
                .rank()
                .cmp(&a.authority_tier.rank())
                .then_with(|| b.recorded_at.cmp(&a.recorded_at))
                .then_with(|| a.fact_id.cmp(&b.fact_id))
        });
        Ok(out)
    }

    fn get_entities_by_ids(
        &self,
        tenant_id: &str,
        entity_ids: &[String],
    ) -> Result<Vec<StoredEntity>, StoreError> {
        if entity_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();
        let mut out = Vec::new();
        for chunk in entity_ids.chunks(256) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                        taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                 FROM entities
                 WHERE tenant_id = ? AND entity_id IN ({placeholders})
                 ORDER BY entity_id ASC"
            );
            let mut bind: Vec<Box<dyn ToSql>> = Vec::with_capacity(chunk.len() + 1);
            bind.push(Box::new(tenant_id.to_string()));
            for eid in chunk {
                bind.push(Box::new(eid.clone()));
            }
            let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(refs.as_slice(), decode_entity_row)?;
            for item in rows {
                out.push(item??);
            }
        }
        Ok(out)
    }

    fn list_entities_in_branch_ranges(
        &self,
        tenant_id: &str,
        ranges: &[(String, String)],
        include_unbranched: bool,
    ) -> Result<Vec<StoredEntity>, StoreError> {
        let conn = self.conn.lock();
        let mut sql = String::from(
            "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                    taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
             FROM entities
             WHERE tenant_id = ?",
        );
        let mut bind: Vec<Box<dyn ToSql>> = vec![Box::new(tenant_id.to_string())];
        if !ranges.is_empty() {
            let mut clauses = Vec::with_capacity(ranges.len() + 1);
            for (lo, hi) in ranges {
                clauses.push("(branch_prefix_hex >= ? AND branch_prefix_hex < ?)");
                bind.push(Box::new(lo.clone()));
                bind.push(Box::new(hi.clone()));
            }
            if include_unbranched {
                clauses.push("branch_prefix_hex IS NULL");
            }
            sql.push_str(&format!(" AND ({})", clauses.join(" OR ")));
        } else if !include_unbranched {
            sql.push_str(" AND branch_prefix_hex IS NOT NULL");
        }
        sql.push_str(" ORDER BY entity_id ASC");
        let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(refs.as_slice(), decode_entity_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn list_edges_for_entities(
        &self,
        tenant_id: &str,
        seed_entity_ids: &[String],
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        if seed_entity_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut out = Vec::new();
        for chunk in seed_entity_ids.chunks(128) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let mut sql = format!(
                "SELECT tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                        fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                        valid_from, valid_to, recorded_at, superseded_at, erased
                 FROM associative_edges
                 WHERE tenant_id = ? AND erased = 0
                   AND valid_from <= ? AND ? < valid_to
                   AND (src_entity_id IN ({placeholders}) OR dst_entity_id IN ({placeholders}))"
            );
            let mut bind: Vec<Box<dyn ToSql>> = Vec::with_capacity(chunk.len() * 2 + 5);
            bind.push(Box::new(tenant_id.to_string()));
            bind.push(Box::new(as_of));
            bind.push(Box::new(as_of));
            for eid in chunk {
                bind.push(Box::new(eid.clone()));
            }
            for eid in chunk {
                bind.push(Box::new(eid.clone()));
            }
            match recorded_as_of {
                None => {
                    sql.push_str(" AND superseded_at = ?");
                    bind.push(Box::new(INFINITY_TS));
                }
                Some(rec) => {
                    sql.push_str(" AND recorded_at <= ? AND ? < superseded_at");
                    bind.push(Box::new(rec));
                    bind.push(Box::new(rec));
                }
            }
            sql.push_str(" ORDER BY edge_id ASC");
            let refs: Vec<&dyn ToSql> = bind.iter().map(|b| b.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(refs.as_slice(), decode_edge_row)?;
            for item in rows {
                let edge = item??;
                if seen.insert(edge.edge_id.clone()) {
                    out.push(edge);
                }
            }
        }
        Ok(out)
    }

    fn get_acl_revision(&self, tenant_id: &str) -> Result<u64, StoreError> {
        let conn = self.conn.lock();
        let rev: Option<i64> = conn
            .query_row(
                "SELECT acl_revision FROM acl_revisions WHERE tenant_id = ?1",
                params![tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        match rev {
            None => Ok(0),
            Some(v) => i64_to_u64(v, "acl_revision"),
        }
    }

    fn get_current_snapshot(&self, tenant_id: &str) -> Result<Option<SnapshotState>, StoreError> {
        let conn = self.conn.lock();
        let row_opt = conn
            .query_row(
                "SELECT tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
                        active_fact_count, recorded_at
                 FROM snapshot_log
                 WHERE tenant_id = ?1
                 ORDER BY snapshot_seq DESC
                 LIMIT 1",
                params![tenant_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        match row_opt {
            None => Ok(None),
            Some((tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root, count, ts)) => {
                Ok(Some(SnapshotState {
                    tenant_id,
                    snapshot_seq,
                    taxonomy_snapshot_id,
                    incremental_root,
                    active_fact_count: i64_to_u64(count, "active_fact_count")?,
                    updated_at: ts,
                }))
            }
        }
    }

    fn get_snapshot_as_of(
        &self,
        tenant_id: &str,
        recorded_as_of: i64,
    ) -> Result<Option<SnapshotState>, StoreError> {
        let conn = self.conn.lock();
        let row_opt = conn
            .query_row(
                "SELECT tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
                        active_fact_count, recorded_at
                 FROM snapshot_log
                 WHERE tenant_id = ?1 AND recorded_at <= ?2
                 ORDER BY recorded_at DESC, snapshot_seq DESC
                 LIMIT 1",
                params![tenant_id, recorded_as_of],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        match row_opt {
            None => Ok(None),
            Some((tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root, count, ts)) => {
                Ok(Some(SnapshotState {
                    tenant_id,
                    snapshot_seq,
                    taxonomy_snapshot_id,
                    incremental_root,
                    active_fact_count: i64_to_u64(count, "active_fact_count")?,
                    updated_at: ts,
                }))
            }
        }
    }

    // 14. Phase 2: Action-Time Precondition Commit Ledger

    fn insert_action_commit(&self, commit: &StoredActionCommit) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        insert_action_commit_with_conn(&conn, commit)
    }

    fn get_action_commit(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<StoredActionCommit>, StoreError> {
        let conn = self.conn.lock();
        get_action_commit_with_conn(&conn, tenant_id, receipt_id)
    }

    fn list_action_commits(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredActionCommit>, StoreError> {
        let conn = self.conn.lock();
        let lim = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidData("limit exceeds i64::MAX".into()))?;
        let mut stmt = conn.prepare(
            "SELECT tenant_id, receipt_id, context_receipt_id, context_receipt_hash,
                    principal_id, delegated_subject_id, action_kind, target_entity_ids_json,
                    acl_revision_prepared, acl_revision_committed, source_enforcement_mode,
                    outcome, external_commit_ref, abort_reason, envelope_json,
                    context_envelope_json, committed_at_ms, prepared_action_id,
                    received_at_ms, executed_at_ms, clock_source, supersedes_receipt_id
             FROM action_commits
             WHERE tenant_id = ?1
             ORDER BY committed_at_ms DESC, receipt_id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![tenant_id, lim], decode_action_commit_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    fn insert_prepared_action(
        &self,
        prepared: &StoredPreparedAction,
    ) -> Result<StoredPreparedAction, StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        if let Some(existing) = get_prepared_action_by_idempotency_with_conn(
            &tx,
            &prepared.tenant_id,
            &prepared.idempotency_key,
        )? {
            if prepared_action_matches_intent(&existing, prepared) {
                tx.commit()?;
                return Ok(existing);
            }
            return Err(StoreError::Conflict(format!(
                "idempotency_key '{}' in tenant '{}' is already bound to a different prepared action payload",
                prepared.idempotency_key, prepared.tenant_id
            )));
        }

        let targets_json = serde_json::to_string(&prepared.target_entity_ids)?;
        let preconditions_json = serde_json::to_string(&prepared.preconditions)?;
        tx.execute(
            "INSERT INTO prepared_actions (
                tenant_id, prepared_action_id, idempotency_key, principal_id,
                delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                context_receipt_id, context_receipt_hash, context_envelope_json,
                acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                preconditions_json, valid_until_ms, source_enforcement_mode,
                status, action_receipt_id, created_at_ms, finalized_at_ms,
                intent_digest, authorized_facts_json, reconciled_receipt_id
             ) VALUES (
                ?1, ?2, ?3, ?4,
                ?5, ?6, ?7, ?8,
                ?9, ?10, ?11,
                ?12, ?13, ?14,
                ?15, ?16, ?17,
                ?18, ?19, ?20, ?21,
                ?22, ?23, ?24
             )",
            params![
                prepared.tenant_id,
                prepared.prepared_action_id,
                prepared.idempotency_key,
                prepared.principal_id,
                prepared.delegated_subject_id,
                prepared.action_kind,
                targets_json,
                prepared.args_digest,
                prepared.context_receipt_id,
                prepared.context_receipt_hash,
                prepared.context_envelope_json,
                u64_to_i64(prepared.acl_revision_prepared, "acl_revision_prepared")?,
                prepared.taxonomy_snapshot_id,
                prepared.memory_snapshot_id,
                preconditions_json,
                prepared.valid_until_ms,
                conditional_write_as_str(prepared.source_enforcement_mode),
                prepared.status.as_str(),
                prepared.action_receipt_id,
                prepared.created_at_ms,
                prepared.finalized_at_ms,
                prepared.intent_digest,
                prepared.authorized_facts_json,
                prepared.reconciled_receipt_id,
            ],
        )?;
        tx.commit()?;
        Ok(prepared.clone())
    }

    fn get_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError> {
        let conn = self.conn.lock();
        get_prepared_action_with_conn(&conn, tenant_id, prepared_action_id)
    }

    fn get_prepared_action_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError> {
        let conn = self.conn.lock();
        get_prepared_action_by_idempotency_with_conn(&conn, tenant_id, idempotency_key)
    }

    fn commit_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionCommitTxOutcome, StoreError> {
        if commit.tenant_id != tenant_id {
            return Err(StoreError::TenantMismatch {
                expected: tenant_id.to_string(),
                actual: commit.tenant_id.clone(),
            });
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        let prepared = get_prepared_action_with_conn(&tx, tenant_id, prepared_action_id)?
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "prepared_action '{prepared_action_id}' not found in tenant '{tenant_id}'"
                ))
            })?;

        if prepared.status != PreparedActionStatus::Prepared {
            if let Some(ref existing_receipt_id) = prepared.action_receipt_id {
                let existing_commit =
                    get_action_commit_with_conn(&tx, tenant_id, existing_receipt_id)?.ok_or_else(
                        || {
                            StoreError::InvalidData(format!(
                                "prepared_action '{prepared_action_id}' references missing action_commit '{existing_receipt_id}'"
                            ))
                        },
                    )?;
                tx.commit()?;
                return Ok(ActionCommitTxOutcome::AlreadyFinalized(existing_commit));
            }
            return Err(StoreError::Conflict(format!(
                "prepared_action '{prepared_action_id}' is already finalized with status '{}' and no action_receipt_id",
                prepared.status.as_str()
            )));
        }

        let changed = tx.execute(
            "UPDATE prepared_actions
             SET status = ?1, action_receipt_id = ?2, finalized_at_ms = ?3
             WHERE tenant_id = ?4 AND prepared_action_id = ?5 AND status = 'prepared'",
            params![
                final_status.as_str(),
                commit.receipt_id,
                commit.committed_at_ms,
                tenant_id,
                prepared_action_id,
            ],
        )?;
        if changed == 0 {
            let reread = get_prepared_action_with_conn(&tx, tenant_id, prepared_action_id)?
                .ok_or_else(|| {
                    StoreError::NotFound(format!(
                        "prepared_action '{prepared_action_id}' not found in tenant '{tenant_id}'"
                    ))
                })?;
            if let Some(ref existing_receipt_id) = reread.action_receipt_id {
                let existing_commit =
                    get_action_commit_with_conn(&tx, tenant_id, existing_receipt_id)?.ok_or_else(
                        || {
                            StoreError::InvalidData(format!(
                                "prepared_action '{prepared_action_id}' references missing action_commit '{existing_receipt_id}'"
                            ))
                        },
                    )?;
                tx.commit()?;
                return Ok(ActionCommitTxOutcome::AlreadyFinalized(existing_commit));
            }
            return Err(StoreError::Conflict(format!(
                "prepared_action '{prepared_action_id}' raced to status '{}'",
                reread.status.as_str()
            )));
        }

        // Validate and append audit_chain entry atomically inside the same transaction.
        let latest: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, receipt_hash FROM audit_chain
                 WHERE tenant_id = ?1
                 ORDER BY seq DESC
                 LIMIT 1",
                params![tenant_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (next_seq_i64, expected_prev) = match latest {
            Some((seq, hash)) => (seq + 1, Some(hash)),
            None => (1, None),
        };
        validate_audit_prev_hash(audit_envelope_json, expected_prev.as_deref())?;
        let receipt_hash = receipt_envelope_hash(audit_envelope_json)?;
        let envelope_str = serde_json::to_string(audit_envelope_json)?;
        let audit_kind = audit_envelope_json
            .get("payload")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("action_receipt");
        tx.execute(
            "INSERT INTO audit_chain (
                tenant_id, seq, receipt_id, kind, receipt_hash,
                prev_receipt_hash, envelope_json, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                tenant_id,
                next_seq_i64,
                commit.receipt_id,
                audit_kind,
                receipt_hash,
                expected_prev,
                envelope_str,
                commit.committed_at_ms,
            ],
        )?;

        // Insert action_commits entry in the same transaction.
        insert_action_commit_with_conn(&tx, commit)?;

        tx.commit()?;
        Ok(ActionCommitTxOutcome::CommittedNew(commit.clone()))
    }

    fn reconcile_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionReconcileTxOutcome, StoreError> {
        if commit.tenant_id != tenant_id {
            return Err(StoreError::TenantMismatch {
                expected: tenant_id.to_string(),
                actual: commit.tenant_id.clone(),
            });
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        let prepared = get_prepared_action_with_conn(&tx, tenant_id, prepared_action_id)?
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "prepared_action '{prepared_action_id}' not found in tenant '{tenant_id}'"
                ))
            })?;

        if prepared.status == PreparedActionStatus::Reconciling {
            if prepared.action_receipt_id.is_none()
                || commit.supersedes_receipt_id != prepared.action_receipt_id
            {
                return Err(StoreError::Conflict(format!(
                    "reconciliation commit supersedes_receipt_id ({:?}) must match prepared action '{prepared_action_id}' action_receipt_id ({:?})",
                    commit.supersedes_receipt_id, prepared.action_receipt_id
                )));
            }

            let changed = tx.execute(
                "UPDATE prepared_actions
                 SET status = ?1, reconciled_receipt_id = ?2, finalized_at_ms = ?3
                 WHERE tenant_id = ?4 AND prepared_action_id = ?5 AND status = 'reconciling'",
                params![
                    final_status.as_str(),
                    commit.receipt_id,
                    commit.committed_at_ms,
                    tenant_id,
                    prepared_action_id,
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::Conflict(format!(
                    "prepared action '{prepared_action_id}' raced out of reconciling state"
                )));
            }

            // Validate and append audit_chain entry atomically inside the same transaction.
            let latest: Option<(i64, String)> = tx
                .query_row(
                    "SELECT seq, receipt_hash FROM audit_chain
                     WHERE tenant_id = ?1
                     ORDER BY seq DESC
                     LIMIT 1",
                    params![tenant_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (next_seq_i64, expected_prev) = match latest {
                Some((seq, hash)) => (seq + 1, Some(hash)),
                None => (1, None),
            };
            validate_audit_prev_hash(audit_envelope_json, expected_prev.as_deref())?;
            let receipt_hash = receipt_envelope_hash(audit_envelope_json)?;
            let envelope_str = serde_json::to_string(audit_envelope_json)?;
            let audit_kind = audit_envelope_json
                .get("payload")
                .and_then(|p| p.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("action_receipt");
            tx.execute(
                "INSERT INTO audit_chain (
                    tenant_id, seq, receipt_id, kind, receipt_hash,
                    prev_receipt_hash, envelope_json, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    tenant_id,
                    next_seq_i64,
                    commit.receipt_id,
                    audit_kind,
                    receipt_hash,
                    expected_prev,
                    envelope_str,
                    commit.committed_at_ms,
                ],
            )?;

            insert_action_commit_with_conn(&tx, commit)?;
            tx.commit()?;
            return Ok(ActionReconcileTxOutcome::ReconciledNew(commit.clone()));
        }

        if let Some(ref existing_rid) = prepared.reconciled_receipt_id {
            let existing = get_action_commit_with_conn(&tx, tenant_id, existing_rid)?.ok_or_else(
                || {
                    StoreError::InvalidData(format!(
                        "prepared_action '{prepared_action_id}' references missing reconciled action_commit '{existing_rid}'"
                    ))
                },
            )?;
            if existing.outcome == commit.outcome
                && existing.external_commit_ref == commit.external_commit_ref
            {
                tx.commit()?;
                return Ok(ActionReconcileTxOutcome::AlreadyReconciled(existing));
            }
            return Err(StoreError::Conflict(
                "prepared action was already reconciled with a different resolution".to_string(),
            ));
        }

        Err(StoreError::Conflict(format!(
            "prepared action '{prepared_action_id}' in status '{}' cannot be reconciled",
            prepared.status.as_str()
        )))
    }

    fn list_action_commits_for_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Vec<StoredActionCommit>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT ac.tenant_id, ac.receipt_id, ac.context_receipt_id, ac.context_receipt_hash,
                    ac.principal_id, ac.delegated_subject_id, ac.action_kind, ac.target_entity_ids_json,
                    ac.acl_revision_prepared, ac.acl_revision_committed, ac.source_enforcement_mode,
                    ac.outcome, ac.external_commit_ref, ac.abort_reason, ac.envelope_json,
                    ac.context_envelope_json, ac.committed_at_ms, ac.prepared_action_id,
                    ac.received_at_ms, ac.executed_at_ms, ac.clock_source, ac.supersedes_receipt_id
             FROM action_commits ac
             WHERE ac.tenant_id = ?1
               AND (
                 ac.prepared_action_id = ?2
                 OR ac.receipt_id IN (
                   SELECT pa.action_receipt_id FROM prepared_actions pa
                   WHERE pa.tenant_id = ?1 AND pa.prepared_action_id = ?2 AND pa.action_receipt_id IS NOT NULL
                   UNION
                   SELECT pa.reconciled_receipt_id FROM prepared_actions pa
                   WHERE pa.tenant_id = ?1 AND pa.prepared_action_id = ?2 AND pa.reconciled_receipt_id IS NOT NULL
                 )
               )
             ORDER BY ac.committed_at_ms ASC, ac.receipt_id ASC",
        )?;
        let rows = stmt.query_map(
            params![tenant_id, prepared_action_id],
            decode_action_commit_row,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    // 15. Phase 3: Task-Scoped Agent Writes & Re-Validated Merge

    fn create_task(&self, task: &StoredAgentTask) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO agent_tasks (
                tenant_id, task_id, principal_id, delegated_subject_id,
                base_snapshot_id, base_acl_revision, status, created_at, closed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                task.tenant_id,
                task.task_id,
                task.principal_id,
                task.delegated_subject_id,
                task.base_snapshot_id,
                u64_to_i64(task.base_acl_revision, "base_acl_revision")?,
                task_status_as_str(task.status),
                task.created_at,
                task.closed_at,
            ],
        )?;
        Ok(())
    }

    fn get_task(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Option<StoredAgentTask>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, task_id, principal_id, delegated_subject_id,
                    base_snapshot_id, base_acl_revision, status, created_at, closed_at
             FROM agent_tasks
             WHERE tenant_id = ?1 AND task_id = ?2",
        )?;
        match stmt
            .query_row(params![tenant_id, task_id], decode_agent_task_row)
            .optional()?
        {
            None => Ok(None),
            Some(res) => Ok(Some(res?)),
        }
    }

    fn update_task_status(
        &self,
        tenant_id: &str,
        task_id: &str,
        status: TaskStatus,
        closed_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock();
        let changed = conn.execute(
            "UPDATE agent_tasks
             SET status = ?1, closed_at = ?2
             WHERE tenant_id = ?3 AND task_id = ?4",
            params![task_status_as_str(status), closed_at, tenant_id, task_id],
        )?;
        Ok(changed > 0)
    }

    fn insert_task_proposal(&self, proposal: &StoredTaskProposal) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        let value_str = serde_json::to_string(&proposal.value_json)?;
        let refs_json = serde_json::to_string(&proposal.referenced_fact_ids)?;
        conn.execute(
            "INSERT INTO task_proposals (
                tenant_id, proposal_id, task_id, entity_id, predicate, value_json,
                plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                episode_sha256, span_start, span_end, extractor_id, confidence,
                touches_guarded_predicate, referenced_fact_ids_json, disposition,
                reason_code, created_at, created_fact_id, quarantine_id, erased
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24
             )",
            params![
                proposal.tenant_id,
                proposal.proposal_id,
                proposal.task_id,
                proposal.entity_id,
                proposal.predicate,
                value_str,
                proposal.plane.as_str(),
                i64::from(proposal.authority_tier.rank()),
                i64::from(proposal.sensitivity.rank()),
                proposal.subject_id,
                proposal.branch_prefix_hex,
                proposal.episode_sha256,
                proposal.span_start.map(i64::from),
                proposal.span_end.map(i64::from),
                proposal.extractor_id,
                proposal.confidence,
                if proposal.touches_guarded_predicate { 1i64 } else { 0i64 },
                refs_json,
                merge_disposition_as_str(proposal.disposition),
                proposal.reason_code,
                proposal.created_at,
                proposal.created_fact_id,
                proposal.quarantine_id,
                if proposal.erased { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    fn list_task_proposals(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Vec<StoredTaskProposal>, StoreError> {
        let conn = self.conn.lock();
        list_task_proposals_with_conn(&conn, tenant_id, task_id)
    }

    fn update_task_proposal_disposition(
        &self,
        tenant_id: &str,
        proposal_id: &str,
        disposition: MergeDisposition,
        reason_code: Option<&str>,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock();
        let changed = conn.execute(
            "UPDATE task_proposals
             SET disposition = ?1,
                 reason_code = CASE WHEN erased = 1 THEN 'erased' ELSE ?2 END
             WHERE tenant_id = ?3 AND proposal_id = ?4",
            params![
                merge_disposition_as_str(disposition),
                reason_code,
                tenant_id,
                proposal_id,
            ],
        )?;
        Ok(changed > 0)
    }

    fn merge_task_atomic(
        &self,
        tenant_id: &str,
        task_id: &str,
        final_status: TaskStatus,
        closed_at: i64,
        items: &[TaskMergeItemWrite],
    ) -> Result<Vec<StoredTaskProposal>, StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        let task_status_str: String = tx
            .query_row(
                "SELECT status FROM agent_tasks WHERE tenant_id = ?1 AND task_id = ?2",
                params![tenant_id, task_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "agent task '{task_id}' not found in tenant '{tenant_id}'"
                ))
            })?;

        let current_status = task_status_from_str(&task_status_str)?;
        if current_status != TaskStatus::Open {
            let existing = list_task_proposals_with_conn(&tx, tenant_id, task_id)?;
            tx.commit()?;
            return Ok(existing);
        }

        let mut added_for_snapshot: Vec<(&str, &str)> = Vec::new();
        let mut max_fact_ts = closed_at;

        for item in items {
            let mut created_fact_id: Option<&str> = None;
            let mut quarantine_id: Option<&str> = None;

            if let Some(ref fact) = item.fact_to_insert {
                if fact.tenant_id != tenant_id {
                    return Err(StoreError::TenantMismatch {
                        expected: tenant_id.to_string(),
                        actual: fact.tenant_id.clone(),
                    });
                }
                let inserted = insert_fact_ignore_with_conn(&tx, fact)?;
                if inserted > 0 && !fact.erased && fact.superseded_at == INFINITY_TS {
                    added_for_snapshot.push((fact.fact_id.as_str(), fact.fact_digest.as_str()));
                    if fact.recorded_at > max_fact_ts {
                        max_fact_ts = fact.recorded_at;
                    }
                }
                created_fact_id = Some(fact.fact_id.as_str());
            }

            if let Some(ref q) = item.quarantine_to_insert {
                if q.tenant_id != tenant_id {
                    return Err(StoreError::TenantMismatch {
                        expected: tenant_id.to_string(),
                        actual: q.tenant_id.clone(),
                    });
                }
                insert_quarantine_with_conn(&tx, q, true)?;
                quarantine_id = Some(q.quarantine_id.as_str());
            }

            tx.execute(
                "UPDATE task_proposals
                 SET disposition = ?1,
                     reason_code = CASE WHEN erased = 1 THEN 'erased' ELSE ?2 END,
                     created_fact_id = CASE WHEN erased = 1 THEN NULL ELSE ?3 END,
                     quarantine_id = CASE WHEN erased = 1 THEN NULL ELSE ?4 END
                 WHERE tenant_id = ?5 AND task_id = ?6 AND proposal_id = ?7",
                params![
                    merge_disposition_as_str(item.disposition),
                    item.reason_code,
                    created_fact_id,
                    quarantine_id,
                    tenant_id,
                    task_id,
                    item.proposal_id,
                ],
            )?;
        }

        if !added_for_snapshot.is_empty() {
            apply_snapshot_delta_with_conn(&tx, tenant_id, &added_for_snapshot, &[], max_fact_ts)?;
        }

        tx.execute(
            "UPDATE agent_tasks
             SET status = ?1, closed_at = ?2
             WHERE tenant_id = ?3 AND task_id = ?4 AND status = 'open'",
            params![task_status_as_str(final_status), closed_at, tenant_id, task_id],
        )?;

        let final_proposals = list_task_proposals_with_conn(&tx, tenant_id, task_id)?;
        tx.commit()?;
        Ok(final_proposals)
    }

    fn list_tenants(&self) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT tenant_id FROM (
                SELECT tenant_id FROM facts_eavt
                UNION
                SELECT tenant_id FROM taxonomies
                UNION
                SELECT tenant_id FROM subject_keys
             )
             ORDER BY tenant_id ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    fn current_schema_version(&self) -> Result<i32, StoreError> {
        let conn = self.conn.lock();
        sqlite_current_schema_version(&conn)
    }

    fn tenant_freshness_token(&self, tenant_id: &str) -> Result<TenantFreshnessToken, StoreError> {
        let conn = self.conn.lock();
        let (
            snapshot_seq_i64,
            snapshot_root,
            destroyed_i64,
            latest_fact_recorded_at,
            latest_fact_superseded_at,
        ): (i64, String, i64, i64, i64) = conn.query_row(
            "SELECT
                COALESCE((SELECT snapshot_seq FROM snapshot_log WHERE tenant_id = ?1 ORDER BY snapshot_seq DESC LIMIT 1), 0),
                COALESCE((SELECT incremental_root FROM snapshot_log WHERE tenant_id = ?1 ORDER BY snapshot_seq DESC LIMIT 1), ''),
                (SELECT COUNT(DISTINCT subject_id) FROM subject_keys WHERE tenant_id = ?1 AND status = 'destroyed'),
                COALESCE((SELECT recorded_at FROM facts_eavt WHERE tenant_id = ?1 ORDER BY recorded_at DESC LIMIT 1), 0),
                COALESCE((SELECT superseded_at FROM facts_eavt WHERE tenant_id = ?1 AND superseded_at < 9007199254740991 ORDER BY superseded_at DESC LIMIT 1), 0)",
            params![tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        Ok(TenantFreshnessToken {
            snapshot_seq: i64_to_u64(snapshot_seq_i64, "snapshot_seq")?,
            snapshot_root,
            destroyed_subject_count: i64_to_u64(destroyed_i64, "destroyed_subject_count")?,
            latest_fact_recorded_at,
            latest_fact_superseded_at,
        })
    }

    fn list_fact_deltas_since(
        &self,
        tenant_id: &str,
        min_recorded_at: i64,
        min_superseded_at: i64,
    ) -> Result<Option<Vec<StoredFact>>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased, search_text
             FROM facts_eavt
             WHERE tenant_id = ?1 AND recorded_at >= ?2
             UNION
             SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased, search_text
             FROM facts_eavt
             WHERE tenant_id = ?1 AND superseded_at >= ?3 AND superseded_at < 9007199254740991",
        )?;
        let rows = stmt.query_map(
            params![tenant_id, min_recorded_at, min_superseded_at],
            decode_fact_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        Ok(Some(out))
    }

    fn insert_facts_batch_tx(&self, facts: &[StoredFact]) -> Result<(), StoreError> {
        self.insert_facts_batch(facts)
    }
}

fn sqlite_current_schema_version(conn: &Connection) -> Result<i32, StoreError> {
    let has_table: bool = conn.query_row(
        "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
        [],
        |r| r.get(0),
    )?;
    if !has_table {
        return Ok(0);
    }
    let version: i32 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;
    Ok(version)
}

// ---------------------------------------------------------------------------
// Connection-level internal helpers shared with `quarantine.rs` transactions
// ---------------------------------------------------------------------------

fn bump_acl_revision_with_conn(
    conn: &Connection,
    tenant_id: &str,
    updated_at: i64,
) -> Result<u64, StoreError> {
    conn.execute(
        "INSERT INTO acl_revisions (tenant_id, acl_revision, updated_at)
         VALUES (?1, 1, ?2)
         ON CONFLICT (tenant_id) DO UPDATE SET
           acl_revision = acl_revisions.acl_revision + 1,
           updated_at = excluded.updated_at",
        params![tenant_id, updated_at],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT acl_revision FROM acl_revisions WHERE tenant_id = ?1",
        params![tenant_id],
        |r| r.get(0),
    )?;
    i64_to_u64(rev, "acl_revision")
}

/// Update only the affected 256-bucket Merkle entries and append a deterministic checkpoint
/// row into `snapshot_log`. Complexity: O(touched buckets + 256) instead of O(N_tenant).
pub(crate) fn apply_snapshot_delta_with_conn(
    conn: &Connection,
    tenant_id: &str,
    added: &[(&str, &str)],
    removed_fact_ids: &[&str],
    recorded_at: i64,
) -> Result<SnapshotState, StoreError> {
    let mut touched_buckets: BTreeMap<u8, (Vec<(&str, &str)>, Vec<&str>)> = BTreeMap::new();
    for &(fid, digest) in added {
        let b = bucket_index_for_fact_id(fid);
        touched_buckets.entry(b).or_default().0.push((fid, digest));
    }
    for &fid in removed_fact_ids {
        let b = bucket_index_for_fact_id(fid);
        touched_buckets.entry(b).or_default().1.push(fid);
    }

    for (bucket_id, (adds, removes)) in touched_buckets {
        let existing_json: Option<String> = conn
            .query_row(
                "SELECT fact_digests_json FROM snapshot_buckets
                 WHERE tenant_id = ?1 AND bucket_id = ?2",
                params![tenant_id, i64::from(bucket_id)],
                |r| r.get(0),
            )
            .optional()?;
        let mut map: BTreeMap<String, String> = match existing_json {
            Some(raw) => serde_json::from_str(&raw)?,
            None => BTreeMap::new(),
        };
        for fid in removes {
            map.remove(fid);
        }
        for (fid, digest) in adds {
            map.insert(fid.to_string(), digest.to_string());
        }
        let mut digests: Vec<String> = map.values().cloned().collect();
        digests.sort();
        let b_digest = compute_bucket_digest(&digests);
        let active_count = i64::try_from(map.len())
            .map_err(|_| StoreError::InvalidData("bucket count overflow".into()))?;
        let new_json = serde_json::to_string(&map)?;
        conn.execute(
            "INSERT INTO snapshot_buckets (tenant_id, bucket_id, fact_digests_json, bucket_digest, active_count)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (tenant_id, bucket_id) DO UPDATE SET
               fact_digests_json = excluded.fact_digests_json,
               bucket_digest = excluded.bucket_digest,
               active_count = excluded.active_count",
            params![tenant_id, i64::from(bucket_id), new_json, b_digest, active_count],
        )?;
    }

    let empty = empty_bucket_digest();
    let mut bucket_digests: [String; SNAPSHOT_BUCKET_COUNT] =
        std::array::from_fn(|_| empty.clone());
    let mut total_active: u64 = 0;
    {
        let mut stmt = conn.prepare(
            "SELECT bucket_id, bucket_digest, active_count
             FROM snapshot_buckets
             WHERE tenant_id = ?1",
        )?;
        let rows = stmt.query_map(params![tenant_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (bid, dig, cnt) = row?;
            if (0..SNAPSHOT_BUCKET_COUNT as i64).contains(&bid) {
                bucket_digests[bid as usize] = dig;
                total_active += i64_to_u64(cnt, "active_count")?;
            }
        }
    }

    let taxonomy_snapshot_id: String = conn
        .query_row(
            "SELECT taxonomy_snapshot_id FROM taxonomies
             WHERE tenant_id = ?1
             ORDER BY created_at DESC, taxonomy_snapshot_id DESC
             LIMIT 1",
            params![tenant_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "0".repeat(64));

    let incremental_root = compute_incremental_snapshot_root(&taxonomy_snapshot_id, &bucket_digests);
    let next_seq: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(snapshot_seq), 0) + 1 FROM snapshot_log WHERE tenant_id = ?1",
            params![tenant_id],
            |r| r.get(0),
        )?;

    conn.execute(
        "INSERT INTO snapshot_log (
            tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
            active_fact_count, recorded_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            tenant_id,
            next_seq,
            taxonomy_snapshot_id,
            incremental_root,
            u64_to_i64(total_active, "active_fact_count")?,
            recorded_at,
        ],
    )?;

    Ok(SnapshotState {
        tenant_id: tenant_id.to_string(),
        snapshot_seq: next_seq,
        taxonomy_snapshot_id,
        incremental_root,
        active_fact_count: total_active,
        updated_at: recorded_at,
    })
}

fn insert_fact_raw_with_conn(conn: &Connection, fact: &StoredFact) -> Result<(), StoreError> {
    insert_fact_internal_with_conn(conn, fact, false)?;
    Ok(())
}

fn insert_fact_ignore_with_conn(
    conn: &Connection,
    fact: &StoredFact,
) -> Result<usize, StoreError> {
    insert_fact_internal_with_conn(conn, fact, true)
}

fn insert_fact_internal_with_conn(
    conn: &Connection,
    fact: &StoredFact,
    or_ignore: bool,
) -> Result<usize, StoreError> {
    validate_window(&fact.bitemporal_window())?;
    let value_str = fact
        .value_json
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let span_start = opt_u64_to_i64(fact.span_start, "span_start")?;
    let span_end = opt_u64_to_i64(fact.span_end, "span_end")?;
    let sql = if or_ignore {
        "INSERT OR IGNORE INTO facts_eavt (
            tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
            authority_tier, sensitivity, subject_id, branch_prefix_hex,
            episode_id, episode_sha256, span_start, span_end, extractor_id,
            confidence, valid_from, valid_to, recorded_at, superseded_at,
            fact_digest, erased, search_text
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21,
            ?22, ?23, ?24
         )"
    } else {
        "INSERT INTO facts_eavt (
            tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
            authority_tier, sensitivity, subject_id, branch_prefix_hex,
            episode_id, episode_sha256, span_start, span_end, extractor_id,
            confidence, valid_from, valid_to, recorded_at, superseded_at,
            fact_digest, erased, search_text
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21,
            ?22, ?23, ?24
         )"
    };
    let changed = conn.execute(
        sql,
        params![
            fact.tenant_id,
            fact.fact_id,
            fact.plane.as_str(),
            fact.entity_id,
            fact.predicate,
            value_str,
            fact.value_cipher,
            i64::from(fact.authority_tier.rank()),
            i64::from(fact.sensitivity.rank()),
            fact.subject_id,
            fact.branch_prefix_hex,
            fact.episode_id,
            fact.episode_sha256,
            span_start,
            span_end,
            fact.extractor_id,
            fact.confidence,
            fact.valid_from,
            fact.valid_to,
            fact.recorded_at,
            fact.superseded_at,
            fact.fact_digest,
            if fact.erased { 1i64 } else { 0i64 },
            fact.search_text,
        ],
    )?;
    Ok(changed)
}

fn insert_quarantine_with_conn(
    conn: &Connection,
    item: &QuarantineItem,
    or_ignore: bool,
) -> Result<usize, StoreError> {
    let proposed_str = serde_json::to_string(&item.proposed_fact_json)?;
    let existing_str = item
        .existing_value_json
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let span_start = opt_u64_to_i64(item.span_start, "span_start")?;
    let span_end = opt_u64_to_i64(item.span_end, "span_end")?;
    let sql = if or_ignore {
        "INSERT OR IGNORE INTO quarantine (
            tenant_id, quarantine_id, kind, status, guard_code,
            proposed_fact_json, existing_fact_id, existing_value_json,
            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
            solely_semantic, episode_sha256, span_start, span_end,
            extractor_id, branch_prefix_hex, created_at,
            decided_at, decided_by, decision_note, subject_id, erased
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8,
            ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23
         )"
    } else {
        "INSERT INTO quarantine (
            tenant_id, quarantine_id, kind, status, guard_code,
            proposed_fact_json, existing_fact_id, existing_value_json,
            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
            solely_semantic, episode_sha256, span_start, span_end,
            extractor_id, branch_prefix_hex, created_at,
            decided_at, decided_by, decision_note, subject_id, erased
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8,
            ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23
         )"
    };
    let changed = conn.execute(
        sql,
        params![
            item.tenant_id,
            item.quarantine_id,
            item.kind.as_str(),
            item.status.as_str(),
            item.guard_code,
            proposed_str,
            item.existing_fact_id,
            existing_str,
            item.proposed_parent_uuid,
            item.proposed_child_uuid,
            item.proposed_relation,
            if item.solely_semantic { 1i64 } else { 0i64 },
            item.episode_sha256,
            span_start,
            span_end,
            item.extractor_id,
            item.branch_prefix_hex,
            item.created_at,
            item.decided_at,
            item.decided_by,
            item.decision_note,
            item.subject_id,
            if item.erased { 1i64 } else { 0i64 },
        ],
    )?;
    Ok(changed)
}

pub(crate) fn insert_fact_with_conn(
    conn: &Connection,
    fact: &StoredFact,
) -> Result<(), StoreError> {
    insert_fact_raw_with_conn(conn, fact)?;
    if !fact.erased && fact.superseded_at == INFINITY_TS {
        apply_snapshot_delta_with_conn(
            conn,
            &fact.tenant_id,
            &[(&fact.fact_id, &fact.fact_digest)],
            &[],
            fact.recorded_at,
        )?;
    }
    Ok(())
}

pub(crate) fn supersede_fact_with_conn(
    conn: &Connection,
    tenant_id: &str,
    fact_id: &str,
    superseded_at: i64,
) -> Result<bool, StoreError> {
    let existing: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT recorded_at, superseded_at, erased FROM facts_eavt
             WHERE tenant_id = ?1 AND fact_id = ?2",
            params![tenant_id, fact_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let Some((recorded_at, current_superseded, erased_i64)) = existing else {
        return Ok(false);
    };
    if current_superseded != INFINITY_TS {
        return Ok(false);
    }
    if superseded_at < recorded_at {
        return Err(StoreError::Bitemporal(
            BitemporalError::InvalidTransactionWindow {
                recorded_at,
                superseded_at,
            },
        ));
    }

    let changed = conn.execute(
        "UPDATE facts_eavt
         SET superseded_at = ?1
         WHERE tenant_id = ?2 AND fact_id = ?3 AND superseded_at = ?4",
        params![superseded_at, tenant_id, fact_id, INFINITY_TS],
    )?;
    if changed > 0 && erased_i64 == 0 {
        apply_snapshot_delta_with_conn(conn, tenant_id, &[], &[fact_id], superseded_at)?;
    }
    Ok(changed > 0)
}

pub(crate) fn get_active_world_fact_with_conn(
    conn: &Connection,
    tenant_id: &str,
    entity_id: &str,
    predicate: &str,
    as_of: i64,
) -> Result<Option<StoredFact>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                authority_tier, sensitivity, subject_id, branch_prefix_hex,
                episode_id, episode_sha256, span_start, span_end, extractor_id,
                confidence, valid_from, valid_to, recorded_at, superseded_at,
                fact_digest, erased, search_text
         FROM facts_eavt
         WHERE tenant_id = ?1
           AND entity_id = ?2
           AND predicate = ?3
           AND plane = 'world'
           AND erased = 0
           AND valid_from <= ?4
           AND ?4 < valid_to
           AND superseded_at = ?5
         ORDER BY authority_tier DESC, recorded_at DESC, fact_id ASC
         LIMIT 1",
    )?;
    match stmt
        .query_row(
            params![tenant_id, entity_id, predicate, as_of, INFINITY_TS],
            decode_fact_row,
        )
        .optional()?
    {
        None => Ok(None),
        Some(res) => Ok(Some(res?)),
    }
}

pub(crate) fn get_quarantine_with_conn(
    conn: &Connection,
    tenant_id: &str,
    quarantine_id: &str,
) -> Result<Option<QuarantineItem>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                proposed_fact_json, existing_fact_id, existing_value_json,
                proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                solely_semantic, episode_sha256, span_start, span_end,
                extractor_id, branch_prefix_hex, created_at,
                decided_at, decided_by, decision_note, subject_id, erased
         FROM quarantine
         WHERE tenant_id = ?1 AND quarantine_id = ?2",
    )?;
    match stmt
        .query_row(params![tenant_id, quarantine_id], decode_quarantine_row)
        .optional()?
    {
        None => Ok(None),
        Some(res) => Ok(Some(res?)),
    }
}

fn insert_action_commit_with_conn(
    conn: &Connection,
    commit: &StoredActionCommit,
) -> Result<(), StoreError> {
    let targets_json = serde_json::to_string(&commit.target_entity_ids)?;
    let clock_source_json = clock_source_to_opt_json(commit.clock_source.as_ref())?;
    conn.execute(
        "INSERT INTO action_commits (
            tenant_id, receipt_id, context_receipt_id, context_receipt_hash,
            principal_id, delegated_subject_id, action_kind, target_entity_ids_json,
            acl_revision_prepared, acl_revision_committed, source_enforcement_mode,
            outcome, external_commit_ref, abort_reason, envelope_json,
            context_envelope_json, committed_at_ms, prepared_action_id,
            received_at_ms, executed_at_ms, clock_source, supersedes_receipt_id
         ) VALUES (
            ?1, ?2, ?3, ?4,
            ?5, ?6, ?7, ?8,
            ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18,
            ?19, ?20, ?21, ?22
         )",
        params![
            commit.tenant_id,
            commit.receipt_id,
            commit.context_receipt_id,
            commit.context_receipt_hash,
            commit.principal_id,
            commit.delegated_subject_id,
            commit.action_kind,
            targets_json,
            u64_to_i64(commit.acl_revision_prepared, "acl_revision_prepared")?,
            u64_to_i64(commit.acl_revision_committed, "acl_revision_committed")?,
            conditional_write_as_str(commit.source_enforcement_mode),
            action_outcome_as_str(commit.outcome),
            commit.external_commit_ref,
            commit.abort_reason,
            commit.envelope_json,
            commit.context_envelope_json,
            commit.committed_at_ms,
            commit.prepared_action_id,
            commit.received_at_ms,
            commit.executed_at_ms,
            clock_source_json,
            commit.supersedes_receipt_id,
        ],
    )?;
    Ok(())
}

fn get_action_commit_with_conn(
    conn: &Connection,
    tenant_id: &str,
    receipt_id: &str,
) -> Result<Option<StoredActionCommit>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, receipt_id, context_receipt_id, context_receipt_hash,
                principal_id, delegated_subject_id, action_kind, target_entity_ids_json,
                acl_revision_prepared, acl_revision_committed, source_enforcement_mode,
                outcome, external_commit_ref, abort_reason, envelope_json,
                context_envelope_json, committed_at_ms, prepared_action_id,
                received_at_ms, executed_at_ms, clock_source, supersedes_receipt_id
         FROM action_commits
         WHERE tenant_id = ?1 AND receipt_id = ?2",
    )?;
    match stmt
        .query_row(params![tenant_id, receipt_id], decode_action_commit_row)
        .optional()?
    {
        None => Ok(None),
        Some(res) => Ok(Some(res?)),
    }
}

fn get_prepared_action_with_conn(
    conn: &Connection,
    tenant_id: &str,
    prepared_action_id: &str,
) -> Result<Option<StoredPreparedAction>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, prepared_action_id, idempotency_key, principal_id,
                delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                context_receipt_id, context_receipt_hash, context_envelope_json,
                acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                preconditions_json, valid_until_ms, source_enforcement_mode,
                status, action_receipt_id, created_at_ms, finalized_at_ms,
                intent_digest, authorized_facts_json, reconciled_receipt_id
         FROM prepared_actions
         WHERE tenant_id = ?1 AND prepared_action_id = ?2",
    )?;
    match stmt
        .query_row(
            params![tenant_id, prepared_action_id],
            decode_prepared_action_row,
        )
        .optional()?
    {
        None => Ok(None),
        Some(res) => Ok(Some(res?)),
    }
}

fn get_prepared_action_by_idempotency_with_conn(
    conn: &Connection,
    tenant_id: &str,
    idempotency_key: &str,
) -> Result<Option<StoredPreparedAction>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, prepared_action_id, idempotency_key, principal_id,
                delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                context_receipt_id, context_receipt_hash, context_envelope_json,
                acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                preconditions_json, valid_until_ms, source_enforcement_mode,
                status, action_receipt_id, created_at_ms, finalized_at_ms,
                intent_digest, authorized_facts_json, reconciled_receipt_id
         FROM prepared_actions
         WHERE tenant_id = ?1 AND idempotency_key = ?2",
    )?;
    match stmt
        .query_row(
            params![tenant_id, idempotency_key],
            decode_prepared_action_row,
        )
        .optional()?
    {
        None => Ok(None),
        Some(res) => Ok(Some(res?)),
    }
}

fn list_task_proposals_with_conn(
    conn: &Connection,
    tenant_id: &str,
    task_id: &str,
) -> Result<Vec<StoredTaskProposal>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, proposal_id, task_id, entity_id, predicate, value_json,
                plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                episode_sha256, span_start, span_end, extractor_id, confidence,
                touches_guarded_predicate, referenced_fact_ids_json, disposition,
                reason_code, created_at, created_fact_id, quarantine_id, erased
         FROM task_proposals
         WHERE tenant_id = ?1 AND task_id = ?2
         ORDER BY created_at ASC, proposal_id ASC",
    )?;
    let rows = stmt.query_map(params![tenant_id, task_id], decode_task_proposal_row)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Row decoders
// ---------------------------------------------------------------------------

fn decode_acl_grant_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredAclGrant, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let rule_id: String = row.get(1)?;
    let principal_id: String = row.get(2)?;
    let branch_prefix_hex: String = row.get(3)?;
    let branch_label: String = row.get(4)?;
    let effect_str: String = row.get(5)?;
    let max_sens_i64: i64 = row.get(6)?;
    let operations_json: String = row.get(7)?;
    let roles_json: String = row.get(8)?;
    let allowed_planes_json: String = row.get(9)?;
    let allowed_blocks_json: String = row.get(10)?;
    let subject_scope: Option<String> = row.get(11)?;
    let revoked_at: Option<i64> = row.get(12)?;
    let created_at: i64 = row.get(13)?;

    let parsed = (|| -> Result<StoredAclGrant, StoreError> {
        Ok(StoredAclGrant {
            tenant_id,
            rule_id,
            principal_id,
            branch_prefix_hex,
            branch_label,
            effect: effect_from_str(&effect_str)?,
            max_sensitivity: sensitivity_from_i64(max_sens_i64)?,
            operations: serde_json::from_str(&operations_json)?,
            roles: serde_json::from_str(&roles_json)?,
            allowed_planes: serde_json::from_str(&allowed_planes_json)?,
            allowed_blocks: serde_json::from_str(&allowed_blocks_json)?,
            subject_scope,
            revoked_at,
            created_at,
        })
    })();
    Ok(parsed)
}

fn decode_entity_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredEntity, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let entity_id: String = row.get(1)?;
    let canonical_name: String = row.get(2)?;
    let aliases_json: String = row.get(3)?;
    let taxonomy_node_uuid: Option<String> = row.get(4)?;
    let branch_prefix_hex: Option<String> = row.get(5)?;
    let entity_kind: String = row.get(6)?;
    let created_at: i64 = row.get(7)?;

    let parsed = (|| -> Result<StoredEntity, StoreError> {
        Ok(StoredEntity {
            tenant_id,
            entity_id,
            canonical_name,
            aliases: serde_json::from_str(&aliases_json)?,
            taxonomy_node_uuid,
            branch_prefix_hex,
            entity_kind,
            created_at,
        })
    })();
    Ok(parsed)
}

fn decode_fact_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredFact, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let fact_id: String = row.get(1)?;
    let plane_str: String = row.get(2)?;
    let entity_id: String = row.get(3)?;
    let predicate: String = row.get(4)?;
    let value_str: Option<String> = row.get(5)?;
    let value_cipher: Option<Vec<u8>> = row.get(6)?;
    let authority_i64: i64 = row.get(7)?;
    let sensitivity_i64: i64 = row.get(8)?;
    let subject_id: Option<String> = row.get(9)?;
    let branch_prefix_hex: Option<String> = row.get(10)?;
    let episode_id: Option<String> = row.get(11)?;
    let episode_sha256: Option<String> = row.get(12)?;
    let span_start_i64: Option<i64> = row.get(13)?;
    let span_end_i64: Option<i64> = row.get(14)?;
    let extractor_id: Option<String> = row.get(15)?;
    let confidence: f64 = row.get(16)?;
    let valid_from: i64 = row.get(17)?;
    let valid_to: i64 = row.get(18)?;
    let recorded_at: i64 = row.get(19)?;
    let superseded_at: i64 = row.get(20)?;
    let fact_digest: String = row.get(21)?;
    let erased_i64: i64 = row.get(22)?;
    let search_text: Option<String> = row.get(23)?;

    let parsed = (|| -> Result<StoredFact, StoreError> {
        let value_json = value_str
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        Ok(StoredFact {
            tenant_id,
            fact_id,
            plane: plane_from_str(&plane_str)?,
            entity_id,
            predicate,
            value_json,
            value_cipher,
            authority_tier: authority_from_i64(authority_i64)?,
            sensitivity: sensitivity_from_i64(sensitivity_i64)?,
            subject_id,
            branch_prefix_hex,
            episode_id,
            episode_sha256,
            span_start: opt_i64_to_u64(span_start_i64, "span_start")?,
            span_end: opt_i64_to_u64(span_end_i64, "span_end")?,
            extractor_id,
            confidence,
            valid_from,
            valid_to,
            recorded_at,
            superseded_at,
            fact_digest,
            erased: erased_i64 != 0,
            search_text,
        })
    })();
    Ok(parsed)
}

fn decode_edge_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredEdge, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let edge_id: String = row.get(1)?;
    let src_entity_id: String = row.get(2)?;
    let dst_entity_id: String = row.get(3)?;
    let relation: String = row.get(4)?;
    let weight: f64 = row.get(5)?;
    let fact_id: Option<String> = row.get(6)?;
    let plane_str: String = row.get(7)?;
    let authority_i64: i64 = row.get(8)?;
    let sensitivity_i64: i64 = row.get(9)?;
    let subject_id: Option<String> = row.get(10)?;
    let branch_prefix_hex: Option<String> = row.get(11)?;
    let valid_from: i64 = row.get(12)?;
    let valid_to: i64 = row.get(13)?;
    let recorded_at: i64 = row.get(14)?;
    let superseded_at: i64 = row.get(15)?;
    let erased_i64: i64 = row.get(16)?;

    let parsed = (|| -> Result<StoredEdge, StoreError> {
        Ok(StoredEdge {
            tenant_id,
            edge_id,
            src_entity_id,
            dst_entity_id,
            relation,
            weight,
            fact_id,
            plane: plane_from_str(&plane_str)?,
            authority_tier: authority_from_i64(authority_i64)?,
            sensitivity: sensitivity_from_i64(sensitivity_i64)?,
            subject_id,
            branch_prefix_hex,
            valid_from,
            valid_to,
            recorded_at,
            superseded_at,
            erased: erased_i64 != 0,
        })
    })();
    Ok(parsed)
}

fn decode_experience_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredExperience, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let experience_id: String = row.get(1)?;
    let agent_id: String = row.get(2)?;
    let session_id: String = row.get(3)?;
    let action: String = row.get(4)?;
    let outcome: String = row.get(5)?;
    let guard_code: Option<String> = row.get(6)?;
    let receipt_digest: Option<String> = row.get(7)?;
    let subject_id: Option<String> = row.get(8)?;
    let branch_prefix_hex: Option<String> = row.get(9)?;
    let sensitivity_i64: i64 = row.get(10)?;
    let details_str: Option<String> = row.get(11)?;
    let recorded_at: i64 = row.get(12)?;
    let erased_i64: i64 = row.get(13)?;

    let parsed = (|| -> Result<StoredExperience, StoreError> {
        let details_json = details_str
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        Ok(StoredExperience {
            tenant_id,
            experience_id,
            agent_id,
            session_id,
            action,
            outcome,
            guard_code,
            receipt_digest,
            subject_id,
            branch_prefix_hex,
            sensitivity: sensitivity_from_i64(sensitivity_i64)?,
            details_json,
            recorded_at,
            erased: erased_i64 != 0,
        })
    })();
    Ok(parsed)
}

fn decode_episode_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredEpisode, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let episode_id: String = row.get(1)?;
    let episode_sha256: String = row.get(2)?;
    let source_uri: String = row.get(3)?;
    let content_type: String = row.get(4)?;
    let content_text: Option<String> = row.get(5)?;
    let content_cipher: Option<Vec<u8>> = row.get(6)?;
    let subject_ids_json: String = row.get(7)?;
    let branch_prefix_hex: Option<String> = row.get(8)?;
    let sensitivity_i64: i64 = row.get(9)?;
    let recorded_at: i64 = row.get(10)?;
    let erased_i64: i64 = row.get(11)?;

    let parsed = (|| -> Result<StoredEpisode, StoreError> {
        Ok(StoredEpisode {
            tenant_id,
            episode_id,
            episode_sha256,
            source_uri,
            content_type,
            content_text,
            content_cipher,
            subject_ids: serde_json::from_str(&subject_ids_json)?,
            branch_prefix_hex,
            sensitivity: sensitivity_from_i64(sensitivity_i64)?,
            recorded_at,
            erased: erased_i64 != 0,
        })
    })();
    Ok(parsed)
}

fn decode_quarantine_row(row: &Row<'_>) -> rusqlite::Result<Result<QuarantineItem, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let quarantine_id: String = row.get(1)?;
    let kind_str: String = row.get(2)?;
    let status_str: String = row.get(3)?;
    let guard_code: String = row.get(4)?;
    let proposed_str: String = row.get(5)?;
    let existing_fact_id: Option<String> = row.get(6)?;
    let existing_str: Option<String> = row.get(7)?;
    let proposed_parent_uuid: Option<String> = row.get(8)?;
    let proposed_child_uuid: Option<String> = row.get(9)?;
    let proposed_relation: Option<String> = row.get(10)?;
    let solely_semantic_i64: i64 = row.get(11)?;
    let episode_sha256: Option<String> = row.get(12)?;
    let span_start_i64: Option<i64> = row.get(13)?;
    let span_end_i64: Option<i64> = row.get(14)?;
    let extractor_id: Option<String> = row.get(15)?;
    let branch_prefix_hex: Option<String> = row.get(16)?;
    let created_at: i64 = row.get(17)?;
    let decided_at: Option<i64> = row.get(18)?;
    let decided_by: Option<String> = row.get(19)?;
    let decision_note: Option<String> = row.get(20)?;
    let subject_id: Option<String> = row.get(21)?;
    let erased_i64: i64 = row.get(22)?;

    let parsed = (|| -> Result<QuarantineItem, StoreError> {
        let proposed_fact_json: Value = serde_json::from_str(&proposed_str)?;
        let existing_value_json = existing_str
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        Ok(QuarantineItem {
            tenant_id,
            quarantine_id,
            kind: QuarantineKind::parse(&kind_str)?,
            status: QuarantineStatus::parse(&status_str)?,
            guard_code,
            proposed_fact_json,
            existing_fact_id,
            existing_value_json,
            proposed_parent_uuid,
            proposed_child_uuid,
            proposed_relation,
            solely_semantic: solely_semantic_i64 != 0,
            episode_sha256,
            span_start: opt_i64_to_u64(span_start_i64, "span_start")?,
            span_end: opt_i64_to_u64(span_end_i64, "span_end")?,
            extractor_id,
            branch_prefix_hex,
            created_at,
            decided_at,
            decided_by,
            decision_note,
            subject_id,
            erased: erased_i64 != 0,
        })
    })();
    Ok(parsed)
}

fn decode_subject_key_row(row: &Row<'_>) -> rusqlite::Result<Result<SubjectKeyRecord, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let subject_id: String = row.get(1)?;
    let key_epoch_i64: i64 = row.get(2)?;
    let wrapped_key: Option<Vec<u8>> = row.get(3)?;
    let status_str: String = row.get(4)?;
    let created_at: i64 = row.get(5)?;
    let destroyed_at: Option<i64> = row.get(6)?;

    let parsed = (|| -> Result<SubjectKeyRecord, StoreError> {
        Ok(SubjectKeyRecord {
            tenant_id,
            subject_id,
            key_epoch: i64_to_u64(key_epoch_i64, "key_epoch")?,
            wrapped_key,
            status: SubjectKeyStatus::parse(&status_str)?,
            created_at,
            destroyed_at,
        })
    })();
    Ok(parsed)
}

fn decode_audit_row(row: &Row<'_>) -> rusqlite::Result<Result<AuditChainEntry, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let seq_i64: i64 = row.get(1)?;
    let receipt_id: String = row.get(2)?;
    let kind: String = row.get(3)?;
    let receipt_hash: String = row.get(4)?;
    let prev_receipt_hash: Option<String> = row.get(5)?;
    let envelope_str: String = row.get(6)?;
    let recorded_at: i64 = row.get(7)?;

    let parsed = (|| -> Result<AuditChainEntry, StoreError> {
        Ok(AuditChainEntry {
            tenant_id,
            seq: i64_to_u64(seq_i64, "seq")?,
            receipt_id,
            kind,
            receipt_hash,
            prev_receipt_hash,
            envelope_json: serde_json::from_str(&envelope_str)?,
            recorded_at,
        })
    })();
    Ok(parsed)
}

fn decode_action_commit_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<StoredActionCommit, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let receipt_id: String = row.get(1)?;
    let context_receipt_id: String = row.get(2)?;
    let context_receipt_hash: String = row.get(3)?;
    let principal_id: String = row.get(4)?;
    let delegated_subject_id: Option<String> = row.get(5)?;
    let action_kind: String = row.get(6)?;
    let targets_json: String = row.get(7)?;
    let acl_rev_prep: i64 = row.get(8)?;
    let acl_rev_comm: i64 = row.get(9)?;
    let enforcement_str: String = row.get(10)?;
    let outcome_str: String = row.get(11)?;
    let external_commit_ref: Option<String> = row.get(12)?;
    let abort_reason: Option<String> = row.get(13)?;
    let envelope_json: String = row.get(14)?;
    let context_envelope_json: Option<String> = row.get(15)?;
    let committed_at_ms: i64 = row.get(16)?;
    let prepared_action_id: Option<String> = row.get(17)?;
    let received_at_ms: Option<i64> = row.get(18)?;
    let executed_at_ms: Option<i64> = row.get(19)?;
    let clock_source_str: Option<String> = row.get(20)?;
    let supersedes_receipt_id: Option<String> = row.get(21)?;

    let parsed = (|| -> Result<StoredActionCommit, StoreError> {
        Ok(StoredActionCommit {
            tenant_id,
            receipt_id,
            context_receipt_id,
            context_receipt_hash,
            principal_id,
            delegated_subject_id,
            action_kind,
            target_entity_ids: serde_json::from_str(&targets_json)?,
            acl_revision_prepared: i64_to_u64(acl_rev_prep, "acl_revision_prepared")?,
            acl_revision_committed: i64_to_u64(acl_rev_comm, "acl_revision_committed")?,
            source_enforcement_mode: conditional_write_from_str(&enforcement_str)?,
            outcome: action_outcome_from_str(&outcome_str)?,
            external_commit_ref,
            abort_reason,
            envelope_json,
            context_envelope_json,
            committed_at_ms,
            prepared_action_id,
            received_at_ms,
            executed_at_ms,
            clock_source: clock_source_from_opt_json(clock_source_str.as_deref())?,
            supersedes_receipt_id,
        })
    })();
    Ok(parsed)
}

fn decode_agent_task_row(row: &Row<'_>) -> rusqlite::Result<Result<StoredAgentTask, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let task_id: String = row.get(1)?;
    let principal_id: String = row.get(2)?;
    let delegated_subject_id: Option<String> = row.get(3)?;
    let base_snapshot_id: String = row.get(4)?;
    let base_acl_rev: i64 = row.get(5)?;
    let status_str: String = row.get(6)?;
    let created_at: i64 = row.get(7)?;
    let closed_at: Option<i64> = row.get(8)?;

    let parsed = (|| -> Result<StoredAgentTask, StoreError> {
        Ok(StoredAgentTask {
            tenant_id,
            task_id,
            principal_id,
            delegated_subject_id,
            base_snapshot_id,
            base_acl_revision: i64_to_u64(base_acl_rev, "base_acl_revision")?,
            status: task_status_from_str(&status_str)?,
            created_at,
            closed_at,
        })
    })();
    Ok(parsed)
}

fn decode_task_proposal_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<StoredTaskProposal, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let proposal_id: String = row.get(1)?;
    let task_id: String = row.get(2)?;
    let entity_id: String = row.get(3)?;
    let predicate: String = row.get(4)?;
    let value_str: String = row.get(5)?;
    let plane_str: String = row.get(6)?;
    let authority_i64: i64 = row.get(7)?;
    let sensitivity_i64: i64 = row.get(8)?;
    let subject_id: Option<String> = row.get(9)?;
    let branch_prefix_hex: Option<String> = row.get(10)?;
    let episode_sha256: String = row.get(11)?;
    let span_start_i64: Option<i64> = row.get(12)?;
    let span_end_i64: Option<i64> = row.get(13)?;
    let extractor_id: Option<String> = row.get(14)?;
    let confidence: f64 = row.get(15)?;
    let guarded_i64: i64 = row.get(16)?;
    let refs_json: String = row.get(17)?;
    let disposition_str: String = row.get(18)?;
    let reason_code: Option<String> = row.get(19)?;
    let created_at: i64 = row.get(20)?;
    let created_fact_id: Option<String> = row.get(21)?;
    let quarantine_id: Option<String> = row.get(22)?;
    let erased_i64: i64 = row.get(23)?;

    let parsed = (|| -> Result<StoredTaskProposal, StoreError> {
        let span_start = match span_start_i64 {
            None => None,
            Some(v) => Some(
                u32::try_from(v)
                    .map_err(|_| StoreError::InvalidData(format!("span_start out of range: {v}")))?,
            ),
        };
        let span_end = match span_end_i64 {
            None => None,
            Some(v) => Some(
                u32::try_from(v)
                    .map_err(|_| StoreError::InvalidData(format!("span_end out of range: {v}")))?,
            ),
        };
        Ok(StoredTaskProposal {
            tenant_id,
            proposal_id,
            task_id,
            entity_id,
            predicate,
            value_json: serde_json::from_str(&value_str)?,
            plane: plane_from_str(&plane_str)?,
            authority_tier: authority_from_i64(authority_i64)?,
            sensitivity: sensitivity_from_i64(sensitivity_i64)?,
            subject_id,
            branch_prefix_hex,
            episode_sha256,
            span_start,
            span_end,
            extractor_id,
            confidence,
            touches_guarded_predicate: guarded_i64 != 0,
            referenced_fact_ids: serde_json::from_str(&refs_json)?,
            disposition: merge_disposition_from_str(&disposition_str)?,
            reason_code,
            created_at,
            created_fact_id,
            quarantine_id,
            erased: erased_i64 != 0,
        })
    })();
    Ok(parsed)
}

fn decode_prepared_action_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<StoredPreparedAction, StoreError>> {
    let tenant_id: String = row.get(0)?;
    let prepared_action_id: String = row.get(1)?;
    let idempotency_key: String = row.get(2)?;
    let principal_id: String = row.get(3)?;
    let delegated_subject_id: Option<String> = row.get(4)?;
    let action_kind: String = row.get(5)?;
    let targets_json: String = row.get(6)?;
    let args_digest: Option<String> = row.get(7)?;
    let context_receipt_id: String = row.get(8)?;
    let context_receipt_hash: String = row.get(9)?;
    let context_envelope_json: Option<String> = row.get(10)?;
    let acl_rev_prep: i64 = row.get(11)?;
    let taxonomy_snapshot_id: String = row.get(12)?;
    let memory_snapshot_id: String = row.get(13)?;
    let preconditions_json: String = row.get(14)?;
    let valid_until_ms: i64 = row.get(15)?;
    let enforcement_str: String = row.get(16)?;
    let status_str: String = row.get(17)?;
    let action_receipt_id: Option<String> = row.get(18)?;
    let created_at_ms: i64 = row.get(19)?;
    let finalized_at_ms: Option<i64> = row.get(20)?;
    let intent_digest: Option<String> = row.get(21)?;
    let authorized_facts_json: Option<String> = row.get(22)?;
    let reconciled_receipt_id: Option<String> = row.get(23)?;

    let parsed = (|| -> Result<StoredPreparedAction, StoreError> {
        Ok(StoredPreparedAction {
            tenant_id,
            prepared_action_id,
            idempotency_key,
            principal_id,
            delegated_subject_id,
            action_kind,
            target_entity_ids: serde_json::from_str(&targets_json)?,
            args_digest,
            context_receipt_id,
            context_receipt_hash,
            context_envelope_json,
            acl_revision_prepared: i64_to_u64(acl_rev_prep, "acl_revision_prepared")?,
            taxonomy_snapshot_id,
            memory_snapshot_id,
            preconditions: serde_json::from_str(&preconditions_json)?,
            valid_until_ms,
            source_enforcement_mode: conditional_write_from_str(&enforcement_str)?,
            status: PreparedActionStatus::parse(&status_str)?,
            action_receipt_id,
            created_at_ms,
            finalized_at_ms,
            intent_digest,
            authorized_facts_json,
            reconciled_receipt_id,
        })
    })();
    Ok(parsed)
}
