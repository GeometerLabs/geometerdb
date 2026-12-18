// Purpose: Backend-agnostic `GeometerDb` facade uniting SQLite / PostgreSQL RLS bitemporal
//          persistence (`geometerdb-sql`), auto-hydrated scoped BM25 + erasure mask
//          (`geometerdb-index`), Phase 1 scoped recall, Phase 2 durable action preconditions &
//          `ActionReceipt`, Phase 3 atomic task merge, erasure, and ACL-fenced visualiser.
// Architectural layer: crates/geometerdb-query (high-level database engine facade).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::PrincipalContext;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::receipt::ErasureReceipt;
use geometerdb_index::{Bm25Doc, MultiTenantIndex};
use geometerdb_sql::{
    FactQueryFilter, GeometerSqlStore, PostgresPoolConfig, PostgresPoolStats, SqliteStore,
    StoreError, StoredAgentTask, StoredFact, StoredTaskProposal, SyncPostgresStore,
    TenantFreshnessToken, LATEST_SCHEMA_VERSION,
};
use hkdf::Hkdf;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::action_engine::{
    commit_action_outcome, explain_action, prepare_with_options, recheck_action, reconcile_action, ActionCommitRequest, PrepareOptions,
    ActionCommitResponse, ActionExplanation, ActionPrepRequest, ActionPrepResponse,
    ActionReconcileRequest,
};
use crate::erasure;
use crate::planner::{
    recall, recall_full_scan_reference, QueryContext, QueryError, RecallRequest, RecallResponse,
};
use crate::task_engine::{self, ProposalInput, TaskMergeReport};
use crate::visualiser::{self, VisualiserNeighborhoodRequest, VisualiserNeighborhoodResponse};

const TENANT_MASTER_KEY_INFO: &[u8] = b"geometerdb tenant-master-key v1\0";
const TENANT_HMAC_SALT_INFO: &[u8] = b"geometerdb tenant-hmac-salt v1\0";

/// Diagnostic readiness status for a tenant's in-memory BM25 lexical index and erasure mask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexReadiness {
    pub tenant_id: String,
    pub hydrated: bool,
    pub bm25_doc_count: usize,
}

/// Backend-agnostic, thread-safe **GeometerDB** engine facade combining:
/// - Interchangeable SQLite (WAL) and PostgreSQL RLS persistence (`Arc<dyn GeometerSqlStore>`)
/// - Automatic on-open and lazy per-tenant BM25 + `ErasedSubjects` hydration
/// - Phase 1 scoped recall (`recall`) + legacy full-scan oracle (`recall_full_scan_reference`)
/// - Phase 2 durable action-time preconditions & commit receipts (`prepare_action`, `commit_action`, `explain_action`)
/// - Phase 3 task-scoped proposed writes & atomic re-validated merge (`open_task`, `propose_write`, `merge_task`)
/// - Two-stage cryptographic erasure with 7-table residual audit (`forget_subject`)
/// - ACL-fenced bounded k-hop visualiser (`visualiser_neighborhood`)
pub struct GeometerDb {
    store: Arc<dyn GeometerSqlStore>,
    index: RwLock<MultiTenantIndex>,
    tenant_sync_tokens: RwLock<HashMap<String, TenantFreshnessToken>>,
    signing_key: SigningKey,
    master_seed: [u8; 32],
    tenant_master_keys: RwLock<HashMap<String, [u8; 32]>>,
    tenant_hmac_salts: RwLock<HashMap<String, [u8; 32]>>,
    audit_lock: Mutex<()>,
}

impl GeometerDb {
    /// Open (or create) a durable WAL-mode SQLite-backed [`GeometerDb`] at `path`, automatically
    /// hydrating BM25 lexical indexes and erasure masks for all persisted tenants.
    pub fn open_sqlite(path: impl AsRef<Path>, signing_key: SigningKey) -> Result<Self, QueryError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let store = SqliteStore::open_file(path_ref)?;
        Self::from_store(Arc::new(store), signing_key)
    }

    /// Open an isolated in-memory SQLite [`GeometerDb`] (ideal for tests, benchmarks, and ephemeral demos).
    pub fn open_in_memory(signing_key: SigningKey) -> Result<Self, QueryError> {
        let store = SqliteStore::open_in_memory()?;
        Self::from_store(Arc::new(store), signing_key)
    }

    /// Connect to a PostgreSQL RLS-backed [`GeometerDb`]. Checks `schema_migrations` against
    /// [`LATEST_SCHEMA_VERSION`]: skips DDL cleanly when already at the latest version (so
    /// least-privilege `memory_app` works without DDL rights), applies pending migrations when
    /// running as a migration/owner role, and returns `StoreError::MigrationRequired` if a
    /// least-privilege role connects to an un-migrated schema. Tenants behind RLS are hydrated
    /// lazily on first tenant access.
    pub fn open_postgres(url: &str, signing_key: SigningKey) -> Result<Self, QueryError> {
        Self::open_postgres_with_config(url, PostgresPoolConfig::default(), signing_key)
    }

    /// Connect to a PostgreSQL RLS-backed [`GeometerDb`] with explicit pooling and TLS
    /// configuration ([`PostgresPoolConfig`]).
    pub fn open_postgres_with_config(
        url: &str,
        config: PostgresPoolConfig,
        signing_key: SigningKey,
    ) -> Result<Self, QueryError> {
        let store = SyncPostgresStore::connect_with_config(url, config)?;
        let ver = store.current_schema_version()?;
        if ver < LATEST_SCHEMA_VERSION {
            if let Err(err) = store.apply_migrations() {
                let msg = err.to_string().to_ascii_lowercase();
                let is_permission_or_ddl_error = msg.contains("permission denied")
                    || msg.contains("must be owner")
                    || msg.contains("insufficient privilege")
                    || msg.contains("42501");
                if is_permission_or_ddl_error || ver > 0 {
                    return Err(QueryError::Sql(StoreError::MigrationRequired {
                        current: ver,
                        expected: LATEST_SCHEMA_VERSION,
                    }));
                }
                return Err(QueryError::Sql(err));
            }
        }
        Self::from_store(Arc::new(store), signing_key)
    }

    /// Construct a [`GeometerDb`] around any [`GeometerSqlStore`] backend, automatically hydrating
    /// every tenant discoverable via `store.list_tenants()`.
    pub fn from_store(
        store: Arc<dyn GeometerSqlStore>,
        signing_key: SigningKey,
    ) -> Result<Self, QueryError> {
        let master_seed = derive_master_seed(&signing_key);
        let db = Self {
            store,
            index: RwLock::new(MultiTenantIndex::new()),
            tenant_sync_tokens: RwLock::new(HashMap::new()),
            signing_key,
            master_seed,
            tenant_master_keys: RwLock::new(HashMap::new()),
            tenant_hmac_salts: RwLock::new(HashMap::new()),
            audit_lock: Mutex::new(()),
        };
        let tenants = db.store.list_tenants()?;
        for tenant_id in tenants {
            db.ensure_tenant_hydrated(&tenant_id)?;
        }
        Ok(db)
    }

    /// Borrow the underlying backend-agnostic [`GeometerSqlStore`].
    pub fn store(&self) -> &dyn GeometerSqlStore {
        self.store.as_ref()
    }

    /// Clone a shared `Arc` handle to the underlying [`GeometerSqlStore`].
    pub fn store_arc(&self) -> Arc<dyn GeometerSqlStore> {
        Arc::clone(&self.store)
    }

    /// Borrow the in-memory [`MultiTenantIndex`] (BM25 + `ErasedSubjects`).
    pub fn index(&self) -> &RwLock<MultiTenantIndex> {
        &self.index
    }

    /// Borrow the Ed25519 attestation [`SigningKey`].
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Lowercase hex encoding of this engine's Ed25519 attestation verifying key.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Return the highest applied SQL schema migration version (`schema_migrations`).
    pub fn schema_version(&self) -> Result<i32, QueryError> {
        Ok(self.store.current_schema_version()?)
    }

    /// Return PostgreSQL connection pool statistics when backed by a pooled Postgres store.
    pub fn pool_stats(&self) -> Option<PostgresPoolStats> {
        self.store.pool_stats()
    }

    /// Return current BM25 hydration readiness for `tenant_id`.
    pub fn index_readiness(&self, tenant_id: &str) -> IndexReadiness {
        let hydrated = self.tenant_sync_tokens.read().contains_key(tenant_id);
        let bm25_doc_count = self.index.read().bm25().doc_count(tenant_id);
        IndexReadiness {
            tenant_id: tenant_id.to_string(),
            hydrated,
            bm25_doc_count,
        }
    }

    /// Ensure `tenant_id`'s in-memory BM25 index and `ErasedSubjects` mask have been hydrated and
    /// synchronized with the persistent store's [`TenantFreshnessToken`].
    ///
    /// Fast read-lock no-op when the cached freshness token matches the live store token; on first
    /// access or cross-replica writes, supersedes, or subject erasures, clears stale tenant BM25
    /// state and re-hydrates active facts and destroyed subjects under a write lock.
    pub fn ensure_tenant_hydrated(&self, tenant_id: &str) -> Result<(), QueryError> {
        let live_token = self.store.tenant_freshness_token(tenant_id)?;
        if self.tenant_sync_tokens.read().get(tenant_id) == Some(&live_token) {
            return Ok(());
        }
        let mut tokens_guard = self.tenant_sync_tokens.write();
        if let Some(prev) = tokens_guard.get(tenant_id).cloned() {
            if prev == live_token {
                return Ok(());
            }
            if self.try_incremental_sync_locked(tenant_id, &prev, &live_token)? {
                tokens_guard.insert(tenant_id.to_string(), live_token);
                return Ok(());
            }
        }
        self.hydrate_tenant_locked(tenant_id)?;
        tokens_guard.insert(tenant_id.to_string(), live_token);
        Ok(())
    }

    /// Apply an O(|delta|) incremental BM25 + erasure catch-up when another replica or direct store
    /// writer inserted, superseded, or erased facts since `prev`. Returns `Ok(false)` to fall back
    /// to full tenant re-hydration only when deltas are unsupported or a backdated write occurred
    /// without advancing any monotonic watermark.
    fn try_incremental_sync_locked(
        &self,
        tenant_id: &str,
        prev: &TenantFreshnessToken,
        live: &TenantFreshnessToken,
    ) -> Result<bool, QueryError> {
        let erasure_grew = live.destroyed_subject_count > prev.destroyed_subject_count;
        let recorded_grew = live.latest_fact_recorded_at > prev.latest_fact_recorded_at;
        let superseded_grew = live.latest_fact_superseded_at > prev.latest_fact_superseded_at;

        // If snapshot_seq advanced without moving any watermark (e.g. a backdated historical write
        // or a same-millisecond write when snapshot_seq jumped), check deltas at prev watermarks
        // only when at least one timestamp watermark moved or an erasure happened; otherwise
        // fall back safely to full re-hydration.
        if !erasure_grew && !recorded_grew && !superseded_grew {
            return Ok(false);
        }

        let delta_facts_opt = if recorded_grew || superseded_grew {
            let min_rec = if recorded_grew {
                prev.latest_fact_recorded_at
            } else {
                i64::MAX
            };
            let min_sup = if superseded_grew {
                prev.latest_fact_superseded_at
            } else {
                i64::MAX
            };
            match self
                .store
                .list_fact_deltas_since(tenant_id, min_rec, min_sup)?
            {
                Some(rows) => Some(rows),
                None => return Ok(false),
            }
        } else {
            None
        };

        let destroyed = if erasure_grew {
            Some(self.store.list_destroyed_subjects(tenant_id)?)
        } else {
            None
        };

        let mut index_guard = self.index.write();
        if let Some(subjects) = destroyed {
            for s in &subjects {
                index_guard.erased_subjects().mark_erased(tenant_id, s);
                index_guard.bm25_mut().purge_subject(tenant_id, s);
            }
        }
        if let Some(facts) = delta_facts_opt {
            for fact in &facts {
                if fact.erased || fact.superseded_at != INFINITY_TS {
                    index_guard.bm25_mut().remove_doc(tenant_id, &fact.fact_id);
                } else {
                    index_fact_into_bm25(&mut index_guard, fact, fact.search_text.as_deref());
                }
            }
        }
        Ok(true)
    }

    /// Alias for [`Self::ensure_tenant_hydrated`]: synchronize `tenant_id`'s in-memory BM25 index
    /// and `ErasedSubjects` mask with the persistent store's latest freshness token.
    pub fn ensure_tenant_fresh(&self, tenant_id: &str) -> Result<(), QueryError> {
        self.ensure_tenant_hydrated(tenant_id)
    }

    /// Explicitly refresh the in-memory BM25 index and `ErasedSubjects` mask for `tenant_id` from
    /// persisted active facts (including persisted `search_text`), returning the indexed doc count.
    pub fn hydrate_bm25_for_tenant(&self, tenant_id: &str) -> Result<usize, QueryError> {
        let mut tokens_guard = self.tenant_sync_tokens.write();
        let live_token = self.store.tenant_freshness_token(tenant_id)?;
        let count = self.hydrate_tenant_locked(tenant_id)?;
        tokens_guard.insert(tenant_id.to_string(), live_token);
        Ok(count)
    }

    fn record_tenant_freshness_token(&self, tenant_id: &str) -> Result<(), QueryError> {
        let live_token = self.store.tenant_freshness_token(tenant_id)?;
        self.tenant_sync_tokens
            .write()
            .insert(tenant_id.to_string(), live_token);
        Ok(())
    }

    fn hydrate_tenant_locked(&self, tenant_id: &str) -> Result<usize, QueryError> {
        let destroyed = self.store.list_destroyed_subjects(tenant_id)?;
        let mut facts = self
            .store
            .query_facts(tenant_id, &FactQueryFilter::live(INFINITY_TS - 1))?;

        // Also capture live wall-clock facts with finite `valid_to` windows.
        let now_ms = current_unix_ms();
        let mut seen_ids: HashSet<String> = facts.iter().map(|f| f.fact_id.clone()).collect();
        if now_ms > 0 && now_ms < INFINITY_TS - 1 {
            for fact in self
                .store
                .query_facts(tenant_id, &FactQueryFilter::live(now_ms))?
            {
                if seen_ids.insert(fact.fact_id.clone()) {
                    facts.push(fact);
                }
            }
        }

        let mut index_guard = self.index.write();
        index_guard.reset_tenant_bm25(tenant_id);
        for s in &destroyed {
            index_guard.erased_subjects().mark_erased(tenant_id, s);
        }

        let mut indexed = 0usize;
        for fact in &facts {
            if !fact.erased {
                index_fact_into_bm25(&mut index_guard, fact, fact.search_text.as_deref());
                indexed += 1;
            }
        }
        Ok(indexed)
    }

    /// Deterministically derive (and cache) the 32-byte per-tenant master key via HKDF-SHA256.
    pub fn tenant_master_key(&self, tenant_id: &str) -> [u8; 32] {
        if let Some(&k) = self.tenant_master_keys.read().get(tenant_id) {
            return k;
        }
        let hk = Hkdf::<Sha256>::new(Some(tenant_id.as_bytes()), &self.master_seed);
        let mut out = [0u8; 32];
        hk.expand(TENANT_MASTER_KEY_INFO, &mut out)
            .expect("32-byte HKDF output is valid");
        self.tenant_master_keys
            .write()
            .insert(tenant_id.to_string(), out);
        out
    }

    /// Deterministically derive (and cache) the 32-byte per-tenant HMAC salt for zero-PII digests.
    pub fn tenant_hmac_salt(&self, tenant_id: &str) -> [u8; 32] {
        if let Some(&s) = self.tenant_hmac_salts.read().get(tenant_id) {
            return s;
        }
        let hk = Hkdf::<Sha256>::new(Some(tenant_id.as_bytes()), &self.master_seed);
        let mut out = [0u8; 32];
        hk.expand(TENANT_HMAC_SALT_INFO, &mut out)
            .expect("32-byte HKDF output is valid");
        self.tenant_hmac_salts
            .write()
            .insert(tenant_id.to_string(), out);
        out
    }

    /// Persist `fact` (including `extra_search_text` stored in `fact.search_text` for deterministic
    /// restart BM25 parity) into the SQL store AND immediately index it into the tenant's BM25 index.
    pub fn insert_fact(
        &self,
        fact: &StoredFact,
        extra_search_text: Option<&str>,
    ) -> Result<(), QueryError> {
        self.ensure_tenant_hydrated(&fact.tenant_id)?;
        let mut stored = fact.clone();
        stored.search_text = extra_search_text
            .map(ToString::to_string)
            .or_else(|| fact.search_text.clone());
        self.store.insert_fact(&stored)?;
        {
            let mut index_guard = self.index.write();
            index_fact_into_bm25(&mut index_guard, &stored, stored.search_text.as_deref());
        }
        self.record_tenant_freshness_token(&stored.tenant_id)?;
        Ok(())
    }

    /// Alias for [`Self::insert_fact`].
    pub fn insert_fact_and_index(
        &self,
        fact: &StoredFact,
        extra_search_text: Option<&str>,
    ) -> Result<(), QueryError> {
        self.insert_fact(fact, extra_search_text)
    }

    /// Supersede `fact_id` in the SQL store, remove it from the in-memory BM25 index, and refresh
    /// the local tenant freshness token so subsequent reads avoid re-hydration.
    pub fn supersede_fact(
        &self,
        tenant_id: &str,
        fact_id: &str,
        superseded_at: i64,
    ) -> Result<bool, QueryError> {
        self.ensure_tenant_hydrated(tenant_id)?;
        let changed = self.store.supersede_fact(tenant_id, fact_id, superseded_at)?;
        if changed {
            {
                let mut index_guard = self.index.write();
                index_guard.bm25_mut().remove_doc(tenant_id, fact_id);
            }
            self.record_tenant_freshness_token(tenant_id)?;
        }
        Ok(changed)
    }

    /// Execute Phase 1 scoped recall (zero full-tenant scans, O(1) incremental snapshot digest).
    pub fn recall(
        &self,
        principal: &PrincipalContext,
        req: &RecallRequest,
    ) -> Result<RecallResponse, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        self.ensure_tenant_hydrated(tenant_id)?;
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(),
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        recall(&ctx, principal, req)
    }

    /// Execute the legacy full-tenant-scan reference recall oracle for parity & benchmark comparison.
    pub fn recall_full_scan_reference(
        &self,
        principal: &PrincipalContext,
        req: &RecallRequest,
    ) -> Result<RecallResponse, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        self.ensure_tenant_hydrated(tenant_id)?;
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(),
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        recall_full_scan_reference(&ctx, principal, req)
    }

    /// Execute Phase 2 [`Self::prepare_action`]: scoped recall + mandatory evidence verification + durable
    /// `prepared_actions` persistence + explicit preconditions.
    pub fn prepare_action(
        &self,
        principal: &PrincipalContext,
        req: &ActionPrepRequest,
    ) -> Result<ActionPrepResponse, QueryError> {
        self.prepare_action_with_options(principal, req, PrepareOptions::default())
    }

    /// Add explicit comparisons to a scoped action without changing the low-level wire format.
    pub fn prepare_action_with_options(
        &self,
        principal: &PrincipalContext,
        req: &ActionPrepRequest,
        options: PrepareOptions<'_>,
    ) -> Result<ActionPrepResponse, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        self.ensure_tenant_hydrated(tenant_id)?;
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(),
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        prepare_with_options(&ctx, principal, req, options)
    }

    /// Validate pinned arguments, ACLs, fact versions, and expiry before dispatch.
    pub fn recheck_action(
        &self,
        tenant: &str,
        id: &str,
        args_digest: Option<String>,
        at: i64,
    ) -> Result<(), QueryError> {
        self.ensure_tenant_hydrated(tenant)?;
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(), &index_guard, &self.signing_key, &self.audit_lock,
            self.tenant_master_key(tenant),
        );
        recheck_action(&ctx, tenant, id, args_digest, at)
    }

    /// Execute Phase 2 [`commit_action_outcome`]: verify durable prepared action bindings, live
    /// preconditions (respecting `ValidityScope`), ACL revision, TTL, and external outcome; sign and
    /// atomically persist an [`ActionReceipt`].
    pub fn commit_action(
        &self,
        req: &ActionCommitRequest,
    ) -> Result<ActionCommitResponse, QueryError> {
        self.ensure_tenant_hydrated(&req.tenant_id)?;
        let master_key = self.tenant_master_key(&req.tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(),
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        commit_action_outcome(&ctx, req)
    }

    /// Alias for [`Self::commit_action`].
    pub fn commit_action_outcome(
        &self,
        req: &ActionCommitRequest,
    ) -> Result<ActionCommitResponse, QueryError> {
        self.commit_action(req)
    }

    /// Execute Phase 2 [`reconcile_action`]: finalize a `reconciling` action once the downstream
    /// system settles whether the external mutation posted or aborted, signing and atomically
    /// persisting a linked resolution [`ActionReceipt`].
    pub fn reconcile_action(
        &self,
        req: &ActionReconcileRequest,
    ) -> Result<ActionCommitResponse, QueryError> {
        self.ensure_tenant_hydrated(&req.tenant_id)?;
        let master_key = self.tenant_master_key(&req.tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(),
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        reconcile_action(&ctx, req)
    }

    /// Execute Phase 2 [`explain_action`]: reconstruct a disputed-action timeline from persisted receipts.
    pub fn explain_action(
        &self,
        tenant_id: &str,
        action_receipt_id: &str,
    ) -> Result<ActionExplanation, QueryError> {
        self.ensure_tenant_hydrated(tenant_id)?;
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            self.store.as_ref(),
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        explain_action(&ctx, tenant_id, action_receipt_id)
    }

    /// Execute Phase 3 [`open_task`]: pin a new agent task to `(base_snapshot_id, base_acl_revision)`.
    pub fn open_task(
        &self,
        principal: &PrincipalContext,
        now: i64,
    ) -> Result<StoredAgentTask, QueryError> {
        self.ensure_tenant_hydrated(&principal.effective.tenant_id)?;
        task_engine::open_task(self.store.as_ref(), principal, now)
    }

    /// Execute Phase 3 [`propose_write`]: attach a sourced write proposal to an open task.
    pub fn propose_write(
        &self,
        principal: &PrincipalContext,
        task_id: &str,
        input: ProposalInput,
        now: i64,
    ) -> Result<StoredTaskProposal, QueryError> {
        self.ensure_tenant_hydrated(&principal.effective.tenant_id)?;
        task_engine::propose_write(self.store.as_ref(), principal, task_id, input, now)
    }

    /// Execute Phase 3 [`merge_task`]: atomically re-validate live ACLs, snapshot freshness, and
    /// `world` guards with idempotent retry support.
    pub fn merge_task(
        &self,
        principal: &PrincipalContext,
        task_id: &str,
        as_of: i64,
        now: i64,
    ) -> Result<TaskMergeReport, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        self.ensure_tenant_hydrated(tenant_id)?;
        let salt = self.tenant_hmac_salt(tenant_id);
        let report = {
            let mut index_guard = self.index.write();
            task_engine::merge_task(
                self.store.as_ref(),
                &mut index_guard,
                &salt,
                principal,
                task_id,
                as_of,
                now,
            )?
        };
        self.record_tenant_freshness_token(tenant_id)?;
        Ok(report)
    }

    /// Execute two-stage cryptographic subject erasure with fail-closed 7-table residual audit
    /// and return a signed zero-PII [`ErasureReceipt`].
    pub fn forget_subject(
        &self,
        principal: &PrincipalContext,
        subject_id: &str,
        request_ref: &str,
        now: i64,
    ) -> Result<ErasureReceipt, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        self.ensure_tenant_hydrated(tenant_id)?;
        let salt = self.tenant_hmac_salt(tenant_id);
        let receipt = {
            let mut index_guard = self.index.write();
            erasure::forget_subject(
                self.store.as_ref(),
                &mut index_guard,
                &self.signing_key,
                &self.audit_lock,
                &salt,
                principal,
                subject_id,
                request_ref,
                now,
                "standard-vpc".to_string(),
                None,
                None,
            )?
        };
        self.record_tenant_freshness_token(tenant_id)?;
        Ok(receipt)
    }

    /// Compute an ACL-pre-pruned bounded k-hop visualiser neighborhood subgraph.
    pub fn visualiser_neighborhood(
        &self,
        principal: &PrincipalContext,
        req: &VisualiserNeighborhoodRequest,
    ) -> Result<VisualiserNeighborhoodResponse, QueryError> {
        self.ensure_tenant_hydrated(&principal.effective.tenant_id)?;
        let index_guard = self.index.read();
        visualiser::visualiser_neighborhood(self.store.as_ref(), &index_guard, principal, req)
    }
}

fn index_fact_into_bm25(
    index: &mut MultiTenantIndex,
    fact: &StoredFact,
    extra_search_text: Option<&str>,
) {
    if fact.erased {
        return;
    }
    let branch_prefix = fact
        .branch_prefix_hex
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .unwrap_or_default();
    let val_text = match fact.value_json.as_ref() {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    };
    let mut text = format!("{} {} {}", fact.entity_id, fact.predicate, val_text);
    if let Some(extra) = extra_search_text {
        if !extra.trim().is_empty() {
            text.push(' ');
            text.push_str(extra.trim());
        }
    }
    index.upsert_bm25_doc(Bm25Doc {
        doc_id: fact.fact_id.clone(),
        tenant_id: fact.tenant_id.clone(),
        entity_id: fact.entity_id.clone(),
        subject_id: fact.subject_id.clone(),
        plane: fact.plane.as_str().to_string(),
        authority_tier: fact.authority_tier.rank(),
        branch_prefix,
        text,
    });
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn derive_master_seed(signing_key: &SigningKey) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"geometerdb-master-seed/1"), signing_key.as_bytes());
    let mut seed = [0u8; 32];
    hk.expand(b"master-seed", &mut seed)
        .expect("32-byte HKDF output is valid");
    seed
}
