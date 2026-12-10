// Purpose: Embedded `GeometerDb` facade uniting SQLite bitemporal persistence (`geometerdb-sql`),
//          scoped BM25 + erasure mask (`geometerdb-index`), Phase 1 scoped recall, Phase 2 action
//          preconditions & `ActionReceipt`, Phase 3 task merge, erasure, and ACL-fenced visualiser.
// Architectural layer: crates/geometerdb-query (high-level embedded database facade).

use std::collections::HashMap;
use std::path::Path;

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::PrincipalContext;
use geometerdb_core::receipt::ErasureReceipt;
use geometerdb_index::{Bm25Doc, MultiTenantIndex};
use geometerdb_sql::{
    FactQueryFilter, GeometerSqlStore, SqliteStore, StoredAgentTask, StoredFact, StoredTaskProposal,
};
use hkdf::Hkdf;
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use sha2::Sha256;

use crate::action_engine::{
    commit_action_outcome, explain_action, prepare_action, ActionCommitRequest,
    ActionCommitResponse, ActionExplanation, ActionPrepRequest, ActionPrepResponse,
};
use crate::erasure;
use crate::planner::{
    recall, recall_full_scan_reference, QueryContext, QueryError, RecallRequest, RecallResponse,
};
use crate::task_engine::{self, ProposalInput, TaskMergeReport};
use crate::visualiser::{self, VisualiserNeighborhoodRequest, VisualiserNeighborhoodResponse};

const TENANT_MASTER_KEY_INFO: &[u8] = b"geometerdb tenant-master-key v1\0";
const TENANT_HMAC_SALT_INFO: &[u8] = b"geometerdb tenant-hmac-salt v1\0";

/// Embedded, thread-safe **GeometerDB** engine facade combining:
/// - Phase 1 scoped recall (`recall`) + legacy full-scan oracle (`recall_full_scan_reference`)
/// - Phase 2 action-time preconditions & commit receipts (`prepare_action`, `commit_action_outcome`, `explain_action`)
/// - Phase 3 task-scoped proposed writes & re-validated merge (`open_task`, `propose_write`, `merge_task`)
/// - Two-stage cryptographic erasure (`forget_subject`)
/// - ACL-fenced bounded k-hop visualiser (`visualiser_neighborhood`)
pub struct GeometerDb {
    store: SqliteStore,
    index: RwLock<MultiTenantIndex>,
    signing_key: SigningKey,
    master_seed: [u8; 32],
    tenant_master_keys: RwLock<HashMap<String, [u8; 32]>>,
    tenant_hmac_salts: RwLock<HashMap<String, [u8; 32]>>,
    audit_lock: Mutex<()>,
}

impl GeometerDb {
    /// Open (or create) a durable WAL-mode SQLite-backed [`GeometerDb`] at `path`.
    pub fn open_sqlite(path: &Path, signing_key: SigningKey) -> Result<Self, QueryError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let store = SqliteStore::open_file(path)?;
        let master_seed = derive_master_seed(&signing_key);
        Ok(Self {
            store,
            index: RwLock::new(MultiTenantIndex::new()),
            signing_key,
            master_seed,
            tenant_master_keys: RwLock::new(HashMap::new()),
            tenant_hmac_salts: RwLock::new(HashMap::new()),
            audit_lock: Mutex::new(()),
        })
    }

    /// Open an isolated in-memory SQLite [`GeometerDb`] (ideal for tests, benchmarks, and ephemeral demos).
    pub fn open_in_memory(signing_key: SigningKey) -> Result<Self, QueryError> {
        let store = SqliteStore::open_in_memory()?;
        let master_seed = derive_master_seed(&signing_key);
        Ok(Self {
            store,
            index: RwLock::new(MultiTenantIndex::new()),
            signing_key,
            master_seed,
            tenant_master_keys: RwLock::new(HashMap::new()),
            tenant_hmac_salts: RwLock::new(HashMap::new()),
            audit_lock: Mutex::new(()),
        })
    }

    /// Borrow the underlying [`SqliteStore`].
    pub fn store(&self) -> &SqliteStore {
        &self.store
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

    /// Insert `fact` into SQLite (updating incremental snapshot buckets atomically) AND index it
    /// into the tenant's BM25 lexical index with immediate write visibility.
    pub fn insert_fact_and_index(
        &self,
        fact: &StoredFact,
        extra_search_text: Option<&str>,
    ) -> Result<(), QueryError> {
        self.store.insert_fact(fact)?;
        self.index_fact_bm25(fact, extra_search_text);
        Ok(())
    }

    /// Re-hydrate the in-memory BM25 index and `ErasedSubjects` mask for `tenant_id` from
    /// persisted SQLite rows (useful right after reopening a durable SQLite database file).
    pub fn hydrate_bm25_for_tenant(
        &self,
        tenant_id: &str,
        as_of: i64,
    ) -> Result<usize, QueryError> {
        let destroyed = self.store.list_destroyed_subjects(tenant_id)?;
        {
            let idx = self.index.read();
            for s in &destroyed {
                idx.erased_subjects().mark_erased(tenant_id, s);
            }
        }
        let facts = self
            .store
            .query_facts(tenant_id, &FactQueryFilter::live(as_of))?;
        let count = facts.len();
        for fact in &facts {
            if !fact.erased {
                self.index_fact_bm25(fact, None);
            }
        }
        Ok(count)
    }

    /// Execute Phase 1 scoped recall (zero full-tenant scans, O(1) incremental snapshot digest).
    pub fn recall(
        &self,
        principal: &PrincipalContext,
        req: &RecallRequest,
    ) -> Result<RecallResponse, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            &self.store,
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
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            &self.store,
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        recall_full_scan_reference(&ctx, principal, req)
    }

    /// Execute Phase 2 [`prepare_action`]: scoped recall + live `acl_revision` + explicit preconditions.
    pub fn prepare_action(
        &self,
        principal: &PrincipalContext,
        req: &ActionPrepRequest,
    ) -> Result<ActionPrepResponse, QueryError> {
        let master_key = self.tenant_master_key(&req.tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            &self.store,
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        prepare_action(&ctx, principal, req)
    }

    /// Execute Phase 2 [`commit_action_outcome`]: live precondition/ACL/TTL check + signed `ActionReceipt`.
    pub fn commit_action_outcome(
        &self,
        principal: &PrincipalContext,
        req: &ActionCommitRequest,
    ) -> Result<ActionCommitResponse, QueryError> {
        let master_key = self.tenant_master_key(&req.tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            &self.store,
            &index_guard,
            &self.signing_key,
            &self.audit_lock,
            master_key,
        );
        commit_action_outcome(&ctx, principal, req)
    }

    /// Execute Phase 2 [`explain_action`]: reconstruct a disputed-action timeline from persisted receipts.
    pub fn explain_action(
        &self,
        tenant_id: &str,
        action_receipt_id: &str,
    ) -> Result<ActionExplanation, QueryError> {
        let master_key = self.tenant_master_key(tenant_id);
        let index_guard = self.index.read();
        let ctx = QueryContext::new(
            &self.store,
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
        task_engine::open_task(&self.store, principal, now)
    }

    /// Execute Phase 3 [`propose_write`]: attach a sourced write proposal to an open task.
    pub fn propose_write(
        &self,
        principal: &PrincipalContext,
        task_id: &str,
        input: ProposalInput,
        now: i64,
    ) -> Result<StoredTaskProposal, QueryError> {
        task_engine::propose_write(&self.store, principal, task_id, input, now)
    }

    /// Execute Phase 3 [`merge_task`]: re-validate live ACLs, snapshot freshness, and `world` guards.
    pub fn merge_task(
        &self,
        principal: &PrincipalContext,
        task_id: &str,
        as_of: i64,
        now: i64,
    ) -> Result<TaskMergeReport, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        let salt = self.tenant_hmac_salt(tenant_id);
        let mut index_guard = self.index.write();
        task_engine::merge_task(
            &self.store,
            &mut index_guard,
            &salt,
            principal,
            task_id,
            as_of,
            now,
        )
    }

    /// Execute two-stage cryptographic subject erasure and return a signed zero-PII [`ErasureReceipt`].
    pub fn forget_subject(
        &self,
        principal: &PrincipalContext,
        subject_id: &str,
        request_ref: &str,
        now: i64,
    ) -> Result<ErasureReceipt, QueryError> {
        let tenant_id = &principal.effective.tenant_id;
        let salt = self.tenant_hmac_salt(tenant_id);
        let mut index_guard = self.index.write();
        erasure::forget_subject(
            &self.store,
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
        )
    }

    /// Compute an ACL-pre-pruned bounded k-hop visualiser neighborhood subgraph.
    pub fn visualiser_neighborhood(
        &self,
        principal: &PrincipalContext,
        req: &VisualiserNeighborhoodRequest,
    ) -> Result<VisualiserNeighborhoodResponse, QueryError> {
        let index_guard = self.index.read();
        visualiser::visualiser_neighborhood(&self.store, &index_guard, principal, req)
    }

    fn index_fact_bm25(&self, fact: &StoredFact, extra_search_text: Option<&str>) {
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
        self.index.write().upsert_bm25_doc(Bm25Doc {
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
}

fn derive_master_seed(signing_key: &SigningKey) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"geometerdb-master-seed/1"), signing_key.as_bytes());
    let mut seed = [0u8; 32];
    hk.expand(b"master-seed", &mut seed)
        .expect("32-byte HKDF output is valid");
    seed
}
