// Purpose: High-level ergonomic `GeometerDb` facade wrapping `geometerdb_query::GeometerDb`
//          with default tenant management, automatic signing-key lifecycle, branch taxonomy
//          auto-provisioning, principal reconstruction, quarantine resolution, and erasure helpers.
// Architectural layer: crates/geometerdb (top-level Rust facade).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::receipt::ErasureReceipt;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::{ActionExplanation, QueryError, RecallHit};
use geometerdb_sql::{
    validate_taxonomy_promotion, FactQueryFilter, PostgresPoolConfig, PostgresPoolStats,
    ProposedFactSpec, QuarantineItem, QuarantineKind, QuarantineStatus, StoreError,
    StoredActionCommit, StoredEntity, StoredFact, StoredTaxonomy, SyncPostgresStore,
    LATEST_SCHEMA_VERSION,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::builders::{
    AllowBuilder, AskBuilder, CheckActionBuilder, CommitBuilder, ProposeBuilder, PutFactBuilder,
    ReconcileBuilder,
};
use crate::{DbStatus, Fact, VerifyReport};

/// Default tenant identifier when opening a database without specifying a tenant.
pub const DEFAULT_TENANT_ID: &str = "default";

/// Root taxonomy branch identifier auto-seeded for every tenant.
pub const ROOT_BRANCH_ID: &str = "org";

/// Filename of the persisted Ed25519 signing seed stored beside a SQLite database file.
pub const SIGNING_KEY_FILENAME: &str = "geometerdb.key";

/// Environment variable holding a 64-character lowercase hex Ed25519 signing seed for PostgreSQL.
pub const SIGNING_KEY_ENV_VAR: &str = "GEOMETERDB_SIGNING_KEY_HEX";

/// Maximum rows fetched when computing action commit count in [`GeometerDb::status`].
const STATUS_ACTION_COUNT_LIMIT: usize = 100_000;

/// High-level ergonomic **GeometerDB** handle scoped to a tenant (`"default"` by default).
///
/// Wraps a shared `Arc<geometerdb_query::GeometerDb>` engine so handles are cheap to clone and
/// safe to share across threads. Use [`GeometerDb::tenant`] to obtain a handle for another
/// isolated tenant backed by the same underlying storage engine.
#[derive(Clone)]
pub struct GeometerDb {
    engine: Arc<geometerdb_query::GeometerDb>,
    tenant_id: String,
}

impl std::fmt::Debug for GeometerDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeometerDb")
            .field("tenant_id", &self.tenant_id)
            .field("verifying_key_hex", &self.verifying_key_hex())
            .finish_non_exhaustive()
    }
}

impl GeometerDb {
    /// Open (or create) a durable WAL-mode SQLite database at `path`.
    ///
    /// Automatically loads the 32-byte Ed25519 signing seed from `<parent>/geometerdb.key`, or
    /// generates a fresh cryptographically random seed via `getrandom` and writes it as 64
    /// lowercase hex characters when missing. Uses tenant `"default"` and auto-seeds the `"org"`
    /// root taxonomy branch if not yet present.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QueryError> {
        let path_ref = path.as_ref();
        let signing_key = load_or_create_signing_key(path_ref)?;
        Self::open_with_key(path_ref, signing_key)
    }

    /// Open (or create) a durable WAL-mode SQLite database at `path` using an explicit Ed25519
    /// [`SigningKey`]. Uses tenant `"default"` and auto-seeds the `"org"` root taxonomy branch.
    pub fn open_with_key(
        path: impl AsRef<Path>,
        signing_key: SigningKey,
    ) -> Result<Self, QueryError> {
        let engine = Arc::new(geometerdb_query::GeometerDb::open_sqlite(path, signing_key)?);
        Self::from_engine(engine, DEFAULT_TENANT_ID)
    }

    /// Open an isolated in-memory SQLite database with a fresh random Ed25519 signing key.
    /// Uses tenant `"default"` and auto-seeds the `"org"` root taxonomy branch.
    pub fn in_memory() -> Result<Self, QueryError> {
        let signing_key = generate_random_signing_key()?;
        let engine = Arc::new(geometerdb_query::GeometerDb::open_in_memory(signing_key)?);
        Self::from_engine(engine, DEFAULT_TENANT_ID)
    }

    /// Connect to a PostgreSQL RLS-backed GeometerDB instance.
    ///
    /// Fails closed unless `GEOMETERDB_SIGNING_KEY_HEX` is set to a valid 64-character hex
    /// 32-byte Ed25519 signing seed, ensuring receipt signing keys remain stable across restarts.
    /// Generate a seed with `geometerdb keygen`, or use [`Self::open_postgres_with_key`] /
    /// [`Self::open_postgres_ephemeral`] for disposable test databases.
    pub fn open_postgres(url: &str) -> Result<Self, QueryError> {
        let signing_key = load_postgres_signing_key_from_env()?;
        Self::open_postgres_with_key(url, signing_key)
    }

    /// Connect to a PostgreSQL RLS-backed GeometerDB instance using a fresh random ephemeral
    /// Ed25519 signing key.
    ///
    /// Intended explicitly for disposable test, demo, or benchmark databases where receipt
    /// signing keys do not need to remain stable across process restarts.
    pub fn open_postgres_ephemeral(url: &str) -> Result<Self, QueryError> {
        let signing_key = generate_random_signing_key()?;
        Self::open_postgres_with_key(url, signing_key)
    }

    /// Connect to a PostgreSQL RLS-backed GeometerDB instance using an explicit [`SigningKey`].
    pub fn open_postgres_with_key(url: &str, signing_key: SigningKey) -> Result<Self, QueryError> {
        let engine = Arc::new(geometerdb_query::GeometerDb::open_postgres(url, signing_key)?);
        Self::from_engine(engine, DEFAULT_TENANT_ID)
    }

    /// Connect to a PostgreSQL RLS-backed GeometerDB instance using explicit pooling/TLS
    /// configuration ([`PostgresPoolConfig`]) and an explicit [`SigningKey`].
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
        let engine = Arc::new(geometerdb_query::GeometerDb::from_store(
            Arc::new(store),
            signing_key,
        )?);
        Self::from_engine(engine, DEFAULT_TENANT_ID)
    }

    /// Wrap an existing shared [`geometerdb_query::GeometerDb`] engine scoped to `tenant_id`,
    /// auto-seeding the `"org"` root taxonomy branch if missing for that tenant.
    pub fn from_engine(
        engine: Arc<geometerdb_query::GeometerDb>,
        tenant_id: impl Into<String>,
    ) -> Result<Self, QueryError> {
        let tenant_id = tenant_id.into();
        if tenant_id.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "tenant_id must be non-empty".to_string(),
            ));
        }
        let db = Self { engine, tenant_id };
        db.ensure_root_taxonomy()?;
        Ok(db)
    }

    /// Return a cloned handle scoped to a different `tenant_id` sharing the same underlying
    /// engine, auto-seeding the `"org"` root taxonomy branch for that tenant if missing.
    pub fn tenant(&self, tenant_id: impl Into<String>) -> Result<Self, QueryError> {
        Self::from_engine(Arc::clone(&self.engine), tenant_id)
    }

    /// Active tenant identifier for this handle.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Borrow the underlying low-level [`geometerdb_query::GeometerDb`] engine.
    pub fn engine(&self) -> &geometerdb_query::GeometerDb {
        self.engine.as_ref()
    }

    /// Clone a shared `Arc` to the underlying low-level [`geometerdb_query::GeometerDb`] engine.
    pub fn engine_arc(&self) -> Arc<geometerdb_query::GeometerDb> {
        Arc::clone(&self.engine)
    }

    /// Lowercase hex encoding of this database's Ed25519 attestation verifying key.
    pub fn verifying_key_hex(&self) -> String {
        self.engine.verifying_key_hex()
    }

    /// Canonical deterministic key identifier (`gdbk_<16 hex chars>`) derived from this
    /// database's Ed25519 attestation verifying key.
    pub fn key_id(&self) -> String {
        geometerdb_verify::key_id_for_pubkey_hex(&self.verifying_key_hex()).unwrap_or_default()
    }

    /// Return live PostgreSQL connection pool statistics when backed by PostgreSQL, or `None`
    /// for SQLite backends.
    pub fn pool_stats(&self) -> Option<PostgresPoolStats> {
        self.engine.store().pool_stats()
    }

    /// Ensure `branch_id` exists in this tenant's taxonomy tree and return its lowercase hex
    /// ultrametric `branch_prefix_hex`.
    ///
    /// If `branch_id` already exists in the latest compiled [`TaxonomySkeleton`], returns its
    /// existing prefix. Otherwise appends `branch_id` under `parent_id.unwrap_or("org")`,
    /// recompiles the skeleton, persists the updated [`StoredTaxonomy`], and returns the new
    /// branch's prefix hex.
    pub fn ensure_branch(
        &self,
        branch_id: &str,
        parent_id: Option<&str>,
    ) -> Result<String, QueryError> {
        let branch_id = branch_id.trim();
        if branch_id.is_empty() {
            return Err(QueryError::InvalidArgument(
                "branch_id must be non-empty".to_string(),
            ));
        }

        let (skeleton, prev_created_at) = self.load_or_seed_taxonomy()?;
        if let Some(node) = skeleton.get(branch_id) {
            return Ok(node.prefix.to_hex());
        }

        let parent = parent_id.unwrap_or(ROOT_BRANCH_ID).trim();
        if parent.is_empty() {
            return Err(QueryError::InvalidArgument(
                "parent_id must be non-empty when provided".to_string(),
            ));
        }

        let mut compiled = skeleton;
        compiled.append_leaf(branch_id, parent)?;
        let prefix_hex = compiled
            .get(branch_id)
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "compiled taxonomy missing newly inserted branch '{branch_id}'"
                ))
            })?
            .prefix
            .to_hex();

        let created_at = now_unix_ms().max(prev_created_at.saturating_add(1));
        self.engine.store().save_taxonomy(&StoredTaxonomy {
            tenant_id: self.tenant_id.clone(),
            taxonomy_snapshot_id: compiled.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&compiled)?,
            node_count: compiled.nodes().len(),
            created_at,
        })?;

        Ok(prefix_hex)
    }

    /// Start building a bitemporal fact write on `(entity, predicate, value)`.
    ///
    /// Defaults to an official (`World` + `Supplied`) fact in the `"org"` branch. Updating an
    /// active fact with matching `(entity, predicate, customer, plane)` automatically supersedes
    /// the prior version while preserving bitemporal history.
    pub fn put_fact(
        &self,
        entity: impl Into<String>,
        predicate: impl Into<String>,
        value: Value,
    ) -> PutFactBuilder<'_> {
        PutFactBuilder::new(self, entity.into(), predicate.into(), value)
    }

    /// Start building an ACL grant for `agent` in this tenant.
    pub fn allow(&self, agent: impl Into<String>) -> AllowBuilder<'_> {
        AllowBuilder::new(self, agent.into())
    }

    /// Revoke all active ACL grants for `agent` in this tenant (bumping `acl_revision`),
    /// returning the tenant's new `acl_revision`.
    pub fn revoke(&self, agent: impl Into<String>) -> Result<u64, QueryError> {
        let agent = agent.into();
        let store = self.engine.store();
        let active = store.list_acl_grants(&self.tenant_id, Some(&agent), false)?;
        let now = now_unix_ms();
        for grant in active {
            store.revoke_acl_grant(&self.tenant_id, &grant.rule_id, now)?;
        }
        Ok(store.get_acl_revision(&self.tenant_id)?)
    }

    /// Reconstruct a [`PrincipalContext`] from persisted SQL ACL grants and the latest taxonomy.
    ///
    /// - When `for_customer` is `Some(customer_id)`, constructs a delegated `agent ∩ customer`
    ///   context (using persisted grants for `customer_id` if present, or a least-privilege
    ///   customer-scoped grant capped at `Sensitivity::CustomerVisible`).
    /// - When `agent` has no active grants:
    ///   - `allow_empty_grants == false`: fails closed with [`QueryError::AclDenied`].
    ///   - `allow_empty_grants == true`: returns a fail-closed empty-permission [`PrincipalContext`]
    ///     whose evaluations always deny rather than silently allowing.
    pub fn resolve_principal(
        &self,
        agent: &str,
        for_customer: Option<&str>,
        allow_empty_grants: bool,
    ) -> Result<PrincipalContext, QueryError> {
        let agent_grant = match self.load_principal_grant(agent)? {
            Some(grant) => grant,
            None if allow_empty_grants => {
                let empty = PrincipalGrant {
                    principal_id: agent.to_string(),
                    tenant_id: self.tenant_id.clone(),
                    roles: Vec::new(),
                    branch_grants: Vec::new(),
                    allowed_planes: Vec::new(),
                    allowed_blocks: Vec::new(),
                    max_sensitivity: Sensitivity::Public,
                    subject_scope: for_customer.map(str::to_string),
                };
                return Ok(PrincipalContext::single(empty));
            }
            None => {
                return Err(QueryError::AclDenied {
                    reason_code: "no_active_acl_grant".to_string(),
                    explanation: format!(
                        "no active ACL grant found for principal '{agent}' in tenant '{}'",
                        self.tenant_id
                    ),
                });
            }
        };

        match for_customer {
            None => Ok(PrincipalContext::single(agent_grant)),
            Some(customer_id) => {
                if let Some(stored_user) = self.load_principal_grant(customer_id)? {
                    Ok(PrincipalContext::delegated(agent_grant, stored_user))
                } else {
                    let customer_branches: Vec<BranchGrant> = agent_grant
                        .branch_grants
                        .iter()
                        .filter(|g| g.effect == GrantEffect::Allow)
                        .map(|g| BranchGrant {
                            rule_id: format!("delegated_{customer_id}_{}", g.rule_id),
                            prefix: g.prefix.clone(),
                            branch_label: g.branch_label.clone(),
                            effect: GrantEffect::Allow,
                            max_sensitivity: Sensitivity::CustomerVisible,
                            operations: g.operations.clone(),
                        })
                        .collect();

                    let user_grant = PrincipalGrant {
                        principal_id: customer_id.to_string(),
                        tenant_id: self.tenant_id.clone(),
                        roles: vec![Role::Viewer, Role::AgentRuntime],
                        branch_grants: customer_branches,
                        allowed_planes: vec![
                            EpistemicPlane::World,
                            EpistemicPlane::Experience,
                            EpistemicPlane::Observation,
                            EpistemicPlane::Opinion,
                        ],
                        allowed_blocks: vec![
                            "active_policy".to_string(),
                            "account_limits".to_string(),
                            "customer_record".to_string(),
                            "working_notes".to_string(),
                        ],
                        max_sensitivity: Sensitivity::CustomerVisible,
                        subject_scope: Some(customer_id.to_string()),
                    };

                    Ok(PrincipalContext::delegated(agent_grant, user_grant))
                }
            }
        }
    }

    /// Start building a scoped recall query returning authorized facts and a signed
    /// `ContextReceipt`.
    pub fn ask(&self, question: impl Into<String>) -> AskBuilder<'_> {
        AskBuilder::new(self, question.into())
    }

    /// Start preparing an agent action: runs scoped recall, verifies mandatory evidence,
    /// captures live preconditions and `acl_revision`, and durably persists a prepared action.
    pub fn check_action(
        &self,
        agent: impl Into<String>,
        action_kind: impl Into<String>,
    ) -> CheckActionBuilder<'_> {
        CheckActionBuilder::new(self, agent.into(), action_kind.into())
    }

    /// Start finalizing a previously prepared action after the downstream tool reports its
    /// external outcome, producing an Ed25519-signed `ActionReceipt`.
    pub fn commit(&self, prepared_action_id: impl Into<String>) -> CommitBuilder<'_> {
        CommitBuilder::new(self, prepared_action_id.into())
    }

    /// Start settling an action currently in `AwaitingReconciliation` once the downstream system
    /// confirms whether the external mutation posted or aborted.
    pub fn reconcile(&self, prepared_action_id: impl Into<String>) -> ReconcileBuilder<'_> {
        ReconcileBuilder::new(self, prepared_action_id.into())
    }

    /// Reconstruct a plain-English audit timeline for a committed or aborted action receipt.
    pub fn explain(&self, action_receipt_id: &str) -> Result<ActionExplanation, QueryError> {
        self.engine
            .explain_action(&self.tenant_id, action_receipt_id)
    }

    /// Start a task-scoped agent write proposal (with provenance, poison screening, and
    /// `World` / guarded-predicate quarantine enforcement).
    pub fn propose(
        &self,
        agent: impl Into<String>,
        entity: impl Into<String>,
        predicate: impl Into<String>,
        value: Value,
    ) -> ProposeBuilder<'_> {
        ProposeBuilder::new(self, agent.into(), entity.into(), predicate.into(), value)
    }

    /// Execute two-stage cryptographic erasure for `customer` across all subject-bearing tables
    /// and in-memory indexes using an internal tenant privacy-admin principal, returning a signed
    /// zero-PII [`ErasureReceipt`].
    pub fn forget(&self, customer: &str, reason_ref: &str) -> Result<ErasureReceipt, QueryError> {
        let admin = PrincipalContext::single(PrincipalGrant {
            principal_id: "geometerdb_privacy_admin".to_string(),
            tenant_id: self.tenant_id.clone(),
            roles: vec![Role::PrivacyOfficer, Role::PolicyAdmin],
            branch_grants: vec![BranchGrant {
                rule_id: "internal_privacy_admin_root".to_string(),
                prefix: PrefixCode::root(),
                branch_label: ROOT_BRANCH_ID.to_string(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::RestrictedPii,
                operations: Vec::new(),
            }],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: Vec::new(),
            max_sensitivity: Sensitivity::RestrictedPii,
            subject_scope: None,
        });
        self.engine
            .forget_subject(&admin, customer, reason_ref, now_unix_ms())
    }

    /// Execute two-stage cryptographic erasure for `customer` authorized as `admin_agent`
    /// (requires `Role::PrivacyOfficer` / `.admin()` grant on root `"org"`).
    pub fn forget_as(
        &self,
        admin_agent: &str,
        customer: &str,
        reason_ref: &str,
    ) -> Result<ErasureReceipt, QueryError> {
        let principal = self.resolve_principal(admin_agent, None, false)?;
        self.engine
            .forget_subject(&principal, customer, reason_ref, now_unix_ms())
    }

    /// List up to `limit` currently active (non-erased, non-superseded) facts in this tenant.
    pub fn list_facts(&self, limit: usize) -> Result<Vec<Fact>, QueryError> {
        let mut filter = FactQueryFilter::live(now_unix_ms());
        filter.limit = Some(limit);
        let rows = self.engine.store().query_facts(&self.tenant_id, &filter)?;
        let skeleton = self.load_taxonomy_skeleton_opt()?;
        Ok(rows
            .into_iter()
            .map(|f| stored_fact_to_fact(f, skeleton.as_ref()))
            .collect())
    }

    /// List up to `limit` most recent action commit records in this tenant.
    pub fn list_actions(&self, limit: usize) -> Result<Vec<StoredActionCommit>, QueryError> {
        Ok(self
            .engine
            .store()
            .list_action_commits(&self.tenant_id, limit)?)
    }

    /// List all quarantine items in this tenant (pending, approved, and rejected).
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineItem>, QueryError> {
        Ok(self
            .engine
            .store()
            .list_quarantine(&self.tenant_id, None)?)
    }

    /// Approve or reject a pending quarantine item by `quarantine_id`.
    ///
    /// - When `approve == true`: validates taxonomy invariants (if applicable), promotes any
    ///   proposed fact payload to `EpistemicPlane::World` at `AuthorityTier::HumanApproved`
    ///   (superseding any conflicting active world fact and updating BM25), and marks the
    ///   quarantine item `Approved`.
    /// - When `approve == false`: marks the quarantine item `Rejected` without modifying facts.
    pub fn resolve_quarantine(
        &self,
        quarantine_id: &str,
        approve: bool,
        note: &str,
    ) -> Result<(), QueryError> {
        let store = self.engine.store();
        let item = store
            .get_quarantine(&self.tenant_id, quarantine_id)?
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "quarantine item '{quarantine_id}' not found in tenant '{}'",
                    self.tenant_id
                ))
            })?;

        if item.erased {
            return Err(QueryError::Forbidden(format!(
                "quarantine item '{quarantine_id}' has been cryptographically erased"
            )));
        }
        if item.status != QuarantineStatus::Pending {
            return Err(QueryError::Conflict(format!(
                "quarantine item '{quarantine_id}' is already '{}' and cannot be resolved again",
                item.status.as_str()
            )));
        }

        let now = now_unix_ms();
        let trimmed_note = note.trim();

        if !approve {
            let note_opt = if trimmed_note.is_empty() {
                None
            } else {
                Some(trimmed_note)
            };
            store.update_quarantine_decision(
                &self.tenant_id,
                quarantine_id,
                QuarantineStatus::Rejected,
                "geometerdb_admin",
                now,
                note_opt,
            )?;
            return Ok(());
        }

        if item.kind == QuarantineKind::TaxonomyEdge {
            let skeleton = self.load_taxonomy_skeleton_opt()?.ok_or_else(|| {
                QueryError::InvalidArgument(
                    "taxonomy skeleton required to approve taxonomy_edge quarantine item"
                        .to_string(),
                )
            })?;
            validate_taxonomy_promotion(&skeleton, &item).map_err(StoreError::Quarantine)?;
        }

        let mut promoted_fact_id: Option<String> = None;
        if let Ok(spec) = serde_json::from_value::<ProposedFactSpec>(item.proposed_fact_json.clone())
        {
            if !spec.entity_id.trim().is_empty() && !spec.predicate.trim().is_empty() {
                // Supersede conflicting active world fact if present.
                if let Some(active) = store.get_active_world_fact(
                    &self.tenant_id,
                    &spec.entity_id,
                    &spec.predicate,
                    now,
                )? {
                    let sup_ts = now.max(active.recorded_at);
                    store.supersede_fact(&self.tenant_id, &active.fact_id, sup_ts)?;
                } else if let Some(ref existing_id) = item.existing_fact_id {
                    if let Some(existing) = store.get_fact_by_id(&self.tenant_id, existing_id)? {
                        let sup_ts = now.max(existing.recorded_at);
                        store.supersede_fact(&self.tenant_id, existing_id, sup_ts)?;
                    }
                }

                let fact_id = spec
                    .fact_id
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("fact_{}", Uuid::new_v4().simple()));
                let valid_from = spec.valid_from.unwrap_or(now);
                let valid_to = spec.valid_to.unwrap_or(INFINITY_TS);
                let branch_prefix_hex = spec
                    .branch_prefix_hex
                    .or_else(|| item.branch_prefix_hex.clone());
                let subject_id = spec.subject_id.or_else(|| item.subject_id.clone());
                let episode_sha256s: Vec<String> = item.episode_sha256.iter().cloned().collect();
                let canonical_val = to_jcs_bytes(&spec.value).map_err(|e| {
                    QueryError::InvalidArgument(format!(
                        "promoted fact value JCS canonicalization failed: {e}"
                    ))
                })?;
                let hmac_salt = self.engine.tenant_hmac_salt(&self.tenant_id);
                let fact_digest = compute_fact_digest(
                    &hmac_salt,
                    &fact_id,
                    EpistemicPlane::World,
                    &spec.predicate,
                    AuthorityTier::HumanApproved,
                    subject_id.as_deref(),
                    &canonical_val,
                    valid_from,
                    valid_to,
                    &episode_sha256s,
                );

                if store.get_entity(&self.tenant_id, &spec.entity_id)?.is_none() {
                    store.upsert_entity(&StoredEntity {
                        tenant_id: self.tenant_id.clone(),
                        entity_id: spec.entity_id.clone(),
                        canonical_name: spec.entity_id.clone(),
                        aliases: Vec::new(),
                        taxonomy_node_uuid: None,
                        branch_prefix_hex: branch_prefix_hex.clone(),
                        entity_kind: "record".to_string(),
                        created_at: now,
                    })?;
                }

                let promoted = StoredFact {
                    tenant_id: self.tenant_id.clone(),
                    fact_id: fact_id.clone(),
                    plane: EpistemicPlane::World,
                    entity_id: spec.entity_id,
                    predicate: spec.predicate,
                    value_json: Some(spec.value),
                    value_cipher: None,
                    authority_tier: AuthorityTier::HumanApproved,
                    sensitivity: spec.sensitivity,
                    subject_id,
                    branch_prefix_hex,
                    episode_id: spec.episode_id,
                    episode_sha256: item.episode_sha256.clone(),
                    span_start: item.span_start,
                    span_end: item.span_end,
                    extractor_id: item.extractor_id.clone(),
                    confidence: spec.confidence,
                    valid_from,
                    valid_to,
                    recorded_at: now,
                    superseded_at: INFINITY_TS,
                    fact_digest,
                    erased: false,
                    search_text: None,
                };
                self.engine.insert_fact(&promoted, None)?;
                promoted_fact_id = Some(fact_id);
            }
        }

        let decision_note = match (trimmed_note.is_empty(), promoted_fact_id) {
            (true, Some(fid)) => format!("promoted to fact_id={fid}"),
            (false, Some(fid)) => format!("{trimmed_note} (promoted to fact_id={fid})"),
            (true, None) => "approved".to_string(),
            (false, None) => trimmed_note.to_string(),
        };

        store.update_quarantine_decision(
            &self.tenant_id,
            quarantine_id,
            QuarantineStatus::Approved,
            "geometerdb_admin",
            now,
            Some(&decision_note),
        )?;
        Ok(())
    }

    /// Return a diagnostic status snapshot for this tenant (schema version, verifying key,
    /// active fact count, pending quarantine count, action commits, ACL revision, snapshot root,
    /// and BM25 index readiness).
    pub fn status(&self) -> Result<DbStatus, QueryError> {
        self.engine.ensure_tenant_hydrated(&self.tenant_id)?;
        let store = self.engine.store();
        let schema_version = self.engine.schema_version()?;
        let active_facts = store
            .query_facts(&self.tenant_id, &FactQueryFilter::live(now_unix_ms()))?
            .len();
        let pending_quarantine = store
            .list_quarantine(&self.tenant_id, Some(QuarantineStatus::Pending))?
            .len();
        let action_commits = store
            .list_action_commits(&self.tenant_id, STATUS_ACTION_COUNT_LIMIT)?
            .len();
        let acl_revision = store.get_acl_revision(&self.tenant_id)?;
        let snapshot_root = store
            .get_current_snapshot(&self.tenant_id)?
            .map(|s| s.incremental_root)
            .unwrap_or_else(|| "0".repeat(64));
        let readiness = self.engine.index_readiness(&self.tenant_id);

        Ok(DbStatus {
            tenant_id: self.tenant_id.clone(),
            schema_version,
            verifying_key_hex: self.verifying_key_hex(),
            active_facts,
            pending_quarantine,
            action_commits,
            acl_revision,
            snapshot_root,
            bm25_docs: readiness.bm25_doc_count,
            hydrated: readiness.hydrated,
        })
    }

    /// Offline-verify any `geometer-memory-attest/1` receipt JSON document (context receipt,
    /// action receipt, erasure receipt, snapshot manifest, terms acceptance, or receipt chain)
    /// without opening a database or network connection.
    pub fn verify_receipt_json(
        receipt_json: &str,
        expected_pubkey_hex: Option<&str>,
    ) -> VerifyReport {
        geometerdb_verify::verify_any_json(receipt_json, expected_pubkey_hex)
    }

    /// Offline-verify any `geometer-memory-attest/1` receipt JSON document against a multi-key
    /// [`geometerdb_verify::TrustedKeyRing`] (supporting active, retired, and revoked keys).
    pub fn verify_receipt_with_keyring(
        receipt_json: &str,
        keyring: &geometerdb_verify::TrustedKeyRing,
    ) -> VerifyReport {
        geometerdb_verify::verify_any_json_with_keyring(receipt_json, keyring)
    }

    // -----------------------------------------------------------------------
    // Internal helpers used by `db.rs` and `builders.rs`
    // -----------------------------------------------------------------------

    pub(crate) fn ensure_root_taxonomy(&self) -> Result<(), QueryError> {
        let _ = self.load_or_seed_taxonomy()?;
        Ok(())
    }

    pub fn load_taxonomy_skeleton_opt(&self) -> Result<Option<TaxonomySkeleton>, QueryError> {
        let Some(stored) = self.engine.store().get_latest_taxonomy(&self.tenant_id)? else {
            return Ok(None);
        };
        let skel: TaxonomySkeleton = serde_json::from_str(&stored.skeleton_json)?;
        Ok(Some(skel))
    }

    fn load_or_seed_taxonomy(&self) -> Result<(TaxonomySkeleton, i64), QueryError> {
        let store = self.engine.store();
        if let Some(stored) = store.get_latest_taxonomy(&self.tenant_id)? {
            let skel: TaxonomySkeleton = serde_json::from_str(&stored.skeleton_json)?;
            return Ok((skel, stored.created_at));
        }

        let skeleton = TaxonomySkeleton::compile(vec![TaxonomyNodeInput {
            node_uuid: ROOT_BRANCH_ID.to_string(),
            label: "Org".to_string(),
            parent_uuid: None,
            secondary_parents: Vec::new(),
            rules: BTreeMap::new(),
        }])?;
        let now = now_unix_ms();
        store.save_taxonomy(&StoredTaxonomy {
            tenant_id: self.tenant_id.clone(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton)?,
            node_count: skeleton.nodes().len(),
            created_at: now,
        })?;
        Ok((skeleton, now))
    }

    fn load_principal_grant(&self, principal_id: &str) -> Result<Option<PrincipalGrant>, QueryError> {
        let rows =
            self.engine
                .store()
                .list_acl_grants(&self.tenant_id, Some(principal_id), false)?;
        if rows.is_empty() {
            return Ok(None);
        }

        let mut roles: BTreeSet<Role> = BTreeSet::new();
        let mut planes: BTreeSet<EpistemicPlane> = BTreeSet::new();
        let mut blocks: BTreeSet<String> = BTreeSet::new();
        let mut branch_grants: Vec<BranchGrant> = Vec::with_capacity(rows.len());
        let mut max_sensitivity = Sensitivity::Public;
        let mut subject_scope: Option<String> = None;

        for row in &rows {
            for &r in &row.roles {
                roles.insert(r);
            }
            for &p in &row.allowed_planes {
                planes.insert(p);
            }
            for b in &row.allowed_blocks {
                blocks.insert(b.clone());
            }
            if row.effect == GrantEffect::Allow && row.max_sensitivity > max_sensitivity {
                max_sensitivity = row.max_sensitivity;
            }
            if let Some(ref sc) = row.subject_scope {
                if let Some(ref prev) = subject_scope {
                    if prev != sc {
                        return Err(QueryError::AclDenied {
                            reason_code: "subject_scope_conflict".to_string(),
                            explanation: format!(
                                "principal '{principal_id}' has conflicting subject_scope grants ('{prev}' vs '{sc}')"
                            ),
                        });
                    }
                } else {
                    subject_scope = Some(sc.clone());
                }
            }
            branch_grants.push(row.to_branch_grant()?);
        }

        Ok(Some(PrincipalGrant {
            principal_id: principal_id.to_string(),
            tenant_id: self.tenant_id.clone(),
            roles: roles.into_iter().collect(),
            branch_grants,
            allowed_planes: planes.into_iter().collect(),
            allowed_blocks: blocks.into_iter().collect(),
            max_sensitivity,
            subject_scope,
        }))
    }

    /// Build a direct embedded read-only principal used when `db.ask(...).run()` is invoked
    /// without `.as_agent(...)`.
    pub(crate) fn default_reader_principal(&self, for_customer: Option<&str>) -> PrincipalContext {
        let max_sensitivity = if for_customer.is_some() {
            Sensitivity::CustomerVisible
        } else {
            Sensitivity::RestrictedPii
        };
        let grant = PrincipalGrant {
            principal_id: "geometerdb_local_reader".to_string(),
            tenant_id: self.tenant_id.clone(),
            roles: vec![Role::Viewer, Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: "local_reader_root".to_string(),
                prefix: PrefixCode::root(),
                branch_label: ROOT_BRANCH_ID.to_string(),
                effect: GrantEffect::Allow,
                max_sensitivity,
                operations: Vec::new(),
            }],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec![
                "active_policy".to_string(),
                "account_limits".to_string(),
                "customer_record".to_string(),
                "working_notes".to_string(),
            ],
            max_sensitivity,
            subject_scope: for_customer.map(str::to_string),
        };
        PrincipalContext::single(grant)
    }
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(1_700_000_000_000)
}

pub(crate) fn sha256_text_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize().as_slice())
}

pub fn resolve_branch_name(
    branch_prefix_hex: Option<&str>,
    skeleton: Option<&TaxonomySkeleton>,
) -> Option<String> {
    let hex_str = branch_prefix_hex?;
    if let Some(skel) = skeleton {
        if let Ok(bytes) = hex::decode(hex_str) {
            if let Some(node) = skel.get_by_prefix(&PrefixCode(bytes)) {
                return Some(node.node_uuid.clone());
            }
        }
    }
    if hex_str.is_empty() {
        Some(ROOT_BRANCH_ID.to_string())
    } else {
        Some(hex_str.to_string())
    }
}

pub fn stored_fact_to_fact(fact: StoredFact, skeleton: Option<&TaxonomySkeleton>) -> Fact {
    let official =
        fact.plane == EpistemicPlane::World && fact.authority_tier >= AuthorityTier::HumanApproved;
    let branch = resolve_branch_name(fact.branch_prefix_hex.as_deref(), skeleton);
    Fact {
        fact_id: fact.fact_id,
        entity: fact.entity_id,
        predicate: fact.predicate,
        value: fact.value_json.unwrap_or(Value::Null),
        official,
        customer: fact.subject_id,
        branch,
        valid_from_ms: fact.valid_from,
        valid_until_ms: fact.valid_to,
        recorded_at_ms: fact.recorded_at,
    }
}

pub(crate) fn recall_hit_to_fact(hit: RecallHit, skeleton: Option<&TaxonomySkeleton>) -> Fact {
    let official =
        hit.plane == EpistemicPlane::World && hit.authority_tier >= AuthorityTier::HumanApproved;
    let branch = resolve_branch_name(hit.branch_prefix_hex.as_deref(), skeleton);
    Fact {
        fact_id: hit.fact_id,
        entity: hit.entity_id,
        predicate: hit.predicate,
        value: hit.value,
        official,
        customer: hit.subject_id,
        branch,
        valid_from_ms: hit.valid_from,
        valid_until_ms: hit.valid_to,
        recorded_at_ms: hit.recorded_at,
    }
}

/// Generate a cryptographically random 32-byte Ed25519 [`SigningKey`] via `getrandom`.
pub fn generate_random_signing_key() -> Result<SigningKey, QueryError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| QueryError::InvalidArgument(format!("CSPRNG failure generating key: {e}")))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a required PostgreSQL Ed25519 signing seed from an optional raw hex string, failing
/// closed if unset or blank.
pub fn load_postgres_signing_key_from_opt(raw: Option<&str>) -> Result<SigningKey, QueryError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(trimmed) => parse_signing_key_hex(trimmed, SIGNING_KEY_ENV_VAR),
        None => Err(QueryError::InvalidArgument(
            "GEOMETERDB_SIGNING_KEY_HEX is required for PostgreSQL so receipt signing keys remain stable across restarts. Generate one with `geometerdb keygen`, or use `open_postgres_with_key` / `open_postgres_ephemeral` for disposable tests.".to_string(),
        )),
    }
}

/// Load and validate `GEOMETERDB_SIGNING_KEY_HEX` from the process environment, failing closed
/// if unset, blank, non-UTF-8, or malformed.
pub fn load_postgres_signing_key_from_env() -> Result<SigningKey, QueryError> {
    match std::env::var(SIGNING_KEY_ENV_VAR) {
        Ok(raw) => load_postgres_signing_key_from_opt(Some(&raw)),
        Err(std::env::VarError::NotPresent) => load_postgres_signing_key_from_opt(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(QueryError::InvalidArgument(format!(
            "{SIGNING_KEY_ENV_VAR} must be valid UTF-8 containing 64 hex characters. Generate one with `geometerdb keygen`."
        ))),
    }
}

fn parse_signing_key_hex(trimmed: &str, source_label: &str) -> Result<SigningKey, QueryError> {
    let bytes = hex::decode(trimmed)?;
    if bytes.len() != 32 {
        return Err(QueryError::InvalidArgument(format!(
            "signing key from '{source_label}' has {} bytes, expected 32 bytes (64 hex chars)",
            bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

pub fn key_path_for_db(db_path: &Path) -> PathBuf {
    let dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(SIGNING_KEY_FILENAME)
}

pub fn load_or_create_signing_key(db_path: &Path) -> Result<SigningKey, QueryError> {
    let key_path = key_path_for_db(db_path);
    use std::io::{ErrorKind, Write};
    let parent = key_path.parent().unwrap_or(Path::new("."));
    let read_existing = || -> Result<SigningKey, QueryError> {
        let meta = std::fs::symlink_metadata(&key_path)?;
        if !meta.is_file() {
            return Err(QueryError::InvalidArgument("Signing key must be a regular file".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(QueryError::InvalidArgument(format!(
                    "Signing key is readable by other users. Restrict access with chmod 600 {} and rotate any legacy demo keys.", key_path.display()
                )));
            }
        }
        let raw = std::fs::read_to_string(&key_path)?;
        parse_signing_key_hex(raw.trim(), &key_path.display().to_string())
    };
    if key_path.try_exists()? {
        return read_existing();
    }
    std::fs::create_dir_all(parent)?;
    // Publish a fully written, owner-only key without overwriting a concurrent creator.
    let key = generate_random_signing_key()?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    writeln!(file, "{}", hex::encode(key.as_bytes()))?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(&key_path) {
        Ok(_) => Ok(key),
        Err(e) if e.error.kind() == ErrorKind::AlreadyExists => read_existing(),
        Err(e) => Err(e.error.into()),
    }
}
