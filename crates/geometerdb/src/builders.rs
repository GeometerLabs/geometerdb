// Purpose: Fluent builder types for `GeometerDb` (`PutFactBuilder`, `AllowBuilder`, `AskBuilder`,
//          `CheckActionBuilder`, `CommitBuilder`, `ReconcileBuilder`, `ProposeBuilder`).
// Architectural layer: crates/geometerdb (top-level ergonomic Rust facade).

use geometerdb_core::acl::{evaluate_acl, operations_for_roles, AclTarget, GrantEffect, Operation, Role, Sensitivity};
use geometerdb_core::action::{
    compute_args_digest, ClockSource, ConditionalWriteSupport, ExternalOutcome,
    ReconciliationResolution, RequiredEvidence, ValidityScope,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, ActionReconcileRequest, ProposalInput, QueryError,
    RecallRequest,
};
use geometerdb_sql::{FactQueryFilter, StoredAclGrant, StoredEntity, StoredEpisode, StoredFact};
use serde_json::Value;
use uuid::Uuid;

use crate::db::{
    now_unix_ms, recall_hit_to_fact, sha256_text_hex, stored_fact_to_fact, GeometerDb,
    ROOT_BRANCH_ID,
};
use crate::{AskResult, CheckedAction, CommittedAction, Fact, ProposalResult, Rule};

/// Default prepared-action authorization window (60 seconds).
pub const DEFAULT_ACTION_TTL_MS: i64 = 60_000;

// ---------------------------------------------------------------------------
// PutFactBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for inserting or updating a bitemporal fact via [`GeometerDb::put_fact`].
#[must_use = "call `.save()` to persist the fact"]
pub struct PutFactBuilder<'a> {
    db: &'a GeometerDb,
    entity: String,
    predicate: String,
    value: Value,
    plane: EpistemicPlane,
    authority_tier: AuthorityTier,
    sensitivity: Sensitivity,
    source_text: Option<String>,
    subject_id: Option<String>,
    branch_id: Option<String>,
    search_text: Option<String>,
    valid_from: Option<i64>,
    valid_until: Option<i64>,
    at_ms: Option<i64>,
}

impl<'a> PutFactBuilder<'a> {
    pub(crate) fn new(
        db: &'a GeometerDb,
        entity: String,
        predicate: String,
        value: Value,
    ) -> Self {
        Self {
            db,
            entity,
            predicate,
            value,
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            source_text: None,
            subject_id: None,
            branch_id: None,
            search_text: None,
            valid_from: None,
            valid_until: None,
            at_ms: None,
        }
    }

    /// Mark this fact as an official authoritative world fact (`World` + `Supplied`, the default).
    pub fn official(mut self) -> Self {
        self.plane = EpistemicPlane::World;
        self.authority_tier = AuthorityTier::Supplied;
        self
    }

    /// Mark this fact as an extracted working note (`Opinion` + `ExtractedProposed`).
    pub fn note(mut self) -> Self {
        self.plane = EpistemicPlane::Opinion;
        self.authority_tier = AuthorityTier::ExtractedProposed;
        self
    }

    /// Attach explicit source provenance text (hashed via SHA-256 into an episode record).
    pub fn source(mut self, text: impl Into<String>) -> Self {
        self.source_text = Some(text.into());
        self
    }

    /// Tag this fact with a customer / data-subject identifier for delegation and erasure.
    pub fn for_customer(mut self, subject_id: impl Into<String>) -> Self {
        self.subject_id = Some(subject_id.into());
        self
    }

    /// Place this fact under `branch_id` (auto-creating the branch under `"org"` if missing).
    pub fn in_branch(mut self, branch_id: impl Into<String>) -> Self {
        self.branch_id = Some(branch_id.into());
        self
    }

    /// Attach extra lexical search keywords persisted for BM25 indexing and restart hydration.
    pub fn search_text(mut self, text: impl Into<String>) -> Self {
        self.search_text = Some(text.into());
        self
    }

    /// Override the fact's `valid_from` timestamp (Unix milliseconds).
    pub fn valid_from(mut self, ts_ms: i64) -> Self {
        self.valid_from = Some(ts_ms);
        self
    }

    /// Override the fact's `valid_to` (`valid_until`) timestamp (Unix milliseconds).
    pub fn valid_until(mut self, ts_ms: i64) -> Self {
        self.valid_until = Some(ts_ms);
        self
    }

    /// Override the recording clock timestamp (Unix milliseconds) for deterministic tests.
    pub fn at(mut self, now_ms: i64) -> Self {
        self.at_ms = Some(now_ms);
        self
    }

    /// Persist and index the fact, superseding any active matching `(entity, predicate, customer,
    /// plane)` fact so stale prepared actions are automatically invalidated while preserving full
    /// bitemporal history.
    pub fn save(self) -> Result<Fact, QueryError> {
        if self.entity.trim().is_empty() || self.predicate.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "entity and predicate must be non-empty".to_string(),
            ));
        }

        let now = self.at_ms.unwrap_or_else(now_unix_ms);
        let valid_from = self.valid_from.unwrap_or(now);
        let valid_to = self.valid_until.unwrap_or(INFINITY_TS);

        let branch_name = self
            .branch_id
            .unwrap_or_else(|| ROOT_BRANCH_ID.to_string());
        let branch_prefix_hex = self.db.ensure_branch(&branch_name, None)?;
        let tenant_id = self.db.tenant_id();
        let store = self.db.engine().store();

        // 1. Upsert entity (and customer subject entity if distinct).
        let entity_kind = if self.subject_id.as_deref() == Some(self.entity.as_str()) {
            "customer"
        } else {
            "record"
        };
        store.upsert_entity(&StoredEntity {
            tenant_id: tenant_id.to_string(),
            entity_id: self.entity.clone(),
            canonical_name: self.entity.clone(),
            aliases: Vec::new(),
            taxonomy_node_uuid: Some(branch_name.clone()),
            branch_prefix_hex: Some(branch_prefix_hex.clone()),
            entity_kind: entity_kind.to_string(),
            created_at: now,
        })?;

        if let Some(ref subj) = self.subject_id {
            if subj != &self.entity && store.get_entity(tenant_id, subj)?.is_none() {
                store.upsert_entity(&StoredEntity {
                    tenant_id: tenant_id.to_string(),
                    entity_id: subj.clone(),
                    canonical_name: subj.clone(),
                    aliases: Vec::new(),
                    taxonomy_node_uuid: Some(branch_name.clone()),
                    branch_prefix_hex: Some(branch_prefix_hex.clone()),
                    entity_kind: "customer".to_string(),
                    created_at: now,
                })?;
            }
        }

        // 2. Insert content-addressed source provenance episode (reusing existing episode if the
        //    same source text was already recorded in this tenant).
        let canonical_val = to_jcs_bytes(&self.value).map_err(|e| {
            QueryError::InvalidArgument(format!("value JCS canonicalization failed: {e}"))
        })?;
        let source_text = self.source_text.unwrap_or_else(|| {
            format!(
                "direct:{}:{}:{}",
                self.entity,
                self.predicate,
                String::from_utf8_lossy(&canonical_val)
            )
        });
        let episode_sha256 = sha256_text_hex(&source_text);
        let episode_id = format!("ep_{}", Uuid::new_v4().simple());
        let span_end = source_text.len() as u64;
        let subject_ids: Vec<String> = self.subject_id.iter().cloned().collect();

        insert_episode_idempotent(
            store,
            &StoredEpisode {
                tenant_id: tenant_id.to_string(),
                episode_id: episode_id.clone(),
                episode_sha256: episode_sha256.clone(),
                source_uri: format!("direct://{tenant_id}/{episode_id}"),
                content_type: "text/plain".to_string(),
                content_text: Some(source_text),
                content_cipher: None,
                subject_ids,
                branch_prefix_hex: Some(branch_prefix_hex.clone()),
                sensitivity: self.sensitivity,
                recorded_at: now,
                erased: false,
            },
        )?;

        // 3. Supersede any existing active fact matching (entity, predicate, subject_id, plane).
        let mut filter = FactQueryFilter::live(now);
        filter.planes = Some(vec![self.plane]);
        filter.entity_id = Some(self.entity.clone());
        filter.predicate = Some(self.predicate.clone());
        let existing = store.query_facts(tenant_id, &filter)?;
        for prev in existing {
            if prev.subject_id == self.subject_id {
                let sup_ts = now.max(prev.recorded_at);
                store.supersede_fact(tenant_id, &prev.fact_id, sup_ts)?;
            }
        }

        // 4. Compute zero-PII fact digest from RFC 8785 JCS bytes and persist + index.
        let fact_id = format!("fact_{}", Uuid::new_v4().simple());
        let hmac_salt = self.db.engine().tenant_hmac_salt(tenant_id);
        let fact_digest = compute_fact_digest(
            &hmac_salt,
            &fact_id,
            self.plane,
            &self.predicate,
            self.authority_tier,
            self.subject_id.as_deref(),
            &canonical_val,
            valid_from,
            valid_to,
            std::slice::from_ref(&episode_sha256),
        );

        let stored = StoredFact {
            tenant_id: tenant_id.to_string(),
            fact_id: fact_id.clone(),
            plane: self.plane,
            entity_id: self.entity.clone(),
            predicate: self.predicate.clone(),
            value_json: Some(self.value.clone()),
            value_cipher: None,
            authority_tier: self.authority_tier,
            sensitivity: self.sensitivity,
            subject_id: self.subject_id.clone(),
            branch_prefix_hex: Some(branch_prefix_hex),
            episode_id: Some(episode_id),
            episode_sha256: Some(episode_sha256),
            span_start: Some(0),
            span_end: Some(span_end),
            extractor_id: Some("geometerdb_direct".to_string()),
            confidence: 1.0,
            valid_from,
            valid_to,
            recorded_at: now,
            superseded_at: INFINITY_TS,
            fact_digest,
            erased: false,
            search_text: self.search_text.clone(),
        };

        self.db
            .engine()
            .insert_fact(&stored, self.search_text.as_deref())?;

        Ok(Fact {
            fact_id,
            entity: self.entity,
            predicate: self.predicate,
            value: self.value,
            official: self.plane == EpistemicPlane::World
                && self.authority_tier >= AuthorityTier::HumanApproved,
            customer: self.subject_id,
            branch: Some(branch_name),
            valid_from_ms: valid_from,
            valid_until_ms: valid_to,
            recorded_at_ms: now,
        })
    }
}

// ---------------------------------------------------------------------------
// AllowBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for granting branch-scoped ACL permissions via [`GeometerDb::allow`].
#[must_use = "call `.save()` to persist the ACL grant"]
pub struct AllowBuilder<'a> {
    db: &'a GeometerDb,
    agent: String,
    branches: Vec<String>,
    customer: Option<String>,
    roles: Vec<Role>,
    is_admin: bool,
}

impl<'a> AllowBuilder<'a> {
    pub(crate) fn new(db: &'a GeometerDb, agent: String) -> Self {
        Self {
            db,
            agent,
            branches: Vec::new(),
            customer: None,
            roles: Vec::new(),
            is_admin: false,
        }
    }

    /// Grant access to `branch_id` (repeatable; defaults to `"org"` if omitted).
    pub fn in_branch(mut self, branch_id: impl Into<String>) -> Self {
        let b = branch_id.into();
        if !self.branches.contains(&b) {
            self.branches.push(b);
        }
        self
    }

    /// Restrict this grant's subject scope strictly to `subject_id`.
    pub fn for_customer(mut self, subject_id: impl Into<String>) -> Self {
        self.customer = Some(subject_id.into());
        self
    }

    /// Add an RBAC [`Role`] to this grant (repeatable; defaults to [`Role::AgentRuntime`]).
    pub fn role(mut self, role: Role) -> Self {
        if !self.roles.contains(&role) {
            self.roles.push(role);
        }
        self
    }

    /// Grant full administrative roles (`PolicyAdmin`, `PrivacyOfficer`, `Curator`,
    /// `SecurityAdmin`, `AgentRuntime`) and `RestrictedPii` ceiling so erasure and quarantine
    /// resolution succeed.
    pub fn admin(mut self) -> Self {
        self.is_admin = true;
        for role in [
            Role::PolicyAdmin,
            Role::PrivacyOfficer,
            Role::Curator,
            Role::SecurityAdmin,
            Role::AgentRuntime,
        ] {
            if !self.roles.contains(&role) {
                self.roles.push(role);
            }
        }
        self
    }

    /// Persist the ACL grant(s) (bumping the tenant's `acl_revision`) and return the new
    /// `acl_revision`.
    pub fn save(self) -> Result<u64, QueryError> {
        if self.agent.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "agent principal id must be non-empty".to_string(),
            ));
        }

        let roles = if self.roles.is_empty() {
            vec![Role::AgentRuntime]
        } else {
            self.roles
        };
        let branches = if self.branches.is_empty() {
            vec![ROOT_BRANCH_ID.to_string()]
        } else {
            self.branches
        };

        let operations: Vec<_> = operations_for_roles(&roles).into_iter().collect();
        let max_sensitivity = if self.is_admin {
            Sensitivity::RestrictedPii
        } else if self.customer.is_some() {
            Sensitivity::CustomerVisible
        } else {
            Sensitivity::Confidential
        };

        let allowed_planes = vec![
            EpistemicPlane::World,
            EpistemicPlane::Experience,
            EpistemicPlane::Observation,
            EpistemicPlane::Opinion,
        ];
        let allowed_blocks = vec![
            "active_policy".to_string(),
            "account_limits".to_string(),
            "customer_record".to_string(),
            "working_notes".to_string(),
        ];

        let tenant_id = self.db.tenant_id();
        let store = self.db.engine().store();
        let now = now_unix_ms();

        for branch in branches {
            let prefix_hex = self.db.ensure_branch(&branch, None)?;
            let grant = StoredAclGrant {
                tenant_id: tenant_id.to_string(),
                rule_id: format!("rule_{}", Uuid::new_v4().simple()),
                principal_id: self.agent.clone(),
                branch_prefix_hex: prefix_hex,
                branch_label: branch,
                effect: GrantEffect::Allow,
                max_sensitivity,
                operations: operations.clone(),
                roles: roles.clone(),
                allowed_planes: allowed_planes.clone(),
                allowed_blocks: allowed_blocks.clone(),
                subject_scope: self.customer.clone(),
                revoked_at: None,
                created_at: now,
            };
            store.upsert_acl_grant(&grant)?;
        }

        Ok(store.get_acl_revision(tenant_id)?)
    }
}

// ---------------------------------------------------------------------------
// AskBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for scoped context recall via [`GeometerDb::ask`].
#[must_use = "call `.run()` to execute the query"]
pub struct AskBuilder<'a> {
    db: &'a GeometerDb,
    question: String,
    agent: Option<String>,
    customer: Option<String>,
    branch_id: Option<String>,
    top_k: Option<usize>,
    at_ms: Option<i64>,
}

impl<'a> AskBuilder<'a> {
    pub(crate) fn new(db: &'a GeometerDb, question: String) -> Self {
        Self {
            db,
            question,
            agent: None,
            customer: None,
            branch_id: None,
            top_k: None,
            at_ms: None,
        }
    }

    /// Execute the recall query under the stored ACL grants of `agent` (fail-closed if no active
    /// grant exists). When omitted, runs as a direct local embedded reader scoped to `for_customer`
    /// if provided.
    pub fn as_agent(mut self, agent: impl Into<String>) -> Self {
        self.agent = Some(agent.into());
        self
    }

    /// Scope recall strictly to `subject_id` (plus global branch policies) via delegated
    /// `agent ∩ customer` intersection.
    pub fn for_customer(mut self, subject_id: impl Into<String>) -> Self {
        self.customer = Some(subject_id.into());
        self
    }

    /// Restrict recall to the taxonomy subtree rooted at `branch_id`.
    pub fn in_branch(mut self, branch_id: impl Into<String>) -> Self {
        self.branch_id = Some(branch_id.into());
        self
    }

    /// Limit the maximum number of recalled facts.
    pub fn top_k(mut self, k: usize) -> Self {
        self.top_k = Some(k);
        self
    }

    /// Override the query's `as_of` valid-time timestamp (Unix milliseconds).
    pub fn at(mut self, now_ms: i64) -> Self {
        self.at_ms = Some(now_ms);
        self
    }

    /// Execute scoped recall and return authorized facts together with an Ed25519-signed
    /// `ContextReceipt`.
    pub fn run(self) -> Result<AskResult, QueryError> {
        let principal = match self.agent.as_deref() {
            Some(agent) => self
                .db
                .resolve_principal(agent, self.customer.as_deref(), false)?,
            None => self.db.default_reader_principal(self.customer.as_deref()),
        };

        let as_of = self.at_ms.unwrap_or_else(now_unix_ms);
        let mut req = RecallRequest::action_grade(self.question, as_of);
        req.branch_id = self.branch_id;
        req.subject_id = self.customer;
        if let Some(k) = self.top_k {
            req.top_k = k;
        }

        let resp = self.db.engine().recall(&principal, &req)?;
        let skeleton = self.db.load_taxonomy_skeleton_opt()?;
        let facts = resp
            .facts
            .into_iter()
            .map(|hit| recall_hit_to_fact(hit, skeleton.as_ref()))
            .collect();

        Ok(AskResult {
            facts,
            receipt: resp.receipt,
            verifying_key_hex: self.db.verifying_key_hex(),
        })
    }
}

// ---------------------------------------------------------------------------
// CheckActionBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for preparing an action with durable preconditions via
/// [`GeometerDb::check_action`].
#[must_use = "call `.run()` to prepare the action"]
pub struct CheckActionBuilder<'a> {
    db: &'a GeometerDb,
    agent: String,
    action_kind: String,
    customer: Option<String>,
    branch_id: Option<String>,
    query: Option<String>,
    targets: Vec<String>,
    required_evidence: Vec<RequiredEvidence>,
    rules: Vec<Rule>,
    args_json: Option<Value>,
    idempotency_key: Option<String>,
    ttl_ms: i64,
    enforcement_mode: ConditionalWriteSupport,
    at_ms: Option<i64>,
}

impl<'a> CheckActionBuilder<'a> {
    pub(crate) fn new(db: &'a GeometerDb, agent: String, action_kind: String) -> Self {
        Self {
            db,
            agent,
            action_kind,
            customer: None,
            branch_id: None,
            query: None,
            targets: Vec::new(),
            required_evidence: Vec::new(),
            rules: Vec::new(),
            args_json: None,
            idempotency_key: None,
            ttl_ms: DEFAULT_ACTION_TTL_MS,
            enforcement_mode: ConditionalWriteSupport::AdvisoryOnly,
            at_ms: None,
        }
    }

    /// Delegate this action to `subject_id` (strict `agent ∩ customer` intersection).
    pub fn for_customer(mut self, subject_id: impl Into<String>) -> Self {
        self.customer = Some(subject_id.into());
        self
    }

    /// Restrict action recall and precondition verification to `branch_id`.
    pub fn in_branch(mut self, branch_id: impl Into<String>) -> Self {
        self.branch_id = Some(branch_id.into());
        self
    }

    /// Set the lexical recall query text (defaults to `action_kind`).
    pub fn ask(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Add an explicit target entity ID for action auditing and recall seeding.
    pub fn target(mut self, entity_id: impl Into<String>) -> Self {
        let id = entity_id.into();
        if !self.targets.contains(&id) {
            self.targets.push(id);
        }
        self
    }

    /// Declare mandatory evidence on `(entity, predicate)` validated at case time
    /// ([`ValidityScope::CaseTime`]).
    pub fn require(mut self, entity: impl Into<String>, predicate: impl Into<String>) -> Self {
        self.required_evidence.push(RequiredEvidence {
            entity_id: entity.into(),
            predicate: predicate.into(),
            validity_scope: ValidityScope::CaseTime,
            min_authority: None,
        });
        self
    }

    /// Declare mandatory evidence on `(entity, predicate)` that must remain active and
    /// unmodified at execution/commit time ([`ValidityScope::ExecutionTime`]).
    pub fn require_live(
        mut self,
        entity: impl Into<String>,
        predicate: impl Into<String>,
    ) -> Self {
        self.required_evidence.push(RequiredEvidence {
            entity_id: entity.into(),
            predicate: predicate.into(),
            validity_scope: ValidityScope::ExecutionTime,
            min_authority: None,
        });
        self
    }

    /// Compare an action argument to an authorized live fact. Every rule must pass.
    pub fn rule(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Append a set of comparisons. Each one automatically pins its official fact.
    pub fn rules(mut self, rules: impl IntoIterator<Item = Rule>) -> Self {
        self.rules.extend(rules);
        self
    }

    /// Bind canonical action arguments (pinned via RFC 8785 JCS SHA-256 `args_digest`).
    pub fn args(mut self, args: Value) -> Self {
        self.args_json = Some(args);
        self
    }

    /// Supply an idempotency key so retries with identical intent return the exact persisted
    /// prepared action without re-reading newer state.
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// Set the authorization TTL window in milliseconds (default `60_000`).
    pub fn ttl_ms(mut self, ms: i64) -> Self {
        self.ttl_ms = ms;
        self
    }

    /// Declare that the downstream target only supports advisory checks (records an unconditional
    /// warning on commit). This is the default.
    pub fn advisory_only(mut self) -> Self {
        self.enforcement_mode = ConditionalWriteSupport::AdvisoryOnly;
        self
    }

    /// Declare that the downstream target enforces atomic CAS/ETag conditional writes.
    pub fn enforced_cas(mut self) -> Self {
        self.enforcement_mode = ConditionalWriteSupport::EnforcedCas;
        self
    }

    /// Override the preparation timestamp (Unix milliseconds) for deterministic tests.
    pub fn at(mut self, now_ms: i64) -> Self {
        self.at_ms = Some(now_ms);
        self
    }

    /// Run scoped recall, verify mandatory evidence fail-closed, and durably persist the
    /// prepared action.
    pub fn run(self) -> Result<CheckedAction, QueryError> {
        self.prepare(false)
    }

    /// Prepare only if this is the first request for the idempotency key.
    /// SDK wrappers use this before invoking tools that may have side effects.
    pub fn run_once(self) -> Result<CheckedAction, QueryError> {
        self.prepare(true)
    }

    /// Prepare, recheck and invoke a tool with exactly the checked arguments.
    /// The adapter must enforce version tokens atomically for `enforced_cas`.
    /// Use the prepared ID as a downstream idempotency key. Report uncertain
    /// outcomes as `AwaitingReconciliation`, never as an abort or a new attempt.
    /// Replayed preparations fail closed without invoking the callback again.
    pub fn execute(
        self,
        tool: impl FnOnce(&CheckedAction, &Value) -> ExternalOutcome,
    ) -> Result<CommittedAction, QueryError> {
        let db = self.db;
        let args = self.args_json.clone().ok_or_else(|| {
            QueryError::InvalidArgument("guarded tools require explicit arguments".into())
        })?;
        if self.rules.is_empty() && self.required_evidence.is_empty() {
            return Err(QueryError::InvalidArgument("guarded tools require evidence or a rule".into()));
        }
        let checked = self.run_once()?;
        let mut commit = db.commit(&checked.id).args(args.clone());
        match db.recheck(&checked.id, &args) {
            Ok(()) => commit.external_outcome = Some(tool(&checked, &args)),
            Err(QueryError::Forbidden(reason)) => commit = commit.aborted(reason),
            Err(err) => return Err(err),
        }
        commit.run()
    }

    fn prepare(self, reject_replay: bool) -> Result<CheckedAction, QueryError> {
        let principal = self
            .db
            .resolve_principal(&self.agent, self.customer.as_deref(), false)?;
        let as_of = self.at_ms.unwrap_or_else(now_unix_ms);
        let query_text = self.query.unwrap_or_else(|| self.action_kind.clone());

        let mut recall_req = RecallRequest::action_grade(query_text, as_of);
        recall_req.branch_id = self.branch_id;
        recall_req.subject_id = self.customer.clone();

        let mut target_entity_ids = self.targets;
        if let Some(ref cust) = self.customer {
            if !target_entity_ids.contains(cust) {
                target_entity_ids.push(cust.clone());
            }
        }
        for ev in &self.required_evidence {
            if !target_entity_ids.contains(&ev.entity_id) {
                target_entity_ids.push(ev.entity_id.clone());
            }
        }

        let req = ActionPrepRequest {
            recall: recall_req,
            action_kind: self.action_kind,
            target_entity_ids,
            ttl_ms: self.ttl_ms,
            source_enforcement_mode: self.enforcement_mode,
            required_evidence: self.required_evidence,
            args_json: self.args_json,
            idempotency_key: self.idempotency_key,
            case_as_of: None,
        };

        let raw = self.db.engine().prepare_action_with_options(
            &principal, &req,
            geometerdb_query::action_engine::PrepareOptions {
                rules: &self.rules,
                use_current_time: self.at_ms.is_none(),
                reject_replay,
            },
        )?;
        let skeleton = self.db.load_taxonomy_skeleton_opt()?;
        let facts = raw
            .authorized_facts
            .iter()
            .cloned()
            .map(|f| stored_fact_to_fact(f, skeleton.as_ref()))
            .collect();

        Ok(CheckedAction {
            id: raw.prepared_action_id.clone(),
            facts,
            preconditions: raw.preconditions.clone(),
            valid_until_ms: raw.valid_until_ms,
            summary: raw.plain_english_summary.clone(),
            receipt: raw.context_receipt.clone(),
            raw,
        })
    }
}

impl GeometerDb {
    /// Revalidate a pending action before an external call. This read-only check
    /// cannot replace the destination system's atomic conditional write.
    pub fn recheck(&self, id: &str, args: &Value) -> Result<(), QueryError> {
        let digest = if args.is_null() { None } else { Some(compute_args_digest(args)?) };
        self.engine().recheck_action(self.tenant_id(), id, digest, now_unix_ms())
    }
}

// ---------------------------------------------------------------------------
// CommitBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for finalizing a prepared action via [`GeometerDb::commit`].
#[must_use = "call `.run()` to commit the action outcome"]
pub struct CommitBuilder<'a> {
    db: &'a GeometerDb,
    prepared_action_id: String,
    external_outcome: Option<ExternalOutcome>,
    args_json: Option<Value>,
    clock_source: Option<ClockSource>,
    executed_at_ms: Option<i64>,
    at_ms: Option<i64>,
}

impl<'a> CommitBuilder<'a> {
    pub(crate) fn new(db: &'a GeometerDb, prepared_action_id: String) -> Self {
        Self {
            db,
            prepared_action_id,
            external_outcome: None,
            args_json: None,
            clock_source: None,
            executed_at_ms: None,
            at_ms: None,
        }
    }

    /// Report that the downstream system confirmed the external mutation committed.
    pub fn confirmed(mut self, commit_ref: impl Into<String>) -> Self {
        let r = commit_ref.into();
        let commit_ref = if r.trim().is_empty() { None } else { Some(r) };
        self.external_outcome = Some(ExternalOutcome::ConfirmedCommitted { commit_ref });
        self
    }

    /// Report that the downstream system confirmed the external mutation aborted without posting.
    pub fn aborted(mut self, reason: impl Into<String>) -> Self {
        self.external_outcome = Some(ExternalOutcome::ConfirmedAborted {
            reason: reason.into(),
        });
        self
    }

    /// Report an ambiguous/timed-out downstream call requiring out-of-band reconciliation.
    pub fn timed_out(mut self, reason: impl Into<String>) -> Self {
        self.external_outcome = Some(ExternalOutcome::AwaitingReconciliation {
            reason: reason.into(),
        });
        self
    }

    /// Re-verify canonical `args_digest` against the prepared action's pinned arguments.
    pub fn args(mut self, args: Value) -> Self {
        self.args_json = Some(args);
        self
    }

    /// Record a trusted downstream connector's execution timestamp alongside server receive time.
    pub fn from_connector(
        mut self,
        connector_id: impl Into<String>,
        executed_at_ms: i64,
    ) -> Self {
        self.clock_source = Some(ClockSource::TrustedConnector {
            connector_id: connector_id.into(),
        });
        self.executed_at_ms = Some(executed_at_ms);
        self
    }

    /// Override the commit/receive timestamp (Unix milliseconds) for deterministic tests.
    pub fn at(mut self, now_ms: i64) -> Self {
        self.at_ms = Some(now_ms);
        self
    }

    /// Re-validate live preconditions, ACL revision, and TTL, then atomically sign and persist
    /// an `ActionReceipt`.
    pub fn run(self) -> Result<CommittedAction, QueryError> {
        let external_outcome = self.external_outcome.ok_or_else(|| {
            QueryError::InvalidArgument(
                "commit outcome must be specified via .confirmed(), .aborted(), or .timed_out()"
                    .to_string(),
            )
        })?;
        let args_digest = match self.args_json.as_ref() {
            Some(val) => Some(compute_args_digest(val)?),
            None => None,
        };
        let now = self.at_ms.unwrap_or_else(now_unix_ms);

        // The low-level API accepts trusted connectors that report by ID only.
        // At the facade boundary require exact arguments for every bound action.
        if args_digest.is_none() && self.db.engine().store()
            .get_prepared_action(self.db.tenant_id(), &self.prepared_action_id)?
            .is_some_and(|prepared| prepared.args_digest.is_some())
        {
            return Err(QueryError::InvalidArgument(
                "repeat the prepared action arguments when recording its outcome".into()
            ));
        }
        let resp = self.db.engine().commit_action(&ActionCommitRequest {
            tenant_id: self.db.tenant_id().to_string(),
            prepared_action_id: self.prepared_action_id,
            external_outcome,
            committed_at_ms: now,
            received_at_ms: Some(now),
            executed_at_ms: self.executed_at_ms,
            clock_source: self.clock_source,
            args_digest,
            principal_id: None,
            delegated_subject_id: None,
        })?;

        Ok(CommittedAction::from_response(resp))
    }
}

// ---------------------------------------------------------------------------
// ReconcileBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for settling an `AwaitingReconciliation` action via [`GeometerDb::reconcile`].
#[must_use = "call `.run()` to record the reconciliation resolution"]
pub struct ReconcileBuilder<'a> {
    db: &'a GeometerDb,
    prepared_action_id: String,
    resolution: Option<ReconciliationResolution>,
    clock_source: Option<ClockSource>,
    executed_at_ms: Option<i64>,
    at_ms: Option<i64>,
}

impl<'a> ReconcileBuilder<'a> {
    pub(crate) fn new(db: &'a GeometerDb, prepared_action_id: String) -> Self {
        Self {
            db,
            prepared_action_id,
            resolution: None,
            clock_source: None,
            executed_at_ms: None,
            at_ms: None,
        }
    }

    /// Record that the downstream system settled the external mutation as posted.
    pub fn confirmed(mut self, commit_ref: impl Into<String>) -> Self {
        self.resolution = Some(ReconciliationResolution::ConfirmedCommitted {
            commit_ref: commit_ref.into(),
        });
        self
    }

    /// Record that the downstream system settled the external mutation as aborted.
    pub fn aborted(mut self, reason: impl Into<String>) -> Self {
        self.resolution = Some(ReconciliationResolution::ConfirmedAborted {
            reason: reason.into(),
        });
        self
    }

    /// Record a trusted downstream connector's settlement timestamp.
    pub fn from_connector(
        mut self,
        connector_id: impl Into<String>,
        executed_at_ms: i64,
    ) -> Self {
        self.clock_source = Some(ClockSource::TrustedConnector {
            connector_id: connector_id.into(),
        });
        self.executed_at_ms = Some(executed_at_ms);
        self
    }

    /// Override the reconciliation receive timestamp (Unix milliseconds) for deterministic tests.
    pub fn at(mut self, now_ms: i64) -> Self {
        self.at_ms = Some(now_ms);
        self
    }

    /// Persist a linked superseding `ActionReceipt` finalizing the reconciliation state.
    pub fn run(self) -> Result<CommittedAction, QueryError> {
        let resolution = self.resolution.ok_or_else(|| {
            QueryError::InvalidArgument(
                "reconcile resolution must be specified via .confirmed() or .aborted()".to_string(),
            )
        })?;
        let received_at_ms = self.at_ms.unwrap_or_else(now_unix_ms);

        let resp = self.db.engine().reconcile_action(&ActionReconcileRequest {
            tenant_id: self.db.tenant_id().to_string(),
            prepared_action_id: self.prepared_action_id,
            resolution,
            received_at_ms,
            executed_at_ms: self.executed_at_ms,
            clock_source: self.clock_source,
            principal_id: None,
            delegated_subject_id: None,
        })?;

        Ok(CommittedAction::from_response(resp))
    }
}

// ---------------------------------------------------------------------------
// ProposeBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for task-scoped agent write proposals via [`GeometerDb::propose`].
#[must_use = "call `.submit_and_merge()` to submit and adjudicate the proposal"]
pub struct ProposeBuilder<'a> {
    db: &'a GeometerDb,
    agent: String,
    entity: String,
    predicate: String,
    value: Value,
    source_text: Option<String>,
    customer: Option<String>,
    branch_id: Option<String>,
    plane: EpistemicPlane,
    touches_guarded_predicate: bool,
    at_ms: Option<i64>,
}

impl<'a> ProposeBuilder<'a> {
    pub(crate) fn new(
        db: &'a GeometerDb,
        agent: String,
        entity: String,
        predicate: String,
        value: Value,
    ) -> Self {
        Self {
            db,
            agent,
            entity,
            predicate,
            value,
            source_text: None,
            customer: None,
            branch_id: None,
            plane: EpistemicPlane::Opinion,
            touches_guarded_predicate: false,
            at_ms: None,
        }
    }

    /// Attach explicit source provenance text (hashed via SHA-256 into an episode).
    pub fn from_source(mut self, source_text: impl Into<String>) -> Self {
        self.source_text = Some(source_text.into());
        self
    }

    /// Tag this proposal with a customer / data-subject identifier.
    pub fn for_customer(mut self, subject_id: impl Into<String>) -> Self {
        self.customer = Some(subject_id.into());
        self
    }

    /// Place this proposal under an existing branch. Only trusted setup may add branches.
    pub fn in_branch(mut self, branch_id: impl Into<String>) -> Self {
        self.branch_id = Some(branch_id.into());
        self
    }

    /// Target the authoritative `World` plane with `touches_guarded_predicate = true` so agent
    /// proposals are routed to quarantine for human review rather than silently mutating official
    /// facts.
    pub fn as_official(mut self) -> Self {
        self.plane = EpistemicPlane::World;
        self.touches_guarded_predicate = true;
        self
    }

    /// Override the task/merge timestamp (Unix milliseconds) for deterministic tests.
    pub fn at(mut self, now_ms: i64) -> Self {
        self.at_ms = Some(now_ms);
        self
    }

    /// Insert the source provenance episode, open an agent task, attach this proposal, execute
    /// atomic re-validated merge (including poison screening and `World` / guarded-predicate
    /// quarantine), and return a clean [`ProposalResult`].
    pub fn submit_and_merge(self) -> Result<ProposalResult, QueryError> {
        if self.entity.trim().is_empty() || self.predicate.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "proposal entity and predicate must be non-empty".to_string(),
            ));
        }

        let principal = self
            .db
            .resolve_principal(&self.agent, self.customer.as_deref(), false)?;
        let branch_name = self
            .branch_id
            .unwrap_or_else(|| ROOT_BRANCH_ID.to_string());
        let branch = self.db.load_taxonomy_skeleton_opt()?
            .and_then(|s| s.get(&branch_name).map(|node| node.prefix.clone()))
            .ok_or_else(|| QueryError::Forbidden("proposal requires an authorized branch".into()))?;
        let branch_prefix_hex = branch.to_hex();
        let tenant_id = self.db.tenant_id();
        let customer = self.customer.or_else(|| principal.effective.subject_scope.clone());
        let decision = evaluate_acl(&principal, &AclTarget {
            tenant_id: tenant_id.to_string(),
            branch_prefix: Some(branch),
            sensitivity: Sensitivity::CustomerVisible,
            plane: self.plane,
            subject_id: customer.clone(),
            operation: Operation::ProposeMemory,
        });
        if !decision.allowed {
            return Err(QueryError::Forbidden("proposal requires an authorized branch".into()));
        }
        let now = self.at_ms.unwrap_or_else(now_unix_ms);

        let source_text = self
            .source_text
            .unwrap_or_else(|| format!("proposal:{}:{}", self.entity, self.predicate));
        let episode_sha256 = sha256_text_hex(&source_text);
        let episode_id = format!("ep_{}", Uuid::new_v4().simple());
        let span_end = u32::try_from(source_text.len()).unwrap_or(u32::MAX);

        insert_episode_idempotent(
            self.db.engine().store(),
            &StoredEpisode {
                tenant_id: tenant_id.to_string(),
                episode_id: episode_id.clone(),
                episode_sha256: episode_sha256.clone(),
                source_uri: format!("proposal://{tenant_id}/{episode_id}"),
                content_type: "text/plain".to_string(),
                content_text: Some(source_text),
                content_cipher: None,
                subject_ids: customer.iter().cloned().collect(),
                branch_prefix_hex: Some(branch_prefix_hex.clone()),
                sensitivity: Sensitivity::CustomerVisible,
                recorded_at: now,
                erased: false,
            },
        )?;

        let task = self.db.engine().open_task(&principal, now)?;
        let proposal = self.db.engine().propose_write(
            &principal,
            &task.task_id,
            ProposalInput {
                entity_id: self.entity,
                predicate: self.predicate,
                value_json: self.value,
                plane: self.plane,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: customer,
                branch_prefix_hex: Some(branch_prefix_hex),
                episode_sha256,
                span_start: Some(0),
                span_end: Some(span_end),
                extractor_id: Some(self.agent),
                confidence: 0.9,
                touches_guarded_predicate: self.touches_guarded_predicate,
                referenced_fact_ids: Vec::new(),
            },
            now,
        )?;

        let report = self
            .db
            .engine()
            .merge_task(&principal, &task.task_id, now, now)?;
        let item = report
            .results
            .into_iter()
            .find(|r| r.proposal_id == proposal.proposal_id)
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "merge result for proposal '{}' missing",
                    proposal.proposal_id
                ))
            })?;

        Ok(ProposalResult {
            task_id: task.task_id,
            proposal_id: item.proposal_id,
            disposition: item.disposition,
            reason_code: item.reason_code,
            fact_id: item.created_fact_id,
            quarantine_id: item.quarantine_id,
        })
    }
}

fn insert_episode_idempotent(
    store: &dyn geometerdb_sql::GeometerSqlStore,
    episode: &StoredEpisode,
) -> Result<(), QueryError> {
    match store.insert_episode(episode) {
        Ok(()) => Ok(()),
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("UNIQUE constraint failed")
                || msg.contains("duplicate key")
                || msg.contains("episodes.episode_sha256")
            {
                Ok(())
            } else {
                Err(QueryError::Sql(err))
            }
        }
    }
}
