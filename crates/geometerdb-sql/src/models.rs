// Purpose: Typed domain record structs, query filters, and unified error types for SQLite and PostgreSQL stores.
// Architectural layer: crates/geometerdb-sql (data models & error definitions).

use geometerdb_core::acl::{BranchGrant, GrantEffect, Operation, Role, Sensitivity};
use geometerdb_core::action::{
    ActionOutcome, ActionPrecondition, ClockSource, ConditionalWriteSupport,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::{BitemporalError, BitemporalWindow};
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::receipt::ReceiptError;
use geometerdb_core::task::{MergeDisposition, TaskStatus};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::quarantine::QuarantineError;

/// Unified error type for `geometerdb-sql` operations across SQLite and PostgreSQL backends.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("postgres error: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("connection pool error: {0}")]
    Pool(String),
    #[error("json serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("bitemporal window invalid: {0}")]
    Bitemporal(#[from] BitemporalError),
    #[error("taxonomy error: {0}")]
    Taxonomy(#[from] TaxonomyError),
    #[error("receipt error: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("quarantine error: {0}")]
    Quarantine(#[from] QuarantineError),
    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("tenant mismatch: expected '{expected}', got '{actual}'")]
    TenantMismatch { expected: String, actual: String },
    #[error(
        "database schema migration required: current schema version is {current}, expected {expected}. \
         Apply ordered SQL migrations with the migration runner (e.g. `geometerdb migrate` or `apply_postgres_migrations`) before starting"
    )]
    MigrationRequired { current: i32, expected: i32 },
}

/// Stored compiled taxonomy snapshot (`taxonomies` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTaxonomy {
    pub tenant_id: String,
    pub taxonomy_snapshot_id: String,
    pub skeleton_json: String,
    pub node_count: usize,
    pub created_at: i64,
}

/// Stored principal branch ACL grant (`acl_grants` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAclGrant {
    pub tenant_id: String,
    pub rule_id: String,
    pub principal_id: String,
    pub branch_prefix_hex: String,
    pub branch_label: String,
    pub effect: GrantEffect,
    pub max_sensitivity: Sensitivity,
    pub operations: Vec<Operation>,
    pub roles: Vec<Role>,
    pub allowed_planes: Vec<EpistemicPlane>,
    pub allowed_blocks: Vec<String>,
    pub subject_scope: Option<String>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl StoredAclGrant {
    /// Convert this stored ACL row into a `geometerdb_core::acl::BranchGrant`.
    pub fn to_branch_grant(&self) -> Result<BranchGrant, StoreError> {
        let prefix_bytes = hex::decode(&self.branch_prefix_hex)?;
        Ok(BranchGrant {
            rule_id: self.rule_id.clone(),
            prefix: PrefixCode(prefix_bytes),
            branch_label: self.branch_label.clone(),
            effect: self.effect,
            max_sensitivity: self.max_sensitivity,
            operations: self.operations.clone(),
        })
    }
}

/// Stored canonical entity record (`entities` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEntity {
    pub tenant_id: String,
    pub entity_id: String,
    pub canonical_name: String,
    pub aliases: Vec<String>,
    pub taxonomy_node_uuid: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub entity_kind: String,
    pub created_at: i64,
}

/// Stored bitemporal EAVT fact (`facts_eavt` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFact {
    pub tenant_id: String,
    pub fact_id: String,
    pub plane: EpistemicPlane,
    pub entity_id: String,
    pub predicate: String,
    pub value_json: Option<Value>,
    pub value_cipher: Option<Vec<u8>>,
    pub authority_tier: AuthorityTier,
    pub sensitivity: Sensitivity,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub episode_id: Option<String>,
    pub episode_sha256: Option<String>,
    pub span_start: Option<u64>,
    pub span_end: Option<u64>,
    pub extractor_id: Option<String>,
    pub confidence: f64,
    pub valid_from: i64,
    pub valid_to: i64,
    pub recorded_at: i64,
    pub superseded_at: i64,
    pub fact_digest: String,
    pub erased: bool,
    #[serde(default)]
    pub search_text: Option<String>,
}

impl StoredFact {
    /// Extract the half-open `BitemporalWindow` for this fact.
    pub fn bitemporal_window(&self) -> BitemporalWindow {
        BitemporalWindow {
            valid_from: self.valid_from,
            valid_to: self.valid_to,
            recorded_at: self.recorded_at,
            superseded_at: self.superseded_at,
        }
    }
}

/// Stored bitemporal associative graph edge (`associative_edges` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredEdge {
    pub tenant_id: String,
    pub edge_id: String,
    pub src_entity_id: String,
    pub dst_entity_id: String,
    pub relation: String,
    pub weight: f64,
    pub fact_id: Option<String>,
    pub plane: EpistemicPlane,
    pub authority_tier: AuthorityTier,
    pub sensitivity: Sensitivity,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub valid_from: i64,
    pub valid_to: i64,
    pub recorded_at: i64,
    pub superseded_at: i64,
    pub erased: bool,
}

impl StoredEdge {
    /// Extract the half-open `BitemporalWindow` for this edge.
    pub fn bitemporal_window(&self) -> BitemporalWindow {
        BitemporalWindow {
            valid_from: self.valid_from,
            valid_to: self.valid_to,
            recorded_at: self.recorded_at,
            superseded_at: self.superseded_at,
        }
    }
}

/// Stored operational experience entry (`experience_log` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredExperience {
    pub tenant_id: String,
    pub experience_id: String,
    pub agent_id: String,
    pub session_id: String,
    pub action: String,
    pub outcome: String,
    pub guard_code: Option<String>,
    pub receipt_digest: Option<String>,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub sensitivity: Sensitivity,
    pub details_json: Option<Value>,
    pub recorded_at: i64,
    pub erased: bool,
}

/// Stored source episode (`episodes` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEpisode {
    pub tenant_id: String,
    pub episode_id: String,
    pub episode_sha256: String,
    pub source_uri: String,
    pub content_type: String,
    pub content_text: Option<String>,
    pub content_cipher: Option<Vec<u8>>,
    pub subject_ids: Vec<String>,
    pub branch_prefix_hex: Option<String>,
    pub sensitivity: Sensitivity,
    pub recorded_at: i64,
    pub erased: bool,
}

/// Classification of a quarantined item (`quarantine.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineKind {
    Contradiction,
    TaxonomyEdge,
    Proposal,
}

impl QuarantineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Contradiction => "contradiction",
            Self::TaxonomyEdge => "taxonomy_edge",
            Self::Proposal => "proposal",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "contradiction" => Ok(Self::Contradiction),
            "taxonomy_edge" => Ok(Self::TaxonomyEdge),
            "proposal" => Ok(Self::Proposal),
            other => Err(StoreError::InvalidData(format!(
                "invalid quarantine kind '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of a quarantined item (`quarantine.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Pending,
    Approved,
    Rejected,
}

impl QuarantineStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            other => Err(StoreError::InvalidData(format!(
                "invalid quarantine status '{other}'"
            ))),
        }
    }
}

/// Stored quarantine review item (`quarantine` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub tenant_id: String,
    pub quarantine_id: String,
    pub kind: QuarantineKind,
    pub status: QuarantineStatus,
    pub guard_code: String,
    pub proposed_fact_json: Value,
    pub existing_fact_id: Option<String>,
    pub existing_value_json: Option<Value>,
    pub proposed_parent_uuid: Option<String>,
    pub proposed_child_uuid: Option<String>,
    pub proposed_relation: Option<String>,
    pub solely_semantic: bool,
    pub episode_sha256: Option<String>,
    pub span_start: Option<u64>,
    pub span_end: Option<u64>,
    pub extractor_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub created_at: i64,
    pub decided_at: Option<i64>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
    #[serde(default)]
    pub subject_id: Option<String>,
    #[serde(default)]
    pub erased: bool,
}

/// Lifecycle status of a per-subject cryptographic key epoch (`subject_keys.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKeyStatus {
    Active,
    Destroyed,
}

impl SubjectKeyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Destroyed => "destroyed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "active" => Ok(Self::Active),
            "destroyed" => Ok(Self::Destroyed),
            other => Err(StoreError::InvalidData(format!(
                "invalid subject_key status '{other}'"
            ))),
        }
    }
}

/// Stored per-subject wrapped encryption key epoch (`subject_keys` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectKeyRecord {
    pub tenant_id: String,
    pub subject_id: String,
    pub key_epoch: u64,
    pub wrapped_key: Option<Vec<u8>>,
    pub status: SubjectKeyStatus,
    pub created_at: i64,
    pub destroyed_at: Option<i64>,
}

/// Stored tamper-evident audit receipt chain entry (`audit_chain` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditChainEntry {
    pub tenant_id: String,
    pub seq: u64,
    pub receipt_id: String,
    pub kind: String,
    pub receipt_hash: String,
    pub prev_receipt_hash: Option<String>,
    pub envelope_json: Value,
    pub recorded_at: i64,
}

/// Filter parameters for bitemporal `query_facts` lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactQueryFilter {
    /// Valid-time point-in-time coordinate (`valid_from <= as_of < valid_to`).
    pub as_of: i64,
    /// Optional transaction-time coordinate (`None` => active `superseded_at == i64::MAX`,
    /// `Some(t)` => `recorded_at <= t < superseded_at`).
    pub recorded_as_of: Option<i64>,
    /// Optional epistemic plane allow-list.
    pub planes: Option<Vec<EpistemicPlane>>,
    /// Optional minimum authority tier rank.
    pub min_authority: Option<AuthorityTier>,
    /// Optional exact `entity_id` filter.
    pub entity_id: Option<String>,
    /// Optional exact `predicate` filter.
    pub predicate: Option<String>,
    /// Optional exact `subject_id` filter.
    pub subject_id: Option<String>,
    /// Optional ETC branch prefix hex filter (matches exact node or any descendant in subtree).
    pub branch_prefix_hex: Option<String>,
    /// Optional maximum rows returned.
    pub limit: Option<usize>,
}

impl FactQueryFilter {
    /// Construct a live-view filter at `as_of` with no additional restrictions.
    pub fn live(as_of: i64) -> Self {
        Self {
            as_of,
            recorded_as_of: None,
            planes: None,
            min_authority: None,
            entity_id: None,
            predicate: None,
            subject_id: None,
            branch_prefix_hex: None,
            limit: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Internal enum conversion helpers shared by SQLite and PostgreSQL stores
// ---------------------------------------------------------------------------

pub(crate) fn plane_from_str(s: &str) -> Result<EpistemicPlane, StoreError> {
    match s {
        "world" => Ok(EpistemicPlane::World),
        "experience" => Ok(EpistemicPlane::Experience),
        "observation" => Ok(EpistemicPlane::Observation),
        "opinion" => Ok(EpistemicPlane::Opinion),
        other => Err(StoreError::InvalidData(format!(
            "invalid epistemic plane '{other}'"
        ))),
    }
}

pub(crate) fn authority_from_i64(v: i64) -> Result<AuthorityTier, StoreError> {
    let rank = u8::try_from(v)
        .map_err(|_| StoreError::InvalidData(format!("authority_tier out of range: {v}")))?;
    AuthorityTier::from_rank(rank)
        .ok_or_else(|| StoreError::InvalidData(format!("invalid authority_tier rank: {v}")))
}

pub(crate) fn sensitivity_from_i64(v: i64) -> Result<Sensitivity, StoreError> {
    match v {
        0 => Ok(Sensitivity::Public),
        1 => Ok(Sensitivity::CustomerVisible),
        2 => Ok(Sensitivity::Internal),
        3 => Ok(Sensitivity::Confidential),
        4 => Ok(Sensitivity::RestrictedPii),
        other => Err(StoreError::InvalidData(format!(
            "invalid sensitivity rank: {other}"
        ))),
    }
}

pub(crate) fn effect_as_str(effect: GrantEffect) -> &'static str {
    match effect {
        GrantEffect::Allow => "allow",
        GrantEffect::Deny => "deny",
    }
}

pub(crate) fn effect_from_str(s: &str) -> Result<GrantEffect, StoreError> {
    match s {
        "allow" => Ok(GrantEffect::Allow),
        "deny" => Ok(GrantEffect::Deny),
        other => Err(StoreError::InvalidData(format!(
            "invalid grant effect '{other}'"
        ))),
    }
}

pub(crate) fn opt_i64_to_u64(v: Option<i64>, field: &str) -> Result<Option<u64>, StoreError> {
    match v {
        None => Ok(None),
        Some(n) => u64::try_from(n)
            .map(Some)
            .map_err(|_| StoreError::InvalidData(format!("negative value for {field}: {n}"))),
    }
}

pub(crate) fn opt_u64_to_i64(v: Option<u64>, field: &str) -> Result<Option<i64>, StoreError> {
    match v {
        None => Ok(None),
        Some(n) => i64::try_from(n)
            .map(Some)
            .map_err(|_| StoreError::InvalidData(format!("overflow for {field}: {n}"))),
    }
}

pub(crate) fn i64_to_u64(v: i64, field: &str) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| StoreError::InvalidData(format!("negative value for {field}: {v}")))
}

pub(crate) fn u64_to_i64(v: u64, field: &str) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| StoreError::InvalidData(format!("overflow for {field}: {v}")))
}

pub(crate) fn validate_audit_prev_hash(
    envelope: &Value,
    expected_prev: Option<&str>,
) -> Result<(), StoreError> {
    let declared_prev = match envelope
        .get("payload")
        .and_then(|p| p.get("prev_receipt_hash"))
    {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(StoreError::InvalidData(
                "envelope payload.prev_receipt_hash must be string or null".to_string(),
            ));
        }
    };

    if declared_prev != expected_prev {
        return Err(StoreError::Conflict(format!(
            "audit hash chain mismatch: expected prev_receipt_hash={expected_prev:?}, got {declared_prev:?}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GeometerDB Phase 1–3 models: Scoped queries, incremental snapshots, actions, tasks
// ---------------------------------------------------------------------------

/// Compute an exclusive upper-bound hex prefix `(lo, hi)` for SQL index range scans
/// (`branch_prefix_hex >= lo AND branch_prefix_hex < hi`).
pub fn prefix_hex_range(prefix_hex: &str) -> (String, String) {
    let lo = prefix_hex.to_ascii_lowercase();
    if lo.is_empty() {
        return (String::new(), "g".to_string());
    }
    let mut bytes = lo.clone().into_bytes();
    for i in (0..bytes.len()).rev() {
        match bytes[i] {
            b'0'..=b'8' => {
                bytes[i] += 1;
                bytes.truncate(i + 1);
                return (lo, String::from_utf8(bytes).unwrap_or_else(|_| "g".to_string()));
            }
            b'9' => {
                bytes[i] = b'a';
                bytes.truncate(i + 1);
                return (lo, String::from_utf8(bytes).unwrap_or_else(|_| "g".to_string()));
            }
            b'a'..=b'e' => {
                bytes[i] += 1;
                bytes.truncate(i + 1);
                return (lo, String::from_utf8(bytes).unwrap_or_else(|_| "g".to_string()));
            }
            b'f' => continue,
            _ => {
                bytes[i] = bytes[i].saturating_add(1);
                bytes.truncate(i + 1);
                return (lo, String::from_utf8(bytes).unwrap_or_else(|_| "g".to_string()));
            }
        }
    }
    // All 'f's: 'g' is strictly greater than any lowercase hex string.
    (lo, "g".to_string())
}

/// Phase 1 selective scoped-read filter pushed directly into indexed SQLite/PostgreSQL queries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedFactQuery {
    pub as_of: i64,
    pub recorded_as_of: Option<i64>,
    pub subject_id: Option<String>,
    pub include_global_policies: bool,
    pub branch_prefix_ranges: Vec<(String, String)>,
    pub include_unbranched: bool,
    pub entity_ids: Option<Vec<String>>,
    pub include_erased: bool,
}

/// Phase 1 O(1)-readable incremental snapshot checkpoint (`snapshot_log` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotState {
    pub tenant_id: String,
    pub snapshot_seq: i64,
    pub taxonomy_snapshot_id: String,
    pub incremental_root: String,
    pub active_fact_count: u64,
    pub updated_at: i64,
}

/// Phase 2 persisted action-commit record (`action_commits` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredActionCommit {
    pub tenant_id: String,
    pub receipt_id: String,
    pub context_receipt_id: String,
    pub context_receipt_hash: String,
    pub principal_id: String,
    pub delegated_subject_id: Option<String>,
    pub action_kind: String,
    pub target_entity_ids: Vec<String>,
    pub acl_revision_prepared: u64,
    pub acl_revision_committed: u64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub outcome: ActionOutcome,
    pub external_commit_ref: Option<String>,
    pub abort_reason: Option<String>,
    pub envelope_json: String,
    pub context_envelope_json: Option<String>,
    pub committed_at_ms: i64,
    #[serde(default)]
    pub prepared_action_id: Option<String>,
    #[serde(default)]
    pub received_at_ms: Option<i64>,
    #[serde(default)]
    pub executed_at_ms: Option<i64>,
    #[serde(default)]
    pub clock_source: Option<ClockSource>,
    #[serde(default)]
    pub supersedes_receipt_id: Option<String>,
}

/// Phase 3 task-scoped agent write session (`agent_tasks` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAgentTask {
    pub tenant_id: String,
    pub task_id: String,
    pub principal_id: String,
    pub delegated_subject_id: Option<String>,
    pub base_snapshot_id: String,
    pub base_acl_revision: u64,
    pub status: TaskStatus,
    pub created_at: i64,
    pub closed_at: Option<i64>,
}

/// Phase 3 task-scoped proposed write awaiting re-validated merge (`task_proposals` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredTaskProposal {
    pub tenant_id: String,
    pub proposal_id: String,
    pub task_id: String,
    pub entity_id: String,
    pub predicate: String,
    pub value_json: Value,
    pub plane: EpistemicPlane,
    pub authority_tier: AuthorityTier,
    pub sensitivity: Sensitivity,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub episode_sha256: String,
    pub span_start: Option<u32>,
    pub span_end: Option<u32>,
    pub extractor_id: Option<String>,
    pub confidence: f64,
    pub touches_guarded_predicate: bool,
    pub referenced_fact_ids: Vec<String>,
    pub disposition: MergeDisposition,
    pub reason_code: Option<String>,
    pub created_at: i64,
    #[serde(default)]
    pub created_fact_id: Option<String>,
    #[serde(default)]
    pub quarantine_id: Option<String>,
    #[serde(default)]
    pub erased: bool,
}

/// Lifecycle state of a durable prepared action (`prepared_actions.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparedActionStatus {
    Prepared,
    Committed,
    Aborted,
    Reconciling,
    Erased,
}

impl PreparedActionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::Reconciling => "reconciling",
            Self::Erased => "erased",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "prepared" => Ok(Self::Prepared),
            "committed" => Ok(Self::Committed),
            "aborted" => Ok(Self::Aborted),
            "reconciling" => Ok(Self::Reconciling),
            "erased" => Ok(Self::Erased),
            other => Err(StoreError::InvalidData(format!(
                "invalid prepared_action status '{other}'"
            ))),
        }
    }
}

/// Durable prepared-action record (`prepared_actions` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPreparedAction {
    pub tenant_id: String,
    pub prepared_action_id: String,
    pub idempotency_key: String,
    pub principal_id: String,
    pub delegated_subject_id: Option<String>,
    pub action_kind: String,
    pub target_entity_ids: Vec<String>,
    pub args_digest: Option<String>,
    pub context_receipt_id: String,
    pub context_receipt_hash: String,
    pub context_envelope_json: Option<String>,
    pub acl_revision_prepared: u64,
    pub taxonomy_snapshot_id: String,
    pub memory_snapshot_id: String,
    pub preconditions: Vec<ActionPrecondition>,
    pub valid_until_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub status: PreparedActionStatus,
    pub action_receipt_id: Option<String>,
    pub created_at_ms: i64,
    pub finalized_at_ms: Option<i64>,
    #[serde(default)]
    pub intent_digest: Option<String>,
    #[serde(default)]
    pub authorized_facts_json: Option<String>,
    #[serde(default)]
    pub reconciled_receipt_id: Option<String>,
}

/// Outcome of an atomic action commit transaction (`commit_action_atomic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionCommitTxOutcome {
    CommittedNew(StoredActionCommit),
    AlreadyFinalized(StoredActionCommit),
}

/// Outcome of an atomic action reconciliation transaction (`reconcile_action_atomic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionReconcileTxOutcome {
    ReconciledNew(StoredActionCommit),
    AlreadyReconciled(StoredActionCommit),
}

/// Check whether an incoming `StoredPreparedAction` matches an existing row bound to the
/// same `(tenant_id, idempotency_key)` across full intent-digest and payload fields.
pub(crate) fn prepared_action_matches_intent(
    existing: &StoredPreparedAction,
    incoming: &StoredPreparedAction,
) -> bool {
    if let (Some(a), Some(b)) = (&existing.intent_digest, &incoming.intent_digest) {
        if a != b {
            return false;
        }
    }
    existing.action_kind == incoming.action_kind
        && existing.principal_id == incoming.principal_id
        && existing.delegated_subject_id == incoming.delegated_subject_id
        && existing.target_entity_ids == incoming.target_entity_ids
        && existing.args_digest == incoming.args_digest
        && existing.source_enforcement_mode == incoming.source_enforcement_mode
}

pub(crate) fn clock_source_to_opt_json(
    clock_source: Option<&ClockSource>,
) -> Result<Option<String>, StoreError> {
    clock_source
        .map(serde_json::to_string)
        .transpose()
        .map_err(StoreError::from)
}

pub(crate) fn clock_source_from_opt_json(
    raw: Option<&str>,
) -> Result<Option<ClockSource>, StoreError> {
    raw.map(serde_json::from_str)
        .transpose()
        .map_err(StoreError::from)
}

/// Per-proposal write specification executed atomically inside `merge_task_atomic`.
#[derive(Debug, Clone)]
pub struct TaskMergeItemWrite {
    pub proposal_id: String,
    pub disposition: MergeDisposition,
    pub reason_code: String,
    pub fact_to_insert: Option<StoredFact>,
    pub quarantine_to_insert: Option<QuarantineItem>,
}

/// Counts of un-erased residual payloads for a subject across all 7 subject-bearing tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectResidualCounts {
    pub facts: u64,
    pub edges: u64,
    pub experience: u64,
    pub episodes: u64,
    pub task_proposals: u64,
    pub quarantine: u64,
    pub prepared_actions: u64,
}

impl SubjectResidualCounts {
    /// Total un-erased payload count across all 7 subject-bearing tables.
    pub fn total(&self) -> u64 {
        self.facts
            + self.edges
            + self.experience
            + self.episodes
            + self.task_proposals
            + self.quarantine
            + self.prepared_actions
    }
}

/// Safely inspect a parsed JSON value for any `"subject_id"` field matching `subject_id`.
pub(crate) fn json_contains_subject_id(value: &Value, subject_id: &str) -> bool {
    match value {
        Value::Object(map) => {
            if map.get("subject_id").and_then(Value::as_str) == Some(subject_id) {
                return true;
            }
            map.values().any(|v| json_contains_subject_id(v, subject_id))
        }
        Value::Array(arr) => arr.iter().any(|v| json_contains_subject_id(v, subject_id)),
        _ => false,
    }
}

pub(crate) fn conditional_write_as_str(m: ConditionalWriteSupport) -> &'static str {
    match m {
        ConditionalWriteSupport::EnforcedCas => "enforced_cas",
        ConditionalWriteSupport::AdvisoryOnly => "advisory_only",
        ConditionalWriteSupport::Unknown => "unknown",
    }
}

pub(crate) fn conditional_write_from_str(s: &str) -> Result<ConditionalWriteSupport, StoreError> {
    match s {
        "enforced_cas" => Ok(ConditionalWriteSupport::EnforcedCas),
        "advisory_only" => Ok(ConditionalWriteSupport::AdvisoryOnly),
        "unknown" => Ok(ConditionalWriteSupport::Unknown),
        other => Err(StoreError::InvalidData(format!(
            "invalid source_enforcement_mode '{other}'"
        ))),
    }
}

pub(crate) fn action_outcome_as_str(o: ActionOutcome) -> &'static str {
    match o {
        ActionOutcome::Committed => "committed",
        ActionOutcome::AbortedStalePrecondition => "aborted_stale_precondition",
        ActionOutcome::AbortedRevokedAcl => "aborted_revoked_acl",
        ActionOutcome::AbortedExpired => "aborted_expired",
        ActionOutcome::CommittedUnconditionalWarning => "committed_unconditional_warning",
        ActionOutcome::AwaitingReconciliation => "awaiting_reconciliation",
    }
}

pub(crate) fn action_outcome_from_str(s: &str) -> Result<ActionOutcome, StoreError> {
    match s {
        "committed" => Ok(ActionOutcome::Committed),
        "aborted_stale_precondition" => Ok(ActionOutcome::AbortedStalePrecondition),
        "aborted_revoked_acl" => Ok(ActionOutcome::AbortedRevokedAcl),
        "aborted_expired" => Ok(ActionOutcome::AbortedExpired),
        "committed_unconditional_warning" => Ok(ActionOutcome::CommittedUnconditionalWarning),
        "awaiting_reconciliation" => Ok(ActionOutcome::AwaitingReconciliation),
        other => Err(StoreError::InvalidData(format!(
            "invalid action outcome '{other}'"
        ))),
    }
}

pub(crate) fn task_status_as_str(s: TaskStatus) -> &'static str {
    match s {
        TaskStatus::Open => "open",
        TaskStatus::Merged => "merged",
        TaskStatus::PartiallyMerged => "partially_merged",
        TaskStatus::Rejected => "rejected",
        TaskStatus::Aborted => "aborted",
    }
}

pub(crate) fn task_status_from_str(s: &str) -> Result<TaskStatus, StoreError> {
    match s {
        "open" => Ok(TaskStatus::Open),
        "merged" => Ok(TaskStatus::Merged),
        "partially_merged" => Ok(TaskStatus::PartiallyMerged),
        "rejected" => Ok(TaskStatus::Rejected),
        "aborted" => Ok(TaskStatus::Aborted),
        other => Err(StoreError::InvalidData(format!(
            "invalid task status '{other}'"
        ))),
    }
}

pub(crate) fn merge_disposition_as_str(d: MergeDisposition) -> &'static str {
    match d {
        MergeDisposition::Pending => "pending",
        MergeDisposition::Accepted => "accepted",
        MergeDisposition::RejectedStale => "rejected_stale",
        MergeDisposition::RejectedRevoked => "rejected_revoked",
        MergeDisposition::Quarantined => "quarantined",
    }
}

pub(crate) fn merge_disposition_from_str(s: &str) -> Result<MergeDisposition, StoreError> {
    match s {
        "pending" => Ok(MergeDisposition::Pending),
        "accepted" => Ok(MergeDisposition::Accepted),
        "rejected_stale" => Ok(MergeDisposition::RejectedStale),
        "rejected_revoked" => Ok(MergeDisposition::RejectedRevoked),
        "quarantined" => Ok(MergeDisposition::Quarantined),
        other => Err(StoreError::InvalidData(format!(
            "invalid merge disposition '{other}'"
        ))),
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL TLS, bounded pooling, and multi-tenant freshness token models
// ---------------------------------------------------------------------------

/// PostgreSQL client TLS verification mode matching `libpq` `sslmode` semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostgresSslMode {
    Disable,
    #[default]
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl PostgresSslMode {
    /// Return the canonical `libpq`-compatible string form of this SSL mode.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }

    /// Parse a `libpq`-compatible `sslmode` value (case-insensitive).
    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(StoreError::Tls(format!(
                "invalid postgres sslmode '{s}'; expected one of disable, prefer, require, verify-ca, verify-full"
            ))),
        }
    }
}

/// Configuration for `PostgresStore` bounded async connection pooling and TLS transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresPoolConfig {
    /// Maximum concurrent PostgreSQL connections in the pool (clamped to `1..=128`).
    pub max_connections: usize,
    /// Timeout in milliseconds for establishing a single TCP + TLS + PostgreSQL connection.
    pub connect_timeout_ms: u64,
    /// Timeout in milliseconds to wait for an available connection permit when the pool is saturated.
    pub acquire_timeout_ms: u64,
    /// Optional explicit SSL mode override when not specified in the connection URL.
    pub ssl_mode: Option<PostgresSslMode>,
    /// Optional path to a PEM CA certificate bundle when not specified via `sslrootcert`.
    pub ca_cert_path: Option<String>,
}

impl Default for PostgresPoolConfig {
    fn default() -> Self {
        let max_connections = std::env::var("GEOMETERDB_POSTGRES_MAX_CONNS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(16)
            .clamp(1, 128);
        Self {
            max_connections,
            connect_timeout_ms: 10_000,
            acquire_timeout_ms: 15_000,
            ssl_mode: None,
            ca_cert_path: None,
        }
    }
}

/// Runtime observability snapshot of a `PostgresStore` connection pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresPoolStats {
    pub max_connections: usize,
    pub idle_connections: usize,
    pub in_use_connections: usize,
    pub total_connects: u64,
    pub total_reconnects: u64,
    pub ssl_mode: String,
}

/// Lightweight per-tenant freshness token used to detect cross-node index staleness without scanning facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantFreshnessToken {
    pub snapshot_seq: u64,
    pub snapshot_root: String,
    pub destroyed_subject_count: u64,
    pub latest_fact_recorded_at: i64,
    #[serde(default)]
    pub latest_fact_superseded_at: i64,
}
