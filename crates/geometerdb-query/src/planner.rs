// Purpose: Phase 1 Scoped Recall Planner (ADR 0002) eliminating full-tenant fact/entity/edge
//          scans via indexed SQL prefix-range + subject scoping, O(1) incremental snapshot roots,
//          scoped BM25 candidate filtering, and bounded seed-to-k-hop T2-fenced PPR.
// Architectural layer: crates/geometerdb-query (retrieval planning & signed ContextReceipt generation).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    evaluate_acl_ref, AclTargetRef, GrantEffect, Operation, PrincipalContext, Sensitivity,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::{is_visible, TemporalQuery};
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::guard::{
    filter_read_candidate_ref, ReadCandidateRef, ReadDisposition, ReadGuardRequest,
};
use geometerdb_core::incremental_snapshot::SnapshotAccumulator;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::ppr::{recognition_filter_seeds, run_ppr, CsrGraph, PprConfig, PprResult};
use geometerdb_core::receipt::{
    sign_context_receipt, ContextReceipt, ContextReceiptPayload, ReceiptError, ReceiptFactEntry,
    ATTEST_SCHEMA_VERSION, KIND_CONTEXT_RECEIPT,
};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyError, TaxonomySkeleton};
use geometerdb_index::{normalize_alias, tokenize, AliasFst, AliasFstBuilder, MultiTenantIndex};
use geometerdb_sql::{
    prefix_hex_range, FactQueryFilter, GeometerSqlStore, ScopedFactQuery, StoreError, StoredEdge,
    StoredEntity, StoredFact,
};
use geometerdb_storage::crypto::{
    open_payload, unwrap_subject_key, CryptoError, EnvelopeAad, SubjectCiphertext,
    WrappedSubjectKey,
};
use geometerdb_storage::error::StorageError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Unified query / engine error type
// ---------------------------------------------------------------------------

/// Typed error returned by `geometerdb-query` planner, action, task, erasure, and engine operations.
#[derive(Debug, Error)]
pub enum QueryError {
    #[error("SQL store error: {0}")]
    Sql(#[from] StoreError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("taxonomy error: {0}")]
    Taxonomy(#[from] TaxonomyError),
    #[error("receipt error: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("access denied ({reason_code}): {explanation}")]
    AclDenied {
        reason_code: String,
        explanation: String,
    },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("missing required evidence: {0}")]
    MissingRequiredEvidence(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("erasure incomplete: {0}")]
    ErasureIncomplete(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),
}

// ---------------------------------------------------------------------------
// Recall Request / Response Types
// ---------------------------------------------------------------------------

/// Default maximum k-hop expansion radius for bounded graph neighborhood loading.
pub const DEFAULT_MAX_HOPS: usize = 2;

/// Scoped recall query parameters (ADR 0002, ADR 0004, ADR 0005, ADR 0006).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallRequest {
    #[serde(default)]
    pub query_text: String,
    pub as_of: i64,
    #[serde(default)]
    pub recorded_as_of: Option<i64>,
    #[serde(default)]
    pub branch_id: Option<String>,
    #[serde(default)]
    pub branch_prefix_hex: Option<String>,
    #[serde(default)]
    pub max_depth_delta: Option<usize>,
    #[serde(default = "default_recall_planes")]
    pub planes: Vec<EpistemicPlane>,
    #[serde(default = "default_min_authority")]
    pub min_authority: AuthorityTier,
    #[serde(default)]
    pub include_unverified_proposals: bool,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default = "default_max_hops")]
    pub max_hops: usize,
    #[serde(default)]
    pub ppr_config: Option<PprConfig>,
    #[serde(default = "default_true")]
    pub enable_ppr: bool,
    #[serde(default)]
    pub subject_id: Option<String>,
    /// When `subject_id` (or delegated subject scope) is active, include global branch policy rows
    /// (`subject_id IS NULL`) alongside the target subject's rows (default `true`).
    #[serde(default = "default_true")]
    pub include_global_policies: bool,
    #[serde(default)]
    pub seed_entity_ids: Vec<String>,
}

fn default_recall_planes() -> Vec<EpistemicPlane> {
    vec![
        EpistemicPlane::World,
        EpistemicPlane::Experience,
        EpistemicPlane::Observation,
    ]
}

fn default_min_authority() -> AuthorityTier {
    AuthorityTier::HumanApproved
}

fn default_top_k() -> usize {
    20
}

fn default_max_hops() -> usize {
    DEFAULT_MAX_HOPS
}

fn default_true() -> bool {
    true
}

impl RecallRequest {
    /// Construct a standard action-grade recall request at `as_of` (`min_authority = HumanApproved`).
    pub fn action_grade(query_text: impl Into<String>, as_of: i64) -> Self {
        Self {
            query_text: query_text.into(),
            as_of,
            recorded_as_of: None,
            branch_id: None,
            branch_prefix_hex: None,
            max_depth_delta: None,
            planes: default_recall_planes(),
            min_authority: AuthorityTier::HumanApproved,
            include_unverified_proposals: false,
            top_k: default_top_k(),
            max_hops: default_max_hops(),
            ppr_config: None,
            enable_ppr: true,
            subject_id: None,
            include_global_policies: true,
            seed_entity_ids: Vec::new(),
        }
    }
}

/// Single retrieved and decrypted fact hit with hybrid scoring and PPR lineage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallHit {
    pub fact_id: String,
    pub entity_id: String,
    pub predicate: String,
    pub value: Value,
    pub plane: EpistemicPlane,
    pub authority_tier: AuthorityTier,
    pub sensitivity: Sensitivity,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub valid_from: i64,
    pub valid_to: i64,
    pub recorded_at: i64,
    pub superseded_at: i64,
    pub fact_digest: String,
    pub episode_sha256: Option<String>,
    pub score: f64,
    pub bm25_score: f64,
    pub ppr_score: f64,
    pub ppr_hop_path: Vec<String>,
}

/// Complete output of the recall pipeline, segregating verified facts from `unverified_proposals`
/// and carrying an Ed25519-signed [`ContextReceipt`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallResponse {
    pub facts: Vec<RecallHit>,
    pub unverified_proposals: Vec<RecallHit>,
    pub ppr_iterations: usize,
    pub ppr_converged: bool,
    pub query_plan: String,
    pub receipt: ContextReceipt,
}

// ---------------------------------------------------------------------------
// Query Execution Context
// ---------------------------------------------------------------------------

/// Borrowed execution context passed to `recall`, `recall_full_scan_reference`, and `action_engine`.
pub struct QueryContext<'a> {
    pub sql: &'a dyn GeometerSqlStore,
    pub index: &'a MultiTenantIndex,
    pub signing_key: &'a SigningKey,
    pub audit_lock: &'a Mutex<()>,
    pub tenant_master_key: [u8; 32],
    pub privacy_mode: String,
    pub privacy_note: Option<String>,
    pub sealed_attestation_digest: Option<String>,
}

impl<'a> QueryContext<'a> {
    /// Construct a default `"standard-vpc"` query context from core store/index/key handles.
    pub fn new(
        sql: &'a dyn GeometerSqlStore,
        index: &'a MultiTenantIndex,
        signing_key: &'a SigningKey,
        audit_lock: &'a Mutex<()>,
        tenant_master_key: [u8; 32],
    ) -> Self {
        Self {
            sql,
            index,
            signing_key,
            audit_lock,
            tenant_master_key,
            privacy_mode: "standard-vpc".to_string(),
            privacy_note: None,
            sealed_attestation_digest: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Pure & Store Helpers
// ---------------------------------------------------------------------------

/// Decrypt a `StoredFact`'s value using the tenant's active `SubjectKey` if encrypted, or return
/// its `value_json` directly if non-subject-scoped. Fails closed (`None`) if the key was shredded.
pub(crate) fn decrypt_stored_fact(
    sql: &dyn GeometerSqlStore,
    tenant_master_key: &[u8; 32],
    fact: &StoredFact,
) -> Option<Value> {
    if fact.erased {
        return None;
    }
    if let (Some(ref cipher_bytes), Some(ref subject_id)) = (&fact.value_cipher, &fact.subject_id) {
        let key_rec = sql
            .get_active_subject_key(&fact.tenant_id, subject_id)
            .ok()??;
        let wrapped_bytes = key_rec.wrapped_key?;
        let wrapped: WrappedSubjectKey = serde_json::from_slice(&wrapped_bytes).ok()?;
        let subject_key = unwrap_subject_key(tenant_master_key, subject_id, &wrapped).ok()?;
        let sealed = SubjectCiphertext::from_bytes(cipher_bytes).ok()?;
        let aad = EnvelopeAad {
            tenant_id: fact.tenant_id.clone(),
            subject_id: subject_id.clone(),
            record_id: fact.fact_id.clone(),
            plane: fact.plane.as_str().to_string(),
        };
        let plaintext = open_payload(&subject_key, &aad, &sealed).ok()?;
        serde_json::from_slice(&plaintext).ok()
    } else {
        fact.value_json.clone()
    }
}

pub(crate) fn decode_prefix_opt(hex_opt: Option<&str>) -> Option<PrefixCode> {
    hex_opt
        .filter(|h| !h.is_empty())
        .and_then(|h| hex::decode(h).ok())
        .map(PrefixCode)
}

pub(crate) fn branch_matches(
    branch_filter: Option<&(PrefixCode, usize)>,
    max_depth_delta: Option<usize>,
    cand_prefix: Option<&PrefixCode>,
) -> bool {
    let Some((req_prefix, req_depth)) = branch_filter else {
        return true;
    };
    let root = PrefixCode::root();
    let cand = cand_prefix.unwrap_or(&root);
    if !req_prefix.is_ancestor_of(cand) {
        return false;
    }
    if let Some(delta) = max_depth_delta {
        if cand.depth().saturating_sub(*req_depth) > delta {
            return false;
        }
    }
    true
}

pub(crate) fn load_taxonomy_skeleton(
    sql: &dyn GeometerSqlStore,
    tenant_id: &str,
) -> Result<Option<TaxonomySkeleton>, QueryError> {
    let Some(stored) = sql.get_latest_taxonomy(tenant_id)? else {
        return Ok(None);
    };
    let skel: TaxonomySkeleton = serde_json::from_str(&stored.skeleton_json)?;
    Ok(Some(skel))
}

pub(crate) fn collect_erased_subjects(
    sql: &dyn GeometerSqlStore,
    index: &MultiTenantIndex,
    tenant_id: &str,
) -> Result<BTreeSet<String>, QueryError> {
    let mut set: BTreeSet<String> = index
        .erased()
        .erased_for_tenant(tenant_id)
        .into_iter()
        .collect();
    for s in sql.list_destroyed_subjects(tenant_id)? {
        set.insert(s);
    }
    Ok(set)
}

pub(crate) fn compute_query_digest(val: &Value) -> String {
    let jcs = to_jcs_bytes(val).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"geometer-memory-query/1\0");
    hasher.update(&jcs);
    hex::encode(hasher.finalize().as_slice())
}

pub(crate) fn to_receipt_entry(hit: &RecallHit) -> ReceiptFactEntry {
    ReceiptFactEntry {
        fact_id: hit.fact_id.clone(),
        fact_digest: hit.fact_digest.clone(),
        plane: hit.plane.as_str().to_string(),
        authority_tier: hit.authority_tier.rank(),
        valid_from: hit.valid_from,
        valid_to: hit.valid_to,
        episode_sha256s: hit.episode_sha256.iter().cloned().collect(),
        ppr_hop_path: hit.ppr_hop_path.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_and_persist_context_receipt(
    sql: &dyn GeometerSqlStore,
    signing_key: &SigningKey,
    audit_lock: &Mutex<()>,
    tenant_id: &str,
    principal: &PrincipalContext,
    as_of: i64,
    recorded_as_of: i64,
    taxonomy_snapshot_id: String,
    memory_snapshot_id: String,
    min_authority: u8,
    planes: Vec<String>,
    facts: Vec<ReceiptFactEntry>,
    unverified_proposals: Vec<ReceiptFactEntry>,
    query_digest: String,
    privacy_mode: String,
    privacy_note: Option<String>,
    sealed_attestation_digest: Option<String>,
) -> Result<ContextReceipt, QueryError> {
    let _guard = audit_lock.lock();
    let prev_receipt_hash = sql.latest_audit_hash(tenant_id)?;
    let receipt_id = format!("rcpt_{}", Uuid::new_v4().simple());

    let payload = ContextReceiptPayload {
        schema_version: ATTEST_SCHEMA_VERSION.to_string(),
        kind: KIND_CONTEXT_RECEIPT.to_string(),
        receipt_id: receipt_id.clone(),
        tenant_id: tenant_id.to_string(),
        principal_id: principal.agent_or_actor.principal_id.clone(),
        delegated_subject_id: principal.effective.subject_scope.clone(),
        as_of,
        recorded_as_of,
        taxonomy_snapshot_id,
        memory_snapshot_id,
        prev_receipt_hash,
        min_authority,
        planes,
        facts,
        unverified_proposals,
        query_digest,
        privacy_mode,
        privacy_note,
        sealed_attestation_digest,
    };

    let receipt = sign_context_receipt(payload, signing_key)?;
    let envelope_json = serde_json::to_value(&receipt)?;
    sql.append_audit_receipt(
        tenant_id,
        &receipt_id,
        KIND_CONTEXT_RECEIPT,
        &envelope_json,
        recorded_as_of,
    )?;
    Ok(receipt)
}

/// Compute the deterministic 256-bucket `SnapshotAccumulator` root over a slice of facts.
pub(crate) fn compute_snapshot_root_from_facts(
    taxonomy_snapshot_id: &str,
    facts: &[StoredFact],
    erased_subjects: &BTreeSet<String>,
) -> String {
    let acc = SnapshotAccumulator::from_active_facts(
        facts
            .iter()
            .filter(|f| {
                !f.erased
                    && !f
                        .subject_id
                        .as_deref()
                        .is_some_and(|s| erased_subjects.contains(s))
            })
            .map(|f| (f.fact_id.as_str(), f.fact_digest.as_str())),
    );
    acc.root(taxonomy_snapshot_id)
}

/// Resolve the effective subject scope combining `principal.effective.subject_scope` and `req.subject_id`.
///
/// Returns `Ok(None)` when unscoped, `Ok(Some(subject))` when scoped to a single subject,
/// or `Err(())` when caller and delegated scopes conflict (fail-closed -> empty result).
pub fn resolve_effective_subject_scope(
    principal: &PrincipalContext,
    req_subject_id: Option<&str>,
) -> Result<Option<String>, ()> {
    if principal.effective.subject_scope_conflict {
        return Err(());
    }
    match (principal.effective.subject_scope.as_deref(), req_subject_id) {
        (Some(del), Some(req)) if del != req => Err(()),
        (Some(del), _) => Ok(Some(del.to_string())),
        (None, Some(req)) => Ok(Some(req.to_string())),
        (None, None) => Ok(None),
    }
}

/// Compute minimal SQL branch prefix ranges `(lo, hi)` and `include_unbranched` by intersecting
/// the principal's `Allow` branch grants for `Operation::ReadFact` with the optional request branch.
///
/// Returns `None` when the intersection is empty (fail-closed: zero facts can be authorized).
pub fn compute_scoped_branch_ranges(
    principal: &PrincipalContext,
    branch_filter: Option<&(PrefixCode, usize)>,
) -> Option<(Vec<(String, String)>, bool)> {
    if principal.effective.tenant_mismatch
        || principal.effective.subject_scope_conflict
        || !principal
            .effective
            .allowed_operations
            .contains(&Operation::ReadFact)
    {
        return None;
    }

    let allow_prefixes: Vec<&PrefixCode> = principal
        .effective
        .branch_grants
        .iter()
        .filter(|g| {
            g.effect == GrantEffect::Allow
                && (g.operations.is_empty() || g.operations.contains(&Operation::ReadFact))
        })
        .map(|g| &g.prefix)
        .collect();

    if allow_prefixes.is_empty() {
        return None;
    }

    let mut intersected: Vec<PrefixCode> = Vec::new();
    match branch_filter {
        Some((req_prefix, _)) => {
            for allow in allow_prefixes {
                if allow.is_ancestor_of(req_prefix) {
                    intersected.push(req_prefix.clone());
                } else if req_prefix.is_ancestor_of(allow) {
                    intersected.push(allow.clone());
                }
            }
        }
        None => {
            for allow in allow_prefixes {
                intersected.push(allow.clone());
            }
        }
    }

    if intersected.is_empty() {
        return None;
    }

    // Deduplicate and drop any prefix already subsumed by a shorter ancestor prefix.
    intersected.sort_by(|a, b| a.as_bytes().len().cmp(&b.as_bytes().len()).then_with(|| a.cmp(b)));
    let mut minimal: Vec<PrefixCode> = Vec::new();
    for cand in intersected {
        if minimal.iter().any(|existing| existing.is_ancestor_of(&cand)) {
            continue;
        }
        minimal.push(cand);
    }

    // Root prefix (`[]`) covers every branch AND unbranched (`NULL`) rows.
    if minimal.iter().any(PrefixCode::is_empty) {
        return Some((Vec::new(), true));
    }

    let ranges: Vec<(String, String)> = minimal
        .iter()
        .map(|p| prefix_hex_range(&p.to_hex()))
        .collect();
    Some((ranges, false))
}

fn subject_filter_allows(
    effective_subject: Option<&str>,
    include_global_policies: bool,
    fact_subject: Option<&str>,
) -> bool {
    let Some(target) = effective_subject else {
        return true;
    };
    match fact_subject {
        Some(s) => s == target,
        None => include_global_policies,
    }
}

fn is_entity_record_authorized(
    principal: &PrincipalContext,
    tenant_id: &str,
    probe_plane: EpistemicPlane,
    branch_filter: Option<&(PrefixCode, usize)>,
    max_depth_delta: Option<usize>,
    ent: &StoredEntity,
) -> bool {
    let ent_prefix = decode_prefix_opt(ent.branch_prefix_hex.as_deref());
    if !branch_matches(branch_filter, max_depth_delta, ent_prefix.as_ref()) {
        return false;
    }
    evaluate_acl_ref(
        principal,
        &AclTargetRef {
            tenant_id,
            branch_prefix: ent_prefix.as_ref(),
            sensitivity: Sensitivity::Public,
            plane: probe_plane,
            subject_id: None,
            operation: Operation::ReadFact,
        },
    )
    .allowed
}

// ---------------------------------------------------------------------------
// Phase 1 Scoped Recall Planner (Zero Full-Tenant Fact / Entity / Edge Scans)
// ---------------------------------------------------------------------------

/// Execute the Phase 1 scoped 4-stage retrieval pipeline (ADR 0002):
///
/// 1. **Stage 1 — Indexed SQL Pre-Restriction:** Pushes `(subject_id = $sub OR subject_id IS NULL)`
///    and the principal's intersected branch prefix ranges `(lo, hi)` directly into
///    `ctx.sql.query_facts_scoped`, never scanning unrelated customers or branches.
/// 2. **O(1) Incremental Snapshot Digest:** Reads `memory_snapshot_id` in O(1) from
///    `get_current_snapshot` (live) or `get_snapshot_as_of` (historical, falling back to
///    `SnapshotAccumulator` only when no checkpoint exists yet).
/// 3. **Stage 2 — Scoped BM25 + Bounded Seed-to-k-Hop Expansion:** Runs BM25 strictly over
///    `eligible_fact_ids` (`query_bm25_candidates`), then expands up to `req.max_hops` authorized
///    edges (`list_edges_for_entities`) and loads ONLY referenced entities (`get_entities_by_ids`).
/// 4. **Stage 3 & 4 — T2-Fenced Rust PPR + Decryption + Signed `ContextReceipt`.**
pub fn recall(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &RecallRequest,
) -> Result<RecallResponse, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    let query_time = TemporalQuery {
        as_of: req.as_of,
        recorded_as_of: req.recorded_as_of,
    };
    let requested_planes = if req.planes.is_empty() {
        default_recall_planes()
    } else {
        req.planes.clone()
    };

    let erased_subjects = collect_erased_subjects(ctx.sql, ctx.index, &tenant_id)?;
    let skeleton = load_taxonomy_skeleton(ctx.sql, &tenant_id)?;
    let taxonomy_snapshot_id = skeleton
        .as_ref()
        .map(|s| s.taxonomy_snapshot_id.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let mut fail_closed = false;
    let branch_filter: Option<(PrefixCode, usize)> = if let Some(ref bid) = req.branch_id {
        match skeleton.as_ref().and_then(|s| s.get(bid)) {
            Some(node) => Some((node.prefix.clone(), node.depth)),
            None => {
                fail_closed = true;
                None
            }
        }
    } else if let Some(ref hex_str) = req.branch_prefix_hex {
        let bytes = hex::decode(hex_str)?;
        let code = PrefixCode(bytes);
        let depth = code.depth();
        Some((code, depth))
    } else {
        None
    };

    // Delegation rule: intersect delegated subject_scope with req.subject_id; fail closed on mismatch.
    let effective_subject_filter =
        match resolve_effective_subject_scope(principal, req.subject_id.as_deref()) {
            Ok(s) => s,
            Err(()) => {
                fail_closed = true;
                None
            }
        };

    // O(1) incremental snapshot root lookup (live or historical checkpoint).
    let memory_snapshot_id = if let Some(rec) = req.recorded_as_of {
        if let Some(snap) = ctx.sql.get_snapshot_as_of(&tenant_id, rec)? {
            snap.incremental_root
        } else {
            let historical_facts = ctx.sql.query_facts(
                &tenant_id,
                &FactQueryFilter {
                    as_of: req.as_of,
                    recorded_as_of: Some(rec),
                    ..FactQueryFilter::live(req.as_of)
                },
            )?;
            compute_snapshot_root_from_facts(
                &taxonomy_snapshot_id,
                &historical_facts,
                &erased_subjects,
            )
        }
    } else if let Some(snap) = ctx.sql.get_current_snapshot(&tenant_id)? {
        snap.incremental_root
    } else {
        SnapshotAccumulator::new().root(&taxonomy_snapshot_id)
    };

    let branch_scope = if fail_closed {
        None
    } else {
        compute_scoped_branch_ranges(principal, branch_filter.as_ref())
    };

    // Stage 1: Scoped SQL query — touches ONLY authorized subject + global policy + allowed branch rows!
    let scoped_facts = if let Some((branch_prefix_ranges, include_unbranched)) = branch_scope {
        ctx.sql.query_facts_scoped(
            &tenant_id,
            &ScopedFactQuery {
                as_of: req.as_of,
                recorded_as_of: req.recorded_as_of,
                subject_id: effective_subject_filter.clone(),
                include_global_policies: req.include_global_policies,
                branch_prefix_ranges,
                include_unbranched,
                entity_ids: None,
                include_erased: false,
            },
        )?
    } else {
        fail_closed = true;
        Vec::new()
    };

    let read_guard_req = ReadGuardRequest {
        principal: principal.clone(),
        query_time,
        allowed_planes: requested_planes.clone(),
        min_authority: req.min_authority,
        include_unverified_proposals: req.include_unverified_proposals,
        erased_subjects: erased_subjects.clone(),
    };

    let mut verified_facts: BTreeMap<String, StoredFact> = BTreeMap::new();
    let mut unverified_facts: BTreeMap<String, StoredFact> = BTreeMap::new();
    let mut entities_with_excluded_facts: HashSet<String> = HashSet::new();
    let mut entities_with_eligible_facts: HashSet<String> = HashSet::new();

    if !fail_closed {
        for fact in &scoped_facts {
            if !subject_filter_allows(
                effective_subject_filter.as_deref(),
                req.include_global_policies,
                fact.subject_id.as_deref(),
            ) {
                continue;
            }

            let cand_prefix = decode_prefix_opt(fact.branch_prefix_hex.as_deref());
            if !branch_matches(branch_filter.as_ref(), req.max_depth_delta, cand_prefix.as_ref()) {
                entities_with_excluded_facts.insert(fact.entity_id.clone());
                continue;
            }

            let cand = ReadCandidateRef {
                fact_id: &fact.fact_id,
                tenant_id: &fact.tenant_id,
                plane: fact.plane,
                authority: fact.authority_tier,
                branch_prefix: cand_prefix.as_ref(),
                sensitivity: fact.sensitivity,
                subject_id: fact.subject_id.as_deref(),
                window: fact.bitemporal_window(),
            };

            match filter_read_candidate_ref(&read_guard_req, &cand) {
                ReadDisposition::AllowVerified => {
                    entities_with_eligible_facts.insert(fact.entity_id.clone());
                    verified_facts.insert(fact.fact_id.clone(), fact.clone());
                }
                ReadDisposition::AllowUnverifiedProposal => {
                    entities_with_eligible_facts.insert(fact.entity_id.clone());
                    unverified_facts.insert(fact.fact_id.clone(), fact.clone());
                }
                ReadDisposition::Exclude { .. } => {
                    entities_with_excluded_facts.insert(fact.entity_id.clone());
                }
            }
        }
    }

    let eligible_fact_ids: HashSet<String> = verified_facts
        .keys()
        .chain(unverified_facts.keys())
        .cloned()
        .collect();

    // Bounded seed-to-k-hop entity & edge expansion (T2 fenced; ZERO list_entities / list_edges!).
    let probe_plane = requested_planes
        .iter()
        .copied()
        .find(|p| principal.effective.allowed_planes.contains(p))
        .unwrap_or(EpistemicPlane::World);

    let mut entities_by_id: HashMap<String, StoredEntity> = HashMap::new();
    let mut fetched_entity_ids: HashSet<String> = HashSet::new();

    let mut initial_seed_entities: BTreeSet<String> = BTreeSet::new();
    if !fail_closed {
        for eid in &entities_with_eligible_facts {
            initial_seed_entities.insert(eid.clone());
        }
        for eid in &req.seed_entity_ids {
            initial_seed_entities.insert(eid.clone());
        }
    }

    // Batch-fetch ONLY initial seed entities.
    if !initial_seed_entities.is_empty() {
        let seed_vec: Vec<String> = initial_seed_entities.iter().cloned().collect();
        for ent in ctx.sql.get_entities_by_ids(&tenant_id, &seed_vec)? {
            entities_by_id.insert(ent.entity_id.clone(), ent);
        }
        for eid in seed_vec {
            fetched_entity_ids.insert(eid);
        }
    }

    let check_entity_active = |entity_id: &str,
                               entities_map: &HashMap<String, StoredEntity>|
     -> bool {
        if fail_closed {
            return false;
        }
        if let Some(ent) = entities_map.get(entity_id) {
            if !is_entity_record_authorized(
                principal,
                &tenant_id,
                probe_plane,
                branch_filter.as_ref(),
                req.max_depth_delta,
                ent,
            ) {
                return false;
            }
        }
        if entities_with_eligible_facts.contains(entity_id) {
            return true;
        }
        if entities_with_excluded_facts.contains(entity_id) {
            return false;
        }
        true
    };

    let mut active_entity_set: BTreeSet<String> = BTreeSet::new();
    let mut frontier: Vec<String> = Vec::new();
    for eid in &initial_seed_entities {
        if check_entity_active(eid, &entities_by_id) {
            if active_entity_set.insert(eid.clone()) {
                frontier.push(eid.clone());
            }
        }
    }

    let mut seen_edge_ids: HashSet<String> = HashSet::new();
    let mut fenced_edge_triples: Vec<(String, String, f64)> = Vec::new();
    let max_hops = req.max_hops;

    if !fail_closed && max_hops > 0 {
        for _hop in 0..max_hops {
            if frontier.is_empty() {
                break;
            }
            let hop_edges = ctx.sql.list_edges_for_entities(
                &tenant_id,
                &frontier,
                req.as_of,
                req.recorded_as_of,
            )?;

            // Pre-filter edges by erasure, bitemporal window, branch, and ReadGuard ACL before
            // loading any neighbor entity metadata.
            let mut candidate_edges: Vec<StoredEdge> = Vec::new();
            let mut missing_entity_ids: Vec<String> = Vec::new();
            let mut missing_set: HashSet<String> = HashSet::new();

            for edge in hop_edges {
                if !seen_edge_ids.insert(edge.edge_id.clone()) {
                    continue;
                }
                if edge.erased {
                    continue;
                }
                if edge
                    .subject_id
                    .as_deref()
                    .is_some_and(|s| erased_subjects.contains(s))
                {
                    continue;
                }
                if !is_visible(&edge.bitemporal_window(), &query_time) {
                    continue;
                }
                let edge_prefix = decode_prefix_opt(edge.branch_prefix_hex.as_deref());
                if !branch_matches(
                    branch_filter.as_ref(),
                    req.max_depth_delta,
                    edge_prefix.as_ref(),
                ) {
                    continue;
                }
                let edge_cand = ReadCandidateRef {
                    fact_id: &edge.edge_id,
                    tenant_id: &edge.tenant_id,
                    plane: edge.plane,
                    authority: edge.authority_tier,
                    branch_prefix: edge_prefix.as_ref(),
                    sensitivity: edge.sensitivity,
                    subject_id: edge.subject_id.as_deref(),
                    window: edge.bitemporal_window(),
                };
                if matches!(
                    filter_read_candidate_ref(&read_guard_req, &edge_cand),
                    ReadDisposition::Exclude { .. }
                ) {
                    continue;
                }
                if !fetched_entity_ids.contains(&edge.src_entity_id)
                    && missing_set.insert(edge.src_entity_id.clone())
                {
                    missing_entity_ids.push(edge.src_entity_id.clone());
                }
                if !fetched_entity_ids.contains(&edge.dst_entity_id)
                    && missing_set.insert(edge.dst_entity_id.clone())
                {
                    missing_entity_ids.push(edge.dst_entity_id.clone());
                }
                candidate_edges.push(edge);
            }

            if !missing_entity_ids.is_empty() {
                for ent in ctx.sql.get_entities_by_ids(&tenant_id, &missing_entity_ids)? {
                    entities_by_id.insert(ent.entity_id.clone(), ent);
                }
                for eid in missing_entity_ids {
                    fetched_entity_ids.insert(eid);
                }
            }

            let mut next_frontier: Vec<String> = Vec::new();
            for edge in candidate_edges {
                if !check_entity_active(&edge.src_entity_id, &entities_by_id)
                    || !check_entity_active(&edge.dst_entity_id, &entities_by_id)
                {
                    continue;
                }
                if active_entity_set.insert(edge.src_entity_id.clone()) {
                    next_frontier.push(edge.src_entity_id.clone());
                }
                if active_entity_set.insert(edge.dst_entity_id.clone()) {
                    next_frontier.push(edge.dst_entity_id.clone());
                }
                fenced_edge_triples.push((
                    edge.src_entity_id,
                    edge.dst_entity_id,
                    edge.weight.max(1e-6),
                ));
            }
            frontier = next_frontier;
        }
    }

    finish_recall_stages_2_to_4(
        ctx,
        principal,
        req,
        &tenant_id,
        &requested_planes,
        taxonomy_snapshot_id,
        memory_snapshot_id,
        verified_facts,
        unverified_facts,
        eligible_fact_ids,
        entities_by_id,
        active_entity_set,
        fenced_edge_triples,
        "ScopedLexicalPpr".to_string(),
        true,
    )
}

// ---------------------------------------------------------------------------
// Legacy Full-Scan Reference Oracle (Parity Tests & Phase 1 1x/10x/100x Bench)
// ---------------------------------------------------------------------------

/// Legacy full-tenant-scan reference oracle (`query_facts` + `list_entities` + `list_edges`)
/// computing the exact same `SnapshotAccumulator` root and T2-fenced PPR ranking so parity tests
/// and Phase 1 1x/10x/100x benchmarks can compare legacy full-scan vs. scoped+incremental directly.
pub fn recall_full_scan_reference(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &RecallRequest,
) -> Result<RecallResponse, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    let query_time = TemporalQuery {
        as_of: req.as_of,
        recorded_as_of: req.recorded_as_of,
    };
    let requested_planes = if req.planes.is_empty() {
        default_recall_planes()
    } else {
        req.planes.clone()
    };

    let erased_subjects = collect_erased_subjects(ctx.sql, ctx.index, &tenant_id)?;
    let skeleton = load_taxonomy_skeleton(ctx.sql, &tenant_id)?;
    let taxonomy_snapshot_id = skeleton
        .as_ref()
        .map(|s| s.taxonomy_snapshot_id.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let mut fail_closed = false;
    let branch_filter: Option<(PrefixCode, usize)> = if let Some(ref bid) = req.branch_id {
        match skeleton.as_ref().and_then(|s| s.get(bid)) {
            Some(node) => Some((node.prefix.clone(), node.depth)),
            None => {
                fail_closed = true;
                None
            }
        }
    } else if let Some(ref hex_str) = req.branch_prefix_hex {
        let bytes = hex::decode(hex_str)?;
        let code = PrefixCode(bytes);
        let depth = code.depth();
        Some((code, depth))
    } else {
        None
    };

    let effective_subject_filter =
        match resolve_effective_subject_scope(principal, req.subject_id.as_deref()) {
            Ok(s) => s,
            Err(()) => {
                fail_closed = true;
                None
            }
        };

    // Legacy O(N_tenant) full-tenant scan across ALL temporally visible facts.
    let all_tenant_visible_facts = ctx.sql.query_facts(
        &tenant_id,
        &FactQueryFilter {
            as_of: req.as_of,
            recorded_as_of: req.recorded_as_of,
            ..FactQueryFilter::live(req.as_of)
        },
    )?;

    let memory_snapshot_id = compute_snapshot_root_from_facts(
        &taxonomy_snapshot_id,
        &all_tenant_visible_facts,
        &erased_subjects,
    );

    let read_guard_req = ReadGuardRequest {
        principal: principal.clone(),
        query_time,
        allowed_planes: requested_planes.clone(),
        min_authority: req.min_authority,
        include_unverified_proposals: req.include_unverified_proposals,
        erased_subjects: erased_subjects.clone(),
    };

    let mut verified_facts: BTreeMap<String, StoredFact> = BTreeMap::new();
    let mut unverified_facts: BTreeMap<String, StoredFact> = BTreeMap::new();
    let mut entities_with_excluded_facts: HashSet<String> = HashSet::new();
    let mut entities_with_eligible_facts: HashSet<String> = HashSet::new();

    if !fail_closed {
        for fact in &all_tenant_visible_facts {
            if !subject_filter_allows(
                effective_subject_filter.as_deref(),
                req.include_global_policies,
                fact.subject_id.as_deref(),
            ) {
                continue;
            }

            let cand_prefix = decode_prefix_opt(fact.branch_prefix_hex.as_deref());
            if !branch_matches(branch_filter.as_ref(), req.max_depth_delta, cand_prefix.as_ref()) {
                entities_with_excluded_facts.insert(fact.entity_id.clone());
                continue;
            }

            let cand = ReadCandidateRef {
                fact_id: &fact.fact_id,
                tenant_id: &fact.tenant_id,
                plane: fact.plane,
                authority: fact.authority_tier,
                branch_prefix: cand_prefix.as_ref(),
                sensitivity: fact.sensitivity,
                subject_id: fact.subject_id.as_deref(),
                window: fact.bitemporal_window(),
            };

            match filter_read_candidate_ref(&read_guard_req, &cand) {
                ReadDisposition::AllowVerified => {
                    entities_with_eligible_facts.insert(fact.entity_id.clone());
                    verified_facts.insert(fact.fact_id.clone(), fact.clone());
                }
                ReadDisposition::AllowUnverifiedProposal => {
                    entities_with_eligible_facts.insert(fact.entity_id.clone());
                    unverified_facts.insert(fact.fact_id.clone(), fact.clone());
                }
                ReadDisposition::Exclude { .. } => {
                    entities_with_excluded_facts.insert(fact.entity_id.clone());
                }
            }
        }
    }

    let eligible_fact_ids: HashSet<String> = verified_facts
        .keys()
        .chain(unverified_facts.keys())
        .cloned()
        .collect();

    // Legacy O(N_entities + N_edges) full-tenant load.
    let entities_by_id: HashMap<String, StoredEntity> = ctx
        .sql
        .list_entities(&tenant_id)?
        .into_iter()
        .map(|e| (e.entity_id.clone(), e))
        .collect();

    let probe_plane = requested_planes
        .iter()
        .copied()
        .find(|p| principal.effective.allowed_planes.contains(p))
        .unwrap_or(EpistemicPlane::World);

    let is_entity_active = |entity_id: &str| -> bool {
        if fail_closed {
            return false;
        }
        if let Some(ent) = entities_by_id.get(entity_id) {
            if !is_entity_record_authorized(
                principal,
                &tenant_id,
                probe_plane,
                branch_filter.as_ref(),
                req.max_depth_delta,
                ent,
            ) {
                return false;
            }
        }
        if entities_with_eligible_facts.contains(entity_id) {
            return true;
        }
        if entities_with_excluded_facts.contains(entity_id) {
            return false;
        }
        true
    };

    let raw_edges = if fail_closed {
        Vec::new()
    } else {
        ctx.sql
            .list_edges(&tenant_id, req.as_of, req.recorded_as_of)?
    };

    let mut fenced_edge_triples: Vec<(String, String, f64)> = Vec::new();
    let mut active_entity_set: BTreeSet<String> = BTreeSet::new();

    for eid in &entities_with_eligible_facts {
        if is_entity_active(eid) {
            active_entity_set.insert(eid.clone());
        }
    }
    for eid in &req.seed_entity_ids {
        if is_entity_active(eid) {
            active_entity_set.insert(eid.clone());
        }
    }

    for edge in &raw_edges {
        if edge.erased {
            continue;
        }
        if edge
            .subject_id
            .as_deref()
            .is_some_and(|s| erased_subjects.contains(s))
        {
            continue;
        }
        if !is_visible(&edge.bitemporal_window(), &query_time) {
            continue;
        }
        let edge_prefix = decode_prefix_opt(edge.branch_prefix_hex.as_deref());
        if !branch_matches(
            branch_filter.as_ref(),
            req.max_depth_delta,
            edge_prefix.as_ref(),
        ) {
            continue;
        }
        let edge_cand = ReadCandidateRef {
            fact_id: &edge.edge_id,
            tenant_id: &edge.tenant_id,
            plane: edge.plane,
            authority: edge.authority_tier,
            branch_prefix: edge_prefix.as_ref(),
            sensitivity: edge.sensitivity,
            subject_id: edge.subject_id.as_deref(),
            window: edge.bitemporal_window(),
        };
        if matches!(
            filter_read_candidate_ref(&read_guard_req, &edge_cand),
            ReadDisposition::Exclude { .. }
        ) {
            continue;
        }
        if !is_entity_active(&edge.src_entity_id) || !is_entity_active(&edge.dst_entity_id) {
            continue;
        }
        active_entity_set.insert(edge.src_entity_id.clone());
        active_entity_set.insert(edge.dst_entity_id.clone());
        fenced_edge_triples.push((
            edge.src_entity_id.clone(),
            edge.dst_entity_id.clone(),
            edge.weight.max(1e-6),
        ));
    }

    finish_recall_stages_2_to_4(
        ctx,
        principal,
        req,
        &tenant_id,
        &requested_planes,
        taxonomy_snapshot_id,
        memory_snapshot_id,
        verified_facts,
        unverified_facts,
        eligible_fact_ids,
        entities_by_id,
        active_entity_set,
        fenced_edge_triples,
        "FullScanReference".to_string(),
        false,
    )
}

// ---------------------------------------------------------------------------
// Shared Stages 2–4: BM25 + AliasFst + T2-Fenced CSR PPR + ReadGuard + Receipt
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn finish_recall_stages_2_to_4(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &RecallRequest,
    tenant_id: &str,
    requested_planes: &[EpistemicPlane],
    taxonomy_snapshot_id: String,
    memory_snapshot_id: String,
    verified_facts: BTreeMap<String, StoredFact>,
    unverified_facts: BTreeMap<String, StoredFact>,
    eligible_fact_ids: HashSet<String>,
    entities_by_id: HashMap<String, StoredEntity>,
    active_entity_set: BTreeSet<String>,
    fenced_edge_triples: Vec<(String, String, f64)>,
    query_plan_label: String,
    use_scoped_bm25: bool,
) -> Result<RecallResponse, QueryError> {
    // Build CSR graph strictly over active authorized nodes and edges (T2 zero bridge leakage).
    let node_ids: Vec<String> = active_entity_set.into_iter().collect();
    let entity_to_idx: HashMap<String, usize> = node_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.clone(), i))
        .collect();
    let active_mask = vec![true; node_ids.len()];
    let mut csr_edges: Vec<(usize, usize, f64)> = Vec::with_capacity(fenced_edge_triples.len() * 2);
    for (src, dst, w) in &fenced_edge_triples {
        if let (Some(&u), Some(&v)) = (entity_to_idx.get(src), entity_to_idx.get(dst)) {
            csr_edges.push((u, v, *w));
            csr_edges.push((v, u, *w * 0.5));
        }
    }

    // Build Stage-1-fenced entity AliasFst strictly over active authorized entities (T2).
    let fst_entity_boosts: Vec<(String, f64)> =
        if !req.query_text.trim().is_empty() && !node_ids.is_empty() {
            let alias_fst = build_active_entity_alias_fst(&node_ids, &entities_by_id);
            link_query_entities_via_alias_fst(&alias_fst, &req.query_text)
                .into_iter()
                .filter_map(|(idx, boost)| node_ids.get(idx).map(|eid| (eid.clone(), boost)))
                .collect()
        } else {
            Vec::new()
        };

    let csr_graph = CsrGraph::from_fenced_edges(node_ids, &csr_edges, &active_mask);

    // Stage 2: Seed recognition (Scoped BM25 + AliasFst Entity Linking + Hub Damping).
    let seed_k = (req.top_k * 4).max(32);
    let mut bm25_scores: HashMap<String, f64> = HashMap::new();
    let mut raw_entity_seeds: BTreeMap<String, f64> = BTreeMap::new();

    if !req.query_text.trim().is_empty() && !eligible_fact_ids.is_empty() {
        let bm25_hits = if use_scoped_bm25 {
            ctx.index.query_bm25_candidates(
                tenant_id,
                &req.query_text,
                seed_k,
                Some(&eligible_fact_ids),
            )
        } else {
            ctx.index.query_bm25_filtered(
                tenant_id,
                &req.query_text,
                seed_k,
                |meta| eligible_fact_ids.contains(&meta.doc_id),
            )
        };
        for hit in bm25_hits {
            bm25_scores.insert(hit.doc_id, hit.score);
            *raw_entity_seeds.entry(hit.entity_id).or_insert(0.0) += hit.score;
        }
    }

    if !req.query_text.trim().is_empty() && !entity_to_idx.is_empty() {
        let mut lexical_entity_boosts: BTreeMap<String, f64> = BTreeMap::new();
        for (eid, boost) in &fst_entity_boosts {
            lexical_entity_boosts
                .entry(eid.clone())
                .and_modify(|s| *s = s.max(*boost))
                .or_insert(*boost);
        }

        let q_tokens: HashSet<String> = tokenize(&req.query_text).into_iter().collect();
        let q_lower = req.query_text.to_ascii_lowercase();
        for eid in entity_to_idx.keys() {
            if lexical_entity_boosts.get(eid).copied().unwrap_or(0.0) >= 1.5 {
                continue;
            }
            let eid_lower = eid.to_ascii_lowercase();
            let mut matched = q_lower.contains(&eid_lower) || q_tokens.contains(&eid_lower);
            if !matched {
                if let Some(ent) = entities_by_id.get(eid) {
                    if q_lower.contains(&ent.canonical_name.to_ascii_lowercase())
                        || ent
                            .aliases
                            .iter()
                            .any(|a| q_lower.contains(&a.to_ascii_lowercase()))
                    {
                        matched = true;
                    }
                }
            }
            if matched {
                lexical_entity_boosts
                    .entry(eid.clone())
                    .and_modify(|s| *s = s.max(1.5))
                    .or_insert(1.5);
            }
        }

        for (eid, boost) in lexical_entity_boosts {
            *raw_entity_seeds.entry(eid).or_insert(0.0) += boost;
        }
    }

    for eid in &req.seed_entity_ids {
        if entity_to_idx.contains_key(eid) {
            *raw_entity_seeds.entry(eid.clone()).or_insert(0.0) += 1.0;
        }
    }

    // Recognition filter with fenced-degree hub damping (T2).
    let fenced_degrees: Vec<usize> = (0..csr_graph.num_nodes)
        .map(|i| csr_graph.in_degree[i] + csr_graph.out_degree[i])
        .collect();
    let raw_seed_pairs: Vec<(usize, f64)> = raw_entity_seeds
        .iter()
        .filter_map(|(eid, &score)| entity_to_idx.get(eid).map(|&idx| (idx, score)))
        .collect();
    let filtered_seeds = recognition_filter_seeds(&raw_seed_pairs, &fenced_degrees, 0.0, 0.35);

    // Stage 3: Subgraph-fenced deterministic Rust PPR.
    let ppr_result: PprResult =
        if req.enable_ppr && !filtered_seeds.is_empty() && csr_graph.num_nodes > 0 {
            let ppr_cfg = req.ppr_config.clone().unwrap_or_else(|| PprConfig {
                top_k: (req.top_k * 4).max(64),
                ..PprConfig::default()
            });
            run_ppr(&csr_graph, &filtered_seeds, &ppr_cfg)
        } else {
            PprResult {
                scores: Vec::new(),
                iterations: 0,
                residual_l1: 0.0,
                converged: true,
            }
        };

    let mut ppr_scores_by_entity: HashMap<String, f64> = HashMap::new();
    let mut ppr_paths_by_entity: HashMap<String, Vec<String>> = HashMap::new();
    for s in &ppr_result.scores {
        ppr_scores_by_entity.insert(s.node_id.clone(), s.score);
        if let Some(ref hp) = s.hop_path {
            ppr_paths_by_entity.insert(s.node_id.clone(), hp.node_ids.clone());
        }
    }

    // Stage 4: ReadGuard Segregation + Decryption + Signed ContextReceipt.
    let has_query = !req.query_text.trim().is_empty() || !req.seed_entity_ids.is_empty();

    let build_hits = |bucket: &BTreeMap<String, StoredFact>| -> Vec<RecallHit> {
        let mut hits = Vec::new();
        for fact in bucket.values() {
            let bm25 = bm25_scores.get(&fact.fact_id).copied().unwrap_or(0.0);
            let ppr_s = ppr_scores_by_entity
                .get(&fact.entity_id)
                .copied()
                .unwrap_or(0.0);
            if has_query && bm25 == 0.0 && ppr_s == 0.0 {
                continue;
            }
            let Some(value) = decrypt_stored_fact(ctx.sql, &ctx.tenant_master_key, fact) else {
                continue;
            };
            let score = if has_query { bm25 + ppr_s * 5.0 } else { 1.0 };
            let hop_path = ppr_paths_by_entity
                .get(&fact.entity_id)
                .cloned()
                .unwrap_or_default();
            hits.push(RecallHit {
                fact_id: fact.fact_id.clone(),
                entity_id: fact.entity_id.clone(),
                predicate: fact.predicate.clone(),
                value,
                plane: fact.plane,
                authority_tier: fact.authority_tier,
                sensitivity: fact.sensitivity,
                subject_id: fact.subject_id.clone(),
                branch_prefix_hex: fact.branch_prefix_hex.clone(),
                valid_from: fact.valid_from,
                valid_to: fact.valid_to,
                recorded_at: fact.recorded_at,
                superseded_at: fact.superseded_at,
                fact_digest: fact.fact_digest.clone(),
                episode_sha256: fact.episode_sha256.clone(),
                score,
                bm25_score: bm25,
                ppr_score: ppr_s,
                ppr_hop_path: hop_path,
            });
        }
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.authority_tier.cmp(&a.authority_tier))
                .then_with(|| b.recorded_at.cmp(&a.recorded_at))
                .then_with(|| a.fact_id.cmp(&b.fact_id))
        });
        hits.truncate(req.top_k);
        hits
    };

    let facts = build_hits(&verified_facts);
    let unverified_proposals = if req.include_unverified_proposals {
        build_hits(&unverified_facts)
    } else {
        Vec::new()
    };

    let query_digest = compute_query_digest(&json!({
        "query_text_sha256": hex::encode(Sha256::digest(req.query_text.as_bytes()).as_slice()),
        "as_of": req.as_of,
        "recorded_as_of": req.recorded_as_of,
        "branch_id": req.branch_id,
        "min_authority": req.min_authority.rank(),
        "planes": requested_planes.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
        "top_k": req.top_k,
    }));

    let receipt = sign_and_persist_context_receipt(
        ctx.sql,
        ctx.signing_key,
        ctx.audit_lock,
        tenant_id,
        principal,
        req.as_of,
        req.recorded_as_of.unwrap_or(req.as_of),
        taxonomy_snapshot_id,
        memory_snapshot_id,
        req.min_authority.rank(),
        requested_planes
            .iter()
            .map(|p| p.as_str().to_string())
            .collect(),
        facts.iter().map(to_receipt_entry).collect(),
        unverified_proposals.iter().map(to_receipt_entry).collect(),
        query_digest,
        ctx.privacy_mode.clone(),
        ctx.privacy_note.clone(),
        ctx.sealed_attestation_digest.clone(),
    )?;

    Ok(RecallResponse {
        facts,
        unverified_proposals,
        ppr_iterations: ppr_result.iterations,
        ppr_converged: ppr_result.converged,
        query_plan: query_plan_label,
        receipt,
    })
}

// ---------------------------------------------------------------------------
// Stage-1-Fenced AliasFst Entity Linking (T2)
// ---------------------------------------------------------------------------

const ALIAS_FST_FUZZY_MIN_CHARS: usize = 4;
const ALIAS_FST_MAX_NGRAM_WORDS: usize = 4;

/// Build a Stage-1-fenced [`AliasFst`] over active authorized entity IDs, canonical names,
/// and aliases, mapping each normalized surface form to its index in `node_ids`.
pub fn build_active_entity_alias_fst(
    node_ids: &[String],
    entities_by_id: &HashMap<String, StoredEntity>,
) -> AliasFst {
    let mut builder = AliasFstBuilder::new();
    for (idx, eid) in node_ids.iter().enumerate() {
        let id = idx as u64;
        builder.insert(eid, id);
        if let Some(ent) = entities_by_id.get(eid) {
            builder.insert(&ent.canonical_name, id);
            for alias in &ent.aliases {
                builder.insert(alias, id);
            }
        }
    }
    builder.finish()
}

/// Resolve entity mentions in `query_text` against a Stage-1-fenced [`AliasFst`].
pub fn link_query_entities_via_alias_fst(
    fst: &AliasFst,
    query_text: &str,
) -> BTreeMap<usize, f64> {
    let mut boosts: BTreeMap<usize, f64> = BTreeMap::new();
    if fst.is_empty() || query_text.trim().is_empty() {
        return boosts;
    }

    let mut candidate_spans: BTreeSet<String> = BTreeSet::new();
    let full_norm = normalize_alias(query_text);
    if !full_norm.is_empty() {
        candidate_spans.insert(full_norm);
    }

    let words: Vec<String> = query_text
        .split_whitespace()
        .map(|w| {
            let trimmed = w.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
            normalize_alias(trimmed)
        })
        .filter(|w| !w.is_empty())
        .collect();

    for start in 0..words.len() {
        let max_end = (start + ALIAS_FST_MAX_NGRAM_WORDS).min(words.len());
        let mut span = String::new();
        for (offset, word) in words[start..max_end].iter().enumerate() {
            if offset > 0 {
                span.push(' ');
            }
            span.push_str(word);
            candidate_spans.insert(span.clone());
        }
    }

    for tok in tokenize(query_text) {
        if !tok.is_empty() {
            candidate_spans.insert(tok);
        }
    }

    for span in &candidate_spans {
        if let Some(id) = fst.get(span) {
            let idx = id as usize;
            boosts
                .entry(idx)
                .and_modify(|s| *s = s.max(1.5))
                .or_insert(1.5);
            continue;
        }
        if span.chars().count() < ALIAS_FST_FUZZY_MIN_CHARS {
            continue;
        }
        let matches = fst.fuzzy_search_ed1(span, 4);
        if matches.is_empty() {
            continue;
        }
        let mut target_id: Option<u64> = None;
        let mut ambiguous = false;
        let mut eligible_alias = false;
        for (matched_alias, id, dist) in &matches {
            if *dist <= 1 && matched_alias.chars().count() >= ALIAS_FST_FUZZY_MIN_CHARS {
                eligible_alias = true;
            }
            match target_id {
                None => target_id = Some(*id),
                Some(prev) if prev == *id => {}
                Some(_) => {
                    ambiguous = true;
                    break;
                }
            }
        }
        if !ambiguous && eligible_alias {
            if let Some(id) = target_id {
                let idx = id as usize;
                boosts
                    .entry(idx)
                    .and_modify(|s| *s = s.max(1.25))
                    .or_insert(1.25);
            }
        }
    }

    boosts
}
