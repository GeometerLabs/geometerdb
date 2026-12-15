// Purpose: Phase 2 Action-Time Precondition Engine (`prepare_action`, `commit_action_outcome`,
//          `reconcile_action`, `explain_action`) closing the read-to-action TOCTOU gap with
//          durable `prepared_actions`, full intent-digest idempotency, mandatory `RequiredEvidence`,
//          `ValidityScope` checks, distinct server/connector clocks, honest external reconciliation
//          completion, and atomic idempotent Ed25519-signed `ActionReceipt` persistence (ADR 0003).
// Architectural layer: crates/geometerdb-query (action precondition & commit verification layer).

use std::collections::{BTreeSet, HashSet};

use geometerdb_core::acl::{evaluate_acl, AclTarget, Operation, PrincipalContext};
use geometerdb_core::action::{
    compute_args_digest, compute_prepare_intent_digest, evaluate_action_commit,
    evaluate_action_reconciliation, sign_action_receipt, ActionOutcome, ActionPrecondition,
    ActionReceipt, ActionReceiptPayload, ClockSource, ConditionalWriteSupport, ExternalOutcome,
    PrepareIntentFingerprint, ReconciliationResolution, RequiredEvidence, ValidityScope,
    KIND_ACTION_RECEIPT,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::rules::Rule;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::receipt::{
    verify_context_receipt_detailed, ContextReceipt, ATTEST_SCHEMA_VERSION,
};
use geometerdb_core::taxonomy::PrefixCode;
use geometerdb_core::verify_types::VerifyStatus;
use geometerdb_sql::{
    ActionCommitTxOutcome, ActionReconcileTxOutcome, AuditChainEntry, PreparedActionStatus,
    StoreError, StoredActionCommit, StoredFact, StoredPreparedAction,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::planner::{
    branch_matches, collect_erased_subjects, decode_prefix_opt, decrypt_stored_fact,
    load_taxonomy_skeleton, recall, QueryContext, QueryError, RecallRequest,
};

const MAX_CONNECTOR_CLOCK_SKEW_MS: i64 = 300_000;

/// Request to prepare an agent action by running scoped recall, verifying every caller-declared
/// [`RequiredEvidence`] item (fail-closed), pinning `args_digest`, capturing live `acl_revision`,
/// and durably persisting a `StoredPreparedAction`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPrepRequest {
    pub recall: RecallRequest,
    pub action_kind: String,
    pub target_entity_ids: Vec<String>,
    pub ttl_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    #[serde(default)]
    pub required_evidence: Vec<RequiredEvidence>,
    #[serde(default)]
    pub args_json: Option<Value>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub case_as_of: Option<i64>,
}

/// Output of [`prepare_action`]: durable `prepared_action_id`, idempotency key, canonical
/// `args_digest`, signed `ContextReceipt`, monotonic `acl_revision_prepared`, explicit version
/// preconditions, short TTL, and a plain-English summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPrepResponse {
    pub prepared_action_id: String,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_digest: Option<String>,
    pub context_receipt: ContextReceipt,
    pub context_receipt_hash: String,
    pub authorized_facts: Vec<StoredFact>,
    pub acl_revision_prepared: u64,
    pub taxonomy_snapshot_id: String,
    pub memory_snapshot_id: String,
    pub preconditions: Vec<ActionPrecondition>,
    pub valid_until_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub plain_english_summary: String,
}

/// Request submitted to finalize a durably prepared action after the downstream tool reports
/// its [`ExternalOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCommitRequest {
    pub tenant_id: String,
    pub prepared_action_id: String,
    pub external_outcome: ExternalOutcome,
    pub committed_at_ms: i64,
    #[serde(default)]
    pub received_at_ms: Option<i64>,
    #[serde(default)]
    pub executed_at_ms: Option<i64>,
    #[serde(default)]
    pub clock_source: Option<ClockSource>,
    #[serde(default)]
    pub args_digest: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub delegated_subject_id: Option<Option<String>>,
}

/// Request submitted to settle an action currently in `AwaitingReconciliation` once the downstream
/// system confirms whether the external mutation posted or aborted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReconcileRequest {
    pub tenant_id: String,
    pub prepared_action_id: String,
    pub resolution: ReconciliationResolution,
    pub received_at_ms: i64,
    #[serde(default)]
    pub executed_at_ms: Option<i64>,
    #[serde(default)]
    pub clock_source: Option<ClockSource>,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub delegated_subject_id: Option<Option<String>>,
}

/// Output of [`commit_action_outcome`] or [`reconcile_action`]: Ed25519-signed [`ActionReceipt`],
/// canonical receipt hash, monotonic `audit_seq`, deterministic outcome, `committed` convenience
/// flag, plain-English verdict, honest boundary warnings, and optional `supersedes_receipt_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionCommitResponse {
    pub action_receipt: ActionReceipt,
    pub action_receipt_hash: String,
    pub audit_seq: u64,
    pub outcome: ActionOutcome,
    pub committed: bool,
    pub plain_english_verdict: String,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_receipt_id: Option<String>,
}

/// Reconstructed disputed-action timeline emitted by [`explain_action`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionExplanation {
    pub action_receipt: ActionReceipt,
    pub context_receipt: Option<ContextReceipt>,
    pub outcome: ActionOutcome,
    pub acl_changed_between_read_and_commit: bool,
    pub precondition_count: usize,
    pub plain_english_timeline: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_action_receipts: Vec<ActionReceipt>,
}

fn map_store_error(err: StoreError) -> QueryError {
    match err {
        StoreError::Conflict(msg) => QueryError::Conflict(msg),
        other => QueryError::Sql(other),
    }
}

fn resolve_action_clock(
    server_received_ms: i64,
    executed_at_ms: Option<i64>,
    clock_source: Option<&ClockSource>,
) -> Result<(i64, Option<i64>, ClockSource), QueryError> {
    if server_received_ms < 0 {
        return Err(QueryError::InvalidArgument(format!(
            "received_at_ms must be non-negative (got {server_received_ms})"
        )));
    }
    let resolved_source = clock_source.cloned().unwrap_or(ClockSource::ServerClock);
    if let ClockSource::TrustedConnector { ref connector_id } = resolved_source {
        if connector_id.trim().is_empty() {
            return Err(QueryError::InvalidArgument(
                "clock_source.connector_id must be non-empty".to_string(),
            ));
        }
    }
    match (&resolved_source, executed_at_ms) {
        (ClockSource::TrustedConnector { .. }, Some(exec_ms)) => {
            if exec_ms < 0
                || exec_ms > server_received_ms.saturating_add(MAX_CONNECTOR_CLOCK_SKEW_MS)
            {
                return Err(QueryError::InvalidArgument(format!(
                    "executed_at_ms ({exec_ms}) must be within [0, received_at_ms + {MAX_CONNECTOR_CLOCK_SKEW_MS}]"
                )));
            }
            Ok((exec_ms, Some(exec_ms), resolved_source))
        }
        _ => Ok((server_received_ms, None, resolved_source)),
    }
}

fn format_enforcement_note(mode: ConditionalWriteSupport) -> &'static str {
    match mode {
        ConditionalWriteSupport::EnforcedCas => {
            "Downstream target enforces atomic conditional writes (CAS/ETag)."
        }
        ConditionalWriteSupport::AdvisoryOnly => {
            "WARNING: Downstream target is advisory-only (no atomic CAS/ETag); commit will record an unconditional warning."
        }
        ConditionalWriteSupport::Unknown => {
            "WARNING: Downstream conditional-write support is unknown; commit will record an unconditional warning."
        }
    }
}

fn replay_preparation(ctx: &QueryContext<'_>, stored: StoredPreparedAction, options: &PrepareOptions<'_>)
    -> Result<ActionPrepResponse, QueryError> {
    if options.reject_replay {
        return Err(QueryError::Conflict(format!(
            "action already prepared as '{}'. Check its outcome before retrying the tool",
            stored.prepared_action_id
        )));
    }
    if ctx.sql.get_acl_revision(&stored.tenant_id)? != stored.acl_revision_prepared {
        return Err(QueryError::Forbidden("permissions changed since preparation".into()));
    }
    build_prep_response_from_stored(ctx, stored)
}

fn build_prep_response_from_stored(
    ctx: &QueryContext<'_>,
    stored: StoredPreparedAction,
) -> Result<ActionPrepResponse, QueryError> {
    let context_receipt: ContextReceipt = match stored.context_envelope_json.as_deref() {
        Some(raw) => serde_json::from_str(raw)?,
        None => {
            let entry = ctx
                .sql
                .get_receipt_by_id(&stored.tenant_id, &stored.context_receipt_id)?
                .ok_or_else(|| {
                    QueryError::NotFound(format!(
                        "persisted context receipt '{}' for prepared action '{}' not found",
                        stored.context_receipt_id, stored.prepared_action_id
                    ))
                })?;
            serde_json::from_value(entry.envelope_json)?
        }
    };

    let authorized_facts: Vec<StoredFact> = match stored.authorized_facts_json.as_deref() {
        Some(raw) => serde_json::from_str(raw)?,
        None => {
            // Backwards-compatible fallback for rows migrated from schema v2 before
            // `authorized_facts_json` existed: resolve strictly by pinned precondition fact_ids
            // (never running a fresh recall that could mix newer superseded values).
            let mut seen_ids = HashSet::new();
            let mut facts = Vec::new();
            for pre in &stored.preconditions {
                if seen_ids.insert(pre.fact_id.clone()) {
                    if let Some(mut f) = ctx.sql.get_fact_by_id(&stored.tenant_id, &pre.fact_id)? {
                        if f.value_json.is_none() {
                            f.value_json = decrypt_stored_fact(ctx.sql, &ctx.tenant_master_key, &f);
                        }
                        facts.push(f);
                    }
                }
            }
            facts
        }
    };

    let enforcement_note = format_enforcement_note(stored.source_enforcement_mode);
    let plain_english_summary = format!(
        "Prepared action '{}' ({}) for principal '{}' with {} authorized action-grade fact(s) and {} precondition(s) (ACL revision {}, valid until {}). {}",
        stored.action_kind,
        stored.prepared_action_id,
        stored.principal_id,
        authorized_facts.len(),
        stored.preconditions.len(),
        stored.acl_revision_prepared,
        stored.valid_until_ms,
        enforcement_note,
    );

    Ok(ActionPrepResponse {
        prepared_action_id: stored.prepared_action_id,
        idempotency_key: stored.idempotency_key,
        args_digest: stored.args_digest,
        context_receipt,
        context_receipt_hash: stored.context_receipt_hash,
        authorized_facts,
        acl_revision_prepared: stored.acl_revision_prepared,
        taxonomy_snapshot_id: stored.taxonomy_snapshot_id,
        memory_snapshot_id: stored.memory_snapshot_id,
        preconditions: stored.preconditions,
        valid_until_ms: stored.valid_until_ms,
        source_enforcement_mode: stored.source_enforcement_mode,
        plain_english_summary,
    })
}

/// Prepare an action by running scoped action-grade recall, fail-closed verification of every
/// [`RequiredEvidence`] item, Ed25519 verification of the generated `ContextReceipt`, and durable
/// persistence into `prepared_actions`.
pub fn prepare_action(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &ActionPrepRequest,
) -> Result<ActionPrepResponse, QueryError> {
    prepare_with_options(ctx, principal, req, PrepareOptions::default())
}

/// Additional checks for a guarded tool. These are distinct from the historical
/// low-level wire request, which remains usable by existing embedded callers.
#[derive(Default)]
pub struct PrepareOptions<'a> {
    pub rules: &'a [Rule],
    /// The application asks for "now". A later retry has the same intent even
    /// though its wall-clock reading changed. Explicit timestamps stay bound.
    pub use_current_time: bool,
    /// Guarded execution must never invoke the tool on a replayed preparation.
    pub reject_replay: bool,
}

pub(crate) fn prepare_with_options(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &ActionPrepRequest,
    options: PrepareOptions<'_>,
) -> Result<ActionPrepResponse, QueryError> {
    if principal.effective.tenant_mismatch || principal.effective.subject_scope_conflict {
        return Err(QueryError::AclDenied {
            reason_code: "principal_context_invalid".to_string(),
            explanation: "principal has tenant mismatch or conflicting subject scope".to_string(),
        });
    }
    if req.action_kind.trim().is_empty() {
        return Err(QueryError::InvalidArgument(
            "action_kind must be non-empty".to_string(),
        ));
    }
    if req.ttl_ms <= 0 {
        return Err(QueryError::InvalidArgument(
            "ttl_ms must be positive".to_string(),
        ));
    }

    // A comparison always uses a live, human-approved or supplied world fact,
    // even when the caller included a weaker case-time evidence requirement.
    let mut evidence = req.required_evidence.clone();
    let mut rules = options.rules.to_vec();
    rules.sort();
    rules.dedup();
    for rule in &rules {
        let requirement = RequiredEvidence {
            entity_id: rule.entity.clone(),
            predicate: rule.predicate.clone(),
            validity_scope: ValidityScope::ExecutionTime,
            min_authority: Some(AuthorityTier::HumanApproved),
        };
        if !evidence.contains(&requirement) {
            evidence.push(requirement);
        }
    }
    let args_digest = match req.args_json.as_ref() {
        Some(val) => Some(compute_args_digest(val)?),
        None => None,
    };

    let tenant_id = principal.effective.tenant_id.clone();

    let mut canonical_target_entity_ids = req.target_entity_ids.clone();
    canonical_target_entity_ids.extend(rules.iter().map(|r| r.entity.clone()));
    canonical_target_entity_ids.sort();
    canonical_target_entity_ids.dedup();

    let fingerprint = PrepareIntentFingerprint {
        tenant_id: tenant_id.clone(),
        principal_id: principal.agent_or_actor.principal_id.clone(),
        delegated_subject_id: principal.effective.subject_scope.clone(),
        action_kind: req.action_kind.clone(),
        target_entity_ids: canonical_target_entity_ids.clone(),
        args_digest: args_digest.clone(),
        source_enforcement_mode: req.source_enforcement_mode,
        ttl_ms: req.ttl_ms,
        required_evidence: evidence.clone(),
        case_as_of: req.case_as_of,
        recall_query_text: req.recall.query_text.clone(),
        recall_branch_id: req.recall.branch_id.clone(),
        recall_as_of: if options.use_current_time { 0 } else { req.recall.as_of },
        recall_recorded_as_of: req.recall.recorded_as_of,
        recall_top_k: req.recall.top_k,
        recall_include_global_policies: req.recall.include_global_policies,
    };
    let fingerprint_digest = compute_prepare_intent_digest(&fingerprint)?;
    let intent_digest = if rules.is_empty() && !options.use_current_time {
        fingerprint_digest
    } else {
        compute_args_digest(&serde_json::json!({
            "intent": fingerprint_digest,
            "current_time": options.use_current_time,
            "rules": rules,
        }))?
    };

    let normalized_idempotency_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Check idempotency BEFORE running recall so retries return the exact persisted
    // context_receipt, preconditions, and authorized_facts without mixing newer policy state.
    if let Some(ref key) = normalized_idempotency_key {
        if let Some(existing) = ctx.sql.get_prepared_action_by_idempotency(&tenant_id, key)? {
            if existing.status == PreparedActionStatus::Erased {
                return Err(QueryError::Forbidden(format!(
                    "prepared action '{}' for idempotency key '{}' has been cryptographically erased",
                    existing.prepared_action_id, key
                )));
            }
            let intent_matches = existing.intent_digest.as_deref() == Some(intent_digest.as_str())
                && existing.principal_id == principal.agent_or_actor.principal_id
                && existing.delegated_subject_id == principal.effective.subject_scope
                && existing.action_kind == req.action_kind
                && existing.target_entity_ids == canonical_target_entity_ids
                && existing.args_digest == args_digest
                && existing.source_enforcement_mode == req.source_enforcement_mode;
            if !intent_matches {
                return Err(QueryError::Conflict(format!(
                    "idempotency key '{}' already exists with a different preparation intent",
                    key
                )));
            }
            return replay_preparation(ctx, existing, &options);
        }
    }

    let acl_revision_prepared = ctx.sql.get_acl_revision(&tenant_id)?;

    let mut recall_req = req.recall.clone();
    recall_req.include_unverified_proposals = false;
    for target in &canonical_target_entity_ids {
        if !recall_req.seed_entity_ids.contains(target) {
            recall_req.seed_entity_ids.push(target.clone());
        }
    }

    let recall_resp = recall(ctx, principal, &recall_req)?;
    let context_receipt = recall_resp.receipt;

    let expected_pubkey_hex = hex::encode(ctx.signing_key.verifying_key().to_bytes());
    let verified_ctx = verify_context_receipt_detailed(&context_receipt, Some(&expected_pubkey_hex));
    if verified_ctx.status != VerifyStatus::ProvedForModel {
        return Err(QueryError::InvalidArgument(format!(
            "context receipt verification failed during prepare_action: {}",
            verified_ctx.message
        )));
    }
    let context_receipt_hash = verified_ctx.envelope_hash.ok_or_else(|| {
        QueryError::InvalidArgument(
            "verified context receipt missing canonical envelope_hash".to_string(),
        )
    })?;

    let erased_subjects = collect_erased_subjects(ctx.sql, ctx.index, &tenant_id)?;
    let skeleton = load_taxonomy_skeleton(ctx.sql, &tenant_id)?;
    let mut branch_invalid = false;
    let branch_filter: Option<(PrefixCode, usize)> = if let Some(ref bid) = req.recall.branch_id {
        match skeleton.as_ref().and_then(|s| s.get(bid)) {
            Some(node) => Some((node.prefix.clone(), node.depth)),
            None => {
                branch_invalid = true;
                None
            }
        }
    } else if let Some(ref hex_str) = req.recall.branch_prefix_hex {
        let bytes = hex::decode(hex_str)?;
        let code = PrefixCode(bytes);
        let depth = code.depth();
        Some((code, depth))
    } else {
        None
    };

    let mut authorized_facts: Vec<StoredFact> =
        Vec::with_capacity(evidence.len() + recall_resp.facts.len());
    let mut preconditions: Vec<ActionPrecondition> =
        Vec::with_capacity(evidence.len() + recall_resp.facts.len());
    let mut seen_preconditions: BTreeSet<(String, String, &'static str, String)> = BTreeSet::new();
    let mut seen_fact_ids: HashSet<String> = HashSet::new();

    // 1. Fail-closed direct indexed resolution of every declared RequiredEvidence item.
    for ev in &evidence {
        if branch_invalid || ev.entity_id.trim().is_empty() || ev.predicate.trim().is_empty() {
            return Err(QueryError::MissingRequiredEvidence(format!(
                "required evidence missing or unauthorized for ({}:{})",
                ev.entity_id, ev.predicate
            )));
        }

        let lookup_ts = match ev.validity_scope {
            ValidityScope::CaseTime => req.case_as_of.unwrap_or(req.recall.as_of),
            ValidityScope::ExecutionTime => req.recall.as_of,
        };

        let Some(mut fact) = ctx.sql.get_active_world_fact(
            &tenant_id,
            &ev.entity_id,
            &ev.predicate,
            lookup_ts,
        )? else {
            return Err(QueryError::MissingRequiredEvidence(format!(
                "required evidence missing or unauthorized for ({}:{})",
                ev.entity_id, ev.predicate
            )));
        };

        if fact.erased
            || fact.superseded_at != INFINITY_TS
            || !(fact.valid_from <= lookup_ts && lookup_ts < fact.valid_to)
            || fact
                .subject_id
                .as_deref()
                .is_some_and(|s| erased_subjects.contains(s))
        {
            return Err(QueryError::MissingRequiredEvidence(format!(
                "required evidence missing or unauthorized for ({}:{})",
                ev.entity_id, ev.predicate
            )));
        }

        if let Some(min_auth) = ev.min_authority {
            if fact.authority_tier.rank() < min_auth.rank() {
                return Err(QueryError::MissingRequiredEvidence(format!(
                    "required evidence ({}:{}) does not meet minimum authority tier '{}'",
                    ev.entity_id,
                    ev.predicate,
                    min_auth.as_str()
                )));
            }
        }

        let cand_prefix = decode_prefix_opt(fact.branch_prefix_hex.as_deref());
        if !branch_matches(
            branch_filter.as_ref(),
            req.recall.max_depth_delta,
            cand_prefix.as_ref(),
        ) {
            return Err(QueryError::MissingRequiredEvidence(format!(
                "required evidence missing or unauthorized for ({}:{})",
                ev.entity_id, ev.predicate
            )));
        }

        if let (Some(ref fact_sub), Some(ref del_sub)) =
            (&fact.subject_id, &principal.effective.subject_scope)
        {
            if fact_sub != del_sub {
                return Err(QueryError::MissingRequiredEvidence(format!(
                    "required evidence missing or unauthorized for ({}:{})",
                    ev.entity_id, ev.predicate
                )));
            }
        }

        let acl_dec = evaluate_acl(
            principal,
            &AclTarget {
                tenant_id: tenant_id.clone(),
                branch_prefix: cand_prefix,
                sensitivity: fact.sensitivity,
                plane: fact.plane,
                subject_id: fact.subject_id.clone(),
                operation: Operation::ReadFact,
            },
        );
        if !acl_dec.allowed {
            return Err(QueryError::MissingRequiredEvidence(format!(
                "required evidence missing or unauthorized for ({}:{})",
                ev.entity_id, ev.predicate
            )));
        }

        if fact.value_json.is_none() {
            let decrypted = decrypt_stored_fact(ctx.sql, &ctx.tenant_master_key, &fact);
            if fact.value_cipher.is_some() && decrypted.is_none() {
                return Err(QueryError::MissingRequiredEvidence(format!(
                    "required evidence missing or unauthorized for ({}:{})",
                    ev.entity_id, ev.predicate
                )));
            }
            fact.value_json = decrypted;
        }

        if ev.validity_scope == ValidityScope::ExecutionTime
            && ev.min_authority == Some(AuthorityTier::HumanApproved)
        {
            for rule in rules.iter().filter(|r| r.entity == ev.entity_id && r.predicate == ev.predicate) {
                // Evaluate exactly the version we will pin. A failed rule must
                // never create a prepared action or consume an idempotency key.
                rule.check(req.args_json.as_ref().unwrap_or(&Value::Null),
                           fact.value_json.as_ref().unwrap_or(&Value::Null))
                    .map_err(|reason| QueryError::InvalidArgument(format!(
                        "RULE_DENIED: {} {:?} {}.{}{} ({reason})", rule.arg, rule.op,
                        rule.entity, rule.predicate, rule.field.as_ref().map(|s| format!(".{s}")).unwrap_or_default()
                    )))?;
            }
        }

        let key = (
            fact.entity_id.clone(),
            fact.predicate.clone(),
            ev.validity_scope.as_str(),
            fact.fact_id.clone(),
        );
        if seen_preconditions.insert(key) {
            let external_version_token = extract_external_version_token(fact.value_json.as_ref());
            preconditions.push(ActionPrecondition {
                fact_id: fact.fact_id.clone(),
                fact_digest: fact.fact_digest.clone(),
                entity_id: fact.entity_id.clone(),
                predicate: fact.predicate.clone(),
                expected_valid_from: fact.valid_from,
                expected_valid_to: fact.valid_to,
                expected_recorded_at: fact.recorded_at,
                validity_scope: ev.validity_scope,
                external_version_token,
            });
        }
        if seen_fact_ids.insert(fact.fact_id.clone()) {
            authorized_facts.push(fact);
        }
    }

    // 2. Append preconditions for any world facts returned in recall hits not already covered.
    for hit in &recall_resp.facts {
        let Some(mut fact) = ctx.sql.get_fact_by_id(&tenant_id, &hit.fact_id)? else {
            continue;
        };
        if fact.value_json.is_none() {
            fact.value_json = Some(hit.value.clone());
        }
        let exec_key = (
            fact.entity_id.clone(),
            fact.predicate.clone(),
            ValidityScope::ExecutionTime.as_str(),
            fact.fact_id.clone(),
        );
        let case_key = (
            fact.entity_id.clone(),
            fact.predicate.clone(),
            ValidityScope::CaseTime.as_str(),
            fact.fact_id.clone(),
        );
        if fact.plane == EpistemicPlane::World
            && !seen_preconditions.contains(&case_key)
            && seen_preconditions.insert(exec_key)
        {
            let external_version_token = extract_external_version_token(fact.value_json.as_ref());
            preconditions.push(ActionPrecondition {
                fact_id: fact.fact_id.clone(),
                fact_digest: fact.fact_digest.clone(),
                entity_id: fact.entity_id.clone(),
                predicate: fact.predicate.clone(),
                expected_valid_from: fact.valid_from,
                expected_valid_to: fact.valid_to,
                expected_recorded_at: fact.recorded_at,
                validity_scope: ValidityScope::ExecutionTime,
                external_version_token,
            });
        }
        if seen_fact_ids.insert(fact.fact_id.clone()) {
            authorized_facts.push(fact);
        }
    }

    preconditions.sort_by(|a, b| {
        (
            a.entity_id.as_str(),
            a.predicate.as_str(),
            a.validity_scope.as_str(),
            a.fact_id.as_str(),
        )
            .cmp(&(
                b.entity_id.as_str(),
                b.predicate.as_str(),
                b.validity_scope.as_str(),
                b.fact_id.as_str(),
            ))
    });

    let valid_until_ms = req.recall.as_of.saturating_add(req.ttl_ms);
    let taxonomy_snapshot_id = context_receipt.payload.taxonomy_snapshot_id.clone();
    let memory_snapshot_id = context_receipt.payload.memory_snapshot_id.clone();

    let prepared_action_id = format!("prep_{}", Uuid::new_v4().simple());
    let idempotency_key = normalized_idempotency_key.unwrap_or_else(|| prepared_action_id.clone());

    let context_envelope_json = Some(serde_json::to_string(&context_receipt)?);
    let authorized_facts_json = Some(serde_json::to_string(&authorized_facts)?);

    let prepared = StoredPreparedAction {
        tenant_id: tenant_id.clone(),
        prepared_action_id: prepared_action_id.clone(),
        idempotency_key: idempotency_key.clone(),
        principal_id: principal.agent_or_actor.principal_id.clone(),
        delegated_subject_id: principal.effective.subject_scope.clone(),
        action_kind: req.action_kind.clone(),
        target_entity_ids: canonical_target_entity_ids,
        args_digest: args_digest.clone(),
        context_receipt_id: context_receipt.payload.receipt_id.clone(),
        context_receipt_hash: context_receipt_hash.clone(),
        context_envelope_json,
        acl_revision_prepared,
        taxonomy_snapshot_id: taxonomy_snapshot_id.clone(),
        memory_snapshot_id: memory_snapshot_id.clone(),
        preconditions: preconditions.clone(),
        valid_until_ms,
        source_enforcement_mode: req.source_enforcement_mode,
        status: PreparedActionStatus::Prepared,
        action_receipt_id: None,
        created_at_ms: req.recall.as_of,
        finalized_at_ms: None,
        intent_digest: Some(intent_digest),
        authorized_facts_json,
        reconciled_receipt_id: None,
    };

    let persisted = ctx
        .sql
        .insert_prepared_action(&prepared)
        .map_err(map_store_error)?;

    // If a concurrent caller won the idempotency race with matching intent, return the winning
    // persisted snapshot verbatim (including its persisted authorized_facts).
    if persisted.prepared_action_id != prepared_action_id {
        if persisted.status == PreparedActionStatus::Erased {
            return Err(QueryError::Forbidden(format!(
                "prepared action '{}' has been cryptographically erased",
                persisted.prepared_action_id
            )));
        }
        return replay_preparation(ctx, persisted, &options);
    }

    let enforcement_note = format_enforcement_note(req.source_enforcement_mode);
    let plain_english_summary = format!(
        "Prepared action '{}' ({}) for principal '{}' with {} authorized action-grade fact(s) and {} precondition(s) (ACL revision {}, valid until {}). {}",
        req.action_kind,
        persisted.prepared_action_id,
        principal.agent_or_actor.principal_id,
        authorized_facts.len(),
        preconditions.len(),
        acl_revision_prepared,
        valid_until_ms,
        enforcement_note,
    );

    Ok(ActionPrepResponse {
        prepared_action_id: persisted.prepared_action_id,
        idempotency_key: persisted.idempotency_key,
        args_digest: persisted.args_digest,
        context_receipt,
        context_receipt_hash,
        authorized_facts,
        acl_revision_prepared,
        taxonomy_snapshot_id,
        memory_snapshot_id,
        preconditions,
        valid_until_ms,
        source_enforcement_mode: req.source_enforcement_mode,
        plain_english_summary,
    })
}

/// Read-only preflight just before dispatch. Only the destination can close
/// the remaining race by comparing versions atomically with its mutation.
pub(crate) fn recheck_action(
    ctx: &QueryContext<'_>,
    tenant: &str,
    id: &str,
    args_digest: Option<String>,
    at: i64,
) -> Result<(), QueryError> {
    let prepared = ctx.sql.get_prepared_action(tenant, id)?
        .ok_or_else(|| QueryError::NotFound("prepared action not found".into()))?;
    if prepared.status != PreparedActionStatus::Prepared {
        return Err(QueryError::Conflict("action is no longer pending".into()));
    }
    if prepared.args_digest != args_digest {
        return Err(QueryError::InvalidArgument("action arguments changed or missing".into()));
    }
    if at > prepared.valid_until_ms {
        return Err(QueryError::Forbidden("action check expired".into()));
    }
    let (revision, stale) = validate_preconditions(ctx, &prepared, at)?;
    if revision != prepared.acl_revision_prepared {
        return Err(QueryError::Forbidden("permissions changed since preparation".into()));
    }
    if let Some(reason) = stale {
        return Err(QueryError::Forbidden(reason));
    }
    Ok(())
}

fn validate_preconditions(
    ctx: &QueryContext<'_>,
    prepared: &StoredPreparedAction,
    eval_ts: i64,
) -> Result<(u64, Option<String>), QueryError> {
    // Parse & cryptographically verify persisted ContextReceipt envelope.
    let context_envelope_str = prepared.context_envelope_json.as_deref().ok_or_else(|| {
        QueryError::Forbidden(format!(
            "prepared action '{}' is missing context_envelope_json",
            prepared.prepared_action_id
        ))
    })?;
    let context_receipt: ContextReceipt = serde_json::from_str(context_envelope_str)?;
    let expected_pubkey_hex = hex::encode(ctx.signing_key.verifying_key().to_bytes());
    let verified_ctx = verify_context_receipt_detailed(&context_receipt, Some(&expected_pubkey_hex));
    if verified_ctx.status != VerifyStatus::ProvedForModel {
        return Err(QueryError::Forbidden(format!(
            "prepared action '{}' context_receipt verification failed: {}",
            prepared.prepared_action_id, verified_ctx.message
        )));
    }
    if verified_ctx.envelope_hash.as_deref() != Some(prepared.context_receipt_hash.as_str()) {
        return Err(QueryError::Forbidden(format!(
            "prepared action '{}' context_receipt_hash mismatch",
            prepared.prepared_action_id
        )));
    }
    if context_receipt.payload.receipt_id != prepared.context_receipt_id
        || context_receipt.payload.tenant_id != prepared.tenant_id
        || context_receipt.payload.principal_id != prepared.principal_id
        || context_receipt.payload.delegated_subject_id != prepared.delegated_subject_id
    {
        return Err(QueryError::Forbidden(format!(
            "prepared action '{}' context_receipt bindings do not match persisted record",
            prepared.prepared_action_id
        )));
    }

    let erased_subjects = collect_erased_subjects(ctx.sql, ctx.index, &prepared.tenant_id)?;
    let mut internal_preconditions_ok = true;
    let mut internal_stale_reasons: Vec<String> = Vec::new();

    if prepared
        .delegated_subject_id
        .as_deref()
        .is_some_and(|s| erased_subjects.contains(s))
    {
        internal_preconditions_ok = false;
        internal_stale_reasons
            .push("delegated subject was cryptographically erased".to_string());
    }

    let case_ts = context_receipt.payload.as_of;
    let exec_ts = eval_ts;

    // Re-check every precondition respecting ValidityScope (CaseTime vs ExecutionTime).
    for pre in &prepared.preconditions {
        match pre.validity_scope {
            ValidityScope::CaseTime => {
                let probe_ts =
                    if case_ts >= pre.expected_valid_from && case_ts < pre.expected_valid_to {
                        case_ts
                    } else {
                        pre.expected_valid_from
                    };
                let active_opt = ctx.sql.get_active_world_fact(
                    &prepared.tenant_id,
                    &pre.entity_id,
                    &pre.predicate,
                    probe_ts,
                )?;
                check_active_world_precondition(
                    ctx,
                    &prepared.tenant_id,
                    pre,
                    active_opt.as_ref(),
                    probe_ts,
                    &erased_subjects,
                    &mut internal_preconditions_ok,
                    &mut internal_stale_reasons,
                )?;
            }
            ValidityScope::ExecutionTime => {
                if exec_ts < pre.expected_valid_from || exec_ts >= pre.expected_valid_to {
                    internal_preconditions_ok = false;
                    internal_stale_reasons.push(format!(
                        "precondition_expired_at_execution:{}:{} (committed_at_ms outside expected validity window)",
                        pre.entity_id, pre.predicate
                    ));
                    continue;
                }
                let active_opt = ctx.sql.get_active_world_fact(
                    &prepared.tenant_id,
                    &pre.entity_id,
                    &pre.predicate,
                    exec_ts,
                )?;
                check_active_world_precondition(
                    ctx,
                    &prepared.tenant_id,
                    pre,
                    active_opt.as_ref(),
                    exec_ts,
                    &erased_subjects,
                    &mut internal_preconditions_ok,
                    &mut internal_stale_reasons,
                )?;
            }
        }
    }

    let acl_revision_committed = ctx.sql.get_acl_revision(&prepared.tenant_id)?;
    let internal_stale_reason = if internal_stale_reasons.is_empty() {
        None
    } else {
        Some(internal_stale_reasons.join("; "))
    };

    debug_assert_eq!(internal_preconditions_ok, internal_stale_reason.is_none());
    Ok((acl_revision_committed, internal_stale_reason))
}

/// Finalize a durably prepared action: verify caller bindings and the stored `ContextReceipt`
/// signature, re-validate every precondition respecting [`ValidityScope`], ACL revision, TTL,
/// and external outcome, sign an [`ActionReceipt`], and commit atomically (idempotent under
/// retries and concurrent races).
pub fn commit_action_outcome(
    ctx: &QueryContext<'_>,
    req: &ActionCommitRequest,
) -> Result<ActionCommitResponse, QueryError> {
    let prepared = ctx
        .sql
        .get_prepared_action(&req.tenant_id, &req.prepared_action_id)?
        .ok_or_else(|| {
            QueryError::NotFound(format!(
                "prepared action '{}' not found in tenant '{}'",
                req.prepared_action_id, req.tenant_id
            ))
        })?;

    if prepared.status == PreparedActionStatus::Erased {
        return Err(QueryError::Forbidden(format!(
            "prepared action '{}' has been cryptographically erased",
            prepared.prepared_action_id
        )));
    }

    // Validate caller bindings before finalizing or replaying.
    if req.args_digest.is_some() && req.args_digest != prepared.args_digest {
        return Err(QueryError::InvalidArgument(
            "args_digest does not match prepared action".to_string(),
        ));
    }
    if req.principal_id.is_some()
        && req.principal_id.as_deref() != Some(prepared.principal_id.as_str())
    {
        return Err(QueryError::Forbidden(
            "principal_id does not match prepared action".to_string(),
        ));
    }
    if req.delegated_subject_id.is_some()
        && req.delegated_subject_id.as_ref() != Some(&prepared.delegated_subject_id)
    {
        return Err(QueryError::Forbidden(
            "delegated_subject_id does not match prepared action".to_string(),
        ));
    }

    // Resolve server receive clock vs. optional trusted connector execution clock.
    let server_received_ms = req.received_at_ms.unwrap_or(req.committed_at_ms);
    let (eval_ts, recorded_executed_at_ms, clock_source) = resolve_action_clock(
        server_received_ms,
        req.executed_at_ms,
        req.clock_source.as_ref(),
    )?;

    // Fast idempotent replay if already finalized.
    if prepared.status != PreparedActionStatus::Prepared {
        let existing_receipt_id = prepared.action_receipt_id.as_deref().ok_or_else(|| {
            QueryError::InvalidArgument(format!(
                "prepared action '{}' is already '{}' without an action_receipt_id",
                prepared.prepared_action_id,
                prepared.status.as_str()
            ))
        })?;
        let entry = ctx
            .sql
            .get_receipt_by_id(&req.tenant_id, existing_receipt_id)?
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "finalized action receipt '{existing_receipt_id}' not found in audit_chain"
                ))
            })?;
        return build_commit_response_from_audit_entry(entry);
    }

    let (acl_revision_committed, internal_stale_reason) =
        validate_preconditions(ctx, &prepared, eval_ts)?;
    let internal_preconditions_ok = internal_stale_reason.is_none();

    let (outcome, abort_reason, reconciliation_note) = evaluate_action_commit(
        prepared.acl_revision_prepared,
        acl_revision_committed,
        prepared.valid_until_ms,
        eval_ts,
        internal_preconditions_ok,
        prepared.source_enforcement_mode,
        &req.external_outcome,
        internal_stale_reason.as_deref(),
    );

    let external_commit_ref = match &req.external_outcome {
        ExternalOutcome::ConfirmedCommitted { commit_ref }
            if outcome.is_committed() || outcome.needs_reconciliation() =>
        {
            commit_ref.clone()
        }
        _ => None,
    };

    let final_status = match outcome {
        ActionOutcome::Committed | ActionOutcome::CommittedUnconditionalWarning => {
            PreparedActionStatus::Committed
        }
        ActionOutcome::AwaitingReconciliation => PreparedActionStatus::Reconciling,
        ActionOutcome::AbortedStalePrecondition
        | ActionOutcome::AbortedRevokedAcl
        | ActionOutcome::AbortedExpired => PreparedActionStatus::Aborted,
    };

    // Serialize audit_chain head read + signing + atomic commit transaction.
    let winning_receipt_id = {
        let _guard = ctx.audit_lock.lock();
        let prev_receipt_hash = ctx.sql.latest_audit_hash(&req.tenant_id)?;
        let receipt_id = format!("act_{}", Uuid::new_v4().simple());

        let payload = ActionReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_ACTION_RECEIPT.to_string(),
            receipt_id: receipt_id.clone(),
            prepared_action_id: Some(prepared.prepared_action_id.clone()),
            tenant_id: prepared.tenant_id.clone(),
            principal_id: prepared.principal_id.clone(),
            delegated_subject_id: prepared.delegated_subject_id.clone(),
            action_kind: prepared.action_kind.clone(),
            args_digest: prepared.args_digest.clone(),
            target_entity_ids: prepared.target_entity_ids.clone(),
            context_receipt_id: prepared.context_receipt_id.clone(),
            context_receipt_hash: prepared.context_receipt_hash.clone(),
            acl_revision_prepared: prepared.acl_revision_prepared,
            acl_revision_committed,
            taxonomy_snapshot_id: prepared.taxonomy_snapshot_id.clone(),
            memory_snapshot_id: prepared.memory_snapshot_id.clone(),
            preconditions: prepared.preconditions.clone(),
            valid_until_ms: prepared.valid_until_ms,
            committed_at_ms: eval_ts,
            source_enforcement_mode: prepared.source_enforcement_mode,
            outcome,
            external_commit_ref: external_commit_ref.clone(),
            abort_reason: abort_reason.clone(),
            reconciliation_note,
            received_at_ms: Some(server_received_ms),
            executed_at_ms: recorded_executed_at_ms,
            clock_source: Some(clock_source.clone()),
            supersedes_receipt_id: None,
            prev_receipt_hash,
            privacy_mode: ctx.privacy_mode.clone(),
        };

        let receipt = sign_action_receipt(payload, ctx.signing_key);
        let envelope_val = serde_json::to_value(&receipt)?;
        let envelope_str = serde_json::to_string(&receipt)?;

        let stored_commit = StoredActionCommit {
            tenant_id: prepared.tenant_id.clone(),
            receipt_id: receipt_id.clone(),
            context_receipt_id: prepared.context_receipt_id.clone(),
            context_receipt_hash: prepared.context_receipt_hash.clone(),
            principal_id: prepared.principal_id.clone(),
            delegated_subject_id: prepared.delegated_subject_id.clone(),
            action_kind: prepared.action_kind.clone(),
            target_entity_ids: prepared.target_entity_ids.clone(),
            acl_revision_prepared: prepared.acl_revision_prepared,
            acl_revision_committed,
            source_enforcement_mode: prepared.source_enforcement_mode,
            outcome,
            external_commit_ref,
            abort_reason,
            envelope_json: envelope_str,
            context_envelope_json: prepared.context_envelope_json.clone(),
            committed_at_ms: eval_ts,
            prepared_action_id: Some(prepared.prepared_action_id.clone()),
            received_at_ms: Some(server_received_ms),
            executed_at_ms: recorded_executed_at_ms,
            clock_source: Some(clock_source),
            supersedes_receipt_id: None,
        };

        match ctx
            .sql
            .commit_action_atomic(
                &req.tenant_id,
                &prepared.prepared_action_id,
                final_status,
                &envelope_val,
                &stored_commit,
            )
            .map_err(map_store_error)?
        {
            ActionCommitTxOutcome::CommittedNew(c) => c.receipt_id,
            ActionCommitTxOutcome::AlreadyFinalized(existing) => existing.receipt_id,
        }
    };

    let entry = ctx
        .sql
        .get_receipt_by_id(&req.tenant_id, &winning_receipt_id)?
        .ok_or_else(|| {
            QueryError::NotFound(format!(
                "committed action receipt '{winning_receipt_id}' not found in audit_chain"
            ))
        })?;
    build_commit_response_from_audit_entry(entry)
}

/// Settle a `reconciling` prepared action once the downstream system confirms whether the external
/// mutation posted (`ConfirmedCommitted`) or did not post (`ConfirmedAborted`), signing and
/// atomically persisting a linked resolution [`ActionReceipt`] whose `supersedes_receipt_id`
/// points to the initial `AwaitingReconciliation` receipt.
pub fn reconcile_action(
    ctx: &QueryContext<'_>,
    req: &ActionReconcileRequest,
) -> Result<ActionCommitResponse, QueryError> {
    let prepared = ctx
        .sql
        .get_prepared_action(&req.tenant_id, &req.prepared_action_id)?
        .ok_or_else(|| {
            QueryError::NotFound(format!(
                "prepared action '{}' not found in tenant '{}'",
                req.prepared_action_id, req.tenant_id
            ))
        })?;

    if prepared.status == PreparedActionStatus::Erased {
        return Err(QueryError::Forbidden(format!(
            "prepared action '{}' has been cryptographically erased",
            prepared.prepared_action_id
        )));
    }

    if req.principal_id.is_some()
        && req.principal_id.as_deref() != Some(prepared.principal_id.as_str())
    {
        return Err(QueryError::Forbidden(
            "principal_id does not match prepared action".to_string(),
        ));
    }
    if req.delegated_subject_id.is_some()
        && req.delegated_subject_id.as_ref() != Some(&prepared.delegated_subject_id)
    {
        return Err(QueryError::Forbidden(
            "delegated_subject_id does not match prepared action".to_string(),
        ));
    }

    let (eval_ts, recorded_executed_at_ms, clock_source) = resolve_action_clock(
        req.received_at_ms,
        req.executed_at_ms,
        req.clock_source.as_ref(),
    )?;

    let (outcome, external_commit_ref, abort_reason, reconciliation_note) =
        evaluate_action_reconciliation(prepared.source_enforcement_mode, &req.resolution);
    let final_status = if outcome.is_committed() {
        PreparedActionStatus::Committed
    } else {
        PreparedActionStatus::Aborted
    };

    // Idempotent replay or conflict rejection if already reconciled.
    if let Some(ref existing_rid) = prepared.reconciled_receipt_id {
        let existing = ctx
            .sql
            .get_action_commit(&req.tenant_id, existing_rid)?
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "reconciled action commit '{existing_rid}' not found"
                ))
            })?;
        if existing.outcome != outcome || existing.external_commit_ref != external_commit_ref {
            return Err(QueryError::Conflict(
                "prepared action was already reconciled with a different resolution".to_string(),
            ));
        }
        let entry = ctx
            .sql
            .get_receipt_by_id(&req.tenant_id, existing_rid)?
            .ok_or_else(|| {
                QueryError::NotFound(format!(
                    "reconciled action receipt '{existing_rid}' not found in audit_chain"
                ))
            })?;
        return build_commit_response_from_audit_entry(entry);
    }

    if prepared.status != PreparedActionStatus::Reconciling {
        return Err(QueryError::Conflict(format!(
            "prepared action '{}' is in status '{}', not reconciling",
            prepared.prepared_action_id,
            prepared.status.as_str()
        )));
    }

    let initial_receipt_id = prepared.action_receipt_id.clone().ok_or_else(|| {
        QueryError::InvalidArgument(format!(
            "prepared action '{}' is reconciling without an initial action_receipt_id",
            prepared.prepared_action_id
        ))
    })?;

    let acl_revision_committed = ctx.sql.get_acl_revision(&req.tenant_id)?;

    let winning_receipt_id = {
        let _guard = ctx.audit_lock.lock();
        let prev_receipt_hash = ctx.sql.latest_audit_hash(&req.tenant_id)?;
        let receipt_id = format!("act_{}", Uuid::new_v4().simple());

        let payload = ActionReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_ACTION_RECEIPT.to_string(),
            receipt_id: receipt_id.clone(),
            prepared_action_id: Some(prepared.prepared_action_id.clone()),
            tenant_id: prepared.tenant_id.clone(),
            principal_id: prepared.principal_id.clone(),
            delegated_subject_id: prepared.delegated_subject_id.clone(),
            action_kind: prepared.action_kind.clone(),
            args_digest: prepared.args_digest.clone(),
            target_entity_ids: prepared.target_entity_ids.clone(),
            context_receipt_id: prepared.context_receipt_id.clone(),
            context_receipt_hash: prepared.context_receipt_hash.clone(),
            acl_revision_prepared: prepared.acl_revision_prepared,
            acl_revision_committed,
            taxonomy_snapshot_id: prepared.taxonomy_snapshot_id.clone(),
            memory_snapshot_id: prepared.memory_snapshot_id.clone(),
            preconditions: prepared.preconditions.clone(),
            valid_until_ms: prepared.valid_until_ms,
            committed_at_ms: eval_ts,
            source_enforcement_mode: prepared.source_enforcement_mode,
            outcome,
            external_commit_ref: external_commit_ref.clone(),
            abort_reason: abort_reason.clone(),
            reconciliation_note,
            received_at_ms: Some(req.received_at_ms),
            executed_at_ms: recorded_executed_at_ms,
            clock_source: Some(clock_source.clone()),
            supersedes_receipt_id: Some(initial_receipt_id.clone()),
            prev_receipt_hash,
            privacy_mode: ctx.privacy_mode.clone(),
        };

        let receipt = sign_action_receipt(payload, ctx.signing_key);
        let envelope_val = serde_json::to_value(&receipt)?;
        let envelope_str = serde_json::to_string(&receipt)?;

        let stored_commit = StoredActionCommit {
            tenant_id: prepared.tenant_id.clone(),
            receipt_id: receipt_id.clone(),
            context_receipt_id: prepared.context_receipt_id.clone(),
            context_receipt_hash: prepared.context_receipt_hash.clone(),
            principal_id: prepared.principal_id.clone(),
            delegated_subject_id: prepared.delegated_subject_id.clone(),
            action_kind: prepared.action_kind.clone(),
            target_entity_ids: prepared.target_entity_ids.clone(),
            acl_revision_prepared: prepared.acl_revision_prepared,
            acl_revision_committed,
            source_enforcement_mode: prepared.source_enforcement_mode,
            outcome,
            external_commit_ref,
            abort_reason,
            envelope_json: envelope_str,
            context_envelope_json: prepared.context_envelope_json.clone(),
            committed_at_ms: eval_ts,
            prepared_action_id: Some(prepared.prepared_action_id.clone()),
            received_at_ms: Some(req.received_at_ms),
            executed_at_ms: recorded_executed_at_ms,
            clock_source: Some(clock_source),
            supersedes_receipt_id: Some(initial_receipt_id),
        };

        match ctx
            .sql
            .reconcile_action_atomic(
                &req.tenant_id,
                &prepared.prepared_action_id,
                final_status,
                &envelope_val,
                &stored_commit,
            )
            .map_err(map_store_error)?
        {
            ActionReconcileTxOutcome::ReconciledNew(c) => c.receipt_id,
            ActionReconcileTxOutcome::AlreadyReconciled(existing) => existing.receipt_id,
        }
    };

    let entry = ctx
        .sql
        .get_receipt_by_id(&req.tenant_id, &winning_receipt_id)?
        .ok_or_else(|| {
            QueryError::NotFound(format!(
                "reconciled action receipt '{winning_receipt_id}' not found in audit_chain"
            ))
        })?;
    build_commit_response_from_audit_entry(entry)
}

#[allow(clippy::too_many_arguments)]
fn check_active_world_precondition(
    ctx: &QueryContext<'_>,
    tenant_id: &str,
    pre: &ActionPrecondition,
    active_opt: Option<&StoredFact>,
    check_ts: i64,
    erased_subjects: &std::collections::BTreeSet<String>,
    internal_preconditions_ok: &mut bool,
    internal_stale_reasons: &mut Vec<String>,
) -> Result<(), QueryError> {
    if let Some(active) = active_opt {
        let matches = active.fact_id == pre.fact_id
            && active.fact_digest == pre.fact_digest
            && active.valid_from == pre.expected_valid_from
            && active.valid_to == pre.expected_valid_to
            && active.recorded_at == pre.expected_recorded_at
            && active.superseded_at == INFINITY_TS
            && !active.erased
            && !active
                .subject_id
                .as_deref()
                .is_some_and(|s| erased_subjects.contains(s))
            && active.valid_from <= check_ts
            && check_ts < active.valid_to;
        if matches {
            return Ok(());
        }
        *internal_preconditions_ok = false;
        if active.fact_id != pre.fact_id {
            // Check whether the original fact was superseded or erased for a clearer diagnostic.
            if let Some(orig) = ctx.sql.get_fact_by_id(tenant_id, &pre.fact_id)? {
                if orig.superseded_at != INFINITY_TS {
                    internal_stale_reasons.push(format!(
                        "precondition fact '{}' ({}:{}) was superseded (replaced by '{}')",
                        pre.fact_id,
                        pre.entity_id,
                        pre.predicate,
                        active.fact_id
                    ));
                    return Ok(());
                }
            }
            internal_stale_reasons.push(format!(
                "active world fact for ({}:{}) changed from '{}' to '{}' between prepare and commit",
                pre.entity_id, pre.predicate, pre.fact_id, active.fact_id
            ));
        } else {
            internal_stale_reasons.push(format!(
                "precondition fact '{}' ({}:{}) digest or validity window changed since prepare_action",
                pre.fact_id, pre.entity_id, pre.predicate
            ));
        }
        return Ok(());
    }

    // No active world fact found at `check_ts` — inspect the original fact ID to diagnose why.
    *internal_preconditions_ok = false;
    match ctx.sql.get_fact_by_id(tenant_id, &pre.fact_id)? {
        None => {
            internal_stale_reasons.push(format!(
                "precondition fact '{}' ({}:{}) no longer exists",
                pre.fact_id, pre.entity_id, pre.predicate
            ));
        }
        Some(orig) => {
            if orig.erased
                || orig
                    .subject_id
                    .as_deref()
                    .is_some_and(|s| erased_subjects.contains(s))
            {
                internal_stale_reasons.push(format!(
                    "precondition fact '{}' ({}:{}) was cryptographically erased",
                    pre.fact_id, pre.entity_id, pre.predicate
                ));
            } else if orig.superseded_at != INFINITY_TS {
                internal_stale_reasons.push(format!(
                    "precondition fact '{}' ({}:{}) was superseded",
                    pre.fact_id, pre.entity_id, pre.predicate
                ));
            } else {
                internal_stale_reasons.push(format!(
                    "precondition fact '{}' ({}:{}) is no longer active at commit time",
                    pre.fact_id, pre.entity_id, pre.predicate
                ));
            }
        }
    }
    Ok(())
}

fn build_commit_response_from_audit_entry(
    entry: AuditChainEntry,
) -> Result<ActionCommitResponse, QueryError> {
    let action_receipt: ActionReceipt = serde_json::from_value(entry.envelope_json)?;
    let outcome = action_receipt.payload.outcome;
    let committed = outcome.is_committed();
    let supersedes_receipt_id = action_receipt.payload.supersedes_receipt_id.clone();
    let (plain_english_verdict, warnings) = format_action_verdict(&action_receipt.payload);
    Ok(ActionCommitResponse {
        action_receipt,
        action_receipt_hash: entry.receipt_hash,
        audit_seq: entry.seq,
        outcome,
        committed,
        plain_english_verdict,
        warnings,
        supersedes_receipt_id,
    })
}

fn format_action_verdict(p: &ActionReceiptPayload) -> (String, Vec<String>) {
    let mut warnings = Vec::new();
    let verdict = match p.outcome {
        ActionOutcome::Committed => format!(
            "COMMITTED: Action '{}' passed TTL, ACL revision ({}), {} GeometerDB precondition(s), and downstream CAS enforcement.",
            p.action_kind,
            p.acl_revision_committed,
            p.preconditions.len(),
        ),
        ActionOutcome::CommittedUnconditionalWarning => {
            warnings.push(format!(
                "UNCONDITIONAL TARGET WARNING: Downstream system reported source_enforcement_mode='{}' (no atomic CAS/ETag). GeometerDB preconditions were re-checked, but concurrent mutations inside the downstream system during execution cannot be ruled out.",
                p.source_enforcement_mode.as_str()
            ));
            format!(
                "COMMITTED WITH WARNING: Action '{}' passed GeometerDB checks (ACL revision {}, {} precondition(s)), but the downstream target lacks atomic conditional write enforcement ({}).",
                p.action_kind,
                p.acl_revision_committed,
                p.preconditions.len(),
                p.source_enforcement_mode.as_str(),
            )
        }
        ActionOutcome::AwaitingReconciliation => {
            if let Some(ref note) = p.reconciliation_note {
                warnings.push(format!(
                    "RECONCILIATION REQUIRED ({note}): {}",
                    p.abort_reason
                        .as_deref()
                        .unwrap_or("external outcome requires out-of-band reconciliation")
                ));
            }
            format!(
                "AWAITING RECONCILIATION: Action '{}' requires out-of-band reconciliation ({}).",
                p.action_kind,
                p.abort_reason
                    .as_deref()
                    .unwrap_or("external outcome unconfirmed"),
            )
        }
        ActionOutcome::AbortedStalePrecondition => format!(
            "ABORTED (STALE PRECONDITION): Action '{}' was blocked because state changed between read and commit: {}",
            p.action_kind,
            p.abort_reason
                .as_deref()
                .unwrap_or("precondition mismatch"),
        ),
        ActionOutcome::AbortedRevokedAcl => format!(
            "ABORTED (REVOKED ACL): Action '{}' was blocked because tenant ACL/delegation revision changed ({} -> {}).",
            p.action_kind, p.acl_revision_prepared, p.acl_revision_committed,
        ),
        ActionOutcome::AbortedExpired => format!(
            "ABORTED (EXPIRED): Action '{}' authorization expired (committed_at_ms={} > valid_until_ms={}).",
            p.action_kind, p.committed_at_ms, p.valid_until_ms,
        ),
    };
    (verdict, warnings)
}

fn format_clock_metadata(p: &ActionReceiptPayload) -> String {
    let mut parts = Vec::new();
    if let Some(recv) = p.received_at_ms {
        parts.push(format!("received_at_ms={recv}"));
    }
    if let Some(exec) = p.executed_at_ms {
        parts.push(format!("executed_at_ms={exec}"));
    }
    if let Some(ref source) = p.clock_source {
        match source {
            ClockSource::ServerClock => parts.push("clock_source=server_clock".to_string()),
            ClockSource::TrustedConnector { connector_id } => {
                parts.push(format!("clock_source=trusted_connector:{connector_id}"));
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", parts.join(", "))
    }
}

/// Reconstruct a complete plain-English timeline for a persisted [`ActionReceipt`] (or
/// `prepared_action_id`), its paired [`ContextReceipt`], and any linked reconciliation
/// resolution receipt for sub-second incident investigation (`geometerdb explain-action`).
pub fn explain_action(
    ctx: &QueryContext<'_>,
    tenant_id: &str,
    receipt_or_prepared_id: &str,
) -> Result<ActionExplanation, QueryError> {
    let commit = match ctx.sql.get_action_commit(tenant_id, receipt_or_prepared_id)? {
        Some(c) => c,
        None => {
            let prep = ctx
                .sql
                .get_prepared_action(tenant_id, receipt_or_prepared_id)?
                .ok_or_else(|| {
                    QueryError::NotFound(format!(
                        "action commit or prepared action '{receipt_or_prepared_id}' not found in tenant '{tenant_id}'"
                    ))
                })?;
            let target_receipt_id = prep
                .reconciled_receipt_id
                .as_deref()
                .or(prep.action_receipt_id.as_deref())
                .ok_or_else(|| {
                    QueryError::NotFound(format!(
                        "prepared action '{receipt_or_prepared_id}' in tenant '{tenant_id}' has not been committed yet"
                    ))
                })?;
            ctx.sql
                .get_action_commit(tenant_id, target_receipt_id)?
                .ok_or_else(|| {
                    QueryError::NotFound(format!(
                        "action commit '{target_receipt_id}' for prepared action '{receipt_or_prepared_id}' not found in tenant '{tenant_id}'"
                    ))
                })?
        }
    };

    let action_receipt: ActionReceipt = serde_json::from_str(&commit.envelope_json)?;
    let context_receipt: Option<ContextReceipt> = match commit.context_envelope_json {
        Some(ref raw) => Some(serde_json::from_str(raw)?),
        None => ctx
            .sql
            .get_receipt_by_id(tenant_id, &commit.context_receipt_id)?
            .and_then(|entry| serde_json::from_value(entry.envelope_json).ok()),
    };

    let prep_id_opt = commit
        .prepared_action_id
        .as_deref()
        .or(action_receipt.payload.prepared_action_id.as_deref());
    let mut related_action_receipts: Vec<ActionReceipt> = if let Some(prep_id) = prep_id_opt {
        let rows = ctx
            .sql
            .list_action_commits_for_prepared_action(tenant_id, prep_id)?;
        let mut parsed = Vec::with_capacity(rows.len());
        for row in rows {
            parsed.push(serde_json::from_str::<ActionReceipt>(&row.envelope_json)?);
        }
        parsed
    } else {
        Vec::new()
    };

    if related_action_receipts.is_empty() {
        related_action_receipts.push(action_receipt.clone());
    } else {
        if !related_action_receipts
            .iter()
            .any(|r| r.payload.receipt_id == action_receipt.payload.receipt_id)
        {
            related_action_receipts.push(action_receipt.clone());
        }
        related_action_receipts.sort_by(|a, b| {
            let key = |r: &ActionReceipt| {
                (
                    r.payload.supersedes_receipt_id.is_some(),
                    r.payload
                        .received_at_ms
                        .unwrap_or(r.payload.committed_at_ms),
                    r.payload.committed_at_ms,
                    r.payload.receipt_id.clone(),
                )
            };
            key(a).cmp(&key(b))
        });
    }

    let p = &action_receipt.payload;
    let acl_changed = related_action_receipts
        .iter()
        .any(|r| r.payload.acl_revision_prepared != r.payload.acl_revision_committed);
    let precondition_count = p.preconditions.len();

    let mut timeline = Vec::new();
    if let Some(ref ctx_rcpt) = context_receipt {
        timeline.push(format!(
            "1. Context Read ({}): Principal '{}'{} queried tenant '{}' at as_of={} (recorded_as_of={}) and received {} verified fact(s) under snapshot {} (ACL rev {}).",
            ctx_rcpt.payload.receipt_id,
            ctx_rcpt.payload.principal_id,
            ctx_rcpt
                .payload
                .delegated_subject_id
                .as_deref()
                .map(|s| format!(" acting for subject '{s}'"))
                .unwrap_or_default(),
            ctx_rcpt.payload.tenant_id,
            ctx_rcpt.payload.as_of,
            ctx_rcpt.payload.recorded_as_of,
            ctx_rcpt.payload.facts.len(),
            &ctx_rcpt.payload.memory_snapshot_id[..ctx_rcpt.payload.memory_snapshot_id.len().min(12)],
            p.acl_revision_prepared,
        ));
    } else {
        timeline.push(format!(
            "1. Context Read ({}): Principal '{}' prepared action '{}' under snapshot {} (ACL rev {}).",
            p.context_receipt_id,
            p.principal_id,
            p.action_kind,
            &p.memory_snapshot_id[..p.memory_snapshot_id.len().min(12)],
            p.acl_revision_prepared,
        ));
    }

    if p.preconditions.is_empty() {
        timeline.push("2. Preconditions: None attached to this action.".to_string());
    } else {
        let items: Vec<String> = p
            .preconditions
            .iter()
            .map(|pre| {
                let tok = pre
                    .external_version_token
                    .as_deref()
                    .map(|t| format!(" [ext_ver={t}]"))
                    .unwrap_or_default();
                format!(
                    "{}:{} (fact={}, scope={}){}",
                    pre.entity_id,
                    pre.predicate,
                    pre.fact_id,
                    pre.validity_scope.as_str(),
                    tok
                )
            })
            .collect();
        timeline.push(format!(
            "2. Preconditions ({}): {}",
            p.preconditions.len(),
            items.join(", ")
        ));
    }

    let mut step_num = 3usize;
    for rcpt in &related_action_receipts {
        let rp = &rcpt.payload;
        let clock_meta = format_clock_metadata(rp);
        if let Some(ref orig_id) = rp.supersedes_receipt_id {
            timeline.push(format!(
                "{step_num}. Reconciliation Resolution ({}, supersedes {}): committed_at_ms={}{}; ACL revision {} -> {}; downstream enforcement='{}'; outcome='{}'{}{}{}.",
                rp.receipt_id,
                orig_id,
                rp.committed_at_ms,
                clock_meta,
                rp.acl_revision_prepared,
                rp.acl_revision_committed,
                rp.source_enforcement_mode.as_str(),
                rp.outcome.as_str(),
                rp.external_commit_ref
                    .as_deref()
                    .map(|r| format!(" (external_ref={r})"))
                    .unwrap_or_default(),
                rp.abort_reason
                    .as_deref()
                    .map(|r| format!(" (reason: {r})"))
                    .unwrap_or_default(),
                rp.reconciliation_note
                    .as_deref()
                    .map(|n| format!(" (reconciliation: {n})"))
                    .unwrap_or_default(),
            ));
        } else {
            timeline.push(format!(
                "{step_num}. Commit Gate ({}): committed_at_ms={} vs valid_until_ms={}{}; ACL revision {} -> {}; downstream enforcement='{}'; outcome='{}'{}{}.",
                rp.receipt_id,
                rp.committed_at_ms,
                rp.valid_until_ms,
                clock_meta,
                rp.acl_revision_prepared,
                rp.acl_revision_committed,
                rp.source_enforcement_mode.as_str(),
                rp.outcome.as_str(),
                rp.external_commit_ref
                    .as_deref()
                    .map(|r| format!(" (external_ref={r})"))
                    .unwrap_or_default(),
                rp.abort_reason
                    .as_deref()
                    .map(|r| format!(" (reason: {r})"))
                    .unwrap_or_default(),
            ));
        }
        step_num += 1;
    }

    let latest_payload = related_action_receipts
        .last()
        .map(|r| &r.payload)
        .unwrap_or(p);
    if latest_payload.outcome == ActionOutcome::CommittedUnconditionalWarning {
        timeline.push(format!(
            "{step_num}. Honest Boundary Notice: Downstream system lacked enforced CAS/ETag; GeometerDB verified its own state at commit time, but concurrent downstream changes cannot be proved absent."
        ));
    } else if latest_payload.outcome == ActionOutcome::AwaitingReconciliation {
        timeline.push(format!(
            "{step_num}. Reconciliation Notice: Action outcome awaits external reconciliation ({}).",
            latest_payload
                .reconciliation_note
                .as_deref()
                .unwrap_or("unconfirmed_external_outcome")
        ));
    }

    let outcome = p.outcome;
    Ok(ActionExplanation {
        action_receipt,
        context_receipt,
        outcome,
        acl_changed_between_read_and_commit: acl_changed,
        precondition_count,
        plain_english_timeline: timeline,
        related_action_receipts,
    })
}

fn extract_external_version_token(value: Option<&Value>) -> Option<String> {
    let val = value?;
    let tok = val
        .get("external_version_token")
        .or_else(|| val.get("etag"))
        .or_else(|| val.get("version"))?;
    match tok {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
