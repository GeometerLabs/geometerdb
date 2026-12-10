// Purpose: Phase 2 Action-Time Precondition Engine (`prepare_action`, `commit_action_outcome`,
//          `explain_action`) closing the read-to-action TOCTOU gap with signed `ActionReceipt`s (ADR 0003).
// Architectural layer: crates/geometerdb-query (action precondition & commit verification layer).

use geometerdb_core::acl::PrincipalContext;
use geometerdb_core::action::{
    evaluate_action_commit, sign_action_receipt, ActionOutcome, ActionPrecondition, ActionReceipt,
    ActionReceiptPayload, ConditionalWriteSupport, KIND_ACTION_RECEIPT,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::receipt::{receipt_envelope_hash, ContextReceipt, ATTEST_SCHEMA_VERSION};
use geometerdb_sql::{StoredActionCommit, StoredFact};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::planner::{
    collect_erased_subjects, recall, QueryContext, QueryError, RecallRequest, DEFAULT_MAX_HOPS,
};

/// Request to prepare an agent action by retrieving authorized facts, binding them to a signed
/// `ContextReceipt`, capturing live `acl_revision`, and emitting explicit `ActionPrecondition`s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPrepRequest {
    pub tenant_id: String,
    pub action_kind: String,
    pub query_text: String,
    pub target_entity_ids: Vec<String>,
    pub subject_id: Option<String>,
    pub branch_id: Option<String>,
    pub as_of: i64,
    pub recorded_as_of: Option<i64>,
    pub ttl_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub top_k: usize,
}

/// Output of [`prepare_action`]: authorized facts, signed `ContextReceipt`, monotonic `acl_revision`,
/// explicit version preconditions, short TTL, and a plain-English summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPrepResponse {
    pub context_receipt: ContextReceipt,
    pub context_receipt_hash: String,
    pub authorized_facts: Vec<StoredFact>,
    pub acl_revision: u64,
    pub taxonomy_snapshot_id: String,
    pub memory_snapshot_id: String,
    pub preconditions: Vec<ActionPrecondition>,
    pub valid_until_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub plain_english_summary: String,
}

/// Request submitted after a downstream tool attempts conditional execution (or reports lack of CAS).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionCommitRequest {
    pub tenant_id: String,
    pub action_kind: String,
    pub target_entity_ids: Vec<String>,
    pub context_receipt: ContextReceipt,
    pub acl_revision_prepared: u64,
    pub preconditions: Vec<ActionPrecondition>,
    pub valid_until_ms: i64,
    pub committed_at_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub external_cas_succeeded: bool,
    pub external_commit_ref: Option<String>,
    pub external_abort_reason: Option<String>,
}

/// Output of [`commit_action_outcome`]: Ed25519-signed [`ActionReceipt`], deterministic outcome,
/// plain-English verdict, and honest boundary warnings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionCommitResponse {
    pub action_receipt: ActionReceipt,
    pub action_receipt_hash: String,
    pub outcome: ActionOutcome,
    pub plain_english_verdict: String,
    pub warnings: Vec<String>,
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
}

/// Prepare an action by running scoped action-grade recall, capturing the current tenant
/// `acl_revision`, and emitting explicit `ActionPrecondition` guards paired with a signed
/// `ContextReceipt`.
pub fn prepare_action(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &ActionPrepRequest,
) -> Result<ActionPrepResponse, QueryError> {
    if principal.effective.tenant_mismatch || principal.effective.tenant_id != req.tenant_id {
        return Err(QueryError::AclDenied {
            reason_code: "tenant_mismatch".to_string(),
            explanation: format!(
                "principal tenant '{}' does not match action tenant '{}'",
                principal.effective.tenant_id, req.tenant_id
            ),
        });
    }

    let acl_revision = ctx.sql.get_acl_revision(&req.tenant_id)?;

    let recall_req = RecallRequest {
        query_text: req.query_text.clone(),
        as_of: req.as_of,
        recorded_as_of: req.recorded_as_of,
        branch_id: req.branch_id.clone(),
        branch_prefix_hex: None,
        max_depth_delta: None,
        planes: vec![
            EpistemicPlane::World,
            EpistemicPlane::Experience,
            EpistemicPlane::Observation,
        ],
        min_authority: AuthorityTier::HumanApproved,
        include_unverified_proposals: false,
        top_k: req.top_k.max(1),
        max_hops: DEFAULT_MAX_HOPS,
        ppr_config: None,
        enable_ppr: true,
        subject_id: req.subject_id.clone(),
        include_global_policies: true,
        seed_entity_ids: req.target_entity_ids.clone(),
    };

    let recall_resp = recall(ctx, principal, &recall_req)?;
    let context_receipt = recall_resp.receipt;
    let context_receipt_val = serde_json::to_value(&context_receipt)?;
    let context_receipt_hash = receipt_envelope_hash(&context_receipt_val)?;

    let mut authorized_facts: Vec<StoredFact> = Vec::with_capacity(recall_resp.facts.len());
    let mut preconditions: Vec<ActionPrecondition> = Vec::with_capacity(recall_resp.facts.len());

    for hit in &recall_resp.facts {
        let mut fact = match ctx.sql.get_fact_by_id(&req.tenant_id, &hit.fact_id)? {
            Some(f) => f,
            None => continue,
        };
        if fact.value_json.is_none() {
            fact.value_json = Some(hit.value.clone());
        }
        let external_version_token = extract_external_version_token(fact.value_json.as_ref());
        preconditions.push(ActionPrecondition {
            fact_id: fact.fact_id.clone(),
            fact_digest: fact.fact_digest.clone(),
            entity_id: fact.entity_id.clone(),
            predicate: fact.predicate.clone(),
            expected_valid_from: fact.valid_from,
            expected_recorded_at: fact.recorded_at,
            external_version_token,
        });
        authorized_facts.push(fact);
    }

    let valid_until_ms = req.as_of.saturating_add(req.ttl_ms.max(0));
    let taxonomy_snapshot_id = context_receipt.payload.taxonomy_snapshot_id.clone();
    let memory_snapshot_id = context_receipt.payload.memory_snapshot_id.clone();

    let enforcement_note = match req.source_enforcement_mode {
        ConditionalWriteSupport::EnforcedCas => {
            "Downstream target enforces atomic conditional writes (CAS/ETag)."
        }
        ConditionalWriteSupport::AdvisoryOnly => {
            "WARNING: Downstream target is advisory-only (no atomic CAS/ETag); commit will record an unconditional warning."
        }
        ConditionalWriteSupport::Unknown => {
            "WARNING: Downstream conditional-write support is unknown; commit will record an unconditional warning."
        }
    };

    let plain_english_summary = format!(
        "Prepared action '{}' for principal '{}' with {} authorized action-grade fact(s) and {} precondition(s) (ACL revision {}, valid until {}). {}",
        req.action_kind,
        principal.agent_or_actor.principal_id,
        authorized_facts.len(),
        preconditions.len(),
        acl_revision,
        valid_until_ms,
        enforcement_note,
    );

    Ok(ActionPrepResponse {
        context_receipt,
        context_receipt_hash,
        authorized_facts,
        acl_revision,
        taxonomy_snapshot_id,
        memory_snapshot_id,
        preconditions,
        valid_until_ms,
        source_enforcement_mode: req.source_enforcement_mode,
        plain_english_summary,
    })
}

/// Re-validate live `acl_revision`, TTL, and every fact precondition inside GeometerDB, combine
/// with downstream CAS enforcement, sign an [`ActionReceipt`], and persist it to both
/// `audit_chain` and `action_commits`.
pub fn commit_action_outcome(
    ctx: &QueryContext<'_>,
    principal: &PrincipalContext,
    req: &ActionCommitRequest,
) -> Result<ActionCommitResponse, QueryError> {
    if principal.effective.tenant_mismatch || principal.effective.tenant_id != req.tenant_id {
        return Err(QueryError::AclDenied {
            reason_code: "tenant_mismatch".to_string(),
            explanation: format!(
                "principal tenant '{}' does not match action commit tenant '{}'",
                principal.effective.tenant_id, req.tenant_id
            ),
        });
    }
    if req.context_receipt.payload.tenant_id != req.tenant_id {
        return Err(QueryError::InvalidArgument(format!(
            "context_receipt tenant '{}' does not match request tenant '{}'",
            req.context_receipt.payload.tenant_id, req.tenant_id
        )));
    }

    let acl_rev_now = ctx.sql.get_acl_revision(&req.tenant_id)?;
    let erased_subjects = collect_erased_subjects(ctx.sql, ctx.index, &req.tenant_id)?;

    // Re-check every precondition fact against live `facts_eavt` state.
    let mut internal_preconditions_ok = true;
    let mut internal_stale_reasons: Vec<String> = Vec::new();
    let check_as_of = req.context_receipt.payload.as_of;

    for pre in &req.preconditions {
        let Some(live_fact) = ctx.sql.get_fact_by_id(&req.tenant_id, &pre.fact_id)? else {
            internal_preconditions_ok = false;
            internal_stale_reasons.push(format!(
                "precondition fact '{}' ({}:{}) no longer exists",
                pre.fact_id, pre.entity_id, pre.predicate
            ));
            continue;
        };

        if live_fact.erased
            || live_fact
                .subject_id
                .as_deref()
                .is_some_and(|s| erased_subjects.contains(s))
        {
            internal_preconditions_ok = false;
            internal_stale_reasons.push(format!(
                "precondition fact '{}' ({}:{}) was cryptographically erased",
                pre.fact_id, pre.entity_id, pre.predicate
            ));
            continue;
        }

        if live_fact.superseded_at != INFINITY_TS {
            internal_preconditions_ok = false;
            internal_stale_reasons.push(format!(
                "precondition fact '{}' ({}:{}) was superseded at {}",
                pre.fact_id, pre.entity_id, pre.predicate, live_fact.superseded_at
            ));
            continue;
        }

        if live_fact.fact_digest != pre.fact_digest
            || live_fact.valid_from != pre.expected_valid_from
            || live_fact.recorded_at != pre.expected_recorded_at
        {
            internal_preconditions_ok = false;
            internal_stale_reasons.push(format!(
                "precondition fact '{}' ({}:{}) digest or timestamps changed since prepare_action",
                pre.fact_id, pre.entity_id, pre.predicate
            ));
            continue;
        }

        if live_fact.plane == EpistemicPlane::World {
            if let Some(active_world) = ctx.sql.get_active_world_fact(
                &req.tenant_id,
                &pre.entity_id,
                &pre.predicate,
                check_as_of,
            )? {
                if active_world.fact_id != pre.fact_id
                    || active_world.fact_digest != pre.fact_digest
                {
                    internal_preconditions_ok = false;
                    internal_stale_reasons.push(format!(
                        "active world fact for ({}:{}) changed from '{}' to '{}' between prepare and commit",
                        pre.entity_id, pre.predicate, pre.fact_id, active_world.fact_id
                    ));
                }
            }
        }
    }

    let preconditions_matched = internal_preconditions_ok && req.external_cas_succeeded;
    let combined_abort_hint: Option<String> = if !internal_stale_reasons.is_empty() {
        let mut msg = internal_stale_reasons.join("; ");
        if let Some(ref ext) = req.external_abort_reason {
            if !ext.trim().is_empty() {
                msg.push_str("; external: ");
                msg.push_str(ext.trim());
            }
        }
        Some(msg)
    } else {
        req.external_abort_reason.clone()
    };

    let (outcome, abort_reason) = evaluate_action_commit(
        req.acl_revision_prepared,
        acl_rev_now,
        req.valid_until_ms,
        req.committed_at_ms,
        preconditions_matched,
        req.source_enforcement_mode,
        combined_abort_hint.as_deref(),
    );

    let context_receipt_val = serde_json::to_value(&req.context_receipt)?;
    let context_receipt_hash = receipt_envelope_hash(&context_receipt_val)?;
    let context_envelope_str = serde_json::to_string(&req.context_receipt)?;

    let (action_receipt, action_receipt_hash) = {
        let _guard = ctx.audit_lock.lock();
        let prev_receipt_hash = ctx.sql.latest_audit_hash(&req.tenant_id)?;
        let receipt_id = format!("act_{}", Uuid::new_v4().simple());

        let delegated_subject_id = principal
            .effective
            .subject_scope
            .clone()
            .or_else(|| req.context_receipt.payload.delegated_subject_id.clone());

        let payload = ActionReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_ACTION_RECEIPT.to_string(),
            receipt_id: receipt_id.clone(),
            tenant_id: req.tenant_id.clone(),
            principal_id: principal.agent_or_actor.principal_id.clone(),
            delegated_subject_id: delegated_subject_id.clone(),
            action_kind: req.action_kind.clone(),
            target_entity_ids: req.target_entity_ids.clone(),
            context_receipt_id: req.context_receipt.payload.receipt_id.clone(),
            context_receipt_hash: context_receipt_hash.clone(),
            acl_revision_prepared: req.acl_revision_prepared,
            acl_revision_committed: acl_rev_now,
            taxonomy_snapshot_id: req.context_receipt.payload.taxonomy_snapshot_id.clone(),
            memory_snapshot_id: req.context_receipt.payload.memory_snapshot_id.clone(),
            preconditions: req.preconditions.clone(),
            valid_until_ms: req.valid_until_ms,
            committed_at_ms: req.committed_at_ms,
            source_enforcement_mode: req.source_enforcement_mode,
            outcome,
            external_commit_ref: if outcome.is_committed() {
                req.external_commit_ref.clone()
            } else {
                None
            },
            abort_reason: abort_reason.clone(),
            prev_receipt_hash,
            privacy_mode: ctx.privacy_mode.clone(),
        };

        let receipt = sign_action_receipt(payload, ctx.signing_key);
        let envelope_val = serde_json::to_value(&receipt)?;
        let receipt_hash = receipt_envelope_hash(&envelope_val)?;
        let envelope_str = serde_json::to_string(&receipt)?;

        ctx.sql.append_audit_receipt(
            &req.tenant_id,
            &receipt_id,
            KIND_ACTION_RECEIPT,
            &envelope_val,
            req.committed_at_ms,
        )?;

        ctx.sql.insert_action_commit(&StoredActionCommit {
            tenant_id: req.tenant_id.clone(),
            receipt_id: receipt_id.clone(),
            context_receipt_id: req.context_receipt.payload.receipt_id.clone(),
            context_receipt_hash: context_receipt_hash.clone(),
            principal_id: principal.agent_or_actor.principal_id.clone(),
            delegated_subject_id,
            action_kind: req.action_kind.clone(),
            target_entity_ids: req.target_entity_ids.clone(),
            acl_revision_prepared: req.acl_revision_prepared,
            acl_revision_committed: acl_rev_now,
            source_enforcement_mode: req.source_enforcement_mode,
            outcome,
            external_commit_ref: receipt.payload.external_commit_ref.clone(),
            abort_reason: abort_reason.clone(),
            envelope_json: envelope_str,
            context_envelope_json: Some(context_envelope_str),
            committed_at_ms: req.committed_at_ms,
        })?;

        (receipt, receipt_hash)
    };

    let mut warnings = Vec::new();
    let plain_english_verdict = match outcome {
        ActionOutcome::Committed => format!(
            "COMMITTED: Action '{}' passed TTL, ACL revision ({}), {} GeometerDB precondition(s), and downstream CAS enforcement.",
            req.action_kind,
            acl_rev_now,
            req.preconditions.len(),
        ),
        ActionOutcome::CommittedUnconditionalWarning => {
            warnings.push(format!(
                "UNCONDITIONAL TARGET WARNING: Downstream system reported source_enforcement_mode='{}' (no atomic CAS/ETag). GeometerDB preconditions were re-checked, but concurrent mutations inside the downstream system during execution cannot be ruled out.",
                req.source_enforcement_mode.as_str()
            ));
            format!(
                "COMMITTED WITH WARNING: Action '{}' passed GeometerDB checks (ACL revision {}, {} precondition(s)), but the downstream target lacks atomic conditional write enforcement ({}).",
                req.action_kind,
                acl_rev_now,
                req.preconditions.len(),
                req.source_enforcement_mode.as_str(),
            )
        }
        ActionOutcome::AbortedStalePrecondition => format!(
            "ABORTED (STALE PRECONDITION): Action '{}' was blocked because state changed between read and commit: {}",
            req.action_kind,
            abort_reason
                .as_deref()
                .unwrap_or("precondition mismatch"),
        ),
        ActionOutcome::AbortedRevokedAcl => format!(
            "ABORTED (REVOKED ACL): Action '{}' was blocked because tenant ACL/delegation revision changed ({} -> {}).",
            req.action_kind, req.acl_revision_prepared, acl_rev_now,
        ),
        ActionOutcome::AbortedExpired => format!(
            "ABORTED (EXPIRED): Action '{}' authorization expired (committed_at_ms={} > valid_until_ms={}).",
            req.action_kind, req.committed_at_ms, req.valid_until_ms,
        ),
    };

    Ok(ActionCommitResponse {
        action_receipt,
        action_receipt_hash,
        outcome,
        plain_english_verdict,
        warnings,
    })
}

/// Reconstruct a complete plain-English timeline for a persisted [`ActionReceipt`] and its paired
/// [`ContextReceipt`] for sub-second incident investigation (`geometerdb explain-action`).
pub fn explain_action(
    ctx: &QueryContext<'_>,
    tenant_id: &str,
    action_receipt_id: &str,
) -> Result<ActionExplanation, QueryError> {
    let commit = ctx
        .sql
        .get_action_commit(tenant_id, action_receipt_id)?
        .ok_or_else(|| {
            QueryError::NotFound(format!(
                "action commit '{action_receipt_id}' not found in tenant '{tenant_id}'"
            ))
        })?;

    let action_receipt: ActionReceipt = serde_json::from_str(&commit.envelope_json)?;
    let context_receipt: Option<ContextReceipt> = match commit.context_envelope_json {
        Some(ref raw) => Some(serde_json::from_str(raw)?),
        None => ctx
            .sql
            .get_receipt_by_id(tenant_id, &commit.context_receipt_id)?
            .and_then(|entry| serde_json::from_value(entry.envelope_json).ok()),
    };

    let p = &action_receipt.payload;
    let acl_changed = p.acl_revision_prepared != p.acl_revision_committed;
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
                format!("{}:{} (fact={}){}", pre.entity_id, pre.predicate, pre.fact_id, tok)
            })
            .collect();
        timeline.push(format!(
            "2. Preconditions ({}): {}",
            p.preconditions.len(),
            items.join(", ")
        ));
    }

    timeline.push(format!(
        "3. Commit Gate ({}): committed_at_ms={} vs valid_until_ms={}; ACL revision {} -> {}; downstream enforcement='{}'; outcome='{}'{}{}.",
        p.receipt_id,
        p.committed_at_ms,
        p.valid_until_ms,
        p.acl_revision_prepared,
        p.acl_revision_committed,
        p.source_enforcement_mode.as_str(),
        p.outcome.as_str(),
        p.external_commit_ref
            .as_deref()
            .map(|r| format!(" (external_ref={r})"))
            .unwrap_or_default(),
        p.abort_reason
            .as_deref()
            .map(|r| format!(" (reason: {r})"))
            .unwrap_or_default(),
    ));

    if p.outcome == ActionOutcome::CommittedUnconditionalWarning {
        timeline.push(
            "4. Honest Boundary Notice: Downstream system lacked enforced CAS/ETag; GeometerDB verified its own state at commit time, but concurrent downstream changes cannot be proved absent."
                .to_string(),
        );
    }

    let outcome = p.outcome;
    Ok(ActionExplanation {
        action_receipt,
        context_receipt,
        outcome,
        acl_changed_between_read_and_commit: acl_changed,
        precondition_count,
        plain_english_timeline: timeline,
    })
}

fn extract_external_version_token(value: Option<&serde_json::Value>) -> Option<String> {
    let val = value?;
    let tok = val
        .get("external_version_token")
        .or_else(|| val.get("etag"))
        .or_else(|| val.get("version"))?;
    match tok {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
