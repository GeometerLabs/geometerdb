// Purpose: Milestone 1 & Milestone 2 backend-agnostic parity verification suite running identical
//          action-binding, mandatory evidence, ValidityScope, external reconciliation, 7-table
//          erasure, atomic idempotency, concurrent double-commit, and restart BM25 ranking tests
//          against both SQLite (file-backed WAL) and live PostgreSQL RLS (`GEOMETERDB_TEST_POSTGRES_URL`).
// Architectural layer: crates/geometerdb-query (integration & backend parity verification suite).

use std::collections::BTreeMap;
use std::sync::Barrier;

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, Operation, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::action::{
    compute_args_digest, ActionOutcome, ConditionalWriteSupport, ExternalOutcome, RequiredEvidence,
    ValidityScope,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::incremental_snapshot::SnapshotAccumulator;
use geometerdb_core::receipt::verify_erasure_receipt;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::task::{
    derive_proposal_fact_id, derive_proposal_quarantine_id, MergeDisposition, TaskStatus,
};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_core::verify_types::VerifyStatus;
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, ActionReconcileRequest, ClockSource, GeometerDb,
    ProposalInput, QueryError, RecallRequest, ReconciliationResolution,
};
use geometerdb_sql::{
    PostgresPoolConfig, StoredAclGrant, StoredEdge, StoredEntity, StoredEpisode, StoredExperience,
    StoredFact, StoredTaxonomy, SubjectKeyRecord, SubjectKeyStatus, LATEST_SCHEMA_VERSION,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use uuid::Uuid;

const ERASURE_VICTIM_SUBJECT: &str = "subj_parity_victim";
const BM25_QUERY_TOKEN: &str = "beryllium calibration ledger schedule";

fn parity_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[77u8; 32])
}

fn build_parity_taxonomy() -> TaxonomySkeleton {
    TaxonomySkeleton::compile(vec![
        TaxonomyNodeInput {
            node_uuid: "org".into(),
            label: "Org".into(),
            parent_uuid: None,
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "ops".into(),
            label: "Operations".into(),
            parent_uuid: Some("org".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "live_ops".into(),
            label: "Live Ops".into(),
            parent_uuid: Some("ops".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "case_archive".into(),
            label: "Case Archive".into(),
            parent_uuid: Some("ops".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "bm25_branch".into(),
            label: "BM25 Branch".into(),
            parent_uuid: Some("ops".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "restricted_hr".into(),
            label: "Restricted HR".into(),
            parent_uuid: Some("org".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
    ])
    .expect("compile parity taxonomy")
}

#[allow(clippy::too_many_arguments)]
fn make_fact(
    tenant_id: &str,
    fact_id: &str,
    plane: EpistemicPlane,
    entity_id: &str,
    predicate: &str,
    value: Value,
    authority_tier: AuthorityTier,
    sensitivity: Sensitivity,
    subject_id: Option<&str>,
    branch_prefix_hex: Option<String>,
    valid_from: i64,
    valid_to: i64,
    recorded_at: i64,
) -> StoredFact {
    let canonical = serde_json::to_vec(&value).unwrap();
    let ep = "ab".repeat(32);
    let fact_digest = compute_fact_digest(
        tenant_id.as_bytes(),
        fact_id,
        plane,
        predicate,
        authority_tier,
        subject_id,
        &canonical,
        valid_from,
        valid_to,
        &[ep.clone()],
    );
    StoredFact {
        tenant_id: tenant_id.to_string(),
        fact_id: fact_id.to_string(),
        plane,
        entity_id: entity_id.to_string(),
        predicate: predicate.to_string(),
        value_json: Some(value),
        value_cipher: None,
        authority_tier,
        sensitivity,
        subject_id: subject_id.map(str::to_string),
        branch_prefix_hex,
        episode_id: None,
        episode_sha256: Some(ep),
        span_start: Some(0),
        span_end: Some(24),
        extractor_id: Some("parity_suite".to_string()),
        confidence: 1.0,
        valid_from,
        valid_to,
        recorded_at,
        superseded_at: INFINITY_TS,
        fact_digest,
        erased: false,
        search_text: None,
    }
}

fn ops_agent_context(
    tenant_id: &str,
    ops_prefix: PrefixCode,
    hr_prefix: PrefixCode,
) -> PrincipalContext {
    PrincipalContext::single(PrincipalGrant {
        principal_id: "agent_ops_1".into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::AgentRuntime],
        branch_grants: vec![
            BranchGrant {
                rule_id: "allow_ops".into(),
                prefix: ops_prefix,
                branch_label: "Operations".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::Confidential,
                operations: vec![],
            },
            BranchGrant {
                rule_id: "deny_hr".into(),
                prefix: hr_prefix,
                branch_label: "Restricted HR".into(),
                effect: GrantEffect::Deny,
                max_sensitivity: Sensitivity::RestrictedPii,
                operations: vec![],
            },
        ],
        allowed_planes: vec![
            EpistemicPlane::World,
            EpistemicPlane::Experience,
            EpistemicPlane::Observation,
            EpistemicPlane::Opinion,
        ],
        allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
        max_sensitivity: Sensitivity::Confidential,
        subject_scope: None,
    })
}

fn delegated_subject_context(
    tenant_id: &str,
    ops_prefix: PrefixCode,
    hr_prefix: PrefixCode,
    subject_id: &str,
) -> PrincipalContext {
    let agent = ops_agent_context(tenant_id, ops_prefix.clone(), hr_prefix).agent_or_actor;
    let subject_grant = PrincipalGrant {
        principal_id: subject_id.into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::Viewer, Role::AgentRuntime],
        branch_grants: vec![BranchGrant {
            rule_id: "allow_subject_ops".into(),
            prefix: ops_prefix,
            branch_label: "Operations".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::CustomerVisible,
            operations: vec![],
        }],
        allowed_planes: vec![
            EpistemicPlane::World,
            EpistemicPlane::Observation,
            EpistemicPlane::Opinion,
        ],
        allowed_blocks: vec!["active_policy".into()],
        max_sensitivity: Sensitivity::CustomerVisible,
        subject_scope: Some(subject_id.into()),
    };
    PrincipalContext::delegated(agent, subject_grant)
}

fn privacy_officer_context(tenant_id: &str) -> PrincipalContext {
    PrincipalContext::single(PrincipalGrant {
        principal_id: "dpo_parity".into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::PrivacyOfficer],
        branch_grants: vec![BranchGrant {
            rule_id: "dpo_root".into(),
            prefix: PrefixCode::root(),
            branch_label: "Org".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::RestrictedPii,
            operations: vec![],
        }],
        allowed_planes: vec![EpistemicPlane::World],
        allowed_blocks: vec![],
        max_sensitivity: Sensitivity::RestrictedPii,
        subject_scope: None,
    })
}

/// Shared Milestone 1 + Milestone 2 parity verification suite executed identically on SQLite and
/// PostgreSQL RLS backends. Returns the top-1 BM25 fact_id recorded before restart so the caller
/// can close/reopen the backend and verify restart BM25 ranking + erasure parity.
fn run_full_parity_suite(db: &GeometerDb, tenant_id: &str) -> String {
    let pk_hex = db.verifying_key_hex();
    let skel = build_parity_taxonomy();
    let ops_prefix = skel.get("ops").unwrap().prefix.clone();
    let live_ops_prefix = skel.get("live_ops").unwrap().prefix.clone();
    let case_archive_prefix = skel.get("case_archive").unwrap().prefix.clone();
    let bm25_prefix = skel.get("bm25_branch").unwrap().prefix.clone();
    let hr_prefix = skel.get("restricted_hr").unwrap().prefix.clone();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: tenant_id.into(),
            taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skel).unwrap(),
            node_count: skel.nodes().len(),
            created_at: 100,
        })
        .expect("save taxonomy");

    db.store()
        .upsert_acl_grant(&StoredAclGrant {
            tenant_id: tenant_id.into(),
            rule_id: "r_ops_agent".into(),
            principal_id: "agent_ops_1".into(),
            branch_prefix_hex: ops_prefix.to_hex(),
            branch_label: "Operations".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![Operation::ReadFact, Operation::ProposeMemory],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            subject_scope: None,
            revoked_at: None,
            created_at: 100,
        })
        .expect("seed acl grant");

    let agent = ops_agent_context(tenant_id, ops_prefix.clone(), hr_prefix.clone());
    let dpo = privacy_officer_context(tenant_id);

    // -----------------------------------------------------------------------
    // 1. Action Binding & Integrity
    // -----------------------------------------------------------------------
    let bind_fact = make_fact(
        tenant_id,
        "f_bind_cap",
        EpistemicPlane::World,
        "ent_bind_policy",
        "policy.credit_cap",
        json!({"cap": 5000, "etag": "cap-v1"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(ops_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    db.insert_fact(&bind_fact, Some("billing credit cap policy"))
        .expect("insert bind fact");

    let action_args = json!({"amount": 450, "currency": "USD", "account": "acct_bind_1"});
    let expected_args_digest = compute_args_digest(&action_args).unwrap();
    let prep_bind = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("credit cap policy", 2_000),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["ent_bind_policy".into()],
                ttl_ms: 30_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![RequiredEvidence {
                    entity_id: "ent_bind_policy".into(),
                    predicate: "policy.credit_cap".into(),
                    validity_scope: ValidityScope::ExecutionTime,
                    min_authority: Some(AuthorityTier::Supplied),
                }],
                args_json: Some(action_args),
                idempotency_key: Some("idem_bind_1".into()),
                case_as_of: None,
            },
        )
        .expect("prepare bound action");

    // Persisted record exists in prepared_actions.
    let stored_prep = db
        .store()
        .get_prepared_action(tenant_id, &prep_bind.prepared_action_id)
        .expect("get prepared_action")
        .expect("prepared_action persisted");
    assert_eq!(stored_prep.args_digest.as_deref(), Some(expected_args_digest.as_str()));
    assert_eq!(prep_bind.args_digest.as_deref(), Some(expected_args_digest.as_str()));

    // Wrong args_digest rejected.
    let bad_args_err = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_bind.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("tx_bad_args".into()),
            },
            committed_at_ms: 2_500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: Some("00".repeat(32)),
            principal_id: Some("agent_ops_1".into()),
            delegated_subject_id: None,
        })
        .expect_err("wrong args_digest must fail");
    assert!(matches!(bad_args_err, QueryError::InvalidArgument(_)));

    // Wrong principal_id rejected.
    let bad_principal_err = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_bind.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("tx_bad_principal".into()),
            },
            committed_at_ms: 2_500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: Some(expected_args_digest.clone()),
            principal_id: Some("agent_imposter".into()),
            delegated_subject_id: None,
        })
        .expect_err("wrong principal_id must fail");
    assert!(matches!(bad_principal_err, QueryError::Forbidden(_)));

    // Valid commit succeeds with EnforcedCas + ConfirmedCommitted; offline verifier passes.
    let committed = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_bind.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("ledger_tx_bind_1".into()),
            },
            committed_at_ms: 2_500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: Some(expected_args_digest),
            principal_id: Some("agent_ops_1".into()),
            delegated_subject_id: None,
        })
        .expect("valid commit succeeds");
    assert_eq!(committed.outcome, ActionOutcome::Committed);
    assert!(committed.committed);
    assert_eq!(
        committed.action_receipt.payload.prepared_action_id.as_deref(),
        Some(prep_bind.prepared_action_id.as_str())
    );
    let action_json = serde_json::to_string(&committed.action_receipt).unwrap();
    let ctx_json = serde_json::to_string(&prep_bind.context_receipt).unwrap();
    let verify_rep = geometerdb_verify::verify_action_receipt_with_context_json(
        &action_json,
        Some(&ctx_json),
        Some(&pk_hex),
    );
    assert!(
        verify_rep.status.is_verified(),
        "offline verify_action_receipt failed: {:?}",
        verify_rep.failures
    );

    // -----------------------------------------------------------------------
    // 1b. Consistent Prepare Retry & Full Intent-Digest Conflict Detection
    // -----------------------------------------------------------------------
    assert_eq!(
        db.schema_version().expect("schema_version"),
        LATEST_SCHEMA_VERSION
    );
    let retry_pol_v1 = make_fact(
        tenant_id,
        "f_retry_cap_5000",
        EpistemicPlane::World,
        "ent_retry_policy",
        "policy.retry_credit_cap",
        json!({"cap": 5000, "version": "retry-v1"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(ops_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    db.insert_fact(&retry_pol_v1, Some("retry credit cap policy"))
        .expect("insert retry policy v1");

    let retry_prep_req = ActionPrepRequest {
        recall: RecallRequest::action_grade("retry credit cap policy", 2_000),
        action_kind: "billing.retry_credit".into(),
        target_entity_ids: vec!["ent_retry_policy".into()],
        ttl_ms: 30_000,
        source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
        required_evidence: vec![RequiredEvidence {
            entity_id: "ent_retry_policy".into(),
            predicate: "policy.retry_credit_cap".into(),
            validity_scope: ValidityScope::ExecutionTime,
            min_authority: Some(AuthorityTier::Supplied),
        }],
        args_json: Some(json!({"amount": 250})),
        idempotency_key: Some("idem_consistent_retry_1".into()),
        case_as_of: None,
    };
    let prep_retry_1 = db
        .prepare_action(&agent, &retry_prep_req)
        .expect("initial idempotent prepare_action");
    assert!(
        prep_retry_1
            .authorized_facts
            .iter()
            .any(|f| f.fact_id == "f_retry_cap_5000"
                && f.value_json == Some(json!({"cap": 5000, "version": "retry-v1"}))),
        "initial prepare must carry original 5000 policy fact"
    );

    // Supersede policy 5000 -> 9999 AFTER initial prepare_action.
    assert!(db
        .store()
        .supersede_fact(tenant_id, "f_retry_cap_5000", 2_100)
        .expect("supersede retry policy v1"));
    let retry_pol_v2 = make_fact(
        tenant_id,
        "f_retry_cap_9999",
        EpistemicPlane::World,
        "ent_retry_policy",
        "policy.retry_credit_cap",
        json!({"cap": 9999, "version": "retry-v2"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(ops_prefix.to_hex()),
        2_100,
        INFINITY_TS,
        2_100,
    );
    db.insert_fact(&retry_pol_v2, Some("retry credit cap policy"))
        .expect("insert retry policy v2");

    // Retrying with identical intent must replay the exact persisted authorized_facts (5000),
    // preconditions, and context_receipt without mixing newer 9999 policy state.
    let prep_retry_2 = db
        .prepare_action(&agent, &retry_prep_req)
        .expect("consistent idempotent retry prepare_action");
    assert_eq!(
        prep_retry_2.prepared_action_id,
        prep_retry_1.prepared_action_id
    );
    assert_eq!(prep_retry_2.context_receipt, prep_retry_1.context_receipt);
    assert_eq!(prep_retry_2.preconditions, prep_retry_1.preconditions);
    assert_eq!(prep_retry_2.authorized_facts, prep_retry_1.authorized_facts);
    assert!(
        prep_retry_2
            .authorized_facts
            .iter()
            .any(|f| f.fact_id == "f_retry_cap_5000"
                && f.value_json == Some(json!({"cap": 5000, "version": "retry-v1"}))),
        "idempotent prepare retry must preserve original 5000 authorized_facts"
    );
    assert!(
        !prep_retry_2
            .authorized_facts
            .iter()
            .any(|f| f.fact_id == "f_retry_cap_9999"),
        "idempotent prepare retry must not mix newer 9999 policy fact into old preparation"
    );

    // Retrying same idempotency_key with different target_entity_ids must fail with Conflict.
    let mut bad_targets_req = retry_prep_req.clone();
    bad_targets_req.target_entity_ids =
        vec!["ent_retry_policy".into(), "ent_different_target".into()];
    let err_targets_conflict = db
        .prepare_action(&agent, &bad_targets_req)
        .expect_err("mismatched target_entity_ids must return Conflict");
    assert!(
        matches!(err_targets_conflict, QueryError::Conflict(_)),
        "expected QueryError::Conflict, got {err_targets_conflict:?}"
    );

    // Retrying same idempotency_key with different required_evidence must fail with Conflict.
    let mut bad_evidence_req = retry_prep_req;
    bad_evidence_req.required_evidence = vec![];
    let err_ev_conflict = db
        .prepare_action(&agent, &bad_evidence_req)
        .expect_err("mismatched required_evidence must return Conflict");
    assert!(
        matches!(err_ev_conflict, QueryError::Conflict(_)),
        "expected QueryError::Conflict, got {err_ev_conflict:?}"
    );

    // -----------------------------------------------------------------------
    // 2. Mandatory RequiredEvidence Fail-Closed
    // -----------------------------------------------------------------------
    let hr_secret = make_fact(
        tenant_id,
        "f_hr_denied_ev",
        EpistemicPlane::World,
        "ent_hr_secret",
        "hr.exec_bonus_cap",
        json!({"cap": 999999}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(hr_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    db.insert_fact(&hr_secret, None).expect("insert hr secret");

    // 2a. Missing required fact -> MissingRequiredEvidence.
    let err_missing = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("credit cap", 2_000),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["ent_nonexistent".into()],
                ttl_ms: 10_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![RequiredEvidence {
                    entity_id: "ent_nonexistent".into(),
                    predicate: "policy.missing_rule".into(),
                    validity_scope: ValidityScope::ExecutionTime,
                    min_authority: None,
                }],
                args_json: None,
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect_err("missing required evidence must fail closed");
    assert!(matches!(err_missing, QueryError::MissingRequiredEvidence(_)));

    // 2b. Unauthorized (HR-denied) required fact -> MissingRequiredEvidence (no existence leak).
    let err_unauth = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("hr bonus", 2_000),
                action_kind: "hr.payout".into(),
                target_entity_ids: vec!["ent_hr_secret".into()],
                ttl_ms: 10_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![RequiredEvidence {
                    entity_id: "ent_hr_secret".into(),
                    predicate: "hr.exec_bonus_cap".into(),
                    validity_scope: ValidityScope::ExecutionTime,
                    min_authority: None,
                }],
                args_json: None,
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect_err("unauthorized required evidence must fail closed");
    assert!(matches!(err_unauth, QueryError::MissingRequiredEvidence(_)));

    // -----------------------------------------------------------------------
    // 3. Commit-Time Temporal Validity (ExecutionTime vs CaseTime)
    // -----------------------------------------------------------------------
    let t_base: i64 = 50_000;
    let exec_approval = make_fact(
        tenant_id,
        "f_exec_approval",
        EpistemicPlane::World,
        "ent_temp_approval",
        "approval.credit_override",
        json!({"approved": true}),
        AuthorityTier::HumanApproved,
        Sensitivity::CustomerVisible,
        None,
        Some(live_ops_prefix.to_hex()),
        t_base,
        t_base + 500,
        t_base,
    );
    let case_policy = make_fact(
        tenant_id,
        "f_case_policy",
        EpistemicPlane::World,
        "ent_temp_policy",
        "policy.historical_rate",
        json!({"rate": 0.12}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(case_archive_prefix.to_hex()),
        t_base,
        t_base + 500,
        t_base,
    );
    db.insert_fact(&exec_approval, Some("override approval"))
        .expect("insert exec approval");
    db.insert_fact(&case_policy, Some("historical policy rate"))
        .expect("insert case policy");

    // 3a. ExecutionTime approval naturally expires at committed_at_ms = t + 600 -> AbortedStalePrecondition.
    let mut recall_exec = RecallRequest::action_grade("override approval", t_base + 100);
    recall_exec.branch_id = Some("live_ops".into());
    let prep_exec = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: recall_exec,
                action_kind: "billing.override".into(),
                target_entity_ids: vec!["ent_temp_approval".into()],
                ttl_ms: 10_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![RequiredEvidence {
                    entity_id: "ent_temp_approval".into(),
                    predicate: "approval.credit_override".into(),
                    validity_scope: ValidityScope::ExecutionTime,
                    min_authority: Some(AuthorityTier::HumanApproved),
                }],
                args_json: None,
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect("prepare ExecutionTime action");

    let exec_commit = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_exec.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "approval window lapsed".into(),
            },
            committed_at_ms: t_base + 600,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit expired ExecutionTime precondition");
    assert_eq!(exec_commit.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(!exec_commit.committed);
    assert!(exec_commit
        .action_receipt
        .payload
        .abort_reason
        .as_deref()
        .unwrap_or("")
        .contains("precondition_expired_at_execution"));

    // 3b. CaseTime historical policy stays valid at committed_at_ms = t + 600 -> Committed!
    let mut recall_case = RecallRequest::action_grade("historical policy rate", t_base + 100);
    recall_case.branch_id = Some("case_archive".into());
    let prep_case = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: recall_case,
                action_kind: "claims.settle_historical".into(),
                target_entity_ids: vec!["ent_temp_policy".into()],
                ttl_ms: 10_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![RequiredEvidence {
                    entity_id: "ent_temp_policy".into(),
                    predicate: "policy.historical_rate".into(),
                    validity_scope: ValidityScope::CaseTime,
                    min_authority: Some(AuthorityTier::Supplied),
                }],
                args_json: None,
                idempotency_key: None,
                case_as_of: Some(t_base + 100),
            },
        )
        .expect("prepare CaseTime action");

    let case_commit = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_case.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("hist_settlement_42".into()),
            },
            committed_at_ms: t_base + 600,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit CaseTime action");
    assert_eq!(case_commit.outcome, ActionOutcome::Committed);
    assert!(case_commit.committed);

    // 3c. Dual-Scope Evidence Deduplication (CaseTime v1 + ExecutionTime v2 for same (entity, predicate))
    let dual_v1 = make_fact(
        tenant_id,
        "f_dual_pol_v1",
        EpistemicPlane::World,
        "ent_dual_policy",
        "policy.dual_rate",
        json!({"rate": "v1"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(ops_prefix.to_hex()),
        1_000,
        3_000,
        1_000,
    );
    let dual_v2 = make_fact(
        tenant_id,
        "f_dual_pol_v2",
        EpistemicPlane::World,
        "ent_dual_policy",
        "policy.dual_rate",
        json!({"rate": "v2"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(ops_prefix.to_hex()),
        3_000,
        INFINITY_TS,
        3_000,
    );
    db.insert_fact(&dual_v1, Some("dual scope rate policy v1"))
        .expect("insert dual v1");
    db.insert_fact(&dual_v2, Some("dual scope rate policy v2"))
        .expect("insert dual v2");

    let prep_dual = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("dual scope rate policy", 4_000),
                action_kind: "claims.dual_scope_settle".into(),
                target_entity_ids: vec!["ent_dual_policy".into()],
                ttl_ms: 10_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![
                    RequiredEvidence {
                        entity_id: "ent_dual_policy".into(),
                        predicate: "policy.dual_rate".into(),
                        validity_scope: ValidityScope::CaseTime,
                        min_authority: Some(AuthorityTier::Supplied),
                    },
                    RequiredEvidence {
                        entity_id: "ent_dual_policy".into(),
                        predicate: "policy.dual_rate".into(),
                        validity_scope: ValidityScope::ExecutionTime,
                        min_authority: Some(AuthorityTier::Supplied),
                    },
                ],
                args_json: None,
                idempotency_key: None,
                case_as_of: Some(2_000),
            },
        )
        .expect("prepare dual-scope action");
    assert!(
        prep_dual.preconditions.iter().any(|p| {
            p.entity_id == "ent_dual_policy"
                && p.predicate == "policy.dual_rate"
                && p.validity_scope == ValidityScope::CaseTime
                && p.fact_id == "f_dual_pol_v1"
        }),
        "expected CaseTime precondition for f_dual_pol_v1 in {:?}",
        prep_dual.preconditions
    );
    assert!(
        prep_dual.preconditions.iter().any(|p| {
            p.entity_id == "ent_dual_policy"
                && p.predicate == "policy.dual_rate"
                && p.validity_scope == ValidityScope::ExecutionTime
                && p.fact_id == "f_dual_pol_v2"
        }),
        "expected ExecutionTime precondition for f_dual_pol_v2 in {:?}",
        prep_dual.preconditions
    );

    let dual_commit = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_dual.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("dual_tx_1".into()),
            },
            committed_at_ms: 4_500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit dual-scope action");
    assert_eq!(dual_commit.outcome, ActionOutcome::Committed);
    assert!(dual_commit.committed);

    // -----------------------------------------------------------------------
    // 4. External Reconciliation Honesty
    // -----------------------------------------------------------------------
    let prep_recon = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("credit cap policy", 2_000),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["ent_bind_policy".into()],
                ttl_ms: 1_000, // valid_until_ms = 3_000
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![],
                args_json: None,
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect("prepare reconciliation action");

    // External confirms committed AFTER local TTL expired (committed_at_ms = 9_999 > 3_000).
    let recon_commit_req = ActionCommitRequest {
        tenant_id: tenant_id.into(),
        prepared_action_id: prep_recon.prepared_action_id.clone(),
        external_outcome: ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("ext_committed_late_tx".into()),
        },
        committed_at_ms: 9_999,
        received_at_ms: None,
        executed_at_ms: None,
        clock_source: None,
        args_digest: None,
        principal_id: None,
        delegated_subject_id: None,
    };
    let recon_commit = db
        .commit_action(&recon_commit_req)
        .expect("commit reconciliation action");
    assert_eq!(recon_commit.outcome, ActionOutcome::AwaitingReconciliation);
    assert!(!recon_commit.committed);

    let v_recon_action: geometerdb_verify::ActionReceipt =
        serde_json::from_str(&serde_json::to_string(&recon_commit.action_receipt).unwrap())
            .unwrap();
    let v_recon_ctx: geometerdb_verify::ContextReceipt =
        serde_json::from_str(&serde_json::to_string(&prep_recon.context_receipt).unwrap()).unwrap();
    let recon_verify =
        geometerdb_verify::verify_action_receipt(&v_recon_action, Some(&v_recon_ctx));
    assert!(
        recon_verify.status.is_verified(),
        "reconciliation receipt should verify cleanly: {:?}",
        recon_verify.failures
    );
    assert!(
        recon_verify
            .untested_boundaries
            .iter()
            .any(|b| b == "action_outcome_awaiting_external_reconciliation"),
        "expected action_outcome_awaiting_external_reconciliation in {:?}",
        recon_verify.untested_boundaries
    );

    // 4b. Complete Reconciliation Lifecycle: replay commit_action -> reconcile_action -> idempotent
    //     retry -> conflicting retry rejected -> two-event explain_action.
    let recon_commit_replay = db
        .commit_action(&recon_commit_req)
        .expect("retrying commit_action while reconciling replays AwaitingReconciliation");
    assert_eq!(
        recon_commit_replay.outcome,
        ActionOutcome::AwaitingReconciliation
    );
    assert_eq!(
        recon_commit_replay.action_receipt,
        recon_commit.action_receipt
    );
    assert_eq!(recon_commit_replay.audit_seq, recon_commit.audit_seq);

    let reconcile_req = ActionReconcileRequest {
        tenant_id: tenant_id.into(),
        prepared_action_id: prep_recon.prepared_action_id.clone(),
        resolution: ReconciliationResolution::ConfirmedCommitted {
            commit_ref: "billing_settled_42".into(),
        },
        received_at_ms: 10_500,
        executed_at_ms: None,
        clock_source: Some(ClockSource::ServerClock),
        principal_id: Some("agent_ops_1".into()),
        delegated_subject_id: None,
    };
    let reconciled = db
        .reconcile_action(&reconcile_req)
        .expect("reconcile_action confirms settlement");
    assert_eq!(reconciled.outcome, ActionOutcome::Committed);
    assert!(reconciled.committed);
    assert_eq!(
        reconciled.supersedes_receipt_id.as_deref(),
        Some(recon_commit.action_receipt.payload.receipt_id.as_str())
    );
    assert_eq!(
        reconciled
            .action_receipt
            .payload
            .external_commit_ref
            .as_deref(),
        Some("billing_settled_42")
    );

    let v_res_action: geometerdb_verify::ActionReceipt =
        serde_json::from_str(&serde_json::to_string(&reconciled.action_receipt).unwrap()).unwrap();
    let res_verify = geometerdb_verify::verify_action_receipt(&v_res_action, Some(&v_recon_ctx));
    assert_eq!(
        res_verify.status,
        geometerdb_verify::VerifyStatus::ProvedForModel,
        "resolution receipt must verify offline: {:?}",
        res_verify.failures
    );
    assert!(
        res_verify
            .checked_claims
            .iter()
            .any(|c| c == "reconciliation_resolution_supersedes_initial_receipt"),
        "expected reconciliation_resolution_supersedes_initial_receipt in {:?}",
        res_verify.checked_claims
    );

    // Retrying identical reconcile_action is idempotent (exactly 1 resolution receipt, 2 commits total).
    let reconciled_retry = db
        .reconcile_action(&reconcile_req)
        .expect("idempotent retry of reconcile_action");
    assert_eq!(reconciled_retry.action_receipt, reconciled.action_receipt);
    assert_eq!(reconciled_retry.audit_seq, reconciled.audit_seq);
    let recon_commits = db
        .store()
        .list_action_commits_for_prepared_action(tenant_id, &prep_recon.prepared_action_id)
        .expect("list commits for reconciled prepared_action");
    assert_eq!(recon_commits.len(), 2);

    // Retrying with a conflicting resolution must return QueryError::Conflict.
    let recon_conflict = db
        .reconcile_action(&ActionReconcileRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_recon.prepared_action_id.clone(),
            resolution: ReconciliationResolution::ConfirmedAborted {
                reason: "conflicting abort after settlement".into(),
            },
            received_at_ms: 10_600,
            executed_at_ms: None,
            clock_source: Some(ClockSource::ServerClock),
            principal_id: Some("agent_ops_1".into()),
            delegated_subject_id: None,
        })
        .expect_err("conflicting reconciliation resolution must fail with Conflict");
    assert!(
        matches!(recon_conflict, QueryError::Conflict(_)),
        "expected QueryError::Conflict, got {recon_conflict:?}"
    );

    // explain_action by BOTH original receipt ID and prepared_action_id preserves BOTH events.
    for lookup_id in [
        recon_commit.action_receipt.payload.receipt_id.as_str(),
        prep_recon.prepared_action_id.as_str(),
    ] {
        let expl = db
            .explain_action(tenant_id, lookup_id)
            .expect("explain reconciled action");
        assert_eq!(
            expl.related_action_receipts.len(),
            2,
            "explain_action({lookup_id}) must include initial and resolution receipts"
        );
        assert_eq!(
            expl.related_action_receipts[0].payload.outcome,
            ActionOutcome::AwaitingReconciliation
        );
        assert_eq!(
            expl.related_action_receipts[0].payload.receipt_id,
            recon_commit.action_receipt.payload.receipt_id
        );
        assert_eq!(
            expl.related_action_receipts[1].payload.outcome,
            ActionOutcome::Committed
        );
        assert_eq!(
            expl.related_action_receipts[1].payload.receipt_id,
            reconciled.action_receipt.payload.receipt_id
        );
        assert_eq!(
            expl.related_action_receipts[1]
                .payload
                .supersedes_receipt_id
                .as_deref(),
            Some(recon_commit.action_receipt.payload.receipt_id.as_str())
        );
        assert!(
            expl.plain_english_timeline
                .iter()
                .any(|line| line.contains("awaiting_reconciliation")),
            "timeline for {lookup_id} must preserve initial AwaitingReconciliation event: {:?}",
            expl.plain_english_timeline
        );
        assert!(
            expl.plain_english_timeline.iter().any(|line| {
                line.contains("Reconciliation Resolution")
                    && line.contains("billing_settled_42")
                    && line.contains("outcome='committed'")
            }),
            "timeline for {lookup_id} must include linked Committed resolution event: {:?}",
            expl.plain_english_timeline
        );
    }

    // 4c. Server Clock vs. Trusted Connector `executed_at_ms`
    let t_clock: i64 = 60_000;
    let prep_conn = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("credit cap policy", t_clock),
                action_kind: "billing.connector_clock_credit".into(),
                target_entity_ids: vec!["ent_bind_policy".into()],
                ttl_ms: 1_000, // valid_until_ms = t_clock + 1_000
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![],
                args_json: None,
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect("prepare trusted-connector clock action");

    // Reported late at received_at_ms = t_clock + 5_000, but trusted connector executed at t_clock + 500.
    let conn_commit = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_conn.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("conn_ledger_tx_7".into()),
            },
            committed_at_ms: t_clock + 5_000,
            received_at_ms: Some(t_clock + 5_000),
            executed_at_ms: Some(t_clock + 500),
            clock_source: Some(ClockSource::TrustedConnector {
                connector_id: "billing_ledger_v1".into(),
            }),
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit with trusted connector clock");
    assert_eq!(conn_commit.outcome, ActionOutcome::Committed);
    assert!(conn_commit.committed);
    assert_eq!(conn_commit.action_receipt.payload.committed_at_ms, t_clock + 500);
    assert_eq!(
        conn_commit.action_receipt.payload.received_at_ms,
        Some(t_clock + 5_000)
    );
    assert_eq!(
        conn_commit.action_receipt.payload.executed_at_ms,
        Some(t_clock + 500)
    );
    assert_eq!(
        conn_commit.action_receipt.payload.clock_source,
        Some(ClockSource::TrustedConnector {
            connector_id: "billing_ledger_v1".into()
        })
    );

    let v_conn_action: geometerdb_verify::ActionReceipt =
        serde_json::from_str(&serde_json::to_string(&conn_commit.action_receipt).unwrap()).unwrap();
    let v_conn_ctx: geometerdb_verify::ContextReceipt =
        serde_json::from_str(&serde_json::to_string(&prep_conn.context_receipt).unwrap()).unwrap();
    let conn_verify = geometerdb_verify::verify_action_receipt(&v_conn_action, Some(&v_conn_ctx));
    assert_eq!(
        conn_verify.status,
        geometerdb_verify::VerifyStatus::ProvedForModel,
        "trusted connector clock receipt must verify offline: {:?}",
        conn_verify.failures
    );
    assert!(
        conn_verify
            .checked_claims
            .iter()
            .any(|c| c == "action_clock_metadata_valid"),
        "expected action_clock_metadata_valid in {:?}",
        conn_verify.checked_claims
    );
    assert!(
        conn_verify
            .untested_boundaries
            .iter()
            .any(|b| b == "trusted_connector_clock_attestation_not_verified_offline"),
        "expected trusted_connector_clock_attestation_not_verified_offline in {:?}",
        conn_verify.untested_boundaries
    );

    // Same late report under ServerClock (no trusted connector) MUST be treated as AbortedExpired!
    let prep_srv = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("credit cap policy", t_clock),
                action_kind: "billing.server_clock_credit".into(),
                target_entity_ids: vec!["ent_bind_policy".into()],
                ttl_ms: 1_000, // valid_until_ms = t_clock + 1_000
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![],
                args_json: None,
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect("prepare server-clock action");

    let srv_commit = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_srv.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "authorization window expired on server clock".into(),
            },
            committed_at_ms: t_clock + 5_000,
            received_at_ms: Some(t_clock + 5_000),
            executed_at_ms: Some(t_clock + 500),
            clock_source: Some(ClockSource::ServerClock),
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit with server clock");
    assert_eq!(srv_commit.outcome, ActionOutcome::AbortedExpired);
    assert!(!srv_commit.committed);
    assert_eq!(srv_commit.action_receipt.payload.committed_at_ms, t_clock + 5_000);
    assert_eq!(
        srv_commit.action_receipt.payload.received_at_ms,
        Some(t_clock + 5_000)
    );
    assert_eq!(srv_commit.action_receipt.payload.executed_at_ms, None);
    assert_eq!(
        srv_commit.action_receipt.payload.clock_source,
        Some(ClockSource::ServerClock)
    );

    // -----------------------------------------------------------------------
    // 5. Complete 7-Table Subject Erasure
    // -----------------------------------------------------------------------
    let victim = ERASURE_VICTIM_SUBJECT;
    db.store()
        .upsert_subject_key(&SubjectKeyRecord {
            tenant_id: tenant_id.into(),
            subject_id: victim.into(),
            key_epoch: 1,
            wrapped_key: Some(vec![7, 8, 9, 10]),
            status: SubjectKeyStatus::Active,
            created_at: 100,
            destroyed_at: None,
        })
        .expect("seed victim key");

    // 5a. Victim fact with search_text.
    let victim_fact = make_fact(
        tenant_id,
        "f_victim_pii",
        EpistemicPlane::World,
        "ent_victim_profile",
        "customer.email",
        json!("victim@example.test"),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        Some(victim),
        Some(ops_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    db.insert_fact(&victim_fact, Some("unique_victim_erasure_marker_777"))
        .expect("insert victim fact");

    // 5b. Victim edge.
    db.store()
        .insert_edge(&StoredEdge {
            tenant_id: tenant_id.into(),
            edge_id: "e_victim_link".into(),
            src_entity_id: "ent_victim_profile".into(),
            dst_entity_id: "ent_bind_policy".into(),
            relation: "governed_by".into(),
            weight: 1.0,
            fact_id: Some("f_victim_pii".into()),
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some(victim.into()),
            branch_prefix_hex: Some(ops_prefix.to_hex()),
            valid_from: 1_000,
            valid_to: INFINITY_TS,
            recorded_at: 1_000,
            superseded_at: INFINITY_TS,
            erased: false,
        })
        .expect("insert victim edge");

    // 5c. Victim experience_log entry.
    db.store()
        .append_experience(&StoredExperience {
            tenant_id: tenant_id.into(),
            experience_id: "exp_victim_1".into(),
            agent_id: "agent_ops_1".into(),
            session_id: "sess_victim".into(),
            action: "lookup_profile".into(),
            outcome: "ok".into(),
            guard_code: None,
            receipt_digest: None,
            subject_id: Some(victim.into()),
            branch_prefix_hex: Some(ops_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            details_json: Some(json!({"email": "victim@example.test"})),
            recorded_at: 1_500,
            erased: false,
        })
        .expect("append victim experience");

    // 5d. Victim episode.
    db.store()
        .insert_episode(&StoredEpisode {
            tenant_id: tenant_id.into(),
            episode_id: "ep_victim_1".into(),
            episode_sha256: "de".repeat(32),
            source_uri: "ticket://victim/1".into(),
            content_type: "text/plain".into(),
            content_text: Some("Victim transcript containing private details".into()),
            content_cipher: None,
            subject_ids: vec![victim.into()],
            branch_prefix_hex: Some(ops_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at: 1_500,
            erased: false,
        })
        .expect("insert victim episode");

    // 5e. Victim pending task_proposal (open task) + merged & quarantined task_proposals (creating a quarantine item!).
    let victim_ctx =
        delegated_subject_context(tenant_id, ops_prefix.clone(), hr_prefix.clone(), victim);
    let task_victim_open = db.open_task(&victim_ctx, 2_000).expect("open victim task");
    db.propose_write(
        &victim_ctx,
        &task_victim_open.task_id,
        ProposalInput {
            entity_id: "ent_victim_profile".into(),
            predicate: "support.pending_note".into(),
            value_json: json!("pending victim note"),
            plane: EpistemicPlane::Opinion,
            authority_tier: AuthorityTier::UserClaim,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some(victim.into()),
            branch_prefix_hex: Some(ops_prefix.to_hex()),
            episode_sha256: "de".repeat(32),
            span_start: Some(0),
            span_end: Some(15),
            extractor_id: Some("parity_agent".into()),
            confidence: 0.9,
            touches_guarded_predicate: false,
            referenced_fact_ids: vec![],
        },
        2_050,
    )
    .expect("propose pending victim write");

    let task_victim_merged = db
        .open_task(&victim_ctx, 2_100)
        .expect("open victim merged task");
    db.propose_write(
        &victim_ctx,
        &task_victim_merged.task_id,
        ProposalInput {
            entity_id: "ent_victim_profile".into(),
            predicate: "support.merged_note".into(),
            value_json: json!("merged victim note"),
            plane: EpistemicPlane::Opinion,
            authority_tier: AuthorityTier::UserClaim,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some(victim.into()),
            branch_prefix_hex: Some(ops_prefix.to_hex()),
            episode_sha256: "de".repeat(32),
            span_start: Some(0),
            span_end: Some(15),
            extractor_id: Some("parity_agent".into()),
            confidence: 0.9,
            touches_guarded_predicate: false,
            referenced_fact_ids: vec![],
        },
        2_110,
    )
    .expect("propose merged victim note");
    db.propose_write(
        &victim_ctx,
        &task_victim_merged.task_id,
        ProposalInput {
            entity_id: "ent_victim_profile".into(),
            predicate: "billing.victim_credit_override".into(),
            value_json: json!(12000),
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::ExtractedProposed,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some(victim.into()),
            branch_prefix_hex: Some(ops_prefix.to_hex()),
            episode_sha256: "de".repeat(32),
            span_start: Some(0),
            span_end: Some(15),
            extractor_id: Some("parity_agent".into()),
            confidence: 0.88,
            touches_guarded_predicate: true,
            referenced_fact_ids: vec![],
        },
        2_120,
    )
    .expect("propose quarantined victim world write");
    let victim_merge = db
        .merge_task(&victim_ctx, &task_victim_merged.task_id, 2_150, 2_150)
        .expect("merge victim task");
    assert_eq!(victim_merge.status, TaskStatus::PartiallyMerged);
    assert!(victim_merge
        .results
        .iter()
        .any(|r| r.disposition == MergeDisposition::Quarantined && r.quarantine_id.is_some()));

    // 5f. Victim prepared_action.
    let prep_victim = db
        .prepare_action(
            &victim_ctx,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("unique_victim_erasure_marker_777", 2_200),
                action_kind: "support.send_statement".into(),
                target_entity_ids: vec!["ent_victim_profile".into()],
                ttl_ms: 60_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![],
                args_json: Some(json!({"email": "victim@example.test"})),
                idempotency_key: None,
                case_as_of: None,
            },
        )
        .expect("prepare victim action");

    // Confirm residuals are > 0 across tables before erasure.
    let pre_residuals = db
        .store()
        .count_subject_residual_payloads(tenant_id, victim)
        .expect("pre-erasure residuals");
    assert!(pre_residuals.facts > 0);
    assert!(pre_residuals.edges > 0);
    assert!(pre_residuals.experience > 0);
    assert!(pre_residuals.episodes > 0);
    assert!(pre_residuals.task_proposals > 0);
    assert!(pre_residuals.quarantine > 0);
    assert!(pre_residuals.prepared_actions > 0);

    // Execute two-stage cryptographic erasure.
    let erase_rcpt = db
        .forget_subject(&dpo, victim, "gdpr_parity_req_1", 3_000)
        .expect("forget_subject succeeds");
    assert!(erase_rcpt.payload.all_probes_zero());
    assert_eq!(erase_rcpt.payload.key_epoch_destroyed, 1);
    assert_eq!(
        verify_erasure_receipt(&erase_rcpt, Some(&pk_hex)),
        VerifyStatus::ProvedForModel
    );
    let erase_verify = geometerdb_verify::verify_erasure_receipt_json(
        &serde_json::to_string(&erase_rcpt).unwrap(),
        Some(&pk_hex),
    );
    assert!(erase_verify.status.is_verified());

    // Zero residuals across ALL 7 tables!
    let post_residuals = db
        .store()
        .count_subject_residual_payloads(tenant_id, victim)
        .expect("post-erasure residuals");
    assert_eq!(post_residuals.total(), 0, "residual payloads remained: {post_residuals:?}");

    // Subject-scoped recall returns 0 hits.
    let mut victim_recall_req =
        RecallRequest::action_grade("unique_victim_erasure_marker_777", 3_100);
    victim_recall_req.include_global_policies = false;
    let victim_recall = db
        .recall(&victim_ctx, &victim_recall_req)
        .expect("post-erasure recall");
    assert!(victim_recall.facts.is_empty());

    // Erased prepared_action cannot be committed.
    let erased_commit_err = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_victim.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted { commit_ref: None },
            committed_at_ms: 3_200,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect_err("erased prepared action must be forbidden");
    assert!(matches!(erased_commit_err, QueryError::Forbidden(_)));

    // -----------------------------------------------------------------------
    // 6. Crash Recovery & Concurrent Idempotency (commit_action + merge_task)
    // -----------------------------------------------------------------------
    let prep_race = db
        .prepare_action(
            &agent,
            &ActionPrepRequest {
                recall: RecallRequest::action_grade("credit cap policy", 2_000),
                action_kind: "billing.concurrent_credit".into(),
                target_entity_ids: vec!["ent_bind_policy".into()],
                ttl_ms: 60_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                required_evidence: vec![],
                args_json: Some(json!({"amount": 100})),
                idempotency_key: Some("idem_race_1".into()),
                case_as_of: None,
            },
        )
        .expect("prepare race action");

    let race_req = ActionCommitRequest {
        tenant_id: tenant_id.into(),
        prepared_action_id: prep_race.prepared_action_id.clone(),
        external_outcome: ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("race_tx_99".into()),
        },
        committed_at_ms: 2_600,
        received_at_ms: None,
        executed_at_ms: None,
        clock_source: None,
        args_digest: prep_race.args_digest.clone(),
        principal_id: Some("agent_ops_1".into()),
        delegated_subject_id: None,
    };

    // Race two threads calling commit_action concurrently on the same prepared_action_id!
    let barrier = Barrier::new(2);
    let (r1, r2) = std::thread::scope(|s| {
        let h1 = s.spawn(|| {
            barrier.wait();
            db.commit_action(&race_req).expect("thread 1 commit")
        });
        let h2 = s.spawn(|| {
            barrier.wait();
            db.commit_action(&race_req).expect("thread 2 commit")
        });
        (h1.join().unwrap(), h2.join().unwrap())
    });
    assert_eq!(r1.action_receipt, r2.action_receipt);
    assert_eq!(r1.audit_seq, r2.audit_seq);
    assert_eq!(r1.outcome, ActionOutcome::Committed);

    // Retry sequentially a third time -> identical ActionReceipt and audit_seq.
    let r3 = db.commit_action(&race_req).expect("retry 3 commit");
    assert_eq!(r3.action_receipt, r1.action_receipt);
    assert_eq!(r3.audit_seq, r1.audit_seq);

    // Confirm exactly ONE audit_chain entry exists for prep_race.prepared_action_id.
    let race_audit_entries: Vec<_> = db
        .store()
        .list_audit_chain(tenant_id)
        .expect("list audit_chain")
        .into_iter()
        .filter(|e| {
            e.envelope_json
                .get("payload")
                .and_then(|p| p.get("prepared_action_id"))
                .and_then(Value::as_str)
                == Some(prep_race.prepared_action_id.as_str())
        })
        .collect();
    assert_eq!(
        race_audit_entries.len(),
        1,
        "concurrent + retried commit_action must write exactly 1 audit_chain entry"
    );

    // Retrying merge_task twice produces deterministic fact_id and zero duplicate facts.
    let task_idem = db.open_task(&agent, 4_000).expect("open idempotent task");
    let prop_ok = db
        .propose_write(
            &agent,
            &task_idem.task_id,
            ProposalInput {
                entity_id: "ent_idem_note".into(),
                predicate: "ops.idempotent_note".into(),
                value_json: json!("deterministic merge payload"),
                plane: EpistemicPlane::Opinion,
                authority_tier: AuthorityTier::UserClaim,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: None,
                branch_prefix_hex: Some(ops_prefix.to_hex()),
                episode_sha256: "ef".repeat(32),
                span_start: Some(0),
                span_end: Some(20),
                extractor_id: Some("parity_agent".into()),
                confidence: 0.95,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec![],
            },
            4_010,
        )
        .expect("propose ok note");
    let prop_q = db
        .propose_write(
            &agent,
            &task_idem.task_id,
            ProposalInput {
                entity_id: "ent_idem_note".into(),
                predicate: "policy.cannot_overwrite_world".into(),
                value_json: json!(12345),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: None,
                branch_prefix_hex: Some(ops_prefix.to_hex()),
                episode_sha256: "ef".repeat(32),
                span_start: Some(0),
                span_end: Some(20),
                extractor_id: Some("parity_agent".into()),
                confidence: 0.9,
                touches_guarded_predicate: true,
                referenced_fact_ids: vec![],
            },
            4_020,
        )
        .expect("propose quarantined write");

    let expected_fact_id =
        derive_proposal_fact_id(tenant_id, &task_idem.task_id, &prop_ok.proposal_id);
    let expected_quarantine_id =
        derive_proposal_quarantine_id(tenant_id, &task_idem.task_id, &prop_q.proposal_id);

    let merge_1 = db
        .merge_task(&agent, &task_idem.task_id, 4_050, 4_050)
        .expect("first merge_task");
    let merge_2 = db
        .merge_task(&agent, &task_idem.task_id, 4_050, 4_060)
        .expect("second idempotent merge_task");
    assert_eq!(merge_1.status, TaskStatus::PartiallyMerged);
    assert_eq!(merge_1.status, merge_2.status);
    assert_eq!(merge_1.results, merge_2.results);

    let ok_res = merge_2
        .results
        .iter()
        .find(|r| r.proposal_id == prop_ok.proposal_id)
        .unwrap();
    assert_eq!(ok_res.created_fact_id.as_deref(), Some(expected_fact_id.as_str()));
    let q_res = merge_2
        .results
        .iter()
        .find(|r| r.proposal_id == prop_q.proposal_id)
        .unwrap();
    assert_eq!(q_res.quarantine_id.as_deref(), Some(expected_quarantine_id.as_str()));

    let matching_facts = db
        .store()
        .query_facts(
            tenant_id,
            &geometerdb_sql::FactQueryFilter {
                entity_id: Some("ent_idem_note".into()),
                predicate: Some("ops.idempotent_note".into()),
                ..geometerdb_sql::FactQueryFilter::live(4_100)
            },
        )
        .expect("query idempotent merged facts");
    assert_eq!(matching_facts.len(), 1, "retry must create zero duplicate facts");

    // -----------------------------------------------------------------------
    // 7. Seed Restart BM25 Ranking Parity Facts & Record Pre-Restart Top Hit
    //    (Give the BM25-matching fact the lexicographically *larger* fact_id
    //    `f_bm25_zeta` so alphabetical tie-breaking can never mask a missing
    //    BM25 hydration!)
    // -----------------------------------------------------------------------
    let bm25_alpha = make_fact(
        tenant_id,
        "f_bm25_alpha",
        EpistemicPlane::World,
        "ent_bm25_1",
        "ops.note",
        json!({"label": "entry-one"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(bm25_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    let bm25_zeta = make_fact(
        tenant_id,
        "f_bm25_zeta",
        EpistemicPlane::World,
        "ent_bm25_2",
        "ops.note",
        json!({"label": "entry-two"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(bm25_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    db.insert_fact(&bm25_alpha, Some("standard ledger fallback entry"))
        .expect("insert bm25 alpha");
    db.insert_fact(&bm25_zeta, Some(BM25_QUERY_TOKEN))
        .expect("insert bm25 zeta");

    for (eid, name) in [
        ("ent_bm25_1", "BM25 Entity Alpha"),
        ("ent_bm25_2", "BM25 Entity Zeta"),
    ] {
        db.store()
            .upsert_entity(&StoredEntity {
                tenant_id: tenant_id.into(),
                entity_id: eid.into(),
                canonical_name: name.into(),
                aliases: vec![],
                taxonomy_node_uuid: Some("bm25_branch".into()),
                branch_prefix_hex: Some(bm25_prefix.to_hex()),
                entity_kind: "record".into(),
                created_at: 100,
            })
            .expect("upsert bm25 entity");
    }

    let mut bm25_req = RecallRequest::action_grade(BM25_QUERY_TOKEN, 5_000);
    bm25_req.branch_id = Some("bm25_branch".into());
    let pre_restart = db.recall(&agent, &bm25_req).expect("pre-restart bm25 recall");
    assert_eq!(pre_restart.facts.len(), 2);
    assert_eq!(pre_restart.facts[0].fact_id, "f_bm25_zeta");
    assert!(pre_restart.facts[0].bm25_score > 0.0);

    pre_restart.facts[0].fact_id.clone()
}

fn verify_post_restart_parity(db: &GeometerDb, tenant_id: &str, expected_top_hit: &str) {
    let skel = build_parity_taxonomy();
    let ops_prefix = skel.get("ops").unwrap().prefix.clone();
    let hr_prefix = skel.get("restricted_hr").unwrap().prefix.clone();
    let agent = ops_agent_context(tenant_id, ops_prefix.clone(), hr_prefix.clone());
    let victim_ctx = delegated_subject_context(
        tenant_id,
        ops_prefix,
        hr_prefix,
        ERASURE_VICTIM_SUBJECT,
    );

    // NO manual hydrate helper is called here — auto-hydration must reproduce identical top-1 ranking!
    let mut bm25_req = RecallRequest::action_grade(BM25_QUERY_TOKEN, 5_000);
    bm25_req.branch_id = Some("bm25_branch".into());
    let post_restart = db
        .recall(&agent, &bm25_req)
        .expect("post-restart bm25 recall");
    assert_eq!(post_restart.facts.len(), 2);
    assert_eq!(
        post_restart.facts[0].fact_id, expected_top_hit,
        "post-restart top-1 BM25 hit must match pre-restart top-1 hit without manual hydration"
    );
    assert!(
        post_restart.facts[0].bm25_score > 0.0,
        "persisted search_text must be re-indexed into BM25 on reopen"
    );

    let readiness = db.index_readiness(tenant_id);
    assert!(readiness.hydrated);
    assert!(readiness.bm25_doc_count >= 2);

    // Post-reopen erasure verification: residual count remains 0 and recall returns 0 hits.
    let residuals = db
        .store()
        .count_subject_residual_payloads(tenant_id, ERASURE_VICTIM_SUBJECT)
        .expect("post-restart residual check");
    assert_eq!(residuals.total(), 0);

    let mut victim_recall_req =
        RecallRequest::action_grade("unique_victim_erasure_marker_777", 5_100);
    victim_recall_req.include_global_policies = false;
    let victim_post = db
        .recall(&victim_ctx, &victim_recall_req)
        .expect("post-restart victim recall");
    assert!(victim_post.facts.is_empty());
}

/// Backend-agnostic multi-replica BM25 freshness and erasure synchronization suite.
///
/// Verifies that writes, supersedes, and subject erasures committed on `replica_a` become
/// immediately visible on an already-warm `replica_b` without restarting `replica_b` or calling
/// any manual `hydrate_bm25_for_tenant` helper.
fn run_multi_replica_freshness_suite(
    replica_a: &GeometerDb,
    replica_b: &GeometerDb,
    tenant_id: &str,
) {
    let skel = build_parity_taxonomy();
    let ops_prefix = skel.get("ops").unwrap().prefix.clone();
    let hr_prefix = skel.get("restricted_hr").unwrap().prefix.clone();
    let subject_id = "subj_multi_1";

    // 1. Seed taxonomy, ACL grant, and active subject key on replica_a.
    replica_a
        .store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: tenant_id.into(),
            taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skel).unwrap(),
            node_count: skel.nodes().len(),
            created_at: 100,
        })
        .expect("save multi-replica taxonomy");

    replica_a
        .store()
        .upsert_acl_grant(&StoredAclGrant {
            tenant_id: tenant_id.into(),
            rule_id: "r_multi_ops_agent".into(),
            principal_id: "agent_ops_1".into(),
            branch_prefix_hex: ops_prefix.to_hex(),
            branch_label: "Operations".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![Operation::ReadFact, Operation::ProposeMemory],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            subject_scope: None,
            revoked_at: None,
            created_at: 100,
        })
        .expect("seed multi-replica acl grant");

    replica_a
        .store()
        .upsert_subject_key(&SubjectKeyRecord {
            tenant_id: tenant_id.into(),
            subject_id: subject_id.into(),
            key_epoch: 1,
            wrapped_key: Some(vec![11, 22, 33, 44]),
            status: SubjectKeyStatus::Active,
            created_at: 100,
            destroyed_at: None,
        })
        .expect("seed multi-replica subject key");

    let agent = ops_agent_context(tenant_id, ops_prefix.clone(), hr_prefix.clone());
    let subject_ctx =
        delegated_subject_context(tenant_id, ops_prefix.clone(), hr_prefix, subject_id);
    let admin = privacy_officer_context(tenant_id);

    // 2. Warm replica_b so its tenant_sync_tokens map is already populated for tenant_id.
    let warm_recall = replica_b
        .recall(
            &agent,
            &RecallRequest::action_grade("cobalt meridian quota", 1_500),
        )
        .expect("initial warm recall on replica_b");
    assert!(warm_recall.facts.is_empty());
    assert!(
        replica_b.index_readiness(tenant_id).hydrated,
        "replica_b must record hydration token after initial warm recall"
    );

    // 3. Insert f_v1 with unique lexical token on replica_a.
    let f_v1 = make_fact(
        tenant_id,
        "f_v1",
        EpistemicPlane::World,
        "ent_multi_quota",
        "policy.multi_quota",
        json!({"quota": 100, "rev": "v1"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        Some(subject_id),
        Some(ops_prefix.to_hex()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    replica_a
        .insert_fact(&f_v1, Some("cobalt meridian quota"))
        .expect("insert f_v1 on replica_a");

    // 4. Immediately recall on replica_b without restart or manual hydration -> returns f_v1.
    let after_v1 = replica_b
        .recall(
            &agent,
            &RecallRequest::action_grade("cobalt meridian quota", 2_000),
        )
        .expect("recall f_v1 on replica_b");
    assert!(
        after_v1
            .facts
            .iter()
            .any(|f| f.fact_id == "f_v1" && f.bm25_score > 0.0),
        "replica_b must auto-sync BM25 and return f_v1: {:?}",
        after_v1.facts
    );

    // 5. Supersede f_v1 and insert f_v2 with "titanium aurora quota" on replica_a ->
    //    immediately recall on replica_b -> f_v2 returned, superseded f_v1 evicted.
    assert!(
        replica_a
            .store()
            .supersede_fact(tenant_id, "f_v1", 2_500)
            .expect("supersede f_v1 on replica_a")
    );
    let f_v2 = make_fact(
        tenant_id,
        "f_v2",
        EpistemicPlane::World,
        "ent_multi_quota",
        "policy.multi_quota",
        json!({"quota": 250, "rev": "v2"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        Some(subject_id),
        Some(ops_prefix.to_hex()),
        2_500,
        INFINITY_TS,
        2_500,
    );
    replica_a
        .insert_fact(&f_v2, Some("titanium aurora quota"))
        .expect("insert f_v2 on replica_a");

    let after_v2 = replica_b
        .recall(
            &agent,
            &RecallRequest::action_grade("titanium aurora quota", 3_000),
        )
        .expect("recall f_v2 on replica_b");
    assert!(
        after_v2
            .facts
            .iter()
            .any(|f| f.fact_id == "f_v2" && f.bm25_score > 0.0),
        "replica_b must auto-sync and return f_v2: {:?}",
        after_v2.facts
    );
    assert!(
        !after_v2.facts.iter().any(|f| f.fact_id == "f_v1"),
        "replica_b must not return superseded f_v1: {:?}",
        after_v2.facts
    );

    let stale_v1_recall = replica_b
        .recall(
            &agent,
            &RecallRequest::action_grade("cobalt meridian quota", 3_000),
        )
        .expect("recall old lexical token on replica_b");
    assert!(
        !stale_v1_recall.facts.iter().any(|f| f.fact_id == "f_v1"),
        "superseded f_v1 must not be returned when querying its old token: {:?}",
        stale_v1_recall.facts
    );
    assert!(
        replica_b
            .index()
            .read()
            .query_bm25(tenant_id, "cobalt meridian", 10)
            .is_empty(),
        "stale superseded BM25 document f_v1 must be cleared on replica_b"
    );

    // 6. Forget subject on replica_a -> immediately recall on replica_b -> zero hits & erased mask synced.
    let erase_rcpt = replica_a
        .forget_subject(&admin, subject_id, "replica-gdpr", 3_500)
        .expect("forget_subject on replica_a");
    assert!(erase_rcpt.payload.all_probes_zero());
    assert_eq!(erase_rcpt.payload.key_epoch_destroyed, 1);

    let post_erase_agent = replica_b
        .recall(
            &agent,
            &RecallRequest::action_grade("titanium aurora quota", 4_000),
        )
        .expect("post-erasure agent recall on replica_b");
    assert!(
        post_erase_agent.facts.is_empty(),
        "replica_b must return zero hits for erased subject's fact: {:?}",
        post_erase_agent.facts
    );

    let mut post_erase_subj_req = RecallRequest::action_grade(subject_id, 4_000);
    post_erase_subj_req.include_global_policies = false;
    let post_erase_subj = replica_b
        .recall(&subject_ctx, &post_erase_subj_req)
        .expect("post-erasure subject recall on replica_b");
    assert!(
        post_erase_subj.facts.is_empty(),
        "replica_b must return zero hits for erased subject_id: {:?}",
        post_erase_subj.facts
    );
    assert!(
        replica_b
            .index()
            .read()
            .erased_subjects()
            .is_erased(tenant_id, subject_id),
        "replica_b must synchronize ErasedSubjects tombstone mask after cross-replica erasure"
    );
    assert!(
        replica_b
            .index()
            .read()
            .query_bm25(tenant_id, "titanium aurora quota", 10)
            .is_empty(),
        "replica_b BM25 index must have zero hits for forgotten subject"
    );
}

#[test]
fn sqlite_full_backend_parity() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db_path = dir.path().join("parity.sqlite");
    let tenant_id = "t_parity_sqlite";

    let expected_top_hit = {
        let db = GeometerDb::open_sqlite(&db_path, parity_signing_key())
            .expect("open file-backed sqlite GeometerDb");
        run_full_parity_suite(&db, tenant_id)
    };

    // Reopen cold from disk without calling any manual hydration method.
    let reopened = GeometerDb::open_sqlite(&db_path, parity_signing_key())
        .expect("reopen file-backed sqlite GeometerDb");
    assert!(
        reopened.index_readiness(tenant_id).hydrated,
        "SQLite open_sqlite must auto-hydrate persisted tenants on open"
    );
    verify_post_restart_parity(&reopened, tenant_id, &expected_top_hit);
}

#[test]
fn sqlite_multi_replica_freshness_and_erasure_sync() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db_path = dir.path().join("multi_replica.sqlite");
    let tenant_id = "t_multi_replica_sqlite";

    let replica_a = GeometerDb::open_sqlite(&db_path, parity_signing_key())
        .expect("open SQLite replica_a");
    let replica_b = GeometerDb::open_sqlite(&db_path, parity_signing_key())
        .expect("open SQLite replica_b");

    run_multi_replica_freshness_suite(&replica_a, &replica_b, tenant_id);
}

#[test]
fn postgres_full_backend_parity() {
    let Ok(url) = std::env::var("GEOMETERDB_TEST_POSTGRES_URL") else {
        eprintln!(
            "Skipping postgres_full_backend_parity: set GEOMETERDB_TEST_POSTGRES_URL to run live PostgreSQL RLS parity checks."
        );
        return;
    };

    let tenant_id = format!("t_parity_pg_{}", Uuid::new_v4().simple());

    let expected_top_hit = {
        let db = GeometerDb::open_postgres(&url, parity_signing_key())
            .expect("connect PostgreSQL RLS GeometerDb");
        run_full_parity_suite(&db, &tenant_id)
    };

    // Reconnect fresh without calling any manual hydration helper (lazy RLS hydration on first access).
    let reconnected = GeometerDb::open_postgres(&url, parity_signing_key())
        .expect("reconnect PostgreSQL RLS GeometerDb");
    verify_post_restart_parity(&reconnected, &tenant_id, &expected_top_hit);

    // Multi-replica freshness & erasure synchronization across two independent Postgres handles.
    let replica_b = GeometerDb::open_postgres(&url, parity_signing_key())
        .expect("connect second PostgreSQL RLS GeometerDb replica");
    let multi_tenant_id = format!("t_multi_pg_{}", Uuid::new_v4().simple());
    run_multi_replica_freshness_suite(&reconnected, &replica_b, &multi_tenant_id);
}

#[test]
fn postgres_pooled_concurrent_rls_isolation() {
    let Ok(url) = std::env::var("GEOMETERDB_TEST_POSTGRES_URL") else {
        eprintln!(
            "Skipping postgres_pooled_concurrent_rls_isolation: set GEOMETERDB_TEST_POSTGRES_URL to run live pooled PostgreSQL RLS isolation checks."
        );
        return;
    };

    let db = GeometerDb::open_postgres_with_config(
        &url,
        PostgresPoolConfig {
            max_connections: 8,
            ..Default::default()
        },
        parity_signing_key(),
    )
    .expect("open pooled PostgreSQL RLS GeometerDb");

    let skel = build_parity_taxonomy();
    let ops_prefix = skel.get("ops").unwrap().prefix.clone();
    let hr_prefix = skel.get("restricted_hr").unwrap().prefix.clone();
    let run_tag = Uuid::new_v4().simple().to_string();
    let tenants: Vec<String> = (0..4)
        .map(|i| format!("t_pool_{i}_{run_tag}"))
        .collect();

    for tenant_id in &tenants {
        db.store()
            .save_taxonomy(&StoredTaxonomy {
                tenant_id: tenant_id.clone(),
                taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
                skeleton_json: serde_json::to_string(&skel).unwrap(),
                node_count: skel.nodes().len(),
                created_at: 100,
            })
            .expect("seed pool tenant taxonomy");

        db.store()
            .upsert_acl_grant(&StoredAclGrant {
                tenant_id: tenant_id.clone(),
                rule_id: "r_pool_ops".into(),
                principal_id: "agent_ops_1".into(),
                branch_prefix_hex: ops_prefix.to_hex(),
                branch_label: "Operations".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::Confidential,
                operations: vec![Operation::ReadFact, Operation::ProposeMemory],
                roles: vec![Role::AgentRuntime],
                allowed_planes: vec![
                    EpistemicPlane::World,
                    EpistemicPlane::Observation,
                    EpistemicPlane::Opinion,
                ],
                allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
                subject_scope: None,
                revoked_at: None,
                created_at: 100,
            })
            .expect("seed pool tenant acl grant");
    }

    // Spawn 8 threads across 4 distinct tenants behind a Barrier:
    // - 4 writer threads (workers 0..4, one per tenant) execute concurrent insert_fact + recall.
    // - 4 reader threads (workers 4..8, one per tenant) execute concurrent recall against the same
    //   pooled connections using a shared lexical token ("shared_pool_rls_token") to verify zero
    //   cross-tenant leakage.
    let rounds = 3usize;
    let barrier = Barrier::new(8);
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(8);
        for worker_idx in 0..8 {
            let tenant_idx = worker_idx % 4;
            let tenant_id = &tenants[tenant_idx];
            let ops_p = ops_prefix.clone();
            let hr_p = hr_prefix.clone();
            let db_ref = &db;
            let barrier_ref = &barrier;
            handles.push(s.spawn(move || {
                let agent = ops_agent_context(tenant_id, ops_p.clone(), hr_p);
                let expected_prefix = format!("f_pool_t{tenant_idx}_");
                barrier_ref.wait();

                if worker_idx < 4 {
                    for round in 0..rounds {
                        let fact_id = format!("f_pool_t{tenant_idx}_w{worker_idx}_r{round}");
                        let search_text = format!(
                            "shared_pool_rls_token tenant_scope_{tenant_idx} worker_{worker_idx}_r{round}"
                        );
                        let fact = make_fact(
                            tenant_id,
                            &fact_id,
                            EpistemicPlane::World,
                            &format!("ent_pool_t{tenant_idx}_r{round}"),
                            "pool.isolation_marker",
                            json!({
                                "tenant": tenant_id,
                                "tenant_idx": tenant_idx,
                                "worker": worker_idx,
                                "round": round,
                            }),
                            AuthorityTier::Supplied,
                            Sensitivity::CustomerVisible,
                            None,
                            Some(ops_p.to_hex()),
                            1_000 + round as i64,
                            INFINITY_TS,
                            1_000 + round as i64,
                        );
                        db_ref
                            .insert_fact(&fact, Some(&search_text))
                            .expect("pooled concurrent insert_fact");

                        let mut req = RecallRequest::action_grade(
                            &format!("shared_pool_rls_token worker_{worker_idx}_r{round}"),
                            5_000,
                        );
                        req.top_k = 32;
                        let resp = db_ref
                            .recall(&agent, &req)
                            .expect("pooled concurrent writer recall");
                        assert!(
                            resp.facts.iter().any(|h| h.fact_id == fact_id),
                            "tenant {tenant_id} writer must observe its own fact {fact_id}: {:?}",
                            resp.facts
                        );
                        for hit in &resp.facts {
                            assert!(
                                hit.fact_id.starts_with(&expected_prefix),
                                "cross-tenant fact_id leak for {tenant_id}: got {}",
                                hit.fact_id
                            );
                            assert_eq!(
                                hit.value.get("tenant").and_then(Value::as_str),
                                Some(tenant_id.as_str()),
                                "cross-tenant value leak for {tenant_id}: got {:?}",
                                hit.value
                            );
                        }
                    }
                } else {
                    for _ in 0..rounds {
                        let mut req =
                            RecallRequest::action_grade("shared_pool_rls_token", 5_000);
                        req.top_k = 32;
                        let resp = db_ref
                            .recall(&agent, &req)
                            .expect("pooled concurrent reader recall");
                        for hit in &resp.facts {
                            assert!(
                                hit.fact_id.starts_with(&expected_prefix),
                                "cross-tenant fact_id leak on reader for {tenant_id}: got {}",
                                hit.fact_id
                            );
                            assert_eq!(
                                hit.value.get("tenant").and_then(Value::as_str),
                                Some(tenant_id.as_str()),
                                "cross-tenant value leak on reader for {tenant_id}: got {:?}",
                                hit.value
                            );
                        }
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("pooled RLS worker thread panicked");
        }
    });

    // Final verification: each tenant observes all of its own facts and zero foreign facts.
    for (tenant_idx, tenant_id) in tenants.iter().enumerate() {
        let agent = ops_agent_context(tenant_id, ops_prefix.clone(), hr_prefix.clone());
        let expected_prefix = format!("f_pool_t{tenant_idx}_");
        let mut req = RecallRequest::action_grade("shared_pool_rls_token", 5_000);
        req.top_k = 32;
        let resp = db
            .recall(&agent, &req)
            .expect("final pooled tenant isolation recall");
        assert_eq!(
            resp.facts.len(),
            rounds,
            "tenant {tenant_id} must observe exactly {rounds} own facts, got {:?}",
            resp.facts
        );
        for hit in &resp.facts {
            assert!(hit.fact_id.starts_with(&expected_prefix));
            assert_eq!(
                hit.value.get("tenant").and_then(Value::as_str),
                Some(tenant_id.as_str())
            );
        }
    }

    let stats = db
        .pool_stats()
        .expect("Postgres-backed GeometerDb must expose pool_stats");
    assert_eq!(stats.max_connections, 8);
    assert!(
        stats.total_connects >= 1,
        "expected at least 1 established pool connection, got {stats:?}"
    );
}

#[test]
fn sqlite_previous_release_efdcebc_upgrade_parity() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let db_path = dir.path().join("legacy_efdcebc_v0_1_0.sqlite");
    let tenant_id = "t_legacy_efdcebc";
    let legacy_victim = "subj_legacy_victim";
    let skel = build_parity_taxonomy();
    let ops_prefix = skel.get("ops").unwrap().prefix.clone();
    let hr_prefix = skel.get("restricted_hr").unwrap().prefix.clone();
    let ops_hex = ops_prefix.to_hex();

    let legacy_pol_fact = make_fact(
        tenant_id,
        "f_legacy_policy",
        EpistemicPlane::World,
        "ent_legacy_policy",
        "policy.legacy_cap",
        json!({"cap": 3000, "etag": "legacy-v1"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(ops_hex.clone()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    let legacy_subj_fact = make_fact(
        tenant_id,
        "f_legacy_victim",
        EpistemicPlane::World,
        "ent_legacy_victim",
        "customer.legacy_email",
        json!({"email": "legacy@example.test"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        Some(legacy_victim),
        Some(ops_hex.clone()),
        1_000,
        INFINITY_TS,
        1_000,
    );
    let base_snap_root = SnapshotAccumulator::from_active_facts([
        (
            legacy_pol_fact.fact_id.as_str(),
            legacy_pol_fact.fact_digest.as_str(),
        ),
        (
            legacy_subj_fact.fact_id.as_str(),
            legacy_subj_fact.fact_digest.as_str(),
        ),
    ])
    .root(&skel.taxonomy_snapshot_id);

    // 1. Create an authentic populated v0.1.0-alpha (`efdcebc`) 16-table SQLite database
    //    (zero v2/v3 columns, zero `schema_migrations`, zero `prepared_actions`).
    {
        let conn = Connection::open(&db_path).expect("create raw legacy sqlite");
        conn.execute_batch(geometerdb_sql::schema::SQLITE_MIGRATION_V1_SQL)
            .expect("apply v1 efdcebc schema");

        conn.execute(
            "INSERT INTO taxonomies (tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                tenant_id,
                skel.taxonomy_snapshot_id,
                serde_json::to_string(&skel).unwrap(),
                skel.nodes().len() as i64,
                100i64,
            ],
        )
        .expect("seed v1 taxonomy");

        conn.execute(
            "INSERT INTO acl_grants (
                tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                effect, max_sensitivity, operations_json, roles_json,
                allowed_planes_json, allowed_blocks_json, subject_scope,
                revoked_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                tenant_id,
                "r_legacy_ops",
                "agent_ops_1",
                ops_hex,
                "Operations",
                "allow",
                i64::from(Sensitivity::Confidential.rank()),
                serde_json::to_string(&vec![Operation::ReadFact, Operation::ProposeMemory])
                    .unwrap(),
                serde_json::to_string(&vec![Role::AgentRuntime]).unwrap(),
                serde_json::to_string(&vec![
                    EpistemicPlane::World,
                    EpistemicPlane::Observation,
                    EpistemicPlane::Opinion,
                ])
                .unwrap(),
                serde_json::to_string(&vec!["active_policy", "working_notes"]).unwrap(),
                Option::<String>::None,
                Option::<i64>::None,
                100i64,
            ],
        )
        .expect("seed v1 acl_grant");

        conn.execute(
            "INSERT INTO acl_revisions (tenant_id, acl_revision, updated_at) VALUES (?1, ?2, ?3)",
            params![tenant_id, 1i64, 100i64],
        )
        .expect("seed v1 acl_revision");

        for (eid, name) in [
            ("ent_legacy_policy", "Legacy Policy"),
            ("ent_legacy_victim", "Legacy Victim"),
        ] {
            conn.execute(
                "INSERT INTO entities (
                    tenant_id, entity_id, canonical_name, aliases_json,
                    taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    tenant_id,
                    eid,
                    name,
                    "[]",
                    Some("ops"),
                    Some(ops_hex.as_str()),
                    "record",
                    100i64,
                ],
            )
            .expect("seed v1 entity");
        }

        for fact in [&legacy_pol_fact, &legacy_subj_fact] {
            conn.execute(
                "INSERT INTO facts_eavt (
                    tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14, ?15, ?16,
                    ?17, ?18, ?19, ?20, ?21,
                    ?22, ?23
                 )",
                params![
                    fact.tenant_id,
                    fact.fact_id,
                    fact.plane.as_str(),
                    fact.entity_id,
                    fact.predicate,
                    fact.value_json
                        .as_ref()
                        .map(|v| serde_json::to_string(v).unwrap()),
                    fact.value_cipher,
                    i64::from(fact.authority_tier.rank()),
                    i64::from(fact.sensitivity.rank()),
                    fact.subject_id,
                    fact.branch_prefix_hex,
                    fact.episode_id,
                    fact.episode_sha256,
                    fact.span_start.map(|v| v as i64),
                    fact.span_end.map(|v| v as i64),
                    fact.extractor_id,
                    fact.confidence,
                    fact.valid_from,
                    fact.valid_to,
                    fact.recorded_at,
                    fact.superseded_at,
                    fact.fact_digest,
                    0i64,
                ],
            )
            .expect("seed v1 fact");
        }

        conn.execute(
            "INSERT INTO subject_keys (
                tenant_id, subject_id, key_epoch, wrapped_key, status, created_at, destroyed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                tenant_id,
                legacy_victim,
                1i64,
                Some(vec![1u8, 2, 3, 4]),
                "active",
                100i64,
                Option::<i64>::None,
            ],
        )
        .expect("seed v1 subject_key");

        conn.execute(
            "INSERT INTO snapshot_log (
                tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
                active_fact_count, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                tenant_id,
                1i64,
                skel.taxonomy_snapshot_id,
                base_snap_root,
                2i64,
                1_000i64,
            ],
        )
        .expect("seed v1 snapshot_log");

        conn.execute(
            "INSERT INTO agent_tasks (
                tenant_id, task_id, principal_id, delegated_subject_id,
                base_snapshot_id, base_acl_revision, status, created_at, closed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                tenant_id,
                "task_legacy_open_1",
                "agent_ops_1",
                Option::<String>::None,
                base_snap_root,
                1i64,
                "open",
                1_500i64,
                Option::<i64>::None,
            ],
        )
        .expect("seed v1 agent_task");

        conn.execute(
            "INSERT INTO task_proposals (
                tenant_id, proposal_id, task_id, entity_id, predicate, value_json,
                plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                episode_sha256, span_start, span_end, extractor_id, confidence,
                touches_guarded_predicate, referenced_fact_ids_json, disposition,
                reason_code, created_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19,
                ?20, ?21
             )",
            params![
                tenant_id,
                "prop_legacy_pending_1",
                "task_legacy_open_1",
                "ent_legacy_victim",
                "support.legacy_note",
                serde_json::to_string(&json!("legacy pending proposal note")).unwrap(),
                EpistemicPlane::Opinion.as_str(),
                i64::from(AuthorityTier::UserClaim.rank()),
                i64::from(Sensitivity::CustomerVisible.rank()),
                Some(legacy_victim),
                Some(ops_hex.as_str()),
                "cc".repeat(32),
                Some(0i64),
                Some(18i64),
                Some("legacy_agent"),
                0.92f64,
                0i64,
                "[]",
                "pending",
                Option::<String>::None,
                1_600i64,
            ],
        )
        .expect("seed v1 pending task_proposal");

        conn.execute(
            "INSERT INTO quarantine (
                tenant_id, quarantine_id, kind, status, guard_code, proposed_fact_json,
                existing_fact_id, existing_value_json, proposed_parent_uuid,
                proposed_child_uuid, proposed_relation, solely_semantic,
                episode_sha256, span_start, span_end, extractor_id, branch_prefix_hex,
                created_at, decided_at, decided_by, decision_note
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9,
                ?10, ?11, ?12,
                ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21
             )",
            params![
                tenant_id,
                "q_legacy_victim_1",
                "proposal",
                "pending",
                "guarded_world_write",
                serde_json::to_string(&json!({
                    "entity_id": "ent_legacy_victim",
                    "predicate": "billing.override",
                    "subject_id": legacy_victim,
                    "value": 9999
                }))
                .unwrap(),
                Option::<String>::None,
                Option::<String>::None,
                Option::<String>::None,
                Option::<String>::None,
                Option::<String>::None,
                0i64,
                Some("cc".repeat(32)),
                Some(0i64),
                Some(12i64),
                Some("legacy_agent"),
                Some(ops_hex.as_str()),
                1_650i64,
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
            ],
        )
        .expect("seed v1 quarantine item");
    }

    // 2. Open with GeometerDb::open_sqlite -> auto-upgrades cleanly to LATEST_SCHEMA_VERSION.
    {
        let upgraded = GeometerDb::open_sqlite(&db_path, parity_signing_key())
            .expect("upgrade legacy efdcebc SQLite DB");
        assert_eq!(
            upgraded.schema_version().expect("schema_version after upgrade"),
            LATEST_SCHEMA_VERSION
        );
    }

    // 3. Close and reopen to verify idempotent migrations + exercise recall, merge_task,
    //    prepare_action -> commit_action, and forget_subject.
    let agent = ops_agent_context(tenant_id, ops_prefix.clone(), hr_prefix.clone());
    let victim_ctx =
        delegated_subject_context(tenant_id, ops_prefix, hr_prefix, legacy_victim);
    let dpo = privacy_officer_context(tenant_id);

    {
        let db = GeometerDb::open_sqlite(&db_path, parity_signing_key())
            .expect("reopen upgraded SQLite DB");
        assert_eq!(
            db.schema_version().expect("schema_version after reopen"),
            LATEST_SCHEMA_VERSION
        );
        let pk_hex = db.verifying_key_hex();

        // 3a. Recall pre-existing v1 facts seamlessly.
        let recalled = db
            .recall(&agent, &RecallRequest::action_grade("legacy_cap", 2_000))
            .expect("recall on upgraded DB");
        assert!(recalled.facts.iter().any(|f| f.fact_id == "f_legacy_policy"));
        assert!(recalled.facts.iter().any(|f| f.fact_id == "f_legacy_victim"));

        // 3b. Merge pre-existing v1 pending task_proposal.
        let merged = db
            .merge_task(&agent, "task_legacy_open_1", 2_100, 2_100)
            .expect("merge legacy v1 task");
        assert_eq!(merged.status, TaskStatus::Merged);
        assert_eq!(merged.results.len(), 1);
        assert_eq!(merged.results[0].disposition, MergeDisposition::Accepted);
        assert!(merged.results[0].created_fact_id.is_some());

        // 3c. Run prepare_action -> commit_action on newly migrated v2/v3 tables.
        let prep_legacy = db
            .prepare_action(
                &victim_ctx,
                &ActionPrepRequest {
                    recall: RecallRequest::action_grade("legacy_cap", 2_200),
                    action_kind: "billing.legacy_upgrade_credit".into(),
                    target_entity_ids: vec!["ent_legacy_policy".into()],
                    ttl_ms: 30_000,
                    source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                    required_evidence: vec![RequiredEvidence {
                        entity_id: "ent_legacy_policy".into(),
                        predicate: "policy.legacy_cap".into(),
                        validity_scope: ValidityScope::ExecutionTime,
                        min_authority: Some(AuthorityTier::Supplied),
                    }],
                    args_json: Some(json!({"amount": 100})),
                    idempotency_key: Some("idem_legacy_upgrade_1".into()),
                    case_as_of: None,
                },
            )
            .expect("prepare_action on upgraded DB");

        let committed_legacy = db
            .commit_action(&ActionCommitRequest {
                tenant_id: tenant_id.into(),
                prepared_action_id: prep_legacy.prepared_action_id.clone(),
                external_outcome: ExternalOutcome::ConfirmedCommitted {
                    commit_ref: Some("legacy_upgrade_tx_1".into()),
                },
                committed_at_ms: 2_500,
                received_at_ms: Some(2_500),
                executed_at_ms: None,
                clock_source: Some(ClockSource::ServerClock),
                args_digest: prep_legacy.args_digest.clone(),
                principal_id: Some("agent_ops_1".into()),
                delegated_subject_id: Some(Some(legacy_victim.into())),
            })
            .expect("commit_action on upgraded DB");
        assert_eq!(committed_legacy.outcome, ActionOutcome::Committed);
        assert!(committed_legacy.committed);

        // 3d. Execute forget_subject covering v1 + v2/v3 subject-bearing rows across all 7 tables.
        let erase_rcpt = db
            .forget_subject(&dpo, legacy_victim, "legacy_upgrade_gdpr_1", 3_000)
            .expect("forget_subject on upgraded DB");
        assert!(erase_rcpt.payload.all_probes_zero());
        assert_eq!(erase_rcpt.payload.key_epoch_destroyed, 1);
        assert_eq!(
            verify_erasure_receipt(&erase_rcpt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );
        let post_residuals = db
            .store()
            .count_subject_residual_payloads(tenant_id, legacy_victim)
            .expect("count residuals immediately after erasure");
        assert_eq!(
            post_residuals.total(),
            0,
            "expected 0 residual payloads across all 7 tables, got {post_residuals:?}"
        );
    }

    // 4. Reopen one more time and confirm 0 residual payloads across all 7 tables & 0 subject recall.
    let reopened = GeometerDb::open_sqlite(&db_path, parity_signing_key())
        .expect("reopen upgraded DB after erasure");
    assert_eq!(
        reopened
            .schema_version()
            .expect("schema_version after post-erasure reopen"),
        LATEST_SCHEMA_VERSION
    );
    let residuals_after_reopen = reopened
        .store()
        .count_subject_residual_payloads(tenant_id, legacy_victim)
        .expect("count residuals after reopen");
    assert_eq!(
        residuals_after_reopen.total(),
        0,
        "expected 0 residual payloads after reopen, got {residuals_after_reopen:?}"
    );
    let mut victim_recall_req = RecallRequest::action_grade("legacy", 3_500);
    victim_recall_req.include_global_policies = false;
    let victim_recall = reopened
        .recall(&victim_ctx, &victim_recall_req)
        .expect("post-reopen victim recall");
    assert!(victim_recall.facts.is_empty());
}
