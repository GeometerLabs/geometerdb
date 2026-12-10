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
use geometerdb_core::receipt::verify_erasure_receipt;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::task::{
    derive_proposal_fact_id, derive_proposal_quarantine_id, MergeDisposition, TaskStatus,
};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_core::verify_types::VerifyStatus;
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, GeometerDb, ProposalInput, QueryError, RecallRequest,
};
use geometerdb_sql::{
    StoredAclGrant, StoredEdge, StoredEntity, StoredEpisode, StoredExperience, StoredFact,
    StoredTaxonomy, SubjectKeyRecord, SubjectKeyStatus,
};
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
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit CaseTime action");
    assert_eq!(case_commit.outcome, ActionOutcome::Committed);
    assert!(case_commit.committed);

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
    let recon_commit = db
        .commit_action(&ActionCommitRequest {
            tenant_id: tenant_id.into(),
            prepared_action_id: prep_recon.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("ext_committed_late_tx".into()),
            },
            committed_at_ms: 9_999,
            args_digest: None,
            principal_id: None,
            delegated_subject_id: None,
        })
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
}
