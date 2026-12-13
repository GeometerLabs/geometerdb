// Purpose: Public module exports and Phase 1–3 test suite for `geometerdb-query` (scoped recall
//          planner, action precondition engine, task-scoped re-validated merge, two-stage erasure,
//          ACL-fenced visualiser, and embedded `GeometerDb` facade).
// Architectural layer: crates/geometerdb-query (depends ONLY on `geometerdb-core`,
//                      `geometerdb-storage`, `geometerdb-sql`, and `geometerdb-index`).

//! `geometerdb-query`: scoped retrieval planner, action-time precondition & commit engine,
//! task-scoped proposed write merge engine, cryptographic subject erasure, ACL-fenced visualiser,
//! and the embedded [`GeometerDb`] facade.

pub mod action_engine;
pub mod engine;
pub mod erasure;
pub mod planner;
pub mod task_engine;
pub mod visualiser;

pub use action_engine::{
    commit_action_outcome, explain_action, prepare_action, reconcile_action, ActionCommitRequest,
    ActionCommitResponse, ActionExplanation, ActionPrepRequest, ActionPrepResponse,
    ActionReconcileRequest,
};
pub use engine::{GeometerDb, IndexReadiness};
pub use erasure::{
    forget_subject, probe_bm25_subject_hits, probe_ppr_subject_hits, probe_sql_subject_hits,
    snapshot_subject_entity_ids, ERASURE_PROBE_RESIDUAL_PAYLOAD_COUNT_ZERO,
};
pub use geometerdb_core::action::{ClockSource, ReconciliationResolution};
pub use planner::{
    build_active_entity_alias_fst, compute_scoped_branch_ranges, link_query_entities_via_alias_fst,
    recall, recall_full_scan_reference, resolve_effective_subject_scope, QueryContext, QueryError,
    RecallHit, RecallRequest, RecallResponse, DEFAULT_MAX_HOPS,
};
pub use task_engine::{
    merge_task, open_task, propose_write, ProposalInput, TaskMergeItemResult, TaskMergeReport,
};
pub use visualiser::{
    visualiser_neighborhood, VisualiserEdge, VisualiserNeighborhoodRequest,
    VisualiserNeighborhoodResponse, VisualiserNode, VISUALISER_CLUSTER_THRESHOLD,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ed25519_dalek::SigningKey;
    use geometerdb_core::acl::{
        BranchGrant, GrantEffect, Operation, PrincipalContext, PrincipalGrant, Role, Sensitivity,
    };
    use geometerdb_core::action::{
        verify_action_receipt, ActionOutcome, ConditionalWriteSupport, ExternalOutcome,
    };
    use geometerdb_core::authority::AuthorityTier;
    use geometerdb_core::bitemporal::INFINITY_TS;
    use geometerdb_core::epistemic::EpistemicPlane;
    use geometerdb_core::receipt::{
        verify_context_receipt, verify_erasure_receipt, verify_hash_chain,
    };
    use geometerdb_core::snapshot::compute_fact_digest;
    use geometerdb_core::task::{MergeDisposition, TaskStatus};
    use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
    use geometerdb_core::verify_types::VerifyStatus;
    use geometerdb_sql::{
        QuarantineStatus, StoredAclGrant, StoredEdge, StoredEntity, StoredFact, StoredTaxonomy,
        SubjectKeyRecord, SubjectKeyStatus,
    };
    use serde_json::{json, Value};

    use super::*;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn build_org_taxonomy() -> TaxonomySkeleton {
        TaxonomySkeleton::compile(vec![
            TaxonomyNodeInput {
                node_uuid: "org".into(),
                label: "Org".into(),
                parent_uuid: None,
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "india_retail".into(),
                label: "India Retail".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "india_retail_vip".into(),
                label: "India Retail VIP".into(),
                parent_uuid: Some("india_retail".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "hr_restricted".into(),
                label: "HR Restricted".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
        ])
        .expect("compile test taxonomy")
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
        recorded_at: i64,
    ) -> StoredFact {
        let canonical = serde_json::to_vec(&value).unwrap();
        let ep = "aa".repeat(32);
        let fact_digest = compute_fact_digest(
            tenant_id.as_bytes(),
            fact_id,
            plane,
            predicate,
            authority_tier,
            subject_id,
            &canonical,
            valid_from,
            INFINITY_TS,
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
            span_end: Some(32),
            extractor_id: Some("erp_sync".to_string()),
            confidence: 1.0,
            valid_from,
            valid_to: INFINITY_TS,
            recorded_at,
            superseded_at: INFINITY_TS,
            fact_digest,
            erased: false,
            search_text: None,
        }
    }

    fn support_agent_grant(
        tenant_id: &str,
        allow_prefix: PrefixCode,
        deny_prefix: Option<PrefixCode>,
    ) -> PrincipalGrant {
        let mut branch_grants = vec![BranchGrant {
            rule_id: "allow_branch".into(),
            prefix: allow_prefix,
            branch_label: "Allowed Branch".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![],
        }];
        if let Some(dp) = deny_prefix {
            branch_grants.push(BranchGrant {
                rule_id: "deny_branch".into(),
                prefix: dp,
                branch_label: "Denied Branch".into(),
                effect: GrantEffect::Deny,
                max_sensitivity: Sensitivity::RestrictedPii,
                operations: vec![],
            });
        }
        PrincipalGrant {
            principal_id: "agent_support_1".into(),
            tenant_id: tenant_id.into(),
            roles: vec![Role::AgentRuntime],
            branch_grants,
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            max_sensitivity: Sensitivity::Confidential,
            subject_scope: None,
        }
    }

    fn delegated_customer_context(
        tenant_id: &str,
        allow_prefix: PrefixCode,
        deny_prefix: Option<PrefixCode>,
        subject_id: &str,
    ) -> PrincipalContext {
        let agent = support_agent_grant(tenant_id, allow_prefix.clone(), deny_prefix);
        let customer = PrincipalGrant {
            principal_id: subject_id.into(),
            tenant_id: tenant_id.into(),
            roles: vec![Role::Viewer, Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: "cust_branch".into(),
                prefix: allow_prefix,
                branch_label: "Customer Branch".into(),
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
        PrincipalContext::delegated(agent, customer)
    }

    fn assert_recall_parity(scoped: &RecallResponse, reference: &RecallResponse, pk_hex: &str) {
        assert_eq!(scoped.facts, reference.facts, "verified facts mismatch");
        assert_eq!(
            scoped.unverified_proposals, reference.unverified_proposals,
            "unverified proposals mismatch"
        );
        assert_eq!(
            scoped.receipt.payload.memory_snapshot_id,
            reference.receipt.payload.memory_snapshot_id,
            "memory_snapshot_id mismatch between scoped incremental and full-scan oracle"
        );
        assert_eq!(
            scoped.receipt.payload.taxonomy_snapshot_id,
            reference.receipt.payload.taxonomy_snapshot_id,
        );
        assert_eq!(
            verify_context_receipt(&scoped.receipt, Some(pk_hex)),
            VerifyStatus::ProvedForModel
        );
        assert_eq!(
            verify_context_receipt(&reference.receipt, Some(pk_hex)),
            VerifyStatus::ProvedForModel
        );
    }

    // -----------------------------------------------------------------------
    // 1. Phase 1 Dual-Mode Scoped vs. Full-Scan Parity Tests
    // -----------------------------------------------------------------------

    #[test]
    fn phase1_scoped_vs_full_scan_parity_across_tenants_branches_history_revocation_and_erasure() {
        let db = GeometerDb::open_in_memory(test_signing_key()).expect("open in-memory");
        let pk_hex = db.verifying_key_hex();
        let skel = build_org_taxonomy();
        let india_prefix = skel.get("india_retail").unwrap().prefix.clone();
        let india_vip_prefix = skel.get("india_retail_vip").unwrap().prefix.clone();
        let hr_prefix = skel.get("hr_restricted").unwrap().prefix.clone();

        for tenant in ["tenant_a", "tenant_b"] {
            db.store()
                .save_taxonomy(&StoredTaxonomy {
                    tenant_id: tenant.into(),
                    taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
                    skeleton_json: serde_json::to_string(&skel).unwrap(),
                    node_count: skel.nodes().len(),
                    created_at: 50,
                })
                .unwrap();
        }

        // Seed entities in tenant_a (including a denied HR entity and multi-hop policy link).
        for (eid, name, prefix) in [
            ("cust_418", "Customer 418", india_vip_prefix.to_hex()),
            ("cust_999", "Customer 999", india_prefix.to_hex()),
            ("policy_india", "India Retail Policy", india_prefix.to_hex()),
            ("hr_bridge", "HR Restricted Bridge", hr_prefix.to_hex()),
            ("hr_secret", "HR Executive Salary", hr_prefix.to_hex()),
        ] {
            db.store()
                .upsert_entity(&StoredEntity {
                    tenant_id: "tenant_a".into(),
                    entity_id: eid.into(),
                    canonical_name: name.into(),
                    aliases: vec![],
                    taxonomy_node_uuid: None,
                    branch_prefix_hex: Some(prefix),
                    entity_kind: "record".into(),
                    created_at: 50,
                })
                .unwrap();
        }

        // Seed active policy v1 (t=100), customer 418 fact (t=100), unrelated customer 999 fact,
        // HR denied fact, and another tenant's colliding fact.
        let policy_v1 = make_fact(
            "tenant_a",
            "f_pol_v1",
            EpistemicPlane::World,
            "policy_india",
            "policy.max_credit_inr",
            json!({"limit": 5000, "version": "pol-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            100,
            100,
        );
        let cust_418_bal = make_fact(
            "tenant_a",
            "f_c418_bal",
            EpistemicPlane::World,
            "cust_418",
            "billing.credit_remaining_inr",
            json!({"remaining": 5000}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("cust_418"),
            Some(india_vip_prefix.to_hex()),
            100,
            100,
        );
        let cust_999_bal = make_fact(
            "tenant_a",
            "f_c999_bal",
            EpistemicPlane::World,
            "cust_999",
            "billing.credit_remaining_inr",
            json!({"remaining": 9000}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("cust_999"),
            Some(india_prefix.to_hex()),
            100,
            100,
        );
        let hr_secret = make_fact(
            "tenant_a",
            "f_hr_secret",
            EpistemicPlane::World,
            "hr_secret",
            "hr.credit_bonus",
            json!({"amount": 999999}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(hr_prefix.to_hex()),
            100,
            100,
        );
        let tenant_b_fact = make_fact(
            "tenant_b",
            "f_tb_pol",
            EpistemicPlane::World,
            "policy_india",
            "policy.max_credit_inr",
            json!({"limit": 100}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            100,
            100,
        );

        for f in [&policy_v1, &cust_418_bal, &cust_999_bal, &hr_secret, &tenant_b_fact] {
            db.insert_fact_and_index(f, None).unwrap();
        }

        // Seed 1-hop authorized edge cust_418 -> policy_india AND denied bridge cust_418 -> hr_bridge -> hr_secret.
        for (edge_id, src, dst, branch, subj) in [
            ("e_ok", "cust_418", "policy_india", india_prefix.to_hex(), Some("cust_418")),
            ("e_other", "cust_999", "policy_india", india_prefix.to_hex(), Some("cust_999")),
            ("e_hr1", "cust_418", "hr_bridge", hr_prefix.to_hex(), Some("cust_418")),
            ("e_hr2", "hr_bridge", "hr_secret", hr_prefix.to_hex(), None),
        ] {
            db.store()
                .insert_edge(&StoredEdge {
                    tenant_id: "tenant_a".into(),
                    edge_id: edge_id.into(),
                    src_entity_id: src.into(),
                    dst_entity_id: dst.into(),
                    relation: "governed_by".into(),
                    weight: 1.0,
                    fact_id: None,
                    plane: EpistemicPlane::World,
                    authority_tier: AuthorityTier::Supplied,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: subj.map(str::to_string),
                    branch_prefix_hex: Some(branch),
                    valid_from: 100,
                    valid_to: INFINITY_TS,
                    recorded_at: 100,
                    superseded_at: INFINITY_TS,
                    erased: false,
                })
                .unwrap();
        }

        // 1. Delegated recall for cust_418 with req.subject_id = None (must scope to cust_418 + global policies!).
        let del_ctx = delegated_customer_context(
            "tenant_a",
            india_prefix.clone(),
            Some(hr_prefix.clone()),
            "cust_418",
        );
        let req_live = RecallRequest::action_grade("credit policy", 200);
        let scoped_1 = db.recall(&del_ctx, &req_live).unwrap();
        let ref_1 = db.recall_full_scan_reference(&del_ctx, &req_live).unwrap();
        assert_recall_parity(&scoped_1, &ref_1, &pk_hex);

        let ids_1: Vec<&str> = scoped_1.facts.iter().map(|h| h.fact_id.as_str()).collect();
        assert!(ids_1.contains(&"f_pol_v1"));
        assert!(ids_1.contains(&"f_c418_bal"));
        assert!(!ids_1.contains(&"f_c999_bal"), "unrelated customer leaked");
        assert!(!ids_1.contains(&"f_hr_secret"), "denied HR branch leaked");

        // 2. Conflicting delegated subject_scope vs req.subject_id MUST fail closed identically.
        let mut req_conflict = req_live.clone();
        req_conflict.subject_id = Some("cust_999".into());
        let scoped_conflict = db.recall(&del_ctx, &req_conflict).unwrap();
        let ref_conflict = db.recall_full_scan_reference(&del_ctx, &req_conflict).unwrap();
        assert_recall_parity(&scoped_conflict, &ref_conflict, &pk_hex);
        assert!(scoped_conflict.facts.is_empty());

        // 3. Supersede policy v1 at t=500 and insert v2 at t=500 (retroactive policy change test).
        assert!(db.store().supersede_fact("tenant_a", "f_pol_v1", 500).unwrap());
        let policy_v2 = make_fact(
            "tenant_a",
            "f_pol_v2",
            EpistemicPlane::World,
            "policy_india",
            "policy.max_credit_inr",
            json!({"limit": 2500, "version": "pol-v2"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            500,
            500,
        );
        db.insert_fact_and_index(&policy_v2, None).unwrap();

        // Live query at t=600 sees v2 (2500), NOT v1.
        let req_t600 = RecallRequest::action_grade("credit policy", 600);
        let scoped_t600 = db.recall(&del_ctx, &req_t600).unwrap();
        let ref_t600 = db.recall_full_scan_reference(&del_ctx, &req_t600).unwrap();
        assert_recall_parity(&scoped_t600, &ref_t600, &pk_hex);
        assert!(scoped_t600.facts.iter().any(|h| h.fact_id == "f_pol_v2"));
        assert!(!scoped_t600.facts.iter().any(|h| h.fact_id == "f_pol_v1"));

        // Historical replay at (as_of=300, recorded_as_of=Some(300)) sees v1 (5000), NOT v2!
        let mut req_hist = RecallRequest::action_grade("credit policy", 300);
        req_hist.recorded_as_of = Some(300);
        let scoped_hist = db.recall(&del_ctx, &req_hist).unwrap();
        let ref_hist = db.recall_full_scan_reference(&del_ctx, &req_hist).unwrap();
        assert_recall_parity(&scoped_hist, &ref_hist, &pk_hex);
        assert!(scoped_hist.facts.iter().any(|h| h.fact_id == "f_pol_v1"));
        assert!(!scoped_hist.facts.iter().any(|h| h.fact_id == "f_pol_v2"));

        // 4. Explicit Deny on india_retail_vip revokes cust_418 visibility identically in both paths.
        let revoked_ctx = delegated_customer_context(
            "tenant_a",
            india_prefix.clone(),
            Some(india_vip_prefix.clone()),
            "cust_418",
        );
        let scoped_rev = db.recall(&revoked_ctx, &req_t600).unwrap();
        let ref_rev = db.recall_full_scan_reference(&revoked_ctx, &req_t600).unwrap();
        assert_recall_parity(&scoped_rev, &ref_rev, &pk_hex);
        assert!(!scoped_rev.facts.iter().any(|h| h.fact_id == "f_c418_bal"));
        assert!(scoped_rev.facts.iter().any(|h| h.fact_id == "f_pol_v2"));

        // 5. Cryptographic erasure of cust_418 produces zero-recall & identical post-erasure snapshot root.
        db.store()
            .upsert_subject_key(&SubjectKeyRecord {
                tenant_id: "tenant_a".into(),
                subject_id: "cust_418".into(),
                key_epoch: 1,
                wrapped_key: Some(vec![1, 2, 3, 4]),
                status: SubjectKeyStatus::Active,
                created_at: 100,
                destroyed_at: None,
            })
            .unwrap();
        let privacy_officer = PrincipalContext::single(PrincipalGrant {
            principal_id: "dpo_1".into(),
            tenant_id: "tenant_a".into(),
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
        });
        let erase_rcpt = db
            .forget_subject(&privacy_officer, "cust_418", "dpdp_req_418", 700)
            .unwrap();
        assert!(erase_rcpt.payload.all_probes_zero());
        assert_eq!(erase_rcpt.payload.key_epoch_destroyed, 1);
        assert_eq!(
            verify_erasure_receipt(&erase_rcpt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        let req_post_erase = RecallRequest::action_grade("credit policy", 800);
        let scoped_post = db.recall(&del_ctx, &req_post_erase).unwrap();
        let ref_post = db
            .recall_full_scan_reference(&del_ctx, &req_post_erase)
            .unwrap();
        assert_recall_parity(&scoped_post, &ref_post, &pk_hex);
        assert!(!scoped_post.facts.iter().any(|h| h.fact_id == "f_c418_bal"));

        // Verify the entire tenant_a audit receipt hash chain is unbroken!
        let chain = db.store().list_audit_chain("tenant_a").unwrap();
        let envelopes: Vec<Value> = chain.into_iter().map(|e| e.envelope_json).collect();
        assert!(verify_hash_chain(&envelopes).is_ok());
    }

    // -----------------------------------------------------------------------
    // 2. Phase 2 Action Precondition TOCTOU Tests
    // -----------------------------------------------------------------------

    #[test]
    fn phase2_action_preconditions_cover_clean_policy_change_acl_revoke_ttl_and_unconditional_warning() {
        let db = GeometerDb::open_in_memory(test_signing_key()).expect("open in-memory");
        let pk_hex = db.verifying_key_hex();
        let skel = build_org_taxonomy();
        let india_prefix = skel.get("india_retail").unwrap().prefix.clone();

        db.store()
            .save_taxonomy(&StoredTaxonomy {
                tenant_id: "t_bill".into(),
                taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
                skeleton_json: serde_json::to_string(&skel).unwrap(),
                node_count: skel.nodes().len(),
                created_at: 100,
            })
            .unwrap();

        db.store()
            .upsert_acl_grant(&StoredAclGrant {
                tenant_id: "t_bill".into(),
                rule_id: "r_support_india".into(),
                principal_id: "agent_support_1".into(),
                branch_prefix_hex: india_prefix.to_hex(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::CustomerVisible,
                operations: vec![Operation::ReadFact],
                roles: vec![Role::AgentRuntime],
                allowed_planes: vec![EpistemicPlane::World],
                allowed_blocks: vec!["active_policy".into()],
                subject_scope: None,
                revoked_at: None,
                created_at: 100,
            })
            .unwrap();

        let pol_fact = make_fact(
            "t_bill",
            "f_cap_5000",
            EpistemicPlane::World,
            "policy_india",
            "policy.max_credit_inr",
            json!({"max_credit_inr": 5000, "version": "pol-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            1000,
            1000,
        );
        let cust_fact = make_fact(
            "t_bill",
            "f_cust_418",
            EpistemicPlane::World,
            "cust_418",
            "billing.remaining_credit_inr",
            json!({"remaining_inr": 5000, "etag": "acct-v7"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("cust_418"),
            Some(india_prefix.to_hex()),
            1000,
            1000,
        );
        db.insert_fact_and_index(&pol_fact, None).unwrap();
        db.insert_fact_and_index(&cust_fact, None).unwrap();

        let principal = delegated_customer_context("t_bill", india_prefix.clone(), None, "cust_418");

        let make_prep_req = |enforcement: ConditionalWriteSupport| {
            let mut recall_req = RecallRequest::action_grade("credit policy cust_418", 2000);
            recall_req.subject_id = Some("cust_418".into());
            recall_req.branch_id = Some("india_retail".into());
            recall_req.top_k = 10;
            ActionPrepRequest {
                recall: recall_req,
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["cust_418".into(), "policy_india".into()],
                ttl_ms: 60_000,
                source_enforcement_mode: enforcement,
                required_evidence: vec![],
                args_json: Some(json!({"amount_inr": 500, "customer": "cust_418"})),
                idempotency_key: None,
                case_as_of: None,
            }
        };

        let prep_clean = db
            .prepare_action(&principal, &make_prep_req(ConditionalWriteSupport::EnforcedCas))
            .unwrap();
        assert_eq!(prep_clean.authorized_facts.len(), 2);
        assert_eq!(prep_clean.preconditions.len(), 2);
        assert_eq!(prep_clean.acl_revision_prepared, 1);
        assert_eq!(prep_clean.valid_until_ms, 62_000);
        assert!(prep_clean
            .preconditions
            .iter()
            .any(|p| p.external_version_token.as_deref() == Some("acct-v7")));

        // Scenario 1: Clean commit with EnforcedCas -> Committed + valid offline ActionReceipt + explain_action.
        let clean = db
            .commit_action(&ActionCommitRequest {
                tenant_id: "t_bill".into(),
                prepared_action_id: prep_clean.prepared_action_id.clone(),
                external_outcome: ExternalOutcome::ConfirmedCommitted {
                    commit_ref: Some("ledger_tx_1001".into()),
                },
                committed_at_ms: 5000,
                received_at_ms: None,
                executed_at_ms: None,
                clock_source: None,
                args_digest: prep_clean.args_digest.clone(),
                principal_id: Some("agent_support_1".into()),
                delegated_subject_id: Some(Some("cust_418".into())),
            })
            .unwrap();
        assert_eq!(clean.outcome, ActionOutcome::Committed);
        assert!(clean.committed);
        assert!(clean.warnings.is_empty());
        assert_eq!(
            verify_action_receipt(&clean.action_receipt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        let explanation = db
            .explain_action("t_bill", &clean.action_receipt.payload.receipt_id)
            .unwrap();
        assert_eq!(explanation.outcome, ActionOutcome::Committed);
        assert!(!explanation.acl_changed_between_read_and_commit);
        assert_eq!(explanation.precondition_count, 2);
        assert!(explanation.context_receipt.is_some());
        assert!(explanation.plain_english_timeline.len() >= 3);

        // Scenario 2: Legacy unconditional target (AdvisoryOnly) -> CommittedUnconditionalWarning.
        let prep_legacy = db
            .prepare_action(
                &principal,
                &make_prep_req(ConditionalWriteSupport::AdvisoryOnly),
            )
            .unwrap();
        let legacy = db
            .commit_action(&ActionCommitRequest {
                tenant_id: "t_bill".into(),
                prepared_action_id: prep_legacy.prepared_action_id.clone(),
                external_outcome: ExternalOutcome::ConfirmedCommitted {
                    commit_ref: Some("legacy_crm_99".into()),
                },
                committed_at_ms: 6000,
                received_at_ms: None,
                executed_at_ms: None,
                clock_source: None,
                args_digest: prep_legacy.args_digest.clone(),
                principal_id: None,
                delegated_subject_id: None,
            })
            .unwrap();
        assert_eq!(legacy.outcome, ActionOutcome::CommittedUnconditionalWarning);
        assert!(legacy.committed);
        assert!(!legacy.warnings.is_empty());
        assert_eq!(
            verify_action_receipt(&legacy.action_receipt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        // Scenario 3: Expired TTL when external aborted -> AbortedExpired.
        let prep_expired = db
            .prepare_action(&principal, &make_prep_req(ConditionalWriteSupport::EnforcedCas))
            .unwrap();
        let expired = db
            .commit_action(&ActionCommitRequest {
                tenant_id: "t_bill".into(),
                prepared_action_id: prep_expired.prepared_action_id.clone(),
                external_outcome: ExternalOutcome::ConfirmedAborted {
                    reason: "authorization window expired".into(),
                },
                committed_at_ms: 99_999,
                received_at_ms: None,
                executed_at_ms: None,
                clock_source: None,
                args_digest: None,
                principal_id: None,
                delegated_subject_id: None,
            })
            .unwrap();
        assert_eq!(expired.outcome, ActionOutcome::AbortedExpired);
        assert!(!expired.committed);
        assert!(expired.action_receipt.payload.external_commit_ref.is_none());

        // Prepare actions before mid-flight mutations for Scenarios 4 and 5.
        let prep_stale = db
            .prepare_action(&principal, &make_prep_req(ConditionalWriteSupport::EnforcedCas))
            .unwrap();
        let prep_revoked = db
            .prepare_action(&principal, &make_prep_req(ConditionalWriteSupport::EnforcedCas))
            .unwrap();

        // Scenario 4: Mid-flight policy change (Finance supersedes f_cap_5000 to 2500) -> AbortedStalePrecondition!
        assert!(db.store().supersede_fact("t_bill", "f_cap_5000", 7000).unwrap());
        let pol_v2 = make_fact(
            "t_bill",
            "f_cap_2500",
            EpistemicPlane::World,
            "policy_india",
            "policy.max_credit_inr",
            json!({"max_credit_inr": 2500, "version": "pol-v2"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            7000,
            7000,
        );
        db.insert_fact_and_index(&pol_v2, None).unwrap();

        let stale = db
            .commit_action(&ActionCommitRequest {
                tenant_id: "t_bill".into(),
                prepared_action_id: prep_stale.prepared_action_id.clone(),
                external_outcome: ExternalOutcome::ConfirmedAborted {
                    reason: "downstream CAS aborted on policy version".into(),
                },
                committed_at_ms: 7500,
                received_at_ms: None,
                executed_at_ms: None,
                clock_source: None,
                args_digest: None,
                principal_id: None,
                delegated_subject_id: None,
            })
            .unwrap();
        assert_eq!(stale.outcome, ActionOutcome::AbortedStalePrecondition);
        assert!(stale
            .action_receipt
            .payload
            .abort_reason
            .as_deref()
            .unwrap()
            .contains("superseded"));

        // Scenario 5: Mid-flight ACL revocation -> AbortedRevokedAcl!
        assert!(db
            .store()
            .revoke_acl_grant("t_bill", "r_support_india", 8000)
            .unwrap());
        let revoked = db
            .commit_action(&ActionCommitRequest {
                tenant_id: "t_bill".into(),
                prepared_action_id: prep_revoked.prepared_action_id.clone(),
                external_outcome: ExternalOutcome::ConfirmedAborted {
                    reason: "downstream aborted after ACL revocation".into(),
                },
                committed_at_ms: 8500,
                received_at_ms: None,
                executed_at_ms: None,
                clock_source: None,
                args_digest: None,
                principal_id: None,
                delegated_subject_id: None,
            })
            .unwrap();
        assert_eq!(revoked.outcome, ActionOutcome::AbortedRevokedAcl);
        assert_eq!(revoked.action_receipt.payload.acl_revision_prepared, 1);
        assert_eq!(revoked.action_receipt.payload.acl_revision_committed, 2);

        let rev_explain = db
            .explain_action("t_bill", &revoked.action_receipt.payload.receipt_id)
            .unwrap();
        assert!(rev_explain.acl_changed_between_read_and_commit);
    }

    // -----------------------------------------------------------------------
    // 3. Phase 3 Task-Scoped Proposed Writes & Re-Validated Merge Tests
    // -----------------------------------------------------------------------

    #[test]
    fn phase3_task_merge_quarantines_world_citations_rejects_stale_and_revoked_and_accepts_clean_notes() {
        let db = GeometerDb::open_in_memory(test_signing_key()).expect("open in-memory");
        let skel = build_org_taxonomy();
        let india_prefix = skel.get("india_retail").unwrap().prefix.clone();

        db.store()
            .save_taxonomy(&StoredTaxonomy {
                tenant_id: "t_task".into(),
                taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
                skeleton_json: serde_json::to_string(&skel).unwrap(),
                node_count: skel.nodes().len(),
                created_at: 100,
            })
            .unwrap();

        db.store()
            .upsert_acl_grant(&StoredAclGrant {
                tenant_id: "t_task".into(),
                rule_id: "r_agent_task".into(),
                principal_id: "agent_support_1".into(),
                branch_prefix_hex: india_prefix.to_hex(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::Confidential,
                operations: vec![],
                roles: vec![Role::AgentRuntime],
                allowed_planes: vec![
                    EpistemicPlane::World,
                    EpistemicPlane::Observation,
                    EpistemicPlane::Opinion,
                ],
                allowed_blocks: vec!["working_notes".into()],
                subject_scope: None,
                revoked_at: None,
                created_at: 100,
            })
            .unwrap();

        let pol_v1 = make_fact(
            "t_task",
            "f_pol_1",
            EpistemicPlane::World,
            "policy_india",
            "policy.max_credit_inr",
            json!(5000),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            100,
            100,
        );
        db.insert_fact_and_index(&pol_v1, None).unwrap();

        let agent = PrincipalContext::single(support_agent_grant("t_task", india_prefix.clone(), None));
        let ticket_sha = "cd".repeat(32);

        // Task A: 1 ticket citation targeting World (must Quarantine, NOT overwrite World!)
        //       + 1 clean scratchpad Opinion note with provenance (must Accept + index in BM25!).
        let task_a = db.open_task(&agent, 200).unwrap();
        let prop_world = db
            .propose_write(
                &agent,
                &task_a.task_id,
                ProposalInput {
                    entity_id: "policy_india".into(),
                    predicate: "policy.max_credit_inr".into(),
                    value_json: json!(15000),
                    plane: EpistemicPlane::World,
                    authority_tier: AuthorityTier::ExtractedProposed,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: None,
                    branch_prefix_hex: Some(india_prefix.to_hex()),
                    episode_sha256: ticket_sha.clone(),
                    span_start: Some(10),
                    span_end: Some(72),
                    extractor_id: Some("ticket_agent_v1".into()),
                    confidence: 0.91,
                    touches_guarded_predicate: true,
                    referenced_fact_ids: vec!["f_pol_1".into()],
                },
                210,
            )
            .unwrap();

        let prop_note = db
            .propose_write(
                &agent,
                &task_a.task_id,
                ProposalInput {
                    entity_id: "cust_418".into(),
                    predicate: "support.working_note".into(),
                    value_json: json!("Customer cited ticket 812 requesting callback on Friday"),
                    plane: EpistemicPlane::Opinion,
                    authority_tier: AuthorityTier::UserClaim,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some("cust_418".into()),
                    branch_prefix_hex: Some(india_prefix.to_hex()),
                    episode_sha256: ticket_sha.clone(),
                    span_start: Some(0),
                    span_end: Some(45),
                    extractor_id: Some("ticket_agent_v1".into()),
                    confidence: 0.95,
                    touches_guarded_predicate: false,
                    referenced_fact_ids: vec!["f_pol_1".into()],
                },
                220,
            )
            .unwrap();

        let report_a = db.merge_task(&agent, &task_a.task_id, 250, 250).unwrap();
        assert_eq!(report_a.status, TaskStatus::PartiallyMerged);
        assert_eq!(report_a.results.len(), 2);

        let res_world = report_a
            .results
            .iter()
            .find(|r| r.proposal_id == prop_world.proposal_id)
            .unwrap();
        assert_eq!(res_world.disposition, MergeDisposition::Quarantined);
        assert!(res_world.created_fact_id.is_none());
        let q_id = res_world.quarantine_id.as_deref().expect("quarantine_id created");

        // Verify quarantine item preserves source episode_sha256 and spans AND World remained 5000!
        let q_item = db.store().get_quarantine("t_task", q_id).unwrap().unwrap();
        assert_eq!(q_item.status, QuarantineStatus::Pending);
        assert_eq!(q_item.episode_sha256.as_deref(), Some(ticket_sha.as_str()));
        assert_eq!(q_item.span_start, Some(10));
        assert_eq!(q_item.span_end, Some(72));
        let active_world = db
            .store()
            .get_active_world_fact("t_task", "policy_india", "policy.max_credit_inr", 300)
            .unwrap()
            .unwrap();
        assert_eq!(active_world.value_json, Some(json!(5000)));

        let res_note = report_a
            .results
            .iter()
            .find(|r| r.proposal_id == prop_note.proposal_id)
            .unwrap();
        assert_eq!(res_note.disposition, MergeDisposition::Accepted);
        let note_fact_id = res_note
            .created_fact_id
            .as_deref()
            .expect("accepted note created fact");
        assert!(db.store().get_fact_by_id("t_task", note_fact_id).unwrap().is_some());
        // Accepted note is immediately searchable via BM25!
        let bm25_hits = db
            .index()
            .read()
            .query_bm25_candidates("t_task", "callback Friday", 5, None);
        assert!(bm25_hits.iter().any(|h| h.doc_id == note_fact_id));

        // Task B: Policy fact superseded mid-task -> RejectedStale with zero mutation to facts_eavt!
        let task_b = db.open_task(&agent, 300).unwrap();
        let prop_stale = db
            .propose_write(
                &agent,
                &task_b.task_id,
                ProposalInput {
                    entity_id: "cust_418".into(),
                    predicate: "support.followup_note".into(),
                    value_json: json!("Prepared under 5000 cap"),
                    plane: EpistemicPlane::Observation,
                    authority_tier: AuthorityTier::ExtractedProposed,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some("cust_418".into()),
                    branch_prefix_hex: Some(india_prefix.to_hex()),
                    episode_sha256: ticket_sha.clone(),
                    span_start: Some(0),
                    span_end: Some(25),
                    extractor_id: Some("ticket_agent_v1".into()),
                    confidence: 0.9,
                    touches_guarded_predicate: false,
                    referenced_fact_ids: vec!["f_pol_1".into()],
                },
                310,
            )
            .unwrap();

        // Finance supersedes f_pol_1 before Task B merges!
        assert!(db.store().supersede_fact("t_task", "f_pol_1", 320).unwrap());

        let report_b = db.merge_task(&agent, &task_b.task_id, 350, 350).unwrap();
        assert_eq!(report_b.status, TaskStatus::Rejected);
        assert_eq!(report_b.results.len(), 1);
        assert_eq!(report_b.results[0].proposal_id, prop_stale.proposal_id);
        assert_eq!(report_b.results[0].disposition, MergeDisposition::RejectedStale);
        assert!(report_b.results[0].created_fact_id.is_none());

        // Task C: ACL grant revoked while task is open -> RejectedRevoked with zero mutation!
        let task_c = db.open_task(&agent, 400).unwrap();
        let prop_rev = db
            .propose_write(
                &agent,
                &task_c.task_id,
                ProposalInput {
                    entity_id: "cust_418".into(),
                    predicate: "support.revoked_note".into(),
                    value_json: json!("Should never commit after ACL revoke"),
                    plane: EpistemicPlane::Opinion,
                    authority_tier: AuthorityTier::UserClaim,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some("cust_418".into()),
                    branch_prefix_hex: Some(india_prefix.to_hex()),
                    episode_sha256: ticket_sha,
                    span_start: Some(0),
                    span_end: Some(20),
                    extractor_id: Some("ticket_agent_v1".into()),
                    confidence: 0.9,
                    touches_guarded_predicate: false,
                    referenced_fact_ids: vec![],
                },
                410,
            )
            .unwrap();

        assert!(db
            .store()
            .revoke_acl_grant("t_task", "r_agent_task", 420)
            .unwrap());

        let report_c = db.merge_task(&agent, &task_c.task_id, 450, 450).unwrap();
        assert_eq!(report_c.status, TaskStatus::Rejected);
        assert_eq!(report_c.results.len(), 1);
        assert_eq!(report_c.results[0].proposal_id, prop_rev.proposal_id);
        assert_eq!(
            report_c.results[0].disposition,
            MergeDisposition::RejectedRevoked
        );
        assert!(report_c.results[0].created_fact_id.is_none());
        assert!(report_c.current_acl_revision > report_c.base_acl_revision);
    }
}
