// Purpose: Phase 2/3 End-to-End 14-Scenario Billing Credit Adjustment Pilot covering
//          mandatory evidence, natural approval expiry, honest external reconciliation & settlement,
//          idempotent prepares/commits, trusted-connector vs server clock provenance, dual-scope
//          CaseTime/ExecutionTime evidence, task-scoped re-validated merges, and complete 7-table
//          subject erasure after reopen, verified offline with `geometerdb-verify` (ADR 0003).
// Architectural layer: crates/geometerdb-cli (integration test suite).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, Operation, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::action::{
    compute_args_digest, sign_action_receipt, ActionOutcome, ActionReceipt, ClockSource,
    ConditionalWriteSupport, ExternalOutcome, ReconciliationResolution, RequiredEvidence,
    ValidityScope,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::receipt::ContextReceipt;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::task::{MergeDisposition, TaskStatus};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, ActionReconcileRequest, GeometerDb, ProposalInput,
    QueryError, RecallRequest,
};
use geometerdb_sql::{
    QuarantineStatus, StoredAclGrant, StoredEdge, StoredEntity, StoredEpisode, StoredFact,
    StoredTaxonomy,
};
use geometerdb_verify::{
    verify_action_receipt, verify_action_receipt_with_context_json, verify_erasure_receipt_json,
    ActionReceipt as VerifyActionReceipt, ContextReceipt as VerifyContextReceipt,
    VerificationReport, VerifyStatus,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TENANT_ID: &str = "tenant_acme_retail";
const SEED_TS_MS: i64 = 1_700_000_000_000;

// ---------------------------------------------------------------------------
// Realistic MockBillingLedger supporting atomic CAS and legacy non-CAS modes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LedgerAccount {
    remaining_inr: i64,
    version: u64,
    etag: String,
    credits_issued: Vec<LedgerCreditTx>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct LedgerCreditTx {
    tx_ref: String,
    amount_inr: i64,
    actor: String,
    enforced_cas: bool,
}

struct MockBillingLedger {
    accounts: HashMap<String, LedgerAccount>,
    next_tx_seq: u64,
}

impl MockBillingLedger {
    fn new_acme_retail() -> Self {
        let mut accounts = HashMap::new();
        accounts.insert(
            "customer_418".to_string(),
            LedgerAccount {
                remaining_inr: 5_000,
                version: 1,
                etag: "c418-bal-v1".to_string(),
                credits_issued: Vec::new(),
            },
        );
        accounts.insert(
            "customer_419".to_string(),
            LedgerAccount {
                remaining_inr: 10_000,
                version: 1,
                etag: "c419-bal-v1".to_string(),
                credits_issued: Vec::new(),
            },
        );
        Self {
            accounts,
            next_tx_seq: 1001,
        }
    }

    /// Atomic Compare-And-Swap credit issuance (`ConditionalWriteSupport::EnforcedCas`).
    /// Fails with zero mutation if `expected_etag` does not match, `amount_inr > policy_max_inr`,
    /// or `remaining_inr < amount_inr`.
    fn issue_credit_cas(
        &mut self,
        customer_id: &str,
        actor: &str,
        amount_inr: i64,
        expected_etag: &str,
        policy_max_inr: i64,
    ) -> Result<String, String> {
        let acct = self
            .accounts
            .get_mut(customer_id)
            .ok_or_else(|| format!("billing account '{customer_id}' not found"))?;

        if acct.etag != expected_etag {
            return Err(format!(
                "billing CAS mismatch on {customer_id}: expected {expected_etag}, got {} (remaining={} INR)",
                acct.etag, acct.remaining_inr
            ));
        }
        if amount_inr > policy_max_inr {
            return Err(format!(
                "credit {amount_inr} INR exceeds policy cap {policy_max_inr} INR"
            ));
        }
        if acct.remaining_inr < amount_inr {
            return Err(format!(
                "insufficient remaining credit on {customer_id}: {} INR < {amount_inr} INR",
                acct.remaining_inr
            ));
        }

        acct.remaining_inr -= amount_inr;
        acct.version += 1;
        acct.etag = format!(
            "c{}-bal-v{}",
            customer_id.trim_start_matches("customer_"),
            acct.version
        );
        let tx_ref = format!("ledger_tx_{}", self.next_tx_seq);
        self.next_tx_seq += 1;
        acct.credits_issued.push(LedgerCreditTx {
            tx_ref: tx_ref.clone(),
            amount_inr,
            actor: actor.to_string(),
            enforced_cas: true,
        });
        Ok(tx_ref)
    }

    /// Legacy non-CAS credit issuance (`ConditionalWriteSupport::AdvisoryOnly`): executes without
    /// checking ETag or version preconditions.
    fn issue_credit_unconditional_legacy(
        &mut self,
        customer_id: &str,
        actor: &str,
        amount_inr: i64,
    ) -> Result<(ConditionalWriteSupport, String), String> {
        let acct = self
            .accounts
            .get_mut(customer_id)
            .ok_or_else(|| format!("billing account '{customer_id}' not found"))?;
        acct.remaining_inr -= amount_inr;
        acct.version += 1;
        acct.etag = format!("legacy-v{}", acct.version);
        let tx_ref = format!("legacy_tx_{}", self.next_tx_seq);
        self.next_tx_seq += 1;
        acct.credits_issued.push(LedgerCreditTx {
            tx_ref: tx_ref.clone(),
            amount_inr,
            actor: actor.to_string(),
            enforced_cas: false,
        });
        Ok((ConditionalWriteSupport::AdvisoryOnly, tx_ref))
    }

    fn remaining_inr(&self, customer_id: &str) -> i64 {
        self.accounts
            .get(customer_id)
            .map(|a| a.remaining_inr)
            .unwrap_or(0)
    }

    fn credits_issued_count(&self, customer_id: &str) -> usize {
        self.accounts
            .get(customer_id)
            .map(|a| a.credits_issued.len())
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Pilot Test Fixture & Offline Verifier Harness
// ---------------------------------------------------------------------------

struct PilotEnv {
    db: GeometerDb,
    pk_hex: String,
    india_prefix: PrefixCode,
    billing_prefix: PrefixCode,
    payroll_prefix: PrefixCode,
    erp_sha256: String,
    ledger: MockBillingLedger,
}

fn sha256_hex(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize().as_slice())
}

#[allow(clippy::too_many_arguments)]
fn make_fact_with_validity(
    hmac_salt: &[u8; 32],
    fact_id: &str,
    plane: EpistemicPlane,
    entity_id: &str,
    predicate: &str,
    value: Value,
    authority_tier: AuthorityTier,
    sensitivity: Sensitivity,
    subject_id: Option<&str>,
    branch_prefix_hex: Option<String>,
    episode_sha256: &str,
    valid_from: i64,
    valid_to: i64,
    recorded_at: i64,
) -> StoredFact {
    let canonical = to_jcs_bytes(&value).expect("canonical JCS");
    let digest = compute_fact_digest(
        hmac_salt,
        fact_id,
        plane,
        predicate,
        authority_tier,
        subject_id,
        &canonical,
        valid_from,
        valid_to,
        &[episode_sha256.to_string()],
    );
    StoredFact {
        tenant_id: TENANT_ID.into(),
        fact_id: fact_id.into(),
        plane,
        entity_id: entity_id.into(),
        predicate: predicate.into(),
        value_json: Some(value),
        value_cipher: None,
        authority_tier,
        sensitivity,
        subject_id: subject_id.map(str::to_string),
        branch_prefix_hex,
        episode_id: Some("ep_erp_billing_sync".into()),
        episode_sha256: Some(episode_sha256.to_string()),
        span_start: Some(0),
        span_end: Some(120),
        extractor_id: Some("erp_billing_sync_v1".into()),
        confidence: 1.0,
        valid_from,
        valid_to,
        recorded_at,
        superseded_at: INFINITY_TS,
        fact_digest: digest,
        erased: false,
        search_text: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_fact(
    hmac_salt: &[u8; 32],
    fact_id: &str,
    plane: EpistemicPlane,
    entity_id: &str,
    predicate: &str,
    value: Value,
    authority_tier: AuthorityTier,
    sensitivity: Sensitivity,
    subject_id: Option<&str>,
    branch_prefix_hex: Option<String>,
    episode_sha256: &str,
    valid_from: i64,
    recorded_at: i64,
) -> StoredFact {
    make_fact_with_validity(
        hmac_salt,
        fact_id,
        plane,
        entity_id,
        predicate,
        value,
        authority_tier,
        sensitivity,
        subject_id,
        branch_prefix_hex,
        episode_sha256,
        valid_from,
        INFINITY_TS,
        recorded_at,
    )
}

fn pilot_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[99u8; 32])
}

fn setup_pilot_env() -> PilotEnv {
    let db = GeometerDb::open_in_memory(pilot_signing_key()).expect("open in-memory GeometerDb");
    seed_pilot_db(db)
}

fn setup_pilot_env_at_path(db_path: &Path) -> PilotEnv {
    let db = GeometerDb::open_sqlite(db_path, pilot_signing_key())
        .expect("open file-backed SQLite GeometerDb");
    seed_pilot_db(db)
}

fn seed_pilot_db(db: GeometerDb) -> PilotEnv {
    let pk_hex = db.verifying_key_hex();
    let hmac_salt = db.tenant_hmac_salt(TENANT_ID);

    let skeleton = TaxonomySkeleton::compile(vec![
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
            node_uuid: "india_retail_billing".into(),
            label: "Billing & Credits".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "india_retail_support".into(),
            label: "Support".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "payroll".into(),
            label: "Payroll".into(),
            parent_uuid: Some("org".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
    ])
    .expect("compile pilot taxonomy");

    let india_prefix = skeleton.get("india_retail").unwrap().prefix.clone();
    let billing_prefix = skeleton.get("india_retail_billing").unwrap().prefix.clone();
    let payroll_prefix = skeleton.get("payroll").unwrap().prefix.clone();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: TENANT_ID.into(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton).unwrap(),
            node_count: skeleton.nodes().len(),
            created_at: SEED_TS_MS,
        })
        .unwrap();

    let erp_text = "ERP Billing Sync: policy_india_credit_v1 max credit 5000 INR/quarter; customer_418 remaining 5000 INR active; customer_419 remaining 10000 INR.";
    let erp_sha256 = sha256_hex(erp_text);
    db.store()
        .insert_episode(&StoredEpisode {
            tenant_id: TENANT_ID.into(),
            episode_id: "ep_erp_billing_sync".into(),
            episode_sha256: erp_sha256.clone(),
            source_uri: "erp://acme-retail/billing-sync/q4.json".into(),
            content_type: "text/plain".into(),
            content_text: Some(erp_text.into()),
            content_cipher: None,
            subject_ids: vec!["customer_418".into(), "customer_419".into()],
            branch_prefix_hex: Some(india_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at: SEED_TS_MS,
            erased: false,
        })
        .unwrap();

    for (eid, name, prefix, kind) in [
        (
            "policy_india_credit_v1",
            "India Retail Credit Policy",
            india_prefix.to_hex(),
            "policy",
        ),
        (
            "customer_418",
            "Customer #418",
            billing_prefix.to_hex(),
            "customer",
        ),
        (
            "customer_419",
            "Customer #419",
            billing_prefix.to_hex(),
            "customer",
        ),
        (
            "payroll_exec_comp",
            "Payroll Executive Bonus",
            payroll_prefix.to_hex(),
            "payroll",
        ),
    ] {
        db.store()
            .upsert_entity(&StoredEntity {
                tenant_id: TENANT_ID.into(),
                entity_id: eid.into(),
                canonical_name: name.into(),
                aliases: vec![],
                taxonomy_node_uuid: None,
                branch_prefix_hex: Some(prefix),
                entity_kind: kind.into(),
                created_at: SEED_TS_MS,
            })
            .unwrap();
    }

    let facts = [
        make_fact(
            &hmac_salt,
            "fact_policy_credit_cap_v1",
            EpistemicPlane::World,
            "policy_india_credit_v1",
            "policy.max_credit_inr",
            json!({"policy_id": "policy_india_credit_v1", "max_credit_inr": 5000, "version": "pol-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_c418_credit_allowance",
            EpistemicPlane::World,
            "customer_418",
            "billing.remaining_credit_inr",
            json!({"customer_id": "customer_418", "remaining_credit_inr": 5000, "etag": "c418-bal-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("customer_418"),
            Some(billing_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_c418_standing",
            EpistemicPlane::World,
            "customer_418",
            "account.standing",
            json!({"standing": "active", "version": "c418-acct-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("customer_418"),
            Some(billing_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_c419_credit_allowance",
            EpistemicPlane::World,
            "customer_419",
            "billing.remaining_credit_inr",
            json!({"customer_id": "customer_419", "remaining_credit_inr": 10000, "etag": "c419-bal-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("customer_419"),
            Some(billing_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_payroll_restricted",
            EpistemicPlane::World,
            "payroll_exec_comp",
            "payroll.bonus_pool_inr",
            json!({"pool_inr": 25_000_000}),
            AuthorityTier::Supplied,
            Sensitivity::Confidential,
            None,
            Some(payroll_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
    ];

    for f in &facts {
        db.insert_fact_and_index(f, Some("credit policy billing allowance customer"))
            .unwrap();
    }

    db.store()
        .insert_edge(&StoredEdge {
            tenant_id: TENANT_ID.into(),
            edge_id: "edge_c418_policy".into(),
            src_entity_id: "customer_418".into(),
            dst_entity_id: "policy_india_credit_v1".into(),
            relation: "governed_by".into(),
            weight: 1.0,
            fact_id: Some("fact_policy_credit_cap_v1".into()),
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some("customer_418".into()),
            branch_prefix_hex: Some(billing_prefix.to_hex()),
            valid_from: SEED_TS_MS,
            valid_to: INFINITY_TS,
            recorded_at: SEED_TS_MS,
            superseded_at: INFINITY_TS,
            erased: false,
        })
        .unwrap();

    // Persist ACL grants in SQL so revocations bump tenant `acl_revision`.
    db.store()
        .upsert_acl_grant(&StoredAclGrant {
            tenant_id: TENANT_ID.into(),
            rule_id: "rule_agent_support_1_allow_india".into(),
            principal_id: "agent_support_1".into(),
            branch_prefix_hex: india_prefix.to_hex(),
            branch_label: "India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![Operation::ReadFact, Operation::ProposeMemory],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            subject_scope: None,
            revoked_at: None,
            created_at: SEED_TS_MS,
        })
        .unwrap();

    db.store()
        .upsert_acl_grant(&StoredAclGrant {
            tenant_id: TENANT_ID.into(),
            rule_id: "rule_agent_support_1_deny_payroll".into(),
            principal_id: "agent_support_1".into(),
            branch_prefix_hex: payroll_prefix.to_hex(),
            branch_label: "Payroll".into(),
            effect: GrantEffect::Deny,
            max_sensitivity: Sensitivity::RestrictedPii,
            operations: vec![],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec![],
            subject_scope: None,
            revoked_at: None,
            created_at: SEED_TS_MS,
        })
        .unwrap();

    PilotEnv {
        db,
        pk_hex,
        india_prefix,
        billing_prefix,
        payroll_prefix,
        erp_sha256,
        ledger: MockBillingLedger::new_acme_retail(),
    }
}

impl PilotEnv {
    fn support_agent_for_customer_418(&self) -> PrincipalContext {
        self.support_agent_for_subject("customer_418")
    }

    fn support_agent_for_subject(&self, subject_id: &str) -> PrincipalContext {
        let agent = PrincipalGrant {
            principal_id: "agent_support_1".into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::AgentRuntime],
            branch_grants: vec![
                BranchGrant {
                    rule_id: "rule_agent_support_1_allow_india".into(),
                    prefix: self.india_prefix.clone(),
                    branch_label: "India Retail".into(),
                    effect: GrantEffect::Allow,
                    max_sensitivity: Sensitivity::Confidential,
                    operations: vec![],
                },
                BranchGrant {
                    rule_id: "rule_agent_support_1_deny_payroll".into(),
                    prefix: self.payroll_prefix.clone(),
                    branch_label: "Payroll".into(),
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
        };
        let customer = PrincipalGrant {
            principal_id: subject_id.into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::Viewer, Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: format!("rule_{subject_id}_delegated"),
                prefix: self.india_prefix.clone(),
                branch_label: "India Retail".into(),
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

    fn privacy_officer(&self) -> PrincipalContext {
        PrincipalContext::single(PrincipalGrant {
            principal_id: "privacy_officer_1".into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::PrivacyOfficer],
            branch_grants: vec![BranchGrant {
                rule_id: "rule_privacy_officer_root".into(),
                prefix: PrefixCode::root(),
                branch_label: "Org Root".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::RestrictedPii,
                operations: vec![Operation::ReadFact, Operation::ForgetSubject],
            }],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec![],
            max_sensitivity: Sensitivity::RestrictedPii,
            subject_scope: None,
        })
    }

    fn build_credit_5000_prep_request(
        &self,
        as_of: i64,
        enforcement: ConditionalWriteSupport,
        extra_required: Vec<RequiredEvidence>,
        idempotency_key: Option<String>,
    ) -> ActionPrepRequest {
        let mut recall =
            RecallRequest::action_grade("credit policy customer_418 billing allowance", as_of);
        recall.subject_id = Some("customer_418".into());
        recall.branch_id = Some("india_retail".into());
        recall.top_k = 10;
        recall.seed_entity_ids = vec!["customer_418".into(), "policy_india_credit_v1".into()];

        let mut required_evidence = vec![
            RequiredEvidence {
                entity_id: "policy_india_credit_v1".into(),
                predicate: "policy.max_credit_inr".into(),
                validity_scope: ValidityScope::ExecutionTime,
                min_authority: None,
            },
            RequiredEvidence {
                entity_id: "customer_418".into(),
                predicate: "billing.remaining_credit_inr".into(),
                validity_scope: ValidityScope::ExecutionTime,
                min_authority: None,
            },
        ];
        required_evidence.extend(extra_required);

        ActionPrepRequest {
            recall,
            action_kind: "billing.issue_credit".into(),
            target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
            ttl_ms: 60_000,
            source_enforcement_mode: enforcement,
            required_evidence,
            args_json: Some(json!({
                "customer_id": "customer_418",
                "amount_inr": 5000,
                "currency": "INR"
            })),
            idempotency_key,
            case_as_of: None,
        }
    }

    fn prep_credit_5000(
        &self,
        principal: &PrincipalContext,
        as_of: i64,
        enforcement: ConditionalWriteSupport,
    ) -> geometerdb_query::ActionPrepResponse {
        let req = self.build_credit_5000_prep_request(as_of, enforcement, vec![], None);
        self.db
            .prepare_action(principal, &req)
            .expect("prepare_action succeeded")
    }
}

/// Cross-check both typed `geometerdb_verify::verify_action_receipt` AND JSON
/// `verify_action_receipt_with_context_json` (proving exact wire compatibility).
fn verify_offline_with_context(
    action: &ActionReceipt,
    context: &ContextReceipt,
    pk_hex: &str,
) -> VerificationReport {
    let action_json = serde_json::to_string(action).expect("serialize ActionReceipt");
    let ctx_json = serde_json::to_string(context).expect("serialize ContextReceipt");

    let v_action: VerifyActionReceipt =
        serde_json::from_str(&action_json).expect("decode ActionReceipt in geometerdb-verify");
    let v_ctx: VerifyContextReceipt =
        serde_json::from_str(&ctx_json).expect("decode ContextReceipt in geometerdb-verify");

    let typed_report = verify_action_receipt(&v_action, Some(&v_ctx));
    assert_eq!(
        typed_report.status,
        VerifyStatus::ProvedForModel,
        "typed offline verify_action_receipt failed: {:?}",
        typed_report.failures
    );

    let json_report =
        verify_action_receipt_with_context_json(&action_json, Some(&ctx_json), Some(pk_hex));
    assert_eq!(
        json_report.status,
        VerifyStatus::ProvedForModel,
        "JSON offline verify_action_receipt_with_context_json failed: {:?}",
        json_report.failures
    );
    assert!(json_report
        .checked_claims
        .iter()
        .any(|c| c == "context_receipt_hash_matches_paired_context"));
    json_report
}

// ---------------------------------------------------------------------------
// Scenario 1: Clean authorized ₹5,000 credit (EnforcedCas -> Committed)
// ---------------------------------------------------------------------------

#[test]
fn scenario_1_clean_authorized_5000_inr_credit() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);

    // Cross-customer & branch isolation check: sees customer_418 + policy, NEVER customer_419 or Payroll!
    let fact_ids: Vec<&str> = prep
        .authorized_facts
        .iter()
        .map(|f| f.fact_id.as_str())
        .collect();
    assert!(fact_ids.contains(&"fact_policy_credit_cap_v1"));
    assert!(fact_ids.contains(&"fact_c418_credit_allowance"));
    assert!(!fact_ids.contains(&"fact_c419_credit_allowance"));
    assert!(!fact_ids.contains(&"fact_payroll_restricted"));

    let expected_args_digest = compute_args_digest(&json!({
        "customer_id": "customer_418",
        "amount_inr": 5000,
        "currency": "INR"
    }))
    .unwrap();
    assert_eq!(prep.args_digest.as_deref(), Some(expected_args_digest.as_str()));

    let bal_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("customer_418 etag precondition emitted");
    assert_eq!(bal_etag, "c418-bal-v1");

    // Downstream atomic CAS billing ledger succeeds
    let tx_ref = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
        .expect("atomic CAS credit succeeds");
    assert_eq!(env.ledger.remaining_inr("customer_418"), 0);
    assert_eq!(env.ledger.credits_issued_count("customer_418"), 1);

    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some(tx_ref.clone()),
            },
            committed_at_ms: t_prep + 1_500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: Some(expected_args_digest),
            principal_id: Some("agent_support_1".into()),
            delegated_subject_id: Some(Some("customer_418".into())),
        })
        .expect("commit_action");

    assert_eq!(commit.outcome, ActionOutcome::Committed);
    assert!(commit.committed);
    assert!(commit.warnings.is_empty());
    assert_eq!(
        commit.action_receipt.payload.prepared_action_id.as_deref(),
        Some(prep.prepared_action_id.as_str())
    );
    assert_eq!(
        commit.action_receipt.payload.external_commit_ref.as_deref(),
        Some(tx_ref.as_str())
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    assert!(!report
        .untested_boundaries
        .iter()
        .any(|b| b.contains("unconditional_write_boundary")));

    let explanation = env
        .db
        .explain_action(TENANT_ID, &commit.action_receipt.payload.receipt_id)
        .expect("explain_action");
    assert_eq!(explanation.outcome, ActionOutcome::Committed);
    assert!(!explanation.acl_changed_between_read_and_commit);
    assert!(explanation.context_receipt.is_some());
    println!(
        "[PASS Scenario 1] Clean ₹5,000 credit committed ({tx_ref}) & offline verified ({} claims).",
        report.checked_claims.len()
    );
}

// ---------------------------------------------------------------------------
// Scenario 2: Mid-flight balance race -> CAS fails -> zero double-credit
// ---------------------------------------------------------------------------

#[test]
fn scenario_2_mid_flight_balance_race_prevented() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);
    let expected_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("etag precondition");

    // Mid-flight race: another agent consumes customer_418's ₹5,000 credit first!
    let racer_tx = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_2", 5_000, &expected_etag, 5_000)
        .expect("racer agent claims credit first");
    assert_eq!(racer_tx, "ledger_tx_1001");
    assert_eq!(env.ledger.remaining_inr("customer_418"), 0);

    // First agent attempts atomic CAS with stale etag -> BLOCKED by billing ledger!
    let cas_err = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &expected_etag, 5_000)
        .expect_err("stale CAS must fail");
    assert_eq!(
        env.ledger.credits_issued_count("customer_418"),
        1,
        "zero double-credit!"
    );
    assert_eq!(env.ledger.remaining_inr("customer_418"), 0);

    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: cas_err.clone(),
            },
            committed_at_ms: t_prep + 2_000,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit_action records abort");

    assert_eq!(commit.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(!commit.committed);
    assert!(commit.action_receipt.payload.external_commit_ref.is_none());
    assert!(commit
        .action_receipt
        .payload
        .abort_reason
        .as_deref()
        .unwrap()
        .contains("CAS mismatch"));

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    println!(
        "[PASS Scenario 2] Mid-flight balance race aborted cleanly (zero double-credit; offline verified {} claims).",
        report.checked_claims.len()
    );
}

// ---------------------------------------------------------------------------
// Scenario 3: Mid-flight Finance policy correction (₹5,000 -> ₹2,500)
// ---------------------------------------------------------------------------

#[test]
fn scenario_3_mid_flight_finance_policy_correction_blocked() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);

    // Mid-flight: Finance supersedes policy_india_credit_v1 cap from ₹5,000 down to ₹2,500!
    let t_policy_change = t_prep + 500;
    assert!(env
        .db
        .store()
        .supersede_fact(TENANT_ID, "fact_policy_credit_cap_v1", t_policy_change)
        .unwrap());
    let hmac_salt = env.db.tenant_hmac_salt(TENANT_ID);
    let policy_v2 = make_fact(
        &hmac_salt,
        "fact_policy_credit_cap_v2",
        EpistemicPlane::World,
        "policy_india_credit_v1",
        "policy.max_credit_inr",
        json!({"policy_id": "policy_india_credit_v1", "max_credit_inr": 2500, "version": "pol-v2"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(env.india_prefix.to_hex()),
        &env.erp_sha256,
        t_policy_change,
        t_policy_change,
    );
    env.db.insert_fact_and_index(&policy_v2, None).unwrap();

    // Downstream ledger was NOT executed; commit gate catches the superseded policy precondition!
    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "pre-execution policy freshness check halted billing call".into(),
            },
            committed_at_ms: t_prep + 1_200,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit_action");

    assert_eq!(commit.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(!commit.committed);
    assert_eq!(
        env.ledger.credits_issued_count("customer_418"),
        0,
        "credit must be blocked"
    );
    assert_eq!(env.ledger.remaining_inr("customer_418"), 5_000);

    let explanation = env
        .db
        .explain_action(TENANT_ID, &commit.action_receipt.payload.receipt_id)
        .expect("explain_action");
    assert_eq!(explanation.outcome, ActionOutcome::AbortedStalePrecondition);
    let timeline_joined = explanation.plain_english_timeline.join("\n");
    assert!(
        timeline_joined.contains("fact_policy_credit_cap_v1")
            && timeline_joined.contains("superseded"),
        "explain_action must highlight exact superseded policy fact: {timeline_joined}"
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    println!(
        "[PASS Scenario 3] Mid-flight Finance policy drop (₹5,000 -> ₹2,500) blocked & reconstructed ({} claims).",
        report.checked_claims.len()
    );
}

// ---------------------------------------------------------------------------
// Scenario 4: Mid-flight delegation / ACL revocation -> AbortedRevokedAcl
// ---------------------------------------------------------------------------

#[test]
fn scenario_4_mid_flight_delegation_revocation_blocked() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);
    let rev_prepared = prep.acl_revision_prepared;

    // Mid-flight: manager revokes agent_support_1's India Retail grant -> acl_revision bumps!
    assert!(env
        .db
        .store()
        .revoke_acl_grant(TENANT_ID, "rule_agent_support_1_allow_india", t_prep + 400)
        .unwrap());

    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "halted before downstream execution after ACL check".into(),
            },
            committed_at_ms: t_prep + 1_000,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit_action");

    assert_eq!(commit.outcome, ActionOutcome::AbortedRevokedAcl);
    assert!(!commit.committed);
    assert_eq!(
        commit.action_receipt.payload.acl_revision_prepared,
        rev_prepared
    );
    assert_eq!(
        commit.action_receipt.payload.acl_revision_committed,
        rev_prepared + 1
    );
    assert_eq!(env.ledger.credits_issued_count("customer_418"), 0);

    let explanation = env
        .db
        .explain_action(TENANT_ID, &commit.action_receipt.payload.receipt_id)
        .expect("explain_action");
    assert!(
        explanation.acl_changed_between_read_and_commit,
        "explain_action must flag acl_changed_between_read_and_commit == true"
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    println!(
        "[PASS Scenario 4] Mid-flight delegation revocation blocked (ACL rev {} -> {}; offline verified).",
        rev_prepared,
        rev_prepared + 1
    );
    assert!(report.status.is_verified());
}

// ---------------------------------------------------------------------------
// Scenario 5: Legacy unconditional target without CAS -> Honest Warning
// ---------------------------------------------------------------------------

#[test]
fn scenario_5_legacy_unconditional_target_records_honest_warning() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::AdvisoryOnly);

    // Downstream legacy system has NO CAS/ETag support and commits unconditionally
    let (mode, legacy_ref) = env
        .ledger
        .issue_credit_unconditional_legacy("customer_418", "agent_support_1", 5_000)
        .expect("legacy unconditional write");
    assert_eq!(mode, ConditionalWriteSupport::AdvisoryOnly);

    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some(legacy_ref),
            },
            committed_at_ms: t_prep + 1_500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit_action");

    // STRICT HONESTY RULE: NEVER ActionOutcome::Committed when target lacks CAS!
    assert_ne!(commit.outcome, ActionOutcome::Committed);
    assert_eq!(commit.outcome, ActionOutcome::CommittedUnconditionalWarning);
    assert!(commit.committed);
    assert!(!commit.warnings.is_empty());

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    assert!(
        report
            .untested_boundaries
            .iter()
            .any(|b| b == "downstream_system_lacks_enforced_cas_unconditional_write_boundary"),
        "geometerdb-verify MUST explicitly surface non-CAS boundary warning, got: {:?}",
        report.untested_boundaries
    );

    // Also prove a dishonest receipt claiming `Committed` with `AdvisoryOnly` is REJECTED offline!
    let mut dishonest_payload = commit.action_receipt.payload.clone();
    dishonest_payload.outcome = ActionOutcome::Committed;
    let dishonest_signed = sign_action_receipt(dishonest_payload, env.db.signing_key());
    let dishonest_json = serde_json::to_string(&dishonest_signed).unwrap();
    let ctx_json = serde_json::to_string(&prep.context_receipt).unwrap();
    let dishonest_report = verify_action_receipt_with_context_json(
        &dishonest_json,
        Some(&ctx_json),
        Some(&env.pk_hex),
    );
    assert_eq!(
        dishonest_report.status,
        VerifyStatus::Counterexample,
        "dishonest Committed receipt without EnforcedCas must be rejected"
    );

    println!(
        "[PASS Scenario 5] Legacy non-CAS target surfaced CommittedUnconditionalWarning + explicit untested_boundaries."
    );
}

// ---------------------------------------------------------------------------
// Scenario 6 (Phase 3): Ticket-cited agent proposal & re-validated task merge
// ---------------------------------------------------------------------------

#[test]
fn scenario_6_ticket_cited_agent_proposal_and_revalidated_task_merge() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t0 = SEED_TS_MS + 20_000;

    // 1. Ingest a customer support ticket claiming a promised ₹5,000 credit.
    let ticket_text =
        "Ticket #812: Customer claims previous agent promised ₹5,000 billing credit on phone call.";
    let ticket_sha256 = sha256_hex(ticket_text);
    env.db
        .store()
        .insert_episode(&StoredEpisode {
            tenant_id: TENANT_ID.into(),
            episode_id: "ep_ticket_812".into(),
            episode_sha256: ticket_sha256.clone(),
            source_uri: "zendesk://acme-retail/tickets/812".into(),
            content_type: "text/plain".into(),
            content_text: Some(ticket_text.into()),
            content_cipher: None,
            subject_ids: vec!["customer_418".into()],
            branch_prefix_hex: Some(env.billing_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at: t0,
            erased: false,
        })
        .unwrap();

    // 2. Sub-case A: Agent opens task, proposes (a) World credit mutation AND (b) benign Observation note.
    let task_a = env.db.open_task(&principal, t0 + 100).expect("open task A");

    let prop_world_credit = env
        .db
        .propose_write(
            &principal,
            &task_a.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "billing.remaining_credit_inr".into(),
                value_json: json!({"customer_id": "customer_418", "remaining_credit_inr": 10000, "note": "promised ₹5,000 credit"}),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256.clone(),
                span_start: Some(0),
                span_end: Some(86),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.91,
                touches_guarded_predicate: true,
                referenced_fact_ids: vec!["fact_c418_credit_allowance".into()],
            },
            t0 + 200,
        )
        .expect("propose world credit update");

    let prop_obs_note = env
        .db
        .propose_write(
            &principal,
            &task_a.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "support.ticket_summary".into(),
                value_json: json!({"ticket": 812, "claim": "Customer requested review of promised ₹5,000 credit"}),
                plane: EpistemicPlane::Observation,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256.clone(),
                span_start: Some(0),
                span_end: Some(86),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.95,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec!["fact_policy_credit_cap_v1".into()],
            },
            t0 + 250,
        )
        .expect("propose observation note");

    let merge_a = env
        .db
        .merge_task(&principal, &task_a.task_id, t0 + 300, t0 + 300)
        .expect("merge task A");

    assert_eq!(merge_a.status, TaskStatus::PartiallyMerged);
    let res_world = merge_a
        .results
        .iter()
        .find(|r| r.proposal_id == prop_world_credit.proposal_id)
        .unwrap();
    let res_obs = merge_a
        .results
        .iter()
        .find(|r| r.proposal_id == prop_obs_note.proposal_id)
        .unwrap();

    // Protected world credit update MUST be Quarantined (never silently overwrites `world`!)
    assert_eq!(res_world.disposition, MergeDisposition::Quarantined);
    assert!(res_world.created_fact_id.is_none());
    let q_id = res_world
        .quarantine_id
        .as_deref()
        .expect("quarantine_id recorded");

    let q_item = env
        .db
        .store()
        .get_quarantine(TENANT_ID, q_id)
        .unwrap()
        .expect("quarantine item persisted");
    assert_eq!(q_item.status, QuarantineStatus::Pending);
    assert_eq!(
        q_item.episode_sha256.as_deref(),
        Some(ticket_sha256.as_str())
    );
    assert_eq!(q_item.subject_id.as_deref(), Some("customer_418"));

    // Verify active world fact on customer_418 was NOT overwritten!
    let live_world = env
        .db
        .store()
        .get_active_world_fact(
            TENANT_ID,
            "customer_418",
            "billing.remaining_credit_inr",
            t0 + 400,
        )
        .unwrap()
        .unwrap();
    assert_eq!(live_world.fact_id, "fact_c418_credit_allowance");
    assert_eq!(
        live_world.value_json.unwrap()["remaining_credit_inr"],
        json!(5000)
    );

    // Benign Observation summary note was Accepted into Observation plane
    assert_eq!(res_obs.disposition, MergeDisposition::Accepted);
    assert!(res_obs.created_fact_id.is_some());

    // 3. Sub-case B: Stale task rejection when referenced policy changes mid-task
    let task_b = env.db.open_task(&principal, t0 + 500).expect("open task B");
    env.db
        .propose_write(
            &principal,
            &task_b.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "support.credit_eligibility_note".into(),
                value_json: json!({"eligible_under_v1": true}),
                plane: EpistemicPlane::Observation,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256.clone(),
                span_start: Some(0),
                span_end: Some(40),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.90,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec!["fact_policy_credit_cap_v1".into()],
            },
            t0 + 550,
        )
        .expect("propose stale note");

    // Finance supersedes policy mid-task!
    assert!(env
        .db
        .store()
        .supersede_fact(TENANT_ID, "fact_policy_credit_cap_v1", t0 + 600)
        .unwrap());

    let merge_b = env
        .db
        .merge_task(&principal, &task_b.task_id, t0 + 700, t0 + 700)
        .expect("merge task B");
    assert_eq!(merge_b.status, TaskStatus::Rejected);
    assert_eq!(merge_b.results.len(), 1);
    assert_eq!(
        merge_b.results[0].disposition,
        MergeDisposition::RejectedStale
    );

    // 4. Sub-case C: Revoked task rejection when ACL changes mid-task
    let task_c = env.db.open_task(&principal, t0 + 800).expect("open task C");
    env.db
        .propose_write(
            &principal,
            &task_c.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "support.followup_note".into(),
                value_json: json!({"note": "Follow up tomorrow"}),
                plane: EpistemicPlane::Observation,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256,
                span_start: Some(0),
                span_end: Some(40),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.90,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec![],
            },
            t0 + 850,
        )
        .expect("propose revoked note");

    // Manager revokes grant mid-task -> acl_revision increments!
    assert!(env
        .db
        .store()
        .revoke_acl_grant(TENANT_ID, "rule_agent_support_1_allow_india", t0 + 900)
        .unwrap());

    let merge_c = env
        .db
        .merge_task(&principal, &task_c.task_id, t0 + 950, t0 + 950)
        .expect("merge task C");
    assert_eq!(merge_c.status, TaskStatus::Rejected);
    assert_eq!(merge_c.results.len(), 1);
    assert_eq!(
        merge_c.results[0].disposition,
        MergeDisposition::RejectedRevoked
    );

    println!(
        "[PASS Scenario 6] Ticket-cited world write Quarantined (zero world overwrite); stale & revoked task proposals deterministically rejected."
    );
}

// ---------------------------------------------------------------------------
// Scenario 7: Missing mandatory RequiredEvidence refuses prepare_action fail-closed
// ---------------------------------------------------------------------------

#[test]
fn test_missing_required_evidence_refuses_prepare() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let req = env.build_credit_5000_prep_request(
        t_prep,
        ConditionalWriteSupport::EnforcedCas,
        vec![RequiredEvidence {
            entity_id: "customer_418".into(),
            predicate: "approval.manager_credit_override".into(),
            validity_scope: ValidityScope::ExecutionTime,
            min_authority: Some(AuthorityTier::HumanApproved),
        }],
        Some("idem-missing-approval".into()),
    );

    let err = env
        .db
        .prepare_action(&principal, &req)
        .expect_err("missing mandatory approval must refuse prepare_action fail-closed");
    let msg = err.to_string();
    assert!(
        msg.contains("approval.manager_credit_override") || msg.contains("required"),
        "expected error citing missing required evidence, got: {msg}"
    );

    // Fail-closed: zero durable prepared_actions row persisted!
    assert!(
        env.db
            .store()
            .get_prepared_action_by_idempotency(TENANT_ID, "idem-missing-approval")
            .unwrap()
            .is_none(),
        "refused prepare_action must not persist a prepared_actions record"
    );
}

// ---------------------------------------------------------------------------
// Scenario 8: Natural valid_to expiry of ExecutionTime approval aborts commit
// ---------------------------------------------------------------------------

#[test]
fn test_natural_expiry_of_approval_aborts_commit() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;
    let hmac_salt = env.db.tenant_hmac_salt(TENANT_ID);

    // Insert a time-bounded manager approval expiring at t_prep + 500 (well before action TTL t_prep + 60_000).
    let approval_fact = make_fact_with_validity(
        &hmac_salt,
        "fact_c418_mgr_approval_short",
        EpistemicPlane::World,
        "customer_418",
        "approval.manager_credit_override",
        json!({"approved_by": "mgr_priya", "max_credit_inr": 5000, "version": "appr-1"}),
        AuthorityTier::HumanApproved,
        Sensitivity::CustomerVisible,
        Some("customer_418"),
        Some(env.billing_prefix.to_hex()),
        &env.erp_sha256,
        t_prep,
        t_prep + 500,
        t_prep,
    );
    env.db
        .insert_fact_and_index(&approval_fact, Some("manager credit override approval"))
        .unwrap();

    let prep_req = env.build_credit_5000_prep_request(
        t_prep,
        ConditionalWriteSupport::EnforcedCas,
        vec![RequiredEvidence {
            entity_id: "customer_418".into(),
            predicate: "approval.manager_credit_override".into(),
            validity_scope: ValidityScope::ExecutionTime,
            min_authority: Some(AuthorityTier::HumanApproved),
        }],
        None,
    );
    let prep = env
        .db
        .prepare_action(&principal, &prep_req)
        .expect("prepare_action succeeds while approval is valid");

    // Verify approval precondition was pinned with ExecutionTime scope and finite expected_valid_to.
    let approval_pre = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_mgr_approval_short")
        .expect("approval precondition pinned");
    assert_eq!(approval_pre.validity_scope, ValidityScope::ExecutionTime);
    assert_eq!(approval_pre.expected_valid_to, t_prep + 500);

    // Commit at t_prep + 600: action TTL (t_prep + 60_000) is STILL valid,
    // but the ExecutionTime approval naturally expired at t_prep + 500!
    assert!(t_prep + 600 < prep.valid_until_ms);
    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "aborted before external commit after approval window elapsed".into(),
            },
            committed_at_ms: t_prep + 600,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit_action records natural expiry abort");

    assert_eq!(commit.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(!commit.committed);
    assert!(
        commit
            .action_receipt
            .payload
            .abort_reason
            .as_deref()
            .unwrap_or("")
            .contains("precondition_expired_at_execution"),
        "expected natural expiry abort reason, got: {:?}",
        commit.action_receipt.payload.abort_reason
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    assert!(report.status.is_verified());
}

// ---------------------------------------------------------------------------
// Scenario 9: Local precondition failure AFTER external commit -> AwaitingReconciliation
// ---------------------------------------------------------------------------

#[test]
fn test_local_failure_after_external_commit_records_awaiting_reconciliation() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);
    let bal_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("etag precondition");

    // Mid-flight: billing ledger ALREADY committed the ₹5,000 credit, AND Finance superseded
    // the local policy cap in GeometerDB before commit_action was called!
    let tx_ref = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
        .expect("downstream ledger committed before policy sync arrived");
    assert!(env
        .db
        .store()
        .supersede_fact(TENANT_ID, "fact_policy_credit_cap_v1", t_prep + 300)
        .unwrap());

    // Honest boundary: commit_action MUST record AwaitingReconciliation (NEVER falsely claim Aborted*)!
    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some(tx_ref.clone()),
            },
            committed_at_ms: t_prep + 1_000,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("commit_action records AwaitingReconciliation");

    assert_eq!(commit.outcome, ActionOutcome::AwaitingReconciliation);
    assert!(!commit.committed);
    assert_eq!(
        commit.action_receipt.payload.reconciliation_note.as_deref(),
        Some("local_precondition_failed_after_external_commit_requires_reconciliation")
    );
    assert_eq!(
        commit.action_receipt.payload.external_commit_ref.as_deref(),
        Some(tx_ref.as_str())
    );

    // Offline verification succeeds while explicitly flagging awaiting reconciliation in untested_boundaries.
    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    assert_eq!(report.status, VerifyStatus::ProvedForModel);
    assert!(
        report
            .untested_boundaries
            .iter()
            .any(|b| b == "action_outcome_awaiting_external_reconciliation"),
        "geometerdb-verify must flag action_outcome_awaiting_external_reconciliation, got: {:?}",
        report.untested_boundaries
    );
}

// ---------------------------------------------------------------------------
// Scenario 10: Idempotent commit retry + complete 7-table proposal/quarantine erasure after reopen
// ---------------------------------------------------------------------------

#[test]
fn test_idempotent_commit_retry_and_complete_proposal_erasure_after_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("pilot_reopen.db");

    let (pk_hex, india_prefix, billing_prefix, payroll_prefix, ticket_sha256, principal_419) = {
        let mut env = setup_pilot_env_at_path(&db_path);
        let principal = env.support_agent_for_customer_418();
        let principal_419 = env.support_agent_for_subject("customer_419");
        let officer = env.privacy_officer();
        let t0 = SEED_TS_MS + 10_000;

        // A. Prepare & commit action, then retry commit_action identically -> exact same receipt, 1 audit entry!
        let prep = env.prep_credit_5000(&principal, t0, ConditionalWriteSupport::EnforcedCas);
        let bal_etag = prep
            .preconditions
            .iter()
            .find(|p| p.fact_id == "fact_c418_credit_allowance")
            .and_then(|p| p.external_version_token.clone())
            .expect("etag precondition");
        let tx_ref = env
            .ledger
            .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
            .expect("atomic CAS credit");

        let commit_req = ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some(tx_ref),
            },
            committed_at_ms: t0 + 500,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            args_digest: prep.args_digest.clone(),
            principal_id: Some("agent_support_1".into()),
            delegated_subject_id: Some(Some("customer_418".into())),
        };

        let first = env.db.commit_action(&commit_req).expect("first commit");
        let retry = env
            .db
            .commit_action(&commit_req)
            .expect("idempotent retry commit");

        assert_eq!(first.outcome, ActionOutcome::Committed);
        assert_eq!(first.action_receipt, retry.action_receipt);
        assert_eq!(first.action_receipt_hash, retry.action_receipt_hash);
        assert_eq!(first.audit_seq, retry.audit_seq);

        let action_audit_entries: Vec<_> = env
            .db
            .store()
            .list_audit_chain(TENANT_ID)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == "action_receipt")
            .collect();
        assert_eq!(
            action_audit_entries.len(),
            1,
            "idempotent retry must produce exactly 1 action_receipt audit entry"
        );

        // B. Seed BOTH merged (accepted + quarantined) AND pending proposals for customer_418.
        let ticket_text = "Ticket #901: Customer 418 personal billing dispute note.";
        let ticket_sha256 = sha256_hex(ticket_text);
        env.db
            .store()
            .insert_episode(&StoredEpisode {
                tenant_id: TENANT_ID.into(),
                episode_id: "ep_ticket_901".into(),
                episode_sha256: ticket_sha256.clone(),
                source_uri: "zendesk://acme-retail/tickets/901".into(),
                content_type: "text/plain".into(),
                content_text: Some(ticket_text.into()),
                content_cipher: None,
                subject_ids: vec!["customer_418".into()],
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                sensitivity: Sensitivity::CustomerVisible,
                recorded_at: t0 + 1_000,
                erased: false,
            })
            .unwrap();

        let task_merged = env.db.open_task(&principal, t0 + 1_100).unwrap();
        env.db
            .propose_write(
                &principal,
                &task_merged.task_id,
                ProposalInput {
                    entity_id: "customer_418".into(),
                    predicate: "billing.remaining_credit_inr".into(),
                    value_json: json!({"customer_id": "customer_418", "remaining_credit_inr": 9000}),
                    plane: EpistemicPlane::World,
                    authority_tier: AuthorityTier::ExtractedProposed,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some("customer_418".into()),
                    branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                    episode_sha256: ticket_sha256.clone(),
                    span_start: Some(0),
                    span_end: Some(40),
                    extractor_id: Some("agent_support_1".into()),
                    confidence: 0.90,
                    touches_guarded_predicate: true,
                    referenced_fact_ids: vec![],
                },
                t0 + 1_150,
            )
            .unwrap();
        env.db
            .propose_write(
                &principal,
                &task_merged.task_id,
                ProposalInput {
                    entity_id: "customer_418".into(),
                    predicate: "support.merged_note".into(),
                    value_json: json!({"note": "Customer 418 merged support observation"}),
                    plane: EpistemicPlane::Observation,
                    authority_tier: AuthorityTier::ExtractedProposed,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some("customer_418".into()),
                    branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                    episode_sha256: ticket_sha256.clone(),
                    span_start: Some(0),
                    span_end: Some(40),
                    extractor_id: Some("agent_support_1".into()),
                    confidence: 0.92,
                    touches_guarded_predicate: false,
                    referenced_fact_ids: vec![],
                },
                t0 + 1_160,
            )
            .unwrap();
        let merged = env
            .db
            .merge_task(&principal, &task_merged.task_id, t0 + 1_200, t0 + 1_200)
            .unwrap();
        assert_eq!(merged.status, TaskStatus::PartiallyMerged);

        // Also leave a PENDING proposal on an unmerged task for customer_418.
        let task_pending = env.db.open_task(&principal, t0 + 1_300).unwrap();
        env.db
            .propose_write(
                &principal,
                &task_pending.task_id,
                ProposalInput {
                    entity_id: "customer_418".into(),
                    predicate: "support.pending_draft".into(),
                    value_json: json!({"draft": "Customer 418 pending unmerged draft"}),
                    plane: EpistemicPlane::Observation,
                    authority_tier: AuthorityTier::ExtractedProposed,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some("customer_418".into()),
                    branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                    episode_sha256: ticket_sha256.clone(),
                    span_start: Some(0),
                    span_end: Some(30),
                    extractor_id: Some("agent_support_1".into()),
                    confidence: 0.88,
                    touches_guarded_predicate: false,
                    referenced_fact_ids: vec![],
                },
                t0 + 1_350,
            )
            .unwrap();

        let pre_residuals = env
            .db
            .store()
            .count_subject_residual_payloads(TENANT_ID, "customer_418")
            .unwrap();
        assert!(pre_residuals.facts > 0);
        assert!(pre_residuals.task_proposals >= 3);
        assert!(pre_residuals.quarantine >= 1);
        assert!(pre_residuals.prepared_actions >= 1);

        // C. Forget customer_418 and verify ErasureReceipt offline.
        let erasure_receipt = env
            .db
            .forget_subject(&officer, "customer_418", "dsar-c418-reopen", t0 + 2_000)
            .expect("forget_subject succeeds across all 7 tables");
        let erasure_json = serde_json::to_string(&erasure_receipt).unwrap();
        let erasure_report = verify_erasure_receipt_json(&erasure_json, Some(&env.pk_hex));
        assert_eq!(erasure_report.status, VerifyStatus::ProvedForModel);

        (
            env.pk_hex,
            env.india_prefix,
            env.billing_prefix,
            env.payroll_prefix,
            ticket_sha256,
            principal_419,
        )
    }; // SQLite DB handle dropped completely here!

    // D. Reopen SQLite DB from disk and prove zero residual payloads across all 7 tables
    //    AND auto-hydrated BM25 recall still serves bystander customer_419 without manual reindex.
    let reopened =
        GeometerDb::open_sqlite(&db_path, pilot_signing_key()).expect("reopen SQLite DB");
    assert_eq!(reopened.verifying_key_hex(), pk_hex);

    let post_residuals = reopened
        .store()
        .count_subject_residual_payloads(TENANT_ID, "customer_418")
        .unwrap();
    assert_eq!(
        post_residuals.total(),
        0,
        "reopened DB must have 0 residual payloads for forgotten customer_418: {post_residuals:?}"
    );
    assert_eq!(post_residuals.facts, 0);
    assert_eq!(post_residuals.edges, 0);
    assert_eq!(post_residuals.experience, 0);
    assert_eq!(post_residuals.episodes, 0);
    assert_eq!(post_residuals.task_proposals, 0);
    assert_eq!(post_residuals.quarantine, 0);
    assert_eq!(post_residuals.prepared_actions, 0);

    // Bystander customer_419 remains intact and searchable after restart without manual hydration.
    let mut recall_419 =
        RecallRequest::action_grade("credit policy billing allowance", SEED_TS_MS + 30_000);
    recall_419.subject_id = Some("customer_419".into());
    recall_419.branch_id = Some("india_retail".into());
    let resp_419 = reopened
        .recall(&principal_419, &recall_419)
        .expect("reopened recall for bystander customer_419");
    let hit_ids: Vec<&str> = resp_419.facts.iter().map(|h| h.fact_id.as_str()).collect();
    assert!(hit_ids.contains(&"fact_c419_credit_allowance"));
    assert!(hit_ids.contains(&"fact_policy_credit_cap_v1"));
    assert!(!hit_ids.iter().any(|id| id.contains("c418")));

    let _ = (india_prefix, billing_prefix, payroll_prefix, ticket_sha256);
}

// ---------------------------------------------------------------------------
// Scenario 11: Idempotent prepare_action retry preserves evidence & rejects changed intent
// ---------------------------------------------------------------------------

#[test]
fn test_prepare_retry_returns_consistent_evidence_and_rejects_changed_intent() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let req = env.build_credit_5000_prep_request(
        t_prep,
        ConditionalWriteSupport::EnforcedCas,
        vec![],
        Some("idem-pilot-retry-01".into()),
    );

    let first = env
        .db
        .prepare_action(&principal, &req)
        .expect("first prepare_action succeeds");
    let retry = env
        .db
        .prepare_action(&principal, &req)
        .expect("identical retry prepare_action succeeds");

    assert_eq!(retry.prepared_action_id, first.prepared_action_id);
    assert_eq!(retry.idempotency_key, first.idempotency_key);
    assert_eq!(retry.context_receipt_hash, first.context_receipt_hash);
    assert_eq!(retry.context_receipt, first.context_receipt);
    assert_eq!(retry.preconditions, first.preconditions);
    assert_eq!(retry.args_digest, first.args_digest);
    assert!(
        !retry.authorized_facts.is_empty(),
        "idempotent prepare retry must return cached authorized facts, not an empty list"
    );
    assert_eq!(retry.authorized_facts, first.authorized_facts);

    // Reusing the same idempotency_key with modified arguments must fail closed with Conflict.
    let mut changed_args = req.clone();
    changed_args.args_json = Some(json!({
        "customer_id": "customer_418",
        "amount_inr": 4500,
        "currency": "INR"
    }));
    let err_args = env
        .db
        .prepare_action(&principal, &changed_args)
        .expect_err("changed args_json with same idempotency_key must return Conflict");
    assert!(
        matches!(err_args, QueryError::Conflict(_)),
        "expected QueryError::Conflict for changed args, got: {err_args:?}"
    );

    // Reusing the same idempotency_key with a different action_kind must return Conflict.
    let mut changed_kind = req.clone();
    changed_kind.action_kind = "billing.void_credit".into();
    let err_kind = env
        .db
        .prepare_action(&principal, &changed_kind)
        .expect_err("changed action_kind with same idempotency_key must return Conflict");
    assert!(
        matches!(err_kind, QueryError::Conflict(_)),
        "expected QueryError::Conflict for changed action_kind, got: {err_kind:?}"
    );

    // Reusing the same idempotency_key with changed required_evidence must return Conflict.
    let mut changed_required = req;
    changed_required.required_evidence.push(RequiredEvidence {
        entity_id: "customer_418".into(),
        predicate: "account.standing".into(),
        validity_scope: ValidityScope::ExecutionTime,
        min_authority: None,
    });
    let err_req = env
        .db
        .prepare_action(&principal, &changed_required)
        .expect_err("changed required_evidence with same idempotency_key must return Conflict");
    assert!(
        matches!(err_req, QueryError::Conflict(_)),
        "expected QueryError::Conflict for changed required_evidence, got: {err_req:?}"
    );
}

// ---------------------------------------------------------------------------
// Scenario 12: reconcile_action resolves AwaitingReconciliation & preserves both receipts
// ---------------------------------------------------------------------------

#[test]
fn test_reconcile_action_resolves_awaiting_reconciliation_and_preserves_both_events() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);
    let bal_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("etag precondition");

    // Step 1: Downstream gateway times out -> record initial AwaitingReconciliation receipt.
    let initial = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::AwaitingReconciliation {
                reason: "billing gateway timed out before confirmation".into(),
            },
            committed_at_ms: t_prep + 1_000,
            received_at_ms: Some(t_prep + 1_000),
            executed_at_ms: None,
            clock_source: Some(ClockSource::ServerClock),
            args_digest: prep.args_digest.clone(),
            principal_id: Some("agent_support_1".into()),
            delegated_subject_id: Some(Some("customer_418".into())),
        })
        .expect("initial AwaitingReconciliation commit");

    assert_eq!(initial.outcome, ActionOutcome::AwaitingReconciliation);
    assert!(!initial.committed);
    assert!(initial.supersedes_receipt_id.is_none());

    // Step 2: Downstream ledger confirms the ₹5,000 credit actually posted; settle via reconcile_action.
    let tx_ref = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
        .expect("downstream ledger confirmed credit");

    let reconcile_req = ActionReconcileRequest {
        tenant_id: TENANT_ID.into(),
        prepared_action_id: prep.prepared_action_id.clone(),
        resolution: ReconciliationResolution::ConfirmedCommitted {
            commit_ref: tx_ref.clone(),
        },
        received_at_ms: t_prep + 5_000,
        executed_at_ms: Some(t_prep + 1_200),
        clock_source: Some(ClockSource::TrustedConnector {
            connector_id: "billing_ledger_webhook".into(),
        }),
        principal_id: Some("agent_support_1".into()),
        delegated_subject_id: Some(Some("customer_418".into())),
    };

    let resolved = env
        .db
        .reconcile_action(&reconcile_req)
        .expect("reconcile_action settles AwaitingReconciliation");

    assert_eq!(resolved.outcome, ActionOutcome::Committed);
    assert!(resolved.committed);
    assert_ne!(
        resolved.action_receipt.payload.receipt_id,
        initial.action_receipt.payload.receipt_id
    );
    assert_eq!(
        resolved.supersedes_receipt_id.as_deref(),
        Some(initial.action_receipt.payload.receipt_id.as_str())
    );
    assert_eq!(
        resolved
            .action_receipt
            .payload
            .supersedes_receipt_id
            .as_deref(),
        Some(initial.action_receipt.payload.receipt_id.as_str())
    );
    assert_eq!(
        resolved
            .action_receipt
            .payload
            .external_commit_ref
            .as_deref(),
        Some(tx_ref.as_str())
    );
    assert_eq!(
        resolved
            .action_receipt
            .payload
            .reconciliation_note
            .as_deref(),
        Some("reconciled_confirmed_committed")
    );

    // Step 3: Identical reconciliation retry is idempotent; conflicting settlement returns Conflict.
    let retry_resolved = env
        .db
        .reconcile_action(&reconcile_req)
        .expect("idempotent reconcile_action retry");
    assert_eq!(retry_resolved.action_receipt, resolved.action_receipt);
    assert_eq!(
        retry_resolved.action_receipt_hash,
        resolved.action_receipt_hash
    );
    assert_eq!(retry_resolved.audit_seq, resolved.audit_seq);

    let conflicting_req = ActionReconcileRequest {
        resolution: ReconciliationResolution::ConfirmedAborted {
            reason: "contradictory late abort".into(),
        },
        ..reconcile_req
    };
    let err_conflict = env
        .db
        .reconcile_action(&conflicting_req)
        .expect_err("conflicting reconciliation after settlement must return Conflict");
    assert!(
        matches!(err_conflict, QueryError::Conflict(_)),
        "expected QueryError::Conflict on conflicting reconciliation, got: {err_conflict:?}"
    );

    // Step 4: Both receipts verify offline and both are preserved in explain_action + audit_chain.
    verify_offline_with_context(&initial.action_receipt, &prep.context_receipt, &env.pk_hex);
    verify_offline_with_context(&resolved.action_receipt, &prep.context_receipt, &env.pk_hex);

    for receipt_id in [
        initial.action_receipt.payload.receipt_id.as_str(),
        resolved.action_receipt.payload.receipt_id.as_str(),
    ] {
        let explanation = env
            .db
            .explain_action(TENANT_ID, receipt_id)
            .expect("explain_action");
        assert_eq!(
            explanation.related_action_receipts.len(),
            2,
            "explain_action({receipt_id}) must preserve both initial and resolution receipts"
        );
        assert_eq!(
            explanation.related_action_receipts[0].payload.receipt_id,
            initial.action_receipt.payload.receipt_id
        );
        assert_eq!(
            explanation.related_action_receipts[0].payload.outcome,
            ActionOutcome::AwaitingReconciliation
        );
        assert_eq!(
            explanation.related_action_receipts[1].payload.receipt_id,
            resolved.action_receipt.payload.receipt_id
        );
        assert_eq!(
            explanation.related_action_receipts[1].payload.outcome,
            ActionOutcome::Committed
        );
    }

    let action_audit_entries: Vec<_> = env
        .db
        .store()
        .list_audit_chain(TENANT_ID)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "action_receipt")
        .collect();
    assert_eq!(
        action_audit_entries.len(),
        2,
        "audit_chain must preserve both the initial AwaitingReconciliation and superseding resolution receipts"
    );
}

// ---------------------------------------------------------------------------
// Scenario 13: Trusted connector executed_at_ms distinguished from server received_at_ms
// ---------------------------------------------------------------------------

#[test]
fn test_trusted_connector_executed_at_distinguished_from_server_received_at() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;
    let hmac_salt = env.db.tenant_hmac_salt(TENANT_ID);

    // Short-lived manager approval valid on [t_prep, t_prep + 10_000).
    let approval_fact = make_fact_with_validity(
        &hmac_salt,
        "fact_c418_mgr_approval_clock",
        EpistemicPlane::World,
        "customer_418",
        "approval.manager_credit_override",
        json!({"approved_by": "mgr_priya", "max_credit_inr": 5000, "version": "appr-clock-1"}),
        AuthorityTier::HumanApproved,
        Sensitivity::CustomerVisible,
        Some("customer_418"),
        Some(env.billing_prefix.to_hex()),
        &env.erp_sha256,
        t_prep,
        t_prep + 10_000,
        t_prep,
    );
    env.db
        .insert_fact_and_index(&approval_fact, Some("manager credit override approval"))
        .unwrap();

    let extra_req = vec![RequiredEvidence {
        entity_id: "customer_418".into(),
        predicate: "approval.manager_credit_override".into(),
        validity_scope: ValidityScope::ExecutionTime,
        min_authority: Some(AuthorityTier::HumanApproved),
    }];

    // Case A: TrustedConnector executed at t_prep + 5_000 (while approval was valid),
    // but webhook delivery arrived at server clock received_at_ms = t_prep + 25_000.
    let prep_req_a = env.build_credit_5000_prep_request(
        t_prep,
        ConditionalWriteSupport::EnforcedCas,
        extra_req.clone(),
        Some("idem-clock-trusted".into()),
    );
    let prep_a = env
        .db
        .prepare_action(&principal, &prep_req_a)
        .expect("prepare_action A");
    let bal_etag = prep_a
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("etag precondition");
    let tx_ref = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
        .expect("CAS credit executes during valid approval window");

    let commit_a = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep_a.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some(tx_ref),
            },
            committed_at_ms: t_prep + 25_000,
            received_at_ms: Some(t_prep + 25_000),
            executed_at_ms: Some(t_prep + 5_000),
            clock_source: Some(ClockSource::TrustedConnector {
                connector_id: "erp_billing_connector_in".into(),
            }),
            args_digest: prep_a.args_digest.clone(),
            principal_id: Some("agent_support_1".into()),
            delegated_subject_id: Some(Some("customer_418".into())),
        })
        .expect("delayed trusted-connector commit succeeds");

    assert_eq!(commit_a.outcome, ActionOutcome::Committed);
    assert!(commit_a.committed);
    assert_eq!(
        commit_a.action_receipt.payload.received_at_ms,
        Some(t_prep + 25_000)
    );
    assert_eq!(
        commit_a.action_receipt.payload.executed_at_ms,
        Some(t_prep + 5_000)
    );
    assert_eq!(
        commit_a.action_receipt.payload.clock_source,
        Some(ClockSource::TrustedConnector {
            connector_id: "erp_billing_connector_in".into(),
        })
    );
    verify_offline_with_context(&commit_a.action_receipt, &prep_a.context_receipt, &env.pk_hex);

    // Case B: ServerClock at the same received_at_ms = t_prep + 25_000 evaluates against server
    // receive time and catches that the approval expired at t_prep + 10_000.
    let prep_req_b = env.build_credit_5000_prep_request(
        t_prep,
        ConditionalWriteSupport::EnforcedCas,
        extra_req,
        Some("idem-clock-server".into()),
    );
    let prep_b = env
        .db
        .prepare_action(&principal, &prep_req_b)
        .expect("prepare_action B");
    let commit_b = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep_b.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "halted after approval expired".into(),
            },
            committed_at_ms: t_prep + 25_000,
            received_at_ms: Some(t_prep + 25_000),
            executed_at_ms: None,
            clock_source: Some(ClockSource::ServerClock),
            args_digest: prep_b.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("server-clock commit records expiry abort");

    assert_eq!(commit_b.outcome, ActionOutcome::AbortedStalePrecondition);
    assert_eq!(
        commit_b.action_receipt.payload.received_at_ms,
        Some(t_prep + 25_000)
    );
    assert!(commit_b.action_receipt.payload.executed_at_ms.is_none());
    assert_eq!(
        commit_b.action_receipt.payload.clock_source,
        Some(ClockSource::ServerClock)
    );
    assert!(commit_b
        .action_receipt
        .payload
        .abort_reason
        .as_deref()
        .unwrap_or("")
        .contains("precondition_expired_at_execution"));
    verify_offline_with_context(&commit_b.action_receipt, &prep_b.context_receipt, &env.pk_hex);

    // Case C: Offline verifier rejects future-skewed executed_at_ms > received_at_ms + 300_000.
    let mut skewed_payload = commit_a.action_receipt.payload.clone();
    skewed_payload.executed_at_ms = Some(t_prep + 25_000 + 300_001);
    let skewed_signed = sign_action_receipt(skewed_payload, env.db.signing_key());
    let skewed_json = serde_json::to_string(&skewed_signed).unwrap();
    let ctx_json = serde_json::to_string(&prep_a.context_receipt).unwrap();
    let skewed_report = verify_action_receipt_with_context_json(
        &skewed_json,
        Some(&ctx_json),
        Some(&env.pk_hex),
    );
    assert_eq!(
        skewed_report.status,
        VerifyStatus::Counterexample,
        "future-skewed executed_at_ms exceeding 300000ms tolerance must be rejected offline"
    );
}

// ---------------------------------------------------------------------------
// Scenario 14: Dual-scope CaseTime + ExecutionTime required evidence both preserved
// ---------------------------------------------------------------------------

#[test]
fn test_dual_scope_case_time_and_execution_time_required_evidence_both_preserved() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let hmac_salt = env.db.tenant_hmac_salt(TENANT_ID);

    // Two non-overlapping bitemporal validity windows on the SAME (entity_id, predicate):
    // - Q3 historical policy valid [SEED_TS_MS, SEED_TS_MS + 20_000)
    // - Q4 current policy valid [SEED_TS_MS + 20_000, INFINITY_TS)
    let policy_q3 = make_fact_with_validity(
        &hmac_salt,
        "fact_policy_tier_cap_q3",
        EpistemicPlane::World,
        "policy_india_credit_v1",
        "policy.tier_cap_inr",
        json!({"quarter": "Q3", "cap_inr": 5000, "version": "tier-q3"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(env.india_prefix.to_hex()),
        &env.erp_sha256,
        SEED_TS_MS,
        SEED_TS_MS + 20_000,
        SEED_TS_MS,
    );
    let policy_q4 = make_fact_with_validity(
        &hmac_salt,
        "fact_policy_tier_cap_q4",
        EpistemicPlane::World,
        "policy_india_credit_v1",
        "policy.tier_cap_inr",
        json!({"quarter": "Q4", "cap_inr": 7500, "version": "tier-q4"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(env.india_prefix.to_hex()),
        &env.erp_sha256,
        SEED_TS_MS + 20_000,
        INFINITY_TS,
        SEED_TS_MS + 20_000,
    );
    env.db
        .insert_fact_and_index(&policy_q3, Some("india credit policy tier cap q3"))
        .unwrap();
    env.db
        .insert_fact_and_index(&policy_q4, Some("india credit policy tier cap q4"))
        .unwrap();

    let t_case = SEED_TS_MS + 5_000;
    let t_exec = SEED_TS_MS + 30_000;

    let mut prep_req = env.build_credit_5000_prep_request(
        t_exec,
        ConditionalWriteSupport::EnforcedCas,
        vec![
            RequiredEvidence {
                entity_id: "policy_india_credit_v1".into(),
                predicate: "policy.tier_cap_inr".into(),
                validity_scope: ValidityScope::CaseTime,
                min_authority: None,
            },
            RequiredEvidence {
                entity_id: "policy_india_credit_v1".into(),
                predicate: "policy.tier_cap_inr".into(),
                validity_scope: ValidityScope::ExecutionTime,
                min_authority: None,
            },
        ],
        Some("idem-dual-scope-1".into()),
    );
    prep_req.case_as_of = Some(t_case);

    let prep = env
        .db
        .prepare_action(&principal, &prep_req)
        .expect("dual-scope prepare_action succeeds");

    // Both CaseTime (Q3) and ExecutionTime (Q4) preconditions for the SAME (entity, predicate) MUST be preserved.
    let case_pre = prep
        .preconditions
        .iter()
        .find(|p| {
            p.entity_id == "policy_india_credit_v1"
                && p.predicate == "policy.tier_cap_inr"
                && p.validity_scope == ValidityScope::CaseTime
        })
        .expect("CaseTime precondition for policy.tier_cap_inr must be preserved");
    let exec_pre = prep
        .preconditions
        .iter()
        .find(|p| {
            p.entity_id == "policy_india_credit_v1"
                && p.predicate == "policy.tier_cap_inr"
                && p.validity_scope == ValidityScope::ExecutionTime
        })
        .expect("ExecutionTime precondition for policy.tier_cap_inr must be preserved");

    assert_eq!(case_pre.fact_id, "fact_policy_tier_cap_q3");
    assert_eq!(case_pre.expected_valid_to, SEED_TS_MS + 20_000);
    assert_eq!(exec_pre.fact_id, "fact_policy_tier_cap_q4");
    assert_eq!(exec_pre.expected_valid_to, INFINITY_TS);

    let auth_ids: Vec<&str> = prep
        .authorized_facts
        .iter()
        .map(|f| f.fact_id.as_str())
        .collect();
    assert!(auth_ids.contains(&"fact_policy_tier_cap_q3"));
    assert!(auth_ids.contains(&"fact_policy_tier_cap_q4"));

    // Commit at t_exec + 1_000: Q3 ended naturally before t_exec, but because it is CaseTime
    // (and not superseded) while Q4 is ExecutionTime and still valid, commit succeeds cleanly.
    let bal_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("etag precondition");
    let tx_ref = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
        .expect("CAS credit succeeds");

    let commit = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some(tx_ref),
            },
            committed_at_ms: t_exec + 1_000,
            received_at_ms: Some(t_exec + 1_000),
            executed_at_ms: None,
            clock_source: Some(ClockSource::ServerClock),
            args_digest: prep.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("dual-scope commit succeeds");
    assert_eq!(commit.outcome, ActionOutcome::Committed);
    verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);

    // Second check: retroactively superseding the CaseTime historical fact mid-flight MUST abort
    // a new dual-scope action even though the ExecutionTime Q4 fact is untouched.
    let mut prep_req_2 = prep_req;
    prep_req_2.idempotency_key = Some("idem-dual-scope-2".into());
    let prep_2 = env
        .db
        .prepare_action(&principal, &prep_req_2)
        .expect("second dual-scope prepare_action");

    assert!(env
        .db
        .store()
        .supersede_fact(TENANT_ID, "fact_policy_tier_cap_q3", t_exec + 2_000)
        .unwrap());

    let commit_2 = env
        .db
        .commit_action(&ActionCommitRequest {
            tenant_id: TENANT_ID.into(),
            prepared_action_id: prep_2.prepared_action_id.clone(),
            external_outcome: ExternalOutcome::ConfirmedAborted {
                reason: "aborted after retroactive correction of Q3 historical policy".into(),
            },
            committed_at_ms: t_exec + 2_500,
            received_at_ms: Some(t_exec + 2_500),
            executed_at_ms: None,
            clock_source: Some(ClockSource::ServerClock),
            args_digest: prep_2.args_digest.clone(),
            principal_id: None,
            delegated_subject_id: None,
        })
        .expect("superseded CaseTime fact causes deterministic abort");
    assert_eq!(commit_2.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(!commit_2.committed);
    verify_offline_with_context(&commit_2.action_receipt, &prep_2.context_receipt, &env.pk_hex);
}
