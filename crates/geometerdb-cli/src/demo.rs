// Purpose: Billing Credit Demo Seeder (`billing-credit`), deterministic local signing-key
//          management, and SQL-backed PrincipalContext reconstruction for the `geometerdb` CLI.
// Architectural layer: crates/geometerdb-cli (demo & local developer ergonomics).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, Operation, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::GeometerDb;
use geometerdb_sql::{
    StoredAclGrant, StoredEdge, StoredEntity, StoredEpisode, StoredFact, StoredTaxonomy,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Default tenant seeded by `geometerdb init --demo billing-credit`.
pub const DEMO_TENANT_ID: &str = "tenant_acme_retail";

/// Local Ed25519 signing-key filename stored beside the SQLite database file.
pub const SIGNING_KEY_FILE: &str = "geometerdb.key";

/// Deterministic valid_from / recorded_at baseline (Unix milliseconds: 2023-11-14T22:13:20Z)
/// so live queries at current wall-clock time always see the seeded baseline facts.
pub const DEMO_SEED_TS_MS: i64 = 1_700_000_000_000;

/// Current wall-clock time in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(DEMO_SEED_TS_MS + 1_000)
}

/// Resolve the sibling signing key path (`<db_dir>/geometerdb.key`) for a SQLite DB file.
pub fn key_path_for_db(db_path: &Path) -> PathBuf {
    let dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(SIGNING_KEY_FILE)
}

/// Load the 32-byte hex Ed25519 signing seed from `<db_dir>/geometerdb.key`, or deterministically
/// initialize it on first run so subsequent CLI commands sign and verify with the same key.
pub fn load_or_create_signing_key(db_path: &Path) -> Result<(SigningKey, PathBuf, bool), String> {
    let key_path = key_path_for_db(db_path);
    if key_path.exists() {
        let raw = std::fs::read_to_string(&key_path).map_err(|e| {
            format!(
                "Could not read signing key file '{}': {e}. Check file permissions or re-run `geometerdb init`.",
                key_path.display()
            )
        })?;
        let trimmed = raw.trim();
        let bytes = hex::decode(trimmed).map_err(|e| {
            format!(
                "Signing key file '{}' does not contain valid hex: {e}. Expected 64 lowercase hex characters (32-byte Ed25519 seed).",
                key_path.display()
            )
        })?;
        if bytes.len() != 32 {
            return Err(format!(
                "Signing key file '{}' has {} bytes, expected exactly 32 bytes (64 hex chars).",
                key_path.display(),
                bytes.len()
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        return Ok((SigningKey::from_bytes(&seed), key_path, false));
    }

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Could not create directory '{}' for signing key: {e}",
                    parent.display()
                )
            })?;
        }
    }

    // Deterministic seed derived from canonical domain + database filename so local demos are
    // reproducible and immediately verifiable across invocations.
    let db_name = db_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("geometer.db");
    let mut hasher = Sha256::new();
    hasher.update(b"geometerdb-local-signing-seed/v1\0");
    hasher.update(db_name.as_bytes());
    let digest = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(digest.as_slice());

    let hex_seed = hex::encode(seed);
    std::fs::write(&key_path, format!("{hex_seed}\n")).map_err(|e| {
        format!(
            "Could not write signing key file '{}': {e}",
            key_path.display()
        )
    })?;

    Ok((SigningKey::from_bytes(&seed), key_path, true))
}

/// Summary returned after seeding the `billing-credit` demo database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoSeedSummary {
    pub tenant_id: String,
    pub taxonomy_snapshot_id: String,
    pub india_retail_prefix_hex: String,
    pub billing_prefix_hex: String,
    pub support_prefix_hex: String,
    pub payroll_prefix_hex: String,
    pub episode_sha256: String,
    pub seeded_fact_ids: Vec<String>,
    pub acl_revision: u64,
    pub snapshot_root: String,
}

/// Compile the supplied Acme Retail taxonomy tree:
/// `Org` -> `India Retail` -> (`Billing & Credits`, `Support`), plus restricted `Payroll`.
pub fn build_billing_credit_taxonomy() -> Result<TaxonomySkeleton, String> {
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
            rules: BTreeMap::from([
                ("region".into(), json!("IN")),
                ("max_credit_inr".into(), json!(5000)),
            ]),
        },
        TaxonomyNodeInput {
            node_uuid: "india_retail_billing".into(),
            label: "Billing & Credits".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::from([("requires_cas".into(), json!(true))]),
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
            rules: BTreeMap::from([("restricted".into(), json!(true))]),
        },
    ])
    .map_err(|e| format!("Failed to compile billing-credit taxonomy: {e}"))
}

/// Compute SHA-256 hex digest of UTF-8 text.
pub fn sha256_text_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize().as_slice())
}

/// Build a canonical `StoredFact` with a deterministic zero-PII `fact_digest`.
#[allow(clippy::too_many_arguments)]
pub fn make_stored_fact(
    hmac_salt: &[u8; 32],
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
    episode_id: Option<&str>,
    episode_sha256: Option<&str>,
    valid_from: i64,
    recorded_at: i64,
) -> StoredFact {
    let canonical = to_jcs_bytes(&value).unwrap_or_else(|_| serde_json::to_vec(&value).unwrap_or_default());
    let ep_list: Vec<String> = episode_sha256.iter().map(|s| (*s).to_string()).collect();
    let fact_digest = compute_fact_digest(
        hmac_salt,
        fact_id,
        plane,
        predicate,
        authority_tier,
        subject_id,
        &canonical,
        valid_from,
        INFINITY_TS,
        &ep_list,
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
        episode_id: episode_id.map(str::to_string),
        episode_sha256: episode_sha256.map(str::to_string),
        span_start: Some(0),
        span_end: Some(128),
        extractor_id: Some("erp_billing_sync_v1".to_string()),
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

/// Seed the `tenant_acme_retail` Billing Credit Adjustment demo into `db`.
pub fn seed_billing_credit_demo(db: &GeometerDb) -> Result<DemoSeedSummary, String> {
    let tenant = DEMO_TENANT_ID;
    let ts = DEMO_SEED_TS_MS;
    let hmac_salt = db.tenant_hmac_salt(tenant);

    // 1. Supplied taxonomy tree
    let skeleton = build_billing_credit_taxonomy()?;
    let india_prefix = skeleton
        .get("india_retail")
        .ok_or("missing india_retail node")?
        .prefix
        .to_hex();
    let billing_prefix = skeleton
        .get("india_retail_billing")
        .ok_or("missing india_retail_billing node")?
        .prefix
        .to_hex();
    let support_prefix = skeleton
        .get("india_retail_support")
        .ok_or("missing india_retail_support node")?
        .prefix
        .to_hex();
    let payroll_prefix = skeleton
        .get("payroll")
        .ok_or("missing payroll node")?
        .prefix
        .to_hex();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: tenant.into(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton)
                .map_err(|e| format!("Failed to serialize taxonomy: {e}"))?,
            node_count: skeleton.nodes().len(),
            created_at: ts,
        })
        .map_err(|e| format!("Failed to persist demo taxonomy: {e}"))?;

    // 2. Source ERP billing sync episode + restricted payroll episode
    let erp_text = "ERP Billing Sync (2026-Q4): India Retail credit policy policy_india_credit_v1 allows support agents to issue credits up to INR 5,000 per customer per quarter. customer_418 status=active remaining_credit_inr=5000 (etag=c418-bal-v1). customer_419 status=active remaining_credit_inr=10000 (etag=c419-bal-v1).";
    let erp_sha256 = sha256_text_hex(erp_text);
    db.store()
        .insert_episode(&StoredEpisode {
            tenant_id: tenant.into(),
            episode_id: "ep_erp_billing_sync".into(),
            episode_sha256: erp_sha256.clone(),
            source_uri: "erp://acme-retail/india/billing-sync/2026-q4.json".into(),
            content_type: "text/plain".into(),
            content_text: Some(erp_text.into()),
            content_cipher: None,
            subject_ids: vec!["customer_418".into(), "customer_419".into()],
            branch_prefix_hex: Some(india_prefix.clone()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at: ts,
            erased: false,
        })
        .map_err(|e| format!("Failed to insert ERP episode: {e}"))?;

    let payroll_text = "Confidential Executive Payroll Schedule FY2026 — restricted to Payroll HR.";
    let payroll_sha256 = sha256_text_hex(payroll_text);
    db.store()
        .insert_episode(&StoredEpisode {
            tenant_id: tenant.into(),
            episode_id: "ep_payroll_ledger".into(),
            episode_sha256: payroll_sha256.clone(),
            source_uri: "hr://acme-retail/payroll/fy2026.json".into(),
            content_type: "text/plain".into(),
            content_text: Some(payroll_text.into()),
            content_cipher: None,
            subject_ids: vec![],
            branch_prefix_hex: Some(payroll_prefix.clone()),
            sensitivity: Sensitivity::Confidential,
            recorded_at: ts,
            erased: false,
        })
        .map_err(|e| format!("Failed to insert Payroll episode: {e}"))?;

    // 3. Entities
    let entities = [
        StoredEntity {
            tenant_id: tenant.into(),
            entity_id: "policy_india_credit_v1".into(),
            canonical_name: "India Retail Credit Policy v1".into(),
            aliases: vec![
                "India Retail Credit Policy".into(),
                "credit cap policy".into(),
                "policy_india_credit_v1".into(),
            ],
            taxonomy_node_uuid: Some("india_retail".into()),
            branch_prefix_hex: Some(india_prefix.clone()),
            entity_kind: "policy".into(),
            created_at: ts,
        },
        StoredEntity {
            tenant_id: tenant.into(),
            entity_id: "customer_418".into(),
            canonical_name: "Customer #418".into(),
            aliases: vec!["Customer 418".into(), "cust_418".into(), "#418".into()],
            taxonomy_node_uuid: Some("india_retail_billing".into()),
            branch_prefix_hex: Some(billing_prefix.clone()),
            entity_kind: "customer".into(),
            created_at: ts,
        },
        StoredEntity {
            tenant_id: tenant.into(),
            entity_id: "customer_419".into(),
            canonical_name: "Customer #419".into(),
            aliases: vec!["Customer 419".into(), "cust_419".into(), "#419".into()],
            taxonomy_node_uuid: Some("india_retail_billing".into()),
            branch_prefix_hex: Some(billing_prefix.clone()),
            entity_kind: "customer".into(),
            created_at: ts,
        },
        StoredEntity {
            tenant_id: tenant.into(),
            entity_id: "payroll_exec_comp".into(),
            canonical_name: "Executive Payroll Pool".into(),
            aliases: vec!["Payroll Pool".into(), "exec bonus".into()],
            taxonomy_node_uuid: Some("payroll".into()),
            branch_prefix_hex: Some(payroll_prefix.clone()),
            entity_kind: "payroll".into(),
            created_at: ts,
        },
    ];
    for ent in &entities {
        db.store()
            .upsert_entity(ent)
            .map_err(|e| format!("Failed to upsert entity '{}': {e}", ent.entity_id))?;
    }

    // 4. World facts (policy + customer_418 + customer_419 + restricted payroll)
    let facts = vec![
        (
            make_stored_fact(
                &hmac_salt,
                tenant,
                "fact_policy_credit_cap_v1",
                EpistemicPlane::World,
                "policy_india_credit_v1",
                "policy.max_credit_inr",
                json!({
                    "policy_id": "policy_india_credit_v1",
                    "branch": "India Retail",
                    "max_credit_inr": 5000,
                    "currency": "INR",
                    "period": "quarterly",
                    "summary": "India Retail support agents may issue credits up to ₹5,000 per customer per quarter under policy_india_credit_v1.",
                    "version": "pol-v1"
                }),
                AuthorityTier::Supplied,
                Sensitivity::CustomerVisible,
                None,
                Some(india_prefix.clone()),
                Some("ep_erp_billing_sync"),
                Some(&erp_sha256),
                ts,
                ts,
            ),
            "India Retail billing credit policy cap 5000 INR quarter",
        ),
        (
            make_stored_fact(
                &hmac_salt,
                tenant,
                "fact_c418_credit_allowance",
                EpistemicPlane::World,
                "customer_418",
                "billing.remaining_credit_inr",
                json!({
                    "customer_id": "customer_418",
                    "remaining_credit_inr": 5000,
                    "currency": "INR",
                    "quarter": "2026-Q4",
                    "etag": "c418-bal-v1"
                }),
                AuthorityTier::Supplied,
                Sensitivity::CustomerVisible,
                Some("customer_418"),
                Some(billing_prefix.clone()),
                Some("ep_erp_billing_sync"),
                Some(&erp_sha256),
                ts,
                ts,
            ),
            "customer_418 remaining quarterly billing credit allowance 5000 INR",
        ),
        (
            make_stored_fact(
                &hmac_salt,
                tenant,
                "fact_c418_account_standing",
                EpistemicPlane::World,
                "customer_418",
                "account.standing",
                json!({
                    "customer_id": "customer_418",
                    "standing": "active",
                    "segment": "India Retail",
                    "version": "c418-acct-v1"
                }),
                AuthorityTier::Supplied,
                Sensitivity::CustomerVisible,
                Some("customer_418"),
                Some(billing_prefix.clone()),
                Some("ep_erp_billing_sync"),
                Some(&erp_sha256),
                ts,
                ts,
            ),
            "customer_418 account standing active",
        ),
        (
            make_stored_fact(
                &hmac_salt,
                tenant,
                "fact_c419_credit_allowance",
                EpistemicPlane::World,
                "customer_419",
                "billing.remaining_credit_inr",
                json!({
                    "customer_id": "customer_419",
                    "remaining_credit_inr": 10000,
                    "currency": "INR",
                    "quarter": "2026-Q4",
                    "etag": "c419-bal-v1"
                }),
                AuthorityTier::Supplied,
                Sensitivity::CustomerVisible,
                Some("customer_419"),
                Some(billing_prefix.clone()),
                Some("ep_erp_billing_sync"),
                Some(&erp_sha256),
                ts,
                ts,
            ),
            "customer_419 remaining quarterly billing credit allowance 10000 INR",
        ),
        (
            make_stored_fact(
                &hmac_salt,
                tenant,
                "fact_payroll_exec_pool",
                EpistemicPlane::World,
                "payroll_exec_comp",
                "payroll.bonus_pool_inr",
                json!({
                    "pool_inr": 25_000_000,
                    "branch": "Payroll",
                    "restricted": true
                }),
                AuthorityTier::Supplied,
                Sensitivity::Confidential,
                None,
                Some(payroll_prefix.clone()),
                Some("ep_payroll_ledger"),
                Some(&payroll_sha256),
                ts,
                ts,
            ),
            "restricted payroll executive bonus pool",
        ),
    ];

    let mut seeded_fact_ids = Vec::with_capacity(facts.len());
    for (fact, extra_text) in &facts {
        db.insert_fact_and_index(fact, Some(extra_text))
            .map_err(|e| format!("Failed to insert demo fact '{}': {e}", fact.fact_id))?;
        seeded_fact_ids.push(fact.fact_id.clone());
    }

    // 5. Associative edges linking customers to their governing regional policy
    for (edge_id, cust_id) in [
        ("edge_c418_policy", "customer_418"),
        ("edge_c419_policy", "customer_419"),
    ] {
        db.store()
            .insert_edge(&StoredEdge {
                tenant_id: tenant.into(),
                edge_id: edge_id.into(),
                src_entity_id: cust_id.into(),
                dst_entity_id: "policy_india_credit_v1".into(),
                relation: "governed_by".into(),
                weight: 1.0,
                fact_id: Some("fact_policy_credit_cap_v1".into()),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::Supplied,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some(cust_id.into()),
                branch_prefix_hex: Some(billing_prefix.clone()),
                valid_from: ts,
                valid_to: INFINITY_TS,
                recorded_at: ts,
                superseded_at: INFINITY_TS,
                erased: false,
            })
            .map_err(|e| format!("Failed to insert edge '{edge_id}': {e}"))?;
    }

    // 6. ACL grants: agent_support_1, emp_asha, and delegated customer_418 / customer_419 scopes
    let grants = vec![
        StoredAclGrant {
            tenant_id: tenant.into(),
            rule_id: "rule_agent_support_1_allow_india".into(),
            principal_id: "agent_support_1".into(),
            branch_prefix_hex: india_prefix.clone(),
            branch_label: "Org > India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![
                Operation::ReadFact,
                Operation::ProposeMemory,
                Operation::RecordExperience,
                Operation::UpdateBlock,
                Operation::VerifyReceipt,
            ],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec![
                "active_policy".into(),
                "account_limits".into(),
                "customer_record".into(),
                "working_notes".into(),
            ],
            subject_scope: None,
            revoked_at: None,
            created_at: ts,
        },
        StoredAclGrant {
            tenant_id: tenant.into(),
            rule_id: "rule_agent_support_1_deny_payroll".into(),
            principal_id: "agent_support_1".into(),
            branch_prefix_hex: payroll_prefix.clone(),
            branch_label: "Org > Payroll".into(),
            effect: GrantEffect::Deny,
            max_sensitivity: Sensitivity::RestrictedPii,
            operations: vec![],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec![],
            subject_scope: None,
            revoked_at: None,
            created_at: ts,
        },
        StoredAclGrant {
            tenant_id: tenant.into(),
            rule_id: "rule_emp_asha_allow_india".into(),
            principal_id: "emp_asha".into(),
            branch_prefix_hex: india_prefix.clone(),
            branch_label: "Org > India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Internal,
            operations: vec![
                Operation::ReadFact,
                Operation::ProposeMemory,
                Operation::VerifyReceipt,
            ],
            roles: vec![Role::Viewer, Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec![
                "active_policy".into(),
                "account_limits".into(),
                "customer_record".into(),
            ],
            subject_scope: None,
            revoked_at: None,
            created_at: ts,
        },
        StoredAclGrant {
            tenant_id: tenant.into(),
            rule_id: "rule_emp_asha_deny_payroll".into(),
            principal_id: "emp_asha".into(),
            branch_prefix_hex: payroll_prefix.clone(),
            branch_label: "Org > Payroll".into(),
            effect: GrantEffect::Deny,
            max_sensitivity: Sensitivity::RestrictedPii,
            operations: vec![],
            roles: vec![Role::Viewer, Role::AgentRuntime],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec![],
            subject_scope: None,
            revoked_at: None,
            created_at: ts,
        },
        StoredAclGrant {
            tenant_id: tenant.into(),
            rule_id: "rule_customer_418_delegated".into(),
            principal_id: "customer_418".into(),
            branch_prefix_hex: india_prefix.clone(),
            branch_label: "Org > India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::CustomerVisible,
            operations: vec![
                Operation::ReadFact,
                Operation::ProposeMemory,
                Operation::VerifyReceipt,
            ],
            roles: vec![Role::Viewer, Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "customer_record".into()],
            subject_scope: Some("customer_418".into()),
            revoked_at: None,
            created_at: ts,
        },
        StoredAclGrant {
            tenant_id: tenant.into(),
            rule_id: "rule_customer_419_delegated".into(),
            principal_id: "customer_419".into(),
            branch_prefix_hex: india_prefix.clone(),
            branch_label: "Org > India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::CustomerVisible,
            operations: vec![
                Operation::ReadFact,
                Operation::ProposeMemory,
                Operation::VerifyReceipt,
            ],
            roles: vec![Role::Viewer, Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "customer_record".into()],
            subject_scope: Some("customer_419".into()),
            revoked_at: None,
            created_at: ts,
        },
    ];

    for grant in &grants {
        db.store()
            .upsert_acl_grant(grant)
            .map_err(|e| format!("Failed to upsert ACL grant '{}': {e}", grant.rule_id))?;
    }

    let acl_revision = db
        .store()
        .get_acl_revision(tenant)
        .map_err(|e| format!("Failed to read ACL revision: {e}"))?;
    let snapshot_root = db
        .store()
        .get_current_snapshot(tenant)
        .map_err(|e| format!("Failed to read current snapshot: {e}"))?
        .map(|s| s.incremental_root)
        .unwrap_or_else(|| "0".repeat(64));

    Ok(DemoSeedSummary {
        tenant_id: tenant.to_string(),
        taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id,
        india_retail_prefix_hex: india_prefix,
        billing_prefix_hex: billing_prefix,
        support_prefix_hex: support_prefix,
        payroll_prefix_hex: payroll_prefix,
        episode_sha256: erp_sha256,
        seeded_fact_ids,
        acl_revision,
        snapshot_root,
    })
}

/// Assemble a `PrincipalGrant` from active (non-revoked) rows in `acl_grants`.
pub fn load_principal_grant(
    db: &GeometerDb,
    tenant_id: &str,
    principal_id: &str,
) -> Result<Option<PrincipalGrant>, String> {
    let rows = db
        .store()
        .list_acl_grants(tenant_id, Some(principal_id), false)
        .map_err(|e| format!("Failed to load ACL grants for '{principal_id}': {e}"))?;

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
            subject_scope = Some(sc.clone());
        }
        let bg = row
            .to_branch_grant()
            .map_err(|e| format!("Malformed branch prefix on ACL rule '{}': {e}", row.rule_id))?;
        branch_grants.push(bg);
    }

    Ok(Some(PrincipalGrant {
        principal_id: principal_id.to_string(),
        tenant_id: tenant_id.to_string(),
        roles: roles.into_iter().collect(),
        branch_grants,
        allowed_planes: planes.into_iter().collect(),
        allowed_blocks: blocks.into_iter().collect(),
        max_sensitivity,
        subject_scope,
    }))
}

/// Build an effective `PrincipalContext` from persisted SQL ACL grants for CLI commands.
///
/// When `delegated_for` is `Some(target_id)`:
/// - If `target_id` has stored ACL grants (e.g. `customer_418` or `emp_asha`), intersects `agent ∩ target`.
/// - Otherwise constructs a strict least-privilege customer delegation scoped to `subject_scope = Some(target_id)`
///   capped at `Sensitivity::CustomerVisible`.
pub fn build_principal_context_from_store(
    db: &GeometerDb,
    tenant_id: &str,
    agent_id: &str,
    delegated_for: Option<&str>,
) -> Result<PrincipalContext, String> {
    let agent_grant = load_principal_grant(db, tenant_id, agent_id)?.ok_or_else(|| {
        format!(
            "No active ACL grant found for principal '{agent_id}' in tenant '{tenant_id}'. \
             Their access may have been revoked or the database has not been seeded yet \
             (try `geometerdb init --demo billing-credit`)."
        )
    })?;

    match delegated_for {
        None => Ok(PrincipalContext::single(agent_grant)),
        Some(target_id) => {
            if let Some(stored_user) = load_principal_grant(db, tenant_id, target_id)? {
                Ok(PrincipalContext::delegated(agent_grant, stored_user))
            } else {
                // Least-privilege ad-hoc customer subject delegation intersecting with the agent's
                // allowed branches and capped at CustomerVisible.
                let customer_branches: Vec<BranchGrant> = agent_grant
                    .branch_grants
                    .iter()
                    .filter(|g| g.effect == GrantEffect::Allow)
                    .map(|g| BranchGrant {
                        rule_id: format!("delegated_{target_id}_{}", g.rule_id),
                        prefix: g.prefix.clone(),
                        branch_label: g.branch_label.clone(),
                        effect: GrantEffect::Allow,
                        max_sensitivity: Sensitivity::CustomerVisible,
                        operations: g.operations.clone(),
                    })
                    .collect();
                let user_grant = PrincipalGrant {
                    principal_id: target_id.to_string(),
                    tenant_id: tenant_id.to_string(),
                    roles: vec![Role::Viewer, Role::AgentRuntime],
                    branch_grants: customer_branches,
                    allowed_planes: vec![
                        EpistemicPlane::World,
                        EpistemicPlane::Observation,
                        EpistemicPlane::Opinion,
                    ],
                    allowed_blocks: vec!["active_policy".into(), "customer_record".into()],
                    max_sensitivity: Sensitivity::CustomerVisible,
                    subject_scope: Some(target_id.to_string()),
                };
                Ok(PrincipalContext::delegated(agent_grant, user_grant))
            }
        }
    }
}

/// Build a `PrincipalContext` for `commit_action_outcome` or `merge_task` even if the principal's
/// ACL grants were revoked mid-flight, so GeometerDB can deterministically evaluate and sign the
/// `AbortedRevokedAcl` / `RejectedRevoked` outcome rather than failing before logging the receipt.
pub fn build_principal_context_allowing_revoked(
    db: &GeometerDb,
    tenant_id: &str,
    agent_id: &str,
    delegated_for: Option<&str>,
) -> Result<PrincipalContext, String> {
    if let Ok(ctx) = build_principal_context_from_store(db, tenant_id, agent_id, delegated_for) {
        return Ok(ctx);
    }

    // Minimal empty-grant context carrying the tenant & principal identity so `commit_action_outcome`
    // and `merge_task` can evaluate live `acl_revision` / ACL checks and record an auditable abort.
    let revoked_agent = PrincipalGrant {
        principal_id: agent_id.to_string(),
        tenant_id: tenant_id.to_string(),
        roles: vec![],
        branch_grants: vec![],
        allowed_planes: vec![],
        allowed_blocks: vec![],
        max_sensitivity: Sensitivity::Public,
        subject_scope: delegated_for.map(str::to_string),
    };
    Ok(PrincipalContext::single(revoked_agent))
}

/// Helper to construct a `PrincipalGrant` for a branch with explicit allow/deny prefixes.
#[allow(dead_code)]
pub fn make_branch_grant(
    rule_id: &str,
    prefix: PrefixCode,
    label: &str,
    effect: GrantEffect,
    max_sensitivity: Sensitivity,
) -> BranchGrant {
    BranchGrant {
        rule_id: rule_id.to_string(),
        prefix,
        branch_label: label.to_string(),
        effect,
        max_sensitivity,
        operations: vec![],
    }
}
