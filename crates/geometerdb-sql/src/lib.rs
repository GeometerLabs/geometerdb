// Purpose: Public exports and comprehensive unit tests for `geometerdb-sql` (Bitemporal EAVT SQLite + Postgres RLS Store).
// Architectural layer: crates/geometerdb-sql (SQL persistence & quarantine adjudication layer).

pub mod models;
pub mod pg;
pub mod pg_tls;
pub mod quarantine;
pub mod schema;
pub mod store;

pub use models::{
    prefix_hex_range, ActionCommitTxOutcome, ActionReconcileTxOutcome, AuditChainEntry,
    FactQueryFilter, PostgresPoolConfig, PostgresPoolStats, PostgresSslMode, PreparedActionStatus,
    QuarantineItem, QuarantineKind, QuarantineStatus, ScopedFactQuery, SnapshotState, StoreError,
    StoredAclGrant, StoredActionCommit, StoredAgentTask, StoredEdge, StoredEntity, StoredEpisode,
    StoredExperience, StoredFact, StoredPreparedAction, StoredTaskProposal, StoredTaxonomy,
    SubjectKeyRecord, SubjectKeyStatus, SubjectResidualCounts, TaskMergeItemWrite,
    TenantFreshnessToken,
};
pub use pg::{apply_postgres_migrations, bind_tenant_local, PostgresStore, SyncPostgresStore};
pub use pg_tls::{
    build_client_config, parse_postgres_url_tls, ParsedPostgresTlsUrl, RustlsMakeTlsConnect,
    RustlsTlsConnect, RustlsTlsStream, ENV_POSTGRES_CA_CERT, ENV_POSTGRES_SSLMODE,
};
pub use quarantine::{
    promote_quarantine_item, reject_quarantine_item, validate_taxonomy_promotion, PromotionOutcome,
    ProposedFactSpec, QuarantineError,
};
pub use schema::{
    ALL_TENANT_TABLES, LATEST_SCHEMA_VERSION, POSTGRES_MIGRATIONS, POSTGRES_MIGRATION_V4_SQL,
    POSTGRES_SCHEMA_SQL, SQLITE_MIGRATION_V4_INDEXES_SQL, SQLITE_SCHEMA_SQL,
};
pub use store::{migrate_sqlite, GeometerSqlStore, SqliteStore};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geometerdb_core::acl::{GrantEffect, Operation, Role, Sensitivity};
    use geometerdb_core::authority::AuthorityTier;
    use geometerdb_core::bitemporal::{BitemporalError, INFINITY_TS};
    use geometerdb_core::epistemic::EpistemicPlane;
    use geometerdb_core::receipt::verify_hash_chain;
    use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
    use serde_json::json;

    use super::*;

    fn sample_fact(
        tenant: &str,
        fact_id: &str,
        entity_id: &str,
        predicate: &str,
        value: serde_json::Value,
        authority_tier: AuthorityTier,
        valid_from: i64,
        recorded_at: i64,
    ) -> StoredFact {
        StoredFact {
            tenant_id: tenant.to_string(),
            fact_id: fact_id.to_string(),
            plane: EpistemicPlane::World,
            entity_id: entity_id.to_string(),
            predicate: predicate.to_string(),
            value_json: Some(value),
            value_cipher: None,
            authority_tier,
            sensitivity: Sensitivity::Internal,
            subject_id: None,
            branch_prefix_hex: Some(PrefixCode::encode_path(&[0, 1]).to_hex()),
            episode_id: None,
            episode_sha256: Some("ab".repeat(32)),
            span_start: Some(0),
            span_end: Some(24),
            extractor_id: Some("sync_erp".to_string()),
            confidence: 1.0,
            valid_from,
            valid_to: INFINITY_TS,
            recorded_at,
            superseded_at: INFINITY_TS,
            fact_digest: format!("{:0>64}", fact_id.len()),
            erased: false,
            search_text: None,
        }
    }

    fn sample_taxonomy() -> TaxonomySkeleton {
        TaxonomySkeleton::compile(vec![
            TaxonomyNodeInput {
                node_uuid: "org".into(),
                label: "Org".into(),
                parent_uuid: None,
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "emea".into(),
                label: "EMEA".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "emea_billing".into(),
                label: "EMEA Billing".into(),
                parent_uuid: Some("emea".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "apac".into(),
                label: "APAC".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "shared_ops".into(),
                label: "Shared Ops".into(),
                parent_uuid: Some("apac".into()),
                secondary_parents: vec!["emea".into()],
                rules: BTreeMap::new(),
            },
        ])
        .expect("compile taxonomy")
    }

    #[test]
    fn sqlite_file_wal_and_two_tenant_isolation_across_all_tables() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("memory.sqlite");
        let store = SqliteStore::open_file(&db_path).expect("open file-backed WAL sqlite");

        // Same IDs in Tenant A and Tenant B must never conflict or leak across tenants.
        let skel = sample_taxonomy();
        let skel_json = serde_json::to_string(&skel).expect("serialize taxonomy");
        for (tenant, ts) in [("tenant_a", 100), ("tenant_b", 200)] {
            store
                .save_taxonomy(&StoredTaxonomy {
                    tenant_id: tenant.into(),
                    taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
                    skeleton_json: skel_json.clone(),
                    node_count: skel.nodes().len(),
                    created_at: ts,
                })
                .expect("save taxonomy");

            store
                .upsert_acl_grant(&StoredAclGrant {
                    tenant_id: tenant.into(),
                    rule_id: "rule_shared_id".into(),
                    principal_id: "agent_1".into(),
                    branch_prefix_hex: PrefixCode::encode_path(&[0]).to_hex(),
                    branch_label: "Org".into(),
                    effect: GrantEffect::Allow,
                    max_sensitivity: Sensitivity::Confidential,
                    operations: vec![Operation::ReadFact],
                    roles: vec![Role::AgentRuntime],
                    allowed_planes: vec![EpistemicPlane::World],
                    allowed_blocks: vec!["active_policy".into()],
                    subject_scope: None,
                    revoked_at: None,
                    created_at: ts,
                })
                .expect("upsert acl");

            store
                .upsert_entity(&StoredEntity {
                    tenant_id: tenant.into(),
                    entity_id: "ent_shared".into(),
                    canonical_name: format!("Policy-{tenant}"),
                    aliases: vec![format!("alias-{tenant}"), "SharedAlias".into()],
                    taxonomy_node_uuid: Some("emea".into()),
                    branch_prefix_hex: Some("00".into()),
                    entity_kind: "policy".into(),
                    created_at: ts,
                })
                .expect("upsert entity");

            store
                .insert_fact(&sample_fact(
                    tenant,
                    "fact_shared",
                    "ent_shared",
                    "policy.cap",
                    json!(if tenant == "tenant_a" { 250 } else { 900 }),
                    AuthorityTier::Supplied,
                    100,
                    100,
                ))
                .expect("insert fact");

            store
                .insert_episode(&StoredEpisode {
                    tenant_id: tenant.into(),
                    episode_id: "ep_shared".into(),
                    episode_sha256: "cc".repeat(32), // Identical SHA-256 across tenants must NOT collide!
                    source_uri: format!("s3://{tenant}/doc.txt"),
                    content_type: "text/plain".into(),
                    content_text: Some(format!("secret text for {tenant}")),
                    content_cipher: None,
                    subject_ids: vec!["sub_1".into()],
                    branch_prefix_hex: Some("00".into()),
                    sensitivity: Sensitivity::Internal,
                    recorded_at: ts,
                    erased: false,
                })
                .expect("insert episode");
        }

        // Verify strict tenant separation.
        assert_eq!(
            store.get_latest_taxonomy("tenant_a").unwrap().unwrap().created_at,
            100
        );
        assert_eq!(
            store.get_latest_taxonomy("tenant_b").unwrap().unwrap().created_at,
            200
        );

        assert!(store.revoke_acl_grant("tenant_a", "rule_shared_id", 150).unwrap());
        assert!(store.list_acl_grants("tenant_a", None, false).unwrap().is_empty());
        assert_eq!(
            store.list_acl_grants("tenant_b", None, false).unwrap().len(),
            1
        );

        let ent_a = store.find_entity_by_alias("tenant_a", "sharedalias").unwrap().unwrap();
        let ent_b = store.find_entity_by_alias("tenant_b", "sharedalias").unwrap().unwrap();
        assert_eq!(ent_a.canonical_name, "Policy-tenant_a");
        assert_eq!(ent_b.canonical_name, "Policy-tenant_b");

        let fact_a = store
            .get_active_world_fact("tenant_a", "ent_shared", "policy.cap", 500)
            .unwrap()
            .unwrap();
        let fact_b = store
            .get_active_world_fact("tenant_b", "ent_shared", "policy.cap", 500)
            .unwrap()
            .unwrap();
        assert_eq!(fact_a.value_json, Some(json!(250)));
        assert_eq!(fact_b.value_json, Some(json!(900)));

        let ep_a = store.get_episode("tenant_a", "ep_shared").unwrap().unwrap();
        let ep_b = store.get_episode("tenant_b", "ep_shared").unwrap().unwrap();
        assert_eq!(ep_a.content_text.as_deref(), Some("secret text for tenant_a"));
        assert_eq!(ep_b.content_text.as_deref(), Some("secret text for tenant_b"));
    }

    #[test]
    fn bitemporal_supersede_historical_replay_and_filters() {
        let store = SqliteStore::open_in_memory().expect("open in-memory");
        let tenant = "t_acme";

        let emea_prefix = PrefixCode::encode_path(&[0, 1]).to_hex();
        let emea_child_prefix = PrefixCode::encode_path(&[0, 1, 2]).to_hex();
        let apac_prefix = PrefixCode::encode_path(&[0, 2]).to_hex();

        let mut v1 = sample_fact(
            tenant,
            "f_policy_v1",
            "ent_refund",
            "policy.refund_limit",
            json!(250),
            AuthorityTier::Supplied,
            100,
            100,
        );
        v1.branch_prefix_hex = Some(emea_child_prefix.clone());
        store.insert_fact(&v1).expect("insert v1");

        // Invalid supersede before recorded_at must fail cleanly.
        assert!(matches!(
            store.supersede_fact(tenant, "f_policy_v1", 50),
            Err(StoreError::Bitemporal(
                BitemporalError::InvalidTransactionWindow { .. }
            ))
        ));

        // Supersede v1 at t=700 and insert v2 at t=700.
        assert!(store.supersede_fact(tenant, "f_policy_v1", 700).unwrap());
        // Second supersede is a no-op (false).
        assert!(!store.supersede_fact(tenant, "f_policy_v1", 750).unwrap());

        let mut v2 = sample_fact(
            tenant,
            "f_policy_v2",
            "ent_refund",
            "policy.refund_limit",
            json!(500),
            AuthorityTier::Supplied,
            700,
            700,
        );
        v2.branch_prefix_hex = Some(emea_child_prefix);
        store.insert_fact(&v2).expect("insert v2");

        // Add an APAC opinion fact to test plane/authority/branch filtering.
        let mut apac_opinion = sample_fact(
            tenant,
            "f_apac_note",
            "ent_apac",
            "note.hint",
            json!("prefer wire"),
            AuthorityTier::UserClaim,
            100,
            100,
        );
        apac_opinion.plane = EpistemicPlane::Opinion;
        apac_opinion.branch_prefix_hex = Some(apac_prefix);
        store.insert_fact(&apac_opinion).expect("insert apac note");

        // Live query in August (800): sees v2, NOT v1.
        let live_world = store
            .query_facts(
                tenant,
                &FactQueryFilter {
                    as_of: 800,
                    recorded_as_of: None,
                    planes: Some(vec![EpistemicPlane::World]),
                    min_authority: Some(AuthorityTier::HumanApproved),
                    entity_id: None,
                    predicate: None,
                    subject_id: None,
                    branch_prefix_hex: Some(emea_prefix.clone()),
                    limit: None,
                },
            )
            .unwrap();
        assert_eq!(live_world.len(), 1);
        assert_eq!(live_world[0].fact_id, "f_policy_v2");
        assert_eq!(live_world[0].value_json, Some(json!(500)));

        // Historical audit replay as known in May (as_of=500, recorded_as_of=Some(500)): sees ONLY v1!
        let audit_may = store
            .query_facts(
                tenant,
                &FactQueryFilter {
                    as_of: 500,
                    recorded_as_of: Some(500),
                    planes: Some(vec![EpistemicPlane::World]),
                    min_authority: None,
                    entity_id: Some("ent_refund".into()),
                    predicate: Some("policy.refund_limit".into()),
                    subject_id: None,
                    branch_prefix_hex: None,
                    limit: None,
                },
            )
            .unwrap();
        assert_eq!(audit_may.len(), 1);
        assert_eq!(audit_may[0].fact_id, "f_policy_v1");
        assert_eq!(audit_may[0].value_json, Some(json!(250)));

        // Branch prefix filter for EMEA excludes APAC opinion fact.
        let emea_all = store
            .query_facts(
                tenant,
                &FactQueryFilter {
                    branch_prefix_hex: Some(emea_prefix),
                    ..FactQueryFilter::live(800)
                },
            )
            .unwrap();
        assert_eq!(emea_all.len(), 1);
        assert_eq!(emea_all[0].fact_id, "f_policy_v2");
    }

    #[test]
    fn quarantine_promotion_supersedes_world_and_enforces_taxonomy_invariants() {
        let store = SqliteStore::open_in_memory().expect("open in-memory");
        let tenant = "t_acme";
        let skel = sample_taxonomy();

        // Seed existing active world fact at tier 4.
        let existing = sample_fact(
            tenant,
            "f_credit_old",
            "ent_cust_42",
            "customer.credit_status",
            json!("on_hold"),
            AuthorityTier::Supplied,
            100,
            100,
        );
        store.insert_fact(&existing).unwrap();

        // 1. Contradiction quarantine item -> promote atomically supersedes old fact at tier 3.
        let contra_item = QuarantineItem {
            tenant_id: tenant.into(),
            quarantine_id: "q_contra_1".into(),
            kind: QuarantineKind::Contradiction,
            status: QuarantineStatus::Pending,
            guard_code: "contradiction_quarantined".into(),
            proposed_fact_json: json!({
                "fact_id": "f_credit_new",
                "entity_id": "ent_cust_42",
                "predicate": "customer.credit_status",
                "value": "good_standing",
                "sensitivity": "internal",
                "confidence": 0.96
            }),
            existing_fact_id: Some("f_credit_old".into()),
            existing_value_json: Some(json!("on_hold")),
            proposed_parent_uuid: None,
            proposed_child_uuid: None,
            proposed_relation: None,
            solely_semantic: false,
            episode_sha256: Some("dd".repeat(32)),
            span_start: Some(12),
            span_end: Some(48),
            extractor_id: Some("extract_v1".into()),
            branch_prefix_hex: Some("0001".into()),
            created_at: 300,
            decided_at: None,
            decided_by: None,
            decision_note: None,
            subject_id: None,
            erased: false,
        };
        store.insert_quarantine(&contra_item).unwrap();

        let outcome =
            promote_quarantine_item(&store, tenant, "q_contra_1", "curator_alice", 400, None)
                .expect("promote contradiction");
        assert_eq!(outcome.superseded_fact_id.as_deref(), Some("f_credit_old"));
        assert_eq!(outcome.promoted_fact.fact_id, "f_credit_new");
        assert_eq!(outcome.promoted_fact.plane, EpistemicPlane::World);
        assert_eq!(
            outcome.promoted_fact.authority_tier,
            AuthorityTier::HumanApproved
        );
        assert_eq!(outcome.decided_by, "curator_alice");
        assert_eq!(outcome.decided_at, 400);

        // Active world fact is now the HumanApproved promoted value.
        let live = store
            .get_active_world_fact(tenant, "ent_cust_42", "customer.credit_status", 450)
            .unwrap()
            .unwrap();
        assert_eq!(live.fact_id, "f_credit_new");
        assert_eq!(live.value_json, Some(json!("good_standing")));

        // One-shot bound approval: cannot double-promote!
        let double_err =
            promote_quarantine_item(&store, tenant, "q_contra_1", "curator_bob", 410, None)
                .expect_err("double promote must fail");
        assert!(matches!(
            double_err,
            StoreError::Quarantine(QuarantineError::NotPending { .. })
        ));

        // 2. Taxonomy edge rejections: self-loop, primary cycle, secondary DAG cycle, solely_semantic.
        let base_tax = QuarantineItem {
            tenant_id: tenant.into(),
            quarantine_id: "q_tax_self".into(),
            kind: QuarantineKind::TaxonomyEdge,
            status: QuarantineStatus::Pending,
            guard_code: "taxonomy_mutation_quarantined".into(),
            proposed_fact_json: json!({
                "entity_id": "emea",
                "predicate": "taxonomy.secondary_parent",
                "value": "emea"
            }),
            existing_fact_id: None,
            existing_value_json: None,
            proposed_parent_uuid: Some("emea".into()),
            proposed_child_uuid: Some("emea".into()),
            proposed_relation: Some("secondary_parent".into()),
            solely_semantic: false,
            episode_sha256: Some("ee".repeat(32)),
            span_start: Some(0),
            span_end: Some(10),
            extractor_id: Some("extract_v1".into()),
            branch_prefix_hex: None,
            created_at: 500,
            decided_at: None,
            decided_by: None,
            decision_note: None,
            subject_id: None,
            erased: false,
        };
        assert!(matches!(
            validate_taxonomy_promotion(&skel, &base_tax),
            Err(QuarantineError::SelfLoop { .. })
        ));

        // Primary-tree cycle: making `emea_billing` parent of `org` (since `org` is ancestor of `emea_billing`).
        let mut cycle_primary = base_tax.clone();
        cycle_primary.quarantine_id = "q_tax_cycle_primary".into();
        cycle_primary.proposed_parent_uuid = Some("emea_billing".into());
        cycle_primary.proposed_child_uuid = Some("org".into());
        assert!(matches!(
            validate_taxonomy_promotion(&skel, &cycle_primary),
            Err(QuarantineError::CycleDetected { .. })
        ));

        // Secondary-parent DAG cycle: `shared_ops` has secondary parent `emea`, so making `shared_ops`
        // a parent of `emea` closes a DAG cycle!
        let mut cycle_secondary = base_tax.clone();
        cycle_secondary.quarantine_id = "q_tax_cycle_secondary".into();
        cycle_secondary.proposed_parent_uuid = Some("shared_ops".into());
        cycle_secondary.proposed_child_uuid = Some("emea".into());
        assert!(matches!(
            validate_taxonomy_promotion(&skel, &cycle_secondary),
            Err(QuarantineError::CycleDetected { .. })
        ));

        // Solely semantic edge must be rejected even if acyclic!
        let mut semantic_only = base_tax.clone();
        semantic_only.quarantine_id = "q_tax_semantic".into();
        semantic_only.proposed_parent_uuid = Some("emea".into());
        semantic_only.proposed_child_uuid = Some("new_nordics".into());
        semantic_only.solely_semantic = true;
        store.insert_quarantine(&semantic_only).unwrap();
        let sem_err = promote_quarantine_item(
            &store,
            tenant,
            "q_tax_semantic",
            "curator_alice",
            510,
            Some(&skel),
        )
        .expect_err("solely_semantic must be rejected");
        assert!(matches!(
            sem_err,
            StoreError::Quarantine(QuarantineError::SolelySemanticParent { .. })
        ));

        // Rejecting the solely_semantic item marks it rejected and blocks re-rejection.
        let rejected = reject_quarantine_item(
            &store,
            tenant,
            "q_tax_semantic",
            "curator_alice",
            520,
            Some("cosine similarity is not taxonomy ancestry"),
        )
        .expect("reject item");
        assert_eq!(rejected.status, QuarantineStatus::Rejected);
        assert_eq!(rejected.decided_by.as_deref(), Some("curator_alice"));
        assert!(matches!(
            reject_quarantine_item(&store, tenant, "q_tax_semantic", "curator_alice", 530, None),
            Err(StoreError::Quarantine(QuarantineError::NotPending { .. }))
        ));

        // Valid acyclic, non-solely-semantic taxonomy edge promotes cleanly!
        let mut valid_tax = base_tax;
        valid_tax.quarantine_id = "q_tax_valid".into();
        valid_tax.proposed_parent_uuid = Some("emea".into());
        valid_tax.proposed_child_uuid = Some("emea_dach".into());
        valid_tax.proposed_fact_json = json!({
            "entity_id": "emea_dach",
            "predicate": "taxonomy.parent",
            "value": "emea"
        });
        store.insert_quarantine(&valid_tax).unwrap();
        let promoted_tax = promote_quarantine_item(
            &store,
            tenant,
            "q_tax_valid",
            "curator_alice",
            540,
            Some(&skel),
        )
        .expect("valid taxonomy edge promotes");
        assert_eq!(
            promoted_tax.promoted_fact.authority_tier,
            AuthorityTier::HumanApproved
        );
    }

    #[test]
    fn subject_key_destruction_and_full_erasure_purge_leaves_zero_pii() {
        let store = SqliteStore::open_in_memory().expect("open in-memory");
        let tenant = "t_gdpr";
        let victim = "subj_alice";
        let bystander = "subj_bob";

        // Key epochs 1 & 2 for victim, epoch 1 for bystander.
        store
            .upsert_subject_key(&SubjectKeyRecord {
                tenant_id: tenant.into(),
                subject_id: victim.into(),
                key_epoch: 1,
                wrapped_key: Some(vec![1, 2, 3, 4]),
                status: SubjectKeyStatus::Active,
                created_at: 100,
                destroyed_at: None,
            })
            .unwrap();
        store
            .upsert_subject_key(&SubjectKeyRecord {
                tenant_id: tenant.into(),
                subject_id: victim.into(),
                key_epoch: 2,
                wrapped_key: Some(vec![5, 6, 7, 8]),
                status: SubjectKeyStatus::Active,
                created_at: 200,
                destroyed_at: None,
            })
            .unwrap();
        store
            .upsert_subject_key(&SubjectKeyRecord {
                tenant_id: tenant.into(),
                subject_id: bystander.into(),
                key_epoch: 1,
                wrapped_key: Some(vec![9, 9, 9, 9]),
                status: SubjectKeyStatus::Active,
                created_at: 100,
                destroyed_at: None,
            })
            .unwrap();

        assert_eq!(
            store.get_active_subject_key(tenant, victim).unwrap().unwrap().key_epoch,
            2
        );

        // Seed victim + bystander records across facts, edges, experience_log, episodes.
        let mut f_victim = sample_fact(
            tenant,
            "f_v",
            "ent_alice",
            "customer.email",
            json!("alice@example.com"),
            AuthorityTier::Supplied,
            100,
            100,
        );
        f_victim.subject_id = Some(victim.into());
        f_victim.value_cipher = Some(b"ciphertext-alice".to_vec());
        store.insert_fact(&f_victim).unwrap();

        let mut f_bob = sample_fact(
            tenant,
            "f_b",
            "ent_bob",
            "customer.email",
            json!("bob@example.com"),
            AuthorityTier::Supplied,
            100,
            100,
        );
        f_bob.subject_id = Some(bystander.into());
        store.insert_fact(&f_bob).unwrap();

        store
            .insert_edge(&StoredEdge {
                tenant_id: tenant.into(),
                edge_id: "e_v".into(),
                src_entity_id: "ent_alice".into(),
                dst_entity_id: "ent_ticket_1".into(),
                relation: "filed".into(),
                weight: 1.0,
                fact_id: Some("f_v".into()),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::Supplied,
                sensitivity: Sensitivity::RestrictedPii,
                subject_id: Some(victim.into()),
                branch_prefix_hex: None,
                valid_from: 100,
                valid_to: INFINITY_TS,
                recorded_at: 100,
                superseded_at: INFINITY_TS,
                erased: false,
            })
            .unwrap();

        store
            .append_experience(&StoredExperience {
                tenant_id: tenant.into(),
                experience_id: "exp_v".into(),
                agent_id: "agent_1".into(),
                session_id: "sess_1".into(),
                action: "lookup".into(),
                outcome: "ok".into(),
                guard_code: None,
                receipt_digest: None,
                subject_id: Some(victim.into()),
                branch_prefix_hex: None,
                sensitivity: Sensitivity::RestrictedPii,
                details_json: Some(json!({"email": "alice@example.com"})),
                recorded_at: 150,
                erased: false,
            })
            .unwrap();

        store
            .insert_episode(&StoredEpisode {
                tenant_id: tenant.into(),
                episode_id: "ep_v".into(),
                episode_sha256: "11".repeat(32),
                source_uri: "ticket://1".into(),
                content_type: "text/plain".into(),
                content_text: Some("Alice personal transcript".into()),
                content_cipher: Some(b"ep-cipher".to_vec()),
                subject_ids: vec![victim.into()],
                branch_prefix_hex: None,
                sensitivity: Sensitivity::RestrictedPii,
                recorded_at: 120,
                erased: false,
            })
            .unwrap();

        store
            .insert_episode(&StoredEpisode {
                tenant_id: tenant.into(),
                episode_id: "ep_b".into(),
                episode_sha256: "22".repeat(32),
                source_uri: "ticket://2".into(),
                content_type: "text/plain".into(),
                content_text: Some("Bob transcript".into()),
                content_cipher: None,
                subject_ids: vec![bystander.into()],
                branch_prefix_hex: None,
                sensitivity: Sensitivity::Internal,
                recorded_at: 125,
                erased: false,
            })
            .unwrap();

        // Execute key destruction + full purge for victim.
        let destroyed_epoch = store.destroy_subject_key(tenant, victim, 500).unwrap();
        assert_eq!(destroyed_epoch, Some(2));
        assert!(store.get_active_subject_key(tenant, victim).unwrap().is_none());
        assert_eq!(
            store.list_destroyed_subjects(tenant).unwrap(),
            vec![victim.to_string()]
        );

        let purged_count = store.purge_subject_records(tenant, victim).unwrap();
        assert_eq!(purged_count, 4);

        // Victim records are completely invisible to queries and nulled in storage.
        let facts = store.query_facts(tenant, &FactQueryFilter::live(200)).unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].fact_id, "f_b");

        assert!(store.list_edges(tenant, 200, None).unwrap().is_empty());
        assert!(store.list_experience(tenant, Some("sess_1"), 10).unwrap().is_empty());

        let episodes = store.list_episodes(tenant).unwrap();
        assert_eq!(episodes.len(), 1);
        assert_eq!(episodes[0].episode_id, "ep_b");

        // Verify raw scrubbed episode row has NULL plaintext & ciphertext and erased=true.
        let scrubbed_ep = store.get_episode(tenant, "ep_v").unwrap().unwrap();
        assert!(scrubbed_ep.erased);
        assert!(scrubbed_ep.content_text.is_none());
        assert!(scrubbed_ep.content_cipher.is_none());

        // Bystander key remains active.
        assert!(store.get_active_subject_key(tenant, bystander).unwrap().is_some());
    }

    #[test]
    fn audit_hash_chain_enforces_continuity_and_passes_core_verifier() {
        let store = SqliteStore::open_in_memory().expect("open in-memory");
        let tenant = "t_audit";

        assert!(store.latest_audit_hash(tenant).unwrap().is_none());

        let env1 = json!({
            "payload": {
                "receipt_id": "rcpt_1",
                "kind": "context_receipt",
                "prev_receipt_hash": null
            },
            "signature_hex": "aa".repeat(64)
        });
        let e1 = store
            .append_audit_receipt(tenant, "rcpt_1", "context_receipt", &env1, 100)
            .expect("append #1");
        assert_eq!(e1.seq, 1);
        assert!(e1.prev_receipt_hash.is_none());
        assert_eq!(
            store.latest_audit_hash(tenant).unwrap().as_deref(),
            Some(e1.receipt_hash.as_str())
        );

        // Broken prev_receipt_hash must be rejected!
        let bad_env2 = json!({
            "payload": {
                "receipt_id": "rcpt_bad",
                "kind": "context_receipt",
                "prev_receipt_hash": "00".repeat(32)
            },
            "signature_hex": "bb".repeat(64)
        });
        assert!(matches!(
            store.append_audit_receipt(tenant, "rcpt_bad", "context_receipt", &bad_env2, 200),
            Err(StoreError::Conflict(_))
        ));

        // Valid chained entry #2 and #3.
        let env2 = json!({
            "payload": {
                "receipt_id": "rcpt_2",
                "kind": "context_receipt",
                "prev_receipt_hash": e1.receipt_hash
            },
            "signature_hex": "cc".repeat(64)
        });
        let e2 = store
            .append_audit_receipt(tenant, "rcpt_2", "context_receipt", &env2, 200)
            .expect("append #2");
        assert_eq!(e2.seq, 2);

        let env3 = json!({
            "payload": {
                "receipt_id": "rcpt_3",
                "kind": "erasure_receipt",
                "prev_receipt_hash": e2.receipt_hash
            },
            "signature_hex": "dd".repeat(64)
        });
        let e3 = store
            .append_audit_receipt(tenant, "rcpt_3", "erasure_receipt", &env3, 300)
            .expect("append #3");
        assert_eq!(e3.seq, 3);

        // Verify entire persisted chain via `geometerdb_core::receipt::verify_hash_chain`.
        let chain = store.list_audit_chain(tenant).unwrap();
        assert_eq!(chain.len(), 3);
        let envelopes: Vec<serde_json::Value> =
            chain.iter().map(|c| c.envelope_json.clone()).collect();
        verify_hash_chain(&envelopes).expect("core verify_hash_chain must pass");

        let fetched = store.get_receipt_by_id(tenant, "rcpt_2").unwrap().unwrap();
        assert_eq!(fetched.receipt_hash, e2.receipt_hash);
    }

    #[test]
    fn scoped_reads_incremental_snapshots_acl_revisions_actions_and_tasks() {
        use geometerdb_core::action::{ActionOutcome, ConditionalWriteSupport};
        use geometerdb_core::incremental_snapshot::SnapshotAccumulator;
        use geometerdb_core::task::{MergeDisposition, TaskStatus};

        let store = SqliteStore::open_in_memory().expect("open in-memory");
        let tenant = "t_scoped";

        // 1. All 17 tables must enforce FORCE ROW LEVEL SECURITY in PostgreSQL DDL.
        assert_eq!(ALL_TENANT_TABLES.len(), 17);
        for table in ALL_TENANT_TABLES {
            let expected = format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY;");
            assert!(
                POSTGRES_SCHEMA_SQL.contains(&expected),
                "missing FORCE RLS for {table}"
            );
        }

        // 2. Taxonomy & ACL revision monotonicity.
        let skel = sample_taxonomy();
        store
            .save_taxonomy(&StoredTaxonomy {
                tenant_id: tenant.into(),
                taxonomy_snapshot_id: skel.taxonomy_snapshot_id.clone(),
                skeleton_json: serde_json::to_string(&skel).unwrap(),
                node_count: skel.nodes().len(),
                created_at: 10,
            })
            .unwrap();
        assert_eq!(store.get_acl_revision(tenant).unwrap(), 0);
        store
            .upsert_acl_grant(&StoredAclGrant {
                tenant_id: tenant.into(),
                rule_id: "r1".into(),
                principal_id: "agent_1".into(),
                branch_prefix_hex: "0001".into(),
                branch_label: "EMEA".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::Confidential,
                operations: vec![Operation::ReadFact],
                roles: vec![Role::AgentRuntime],
                allowed_planes: vec![EpistemicPlane::World],
                allowed_blocks: vec!["active_policy".into()],
                subject_scope: None,
                revoked_at: None,
                created_at: 20,
            })
            .unwrap();
        assert_eq!(store.get_acl_revision(tenant).unwrap(), 1);
        assert!(store.revoke_acl_grant(tenant, "r1", 30).unwrap());
        assert_eq!(store.get_acl_revision(tenant).unwrap(), 2);

        // 3. Insert global policy + customer A + customer B facts; check scoped query + incremental snapshot parity.
        let mut policy = sample_fact(
            tenant,
            "f_policy",
            "ent_policy",
            "policy.cap",
            json!(5000),
            AuthorityTier::Supplied,
            100,
            100,
        );
        policy.subject_id = None;
        policy.branch_prefix_hex = Some("0001".into());
        policy.fact_digest = "aa".repeat(32);

        let mut cust_a = sample_fact(
            tenant,
            "f_cust_a",
            "ent_cust_a",
            "account.balance",
            json!(5000),
            AuthorityTier::Supplied,
            100,
            105,
        );
        cust_a.subject_id = Some("cust_a".into());
        cust_a.branch_prefix_hex = Some("000102".into());
        cust_a.fact_digest = "bb".repeat(32);

        let mut cust_b = sample_fact(
            tenant,
            "f_cust_b",
            "ent_cust_b",
            "account.balance",
            json!(9000),
            AuthorityTier::Supplied,
            100,
            106,
        );
        cust_b.subject_id = Some("cust_b".into());
        cust_b.branch_prefix_hex = Some("000102".into());
        cust_b.fact_digest = "cc".repeat(32);

        store.insert_fact(&policy).unwrap();
        store.insert_fact(&cust_a).unwrap();
        store.insert_fact(&cust_b).unwrap();

        let scoped = store
            .query_facts_scoped(
                tenant,
                &ScopedFactQuery {
                    as_of: 200,
                    recorded_as_of: None,
                    subject_id: Some("cust_a".into()),
                    include_global_policies: true,
                    branch_prefix_ranges: vec![prefix_hex_range("0001")],
                    include_unbranched: false,
                    entity_ids: None,
                    include_erased: false,
                },
            )
            .unwrap();
        let ids: Vec<&str> = scoped.iter().map(|f| f.fact_id.as_str()).collect();
        assert!(ids.contains(&"f_policy"));
        assert!(ids.contains(&"f_cust_a"));
        assert!(!ids.contains(&"f_cust_b"));

        // Incremental snapshot root MUST match SnapshotAccumulator::from_active_facts bit-for-bit.
        let mut expected_acc = SnapshotAccumulator::from_active_facts([
            ("f_policy", policy.fact_digest.as_str()),
            ("f_cust_a", cust_a.fact_digest.as_str()),
            ("f_cust_b", cust_b.fact_digest.as_str()),
        ]);
        let snap1 = store.get_current_snapshot(tenant).unwrap().unwrap();
        assert_eq!(snap1.active_fact_count, 3);
        assert_eq!(
            snap1.incremental_root,
            expected_acc.root(&skel.taxonomy_snapshot_id)
        );

        // Supersede cust_b and verify incremental root updates identically.
        assert!(store.supersede_fact(tenant, "f_cust_b", 150).unwrap());
        expected_acc.remove("f_cust_b", &cust_b.fact_digest);
        let snap2 = store.get_current_snapshot(tenant).unwrap().unwrap();
        assert_eq!(snap2.active_fact_count, 2);
        assert_eq!(
            snap2.incremental_root,
            expected_acc.root(&skel.taxonomy_snapshot_id)
        );

        // Erase cust_a and verify incremental root updates identically.
        store.purge_subject_records(tenant, "cust_a").unwrap();
        expected_acc.remove("f_cust_a", &cust_a.fact_digest);
        let snap3 = store.get_current_snapshot(tenant).unwrap().unwrap();
        assert_eq!(snap3.active_fact_count, 1);
        assert_eq!(
            snap3.incremental_root,
            expected_acc.root(&skel.taxonomy_snapshot_id)
        );

        // 4. Action commit + Agent task + Task proposal round-trip.
        store
            .insert_action_commit(&StoredActionCommit {
                tenant_id: tenant.into(),
                receipt_id: "act_1".into(),
                context_receipt_id: "ctx_1".into(),
                context_receipt_hash: "11".repeat(32),
                principal_id: "agent_1".into(),
                delegated_subject_id: Some("cust_a".into()),
                action_kind: "issue_billing_credit".into(),
                target_entity_ids: vec!["ent_cust_a".into()],
                acl_revision_prepared: 2,
                acl_revision_committed: 2,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                outcome: ActionOutcome::Committed,
                external_commit_ref: Some("ledger_tx_99".into()),
                abort_reason: None,
                envelope_json: "{}".into(),
                context_envelope_json: Some("{}".into()),
                committed_at_ms: 250,
                prepared_action_id: None,
                received_at_ms: None,
                executed_at_ms: None,
                clock_source: None,
                supersedes_receipt_id: None,
            })
            .unwrap();
        let got_act = store.get_action_commit(tenant, "act_1").unwrap().unwrap();
        assert_eq!(got_act.outcome, ActionOutcome::Committed);
        assert_eq!(store.list_action_commits(tenant, 10).unwrap().len(), 1);

        store
            .create_task(&StoredAgentTask {
                tenant_id: tenant.into(),
                task_id: "task_1".into(),
                principal_id: "agent_1".into(),
                delegated_subject_id: Some("cust_a".into()),
                base_snapshot_id: snap3.incremental_root.clone(),
                base_acl_revision: 2,
                status: TaskStatus::Open,
                created_at: 260,
                closed_at: None,
            })
            .unwrap();
        store
            .insert_task_proposal(&StoredTaskProposal {
                tenant_id: tenant.into(),
                proposal_id: "prop_1".into(),
                task_id: "task_1".into(),
                entity_id: "ent_cust_a".into(),
                predicate: "credit.promised".into(),
                value_json: json!(5000),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::Confidential,
                subject_id: Some("cust_a".into()),
                branch_prefix_hex: Some("0001".into()),
                episode_sha256: "dd".repeat(32),
                span_start: Some(0),
                span_end: Some(25),
                extractor_id: Some("support_bot".into()),
                confidence: 0.9,
                touches_guarded_predicate: true,
                referenced_fact_ids: vec!["f_policy".into()],
                disposition: MergeDisposition::Pending,
                reason_code: None,
                created_at: 265,
                created_fact_id: None,
                quarantine_id: None,
                erased: false,
            })
            .unwrap();
        assert_eq!(store.list_task_proposals(tenant, "task_1").unwrap().len(), 1);
        assert!(store
            .update_task_proposal_disposition(
                tenant,
                "prop_1",
                MergeDisposition::Quarantined,
                Some("world_plane_requires_human_approval"),
            )
            .unwrap());
        assert!(store
            .update_task_status(tenant, "task_1", TaskStatus::PartiallyMerged, Some(270))
            .unwrap());
        let task = store.get_task(tenant, "task_1").unwrap().unwrap();
        assert_eq!(task.status, TaskStatus::PartiallyMerged);
    }

    #[test]
    fn prepared_actions_atomic_commit_merge_full_erasure_and_list_tenants() {
        use geometerdb_core::action::{ActionOutcome, ActionPrecondition, ConditionalWriteSupport};
        use geometerdb_core::task::{MergeDisposition, TaskStatus};

        let store = SqliteStore::open_in_memory().expect("open in-memory");
        let tenant = "t_m1";
        let subject = "subj_erasure_target";

        // 1. Durable prepared_actions idempotency + conflict detection + atomic commit.
        let prep = StoredPreparedAction {
            tenant_id: tenant.into(),
            prepared_action_id: "prep_1".into(),
            idempotency_key: "idem_1".into(),
            principal_id: "agent_1".into(),
            delegated_subject_id: Some(subject.into()),
            action_kind: "billing.issue_credit".into(),
            target_entity_ids: vec!["ent_acct_1".into()],
            args_digest: Some("ab".repeat(32)),
            context_receipt_id: "ctx_1".into(),
            context_receipt_hash: "11".repeat(32),
            context_envelope_json: Some("{\"context\":\"secret\"}".into()),
            acl_revision_prepared: 1,
            taxonomy_snapshot_id: "22".repeat(32),
            memory_snapshot_id: "33".repeat(32),
            preconditions: vec![ActionPrecondition {
                fact_id: "f_policy".into(),
                fact_digest: "44".repeat(32),
                entity_id: "ent_policy".into(),
                predicate: "policy.cap".into(),
                expected_valid_from: 100,
                expected_valid_to: INFINITY_TS,
                expected_recorded_at: 100,
                validity_scope: geometerdb_core::action::ValidityScope::ExecutionTime,
                external_version_token: Some("etag-1".into()),
            }],
            valid_until_ms: 9_000,
            source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
            status: PreparedActionStatus::Prepared,
            action_receipt_id: None,
            created_at_ms: 1_000,
            finalized_at_ms: None,
            intent_digest: Some("55".repeat(32)),
            authorized_facts_json: Some("[{\"fact_id\":\"f_policy\"}]".into()),
            reconciled_receipt_id: None,
        };

        let inserted = store.insert_prepared_action(&prep).unwrap();
        assert_eq!(inserted.prepared_action_id, "prep_1");

        // Idempotent retry with identical key + action_kind + principal_id + args_digest returns existing.
        let mut retry_same = prep.clone();
        retry_same.prepared_action_id = "prep_retry_ignored".into();
        let retried = store.insert_prepared_action(&retry_same).unwrap();
        assert_eq!(retried.prepared_action_id, "prep_1");

        // Conflicting payload under same idempotency_key fails with StoreError::Conflict.
        let mut conflict = prep.clone();
        conflict.prepared_action_id = "prep_conflict".into();
        conflict.args_digest = Some("ff".repeat(32));
        assert!(matches!(
            store.insert_prepared_action(&conflict),
            Err(StoreError::Conflict(_))
        ));

        let audit_env = json!({
            "payload": {
                "receipt_id": "act_rcpt_1",
                "kind": "action_receipt",
                "prev_receipt_hash": null
            },
            "signature_hex": "aa".repeat(64)
        });
        let commit = StoredActionCommit {
            tenant_id: tenant.into(),
            receipt_id: "act_rcpt_1".into(),
            context_receipt_id: "ctx_1".into(),
            context_receipt_hash: "11".repeat(32),
            principal_id: "agent_1".into(),
            delegated_subject_id: Some(subject.into()),
            action_kind: "billing.issue_credit".into(),
            target_entity_ids: vec!["ent_acct_1".into()],
            acl_revision_prepared: 1,
            acl_revision_committed: 1,
            source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
            outcome: ActionOutcome::Committed,
            external_commit_ref: Some("ext_tx_1".into()),
            abort_reason: None,
            envelope_json: audit_env.to_string(),
            context_envelope_json: None,
            committed_at_ms: 2_000,
            prepared_action_id: Some("prep_1".into()),
            received_at_ms: Some(1_995),
            executed_at_ms: Some(1_998),
            clock_source: Some(geometerdb_core::action::ClockSource::ServerClock),
            supersedes_receipt_id: None,
        };

        let tx1 = store
            .commit_action_atomic(
                tenant,
                "prep_1",
                PreparedActionStatus::Committed,
                &audit_env,
                &commit,
            )
            .unwrap();
        assert!(matches!(tx1, ActionCommitTxOutcome::CommittedNew(_)));
        assert_eq!(store.list_audit_chain(tenant).unwrap().len(), 1);

        // Second commit attempt returns AlreadyFinalized without duplicating audit_chain or action_commits.
        let tx2 = store
            .commit_action_atomic(
                tenant,
                "prep_1",
                PreparedActionStatus::Committed,
                &audit_env,
                &commit,
            )
            .unwrap();
        assert!(matches!(tx2, ActionCommitTxOutcome::AlreadyFinalized(_)));
        assert_eq!(store.list_audit_chain(tenant).unwrap().len(), 1);
        assert_eq!(store.list_action_commits(tenant, 10).unwrap().len(), 1);

        // 2. Atomic task merge + idempotent retry.
        store
            .create_task(&StoredAgentTask {
                tenant_id: tenant.into(),
                task_id: "task_m1".into(),
                principal_id: "agent_1".into(),
                delegated_subject_id: Some(subject.into()),
                base_snapshot_id: "00".repeat(32),
                base_acl_revision: 1,
                status: TaskStatus::Open,
                created_at: 3_000,
                closed_at: None,
            })
            .unwrap();

        let prop_accept = StoredTaskProposal {
            tenant_id: tenant.into(),
            proposal_id: "p_accept".into(),
            task_id: "task_m1".into(),
            entity_id: "ent_acct_1".into(),
            predicate: "support.note".into(),
            value_json: json!("sensitive note for target"),
            plane: EpistemicPlane::Observation,
            authority_tier: AuthorityTier::ExtractedProposed,
            sensitivity: Sensitivity::RestrictedPii,
            subject_id: Some(subject.into()),
            branch_prefix_hex: Some("00".into()),
            episode_sha256: "cc".repeat(32),
            span_start: Some(0),
            span_end: Some(10),
            extractor_id: Some("bot_1".into()),
            confidence: 0.9,
            touches_guarded_predicate: false,
            referenced_fact_ids: vec![],
            disposition: MergeDisposition::Pending,
            reason_code: None,
            created_at: 3_010,
            created_fact_id: None,
            quarantine_id: None,
            erased: false,
        };
        let prop_quar = StoredTaskProposal {
            proposal_id: "p_quar".into(),
            predicate: "policy.override".into(),
            plane: EpistemicPlane::World,
            touches_guarded_predicate: true,
            created_at: 3_020,
            ..prop_accept.clone()
        };
        store.insert_task_proposal(&prop_accept).unwrap();
        store.insert_task_proposal(&prop_quar).unwrap();

        let mut merged_fact = sample_fact(
            tenant,
            "f_merged_1",
            "ent_acct_1",
            "support.note",
            json!("sensitive note for target"),
            AuthorityTier::ExtractedProposed,
            3_100,
            3_100,
        );
        merged_fact.plane = EpistemicPlane::Observation;
        merged_fact.subject_id = Some(subject.into());
        merged_fact.search_text = Some("searchable sensitive text".into());

        let quar_item = QuarantineItem {
            tenant_id: tenant.into(),
            quarantine_id: "q_from_merge".into(),
            kind: QuarantineKind::Proposal,
            status: QuarantineStatus::Pending,
            guard_code: "world_write_blocked".into(),
            proposed_fact_json: json!({
                "entity_id": "ent_acct_1",
                "predicate": "policy.override",
                "value": "sensitive",
                "subject_id": subject
            }),
            existing_fact_id: None,
            existing_value_json: Some(json!("old")),
            proposed_parent_uuid: None,
            proposed_child_uuid: None,
            proposed_relation: None,
            solely_semantic: false,
            episode_sha256: Some("cc".repeat(32)),
            span_start: Some(0),
            span_end: Some(10),
            extractor_id: Some("bot_1".into()),
            branch_prefix_hex: Some("00".into()),
            created_at: 3_100,
            decided_at: None,
            decided_by: None,
            decision_note: None,
            subject_id: None, // Intentionally None to verify JSON-based erasure detection too!
            erased: false,
        };

        let merge_items = vec![
            TaskMergeItemWrite {
                proposal_id: "p_accept".into(),
                disposition: MergeDisposition::Accepted,
                reason_code: "accepted".into(),
                fact_to_insert: Some(merged_fact),
                quarantine_to_insert: None,
            },
            TaskMergeItemWrite {
                proposal_id: "p_quar".into(),
                disposition: MergeDisposition::Quarantined,
                reason_code: "world_write_blocked".into(),
                fact_to_insert: None,
                quarantine_to_insert: Some(quar_item),
            },
        ];

        let props_after = store
            .merge_task_atomic(
                tenant,
                "task_m1",
                TaskStatus::PartiallyMerged,
                3_100,
                &merge_items,
            )
            .unwrap();
        assert_eq!(props_after.len(), 2);
        assert_eq!(props_after[0].created_fact_id.as_deref(), Some("f_merged_1"));
        assert_eq!(props_after[1].quarantine_id.as_deref(), Some("q_from_merge"));
        assert_eq!(
            store
                .get_fact_by_id(tenant, "f_merged_1")
                .unwrap()
                .unwrap()
                .search_text
                .as_deref(),
            Some("searchable sensitive text")
        );

        // Idempotent retry on already-closed task returns exact persisted proposals.
        let props_retry = store
            .merge_task_atomic(tenant, "task_m1", TaskStatus::Aborted, 3_200, &[])
            .unwrap();
        assert_eq!(props_retry, props_after);
        assert_eq!(
            store.get_task(tenant, "task_m1").unwrap().unwrap().status,
            TaskStatus::PartiallyMerged
        );

        // 3. Residual payload audit before & after full 7-table subject erasure.
        let before = store
            .count_subject_residual_payloads(tenant, subject)
            .unwrap();
        assert_eq!(before.facts, 1);
        assert_eq!(before.task_proposals, 2);
        assert_eq!(before.quarantine, 1);
        assert_eq!(before.prepared_actions, 1);
        assert!(before.total() >= 5);

        let purged = store.purge_subject_records(tenant, subject).unwrap();
        assert!(purged >= 5);

        let after = store
            .count_subject_residual_payloads(tenant, subject)
            .unwrap();
        assert_eq!(after.total(), 0, "residual payloads must be zero after purge: {after:?}");
        assert!(
            store
                .get_fact_by_id(tenant, "f_merged_1")
                .unwrap()
                .unwrap()
                .search_text
                .is_none()
        );
        let scrubbed_prep = store.get_prepared_action(tenant, "prep_1").unwrap().unwrap();
        assert_eq!(scrubbed_prep.status, PreparedActionStatus::Erased);
        assert!(scrubbed_prep.preconditions.is_empty());
        assert!(scrubbed_prep.context_envelope_json.is_none());
        assert!(scrubbed_prep.authorized_facts_json.is_none());

        // 4. list_tenants discovers distinct tenants across facts_eavt, taxonomies, subject_keys.
        store
            .upsert_subject_key(&SubjectKeyRecord {
                tenant_id: "t_z_key_only".into(),
                subject_id: "s1".into(),
                key_epoch: 1,
                wrapped_key: Some(vec![1]),
                status: SubjectKeyStatus::Active,
                created_at: 1,
                destroyed_at: None,
            })
            .unwrap();
        assert_eq!(
            store.list_tenants().unwrap(),
            vec!["t_m1".to_string(), "t_z_key_only".to_string()]
        );
    }

    #[test]
    fn upgrades_populated_efdcebc_v0_1_0_alpha_sqlite_database_to_latest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_v0_1_0_alpha.sqlite");
        let tenant = "t_legacy";
        let subject = "subj_legacy";

        // 1. Seed a literal v0.1.0-alpha (`efdcebc`) 16-table SQLite database using raw rusqlite
        //    WITHOUT facts_eavt.search_text, quarantine.subject_id, quarantine.erased,
        //    task_proposals.created_fact_id/quarantine_id/erased, prepared_actions, or schema_migrations.
        {
            let raw = rusqlite::Connection::open(&db_path).expect("open raw legacy sqlite");
            raw.execute_batch("PRAGMA foreign_keys = ON;")
                .expect("pragma");
            raw.execute_batch(crate::schema::SQLITE_MIGRATION_V1_SQL)
                .expect("apply literal efdcebc v1 schema");

            let has_prepared_actions: bool = raw
                .query_row(
                    "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'prepared_actions'",
                    [],
                    |r| r.get(0),
                )
                .expect("check prepared_actions absent");
            let has_schema_migrations: bool = raw
                .query_row(
                    "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
                    [],
                    |r| r.get(0),
                )
                .expect("check schema_migrations absent");
            assert!(!has_prepared_actions);
            assert!(!has_schema_migrations);

            let skel = sample_taxonomy();
            let skel_json = serde_json::to_string(&skel).expect("serialize taxonomy");
            raw.execute(
                "INSERT INTO taxonomies (tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    tenant,
                    skel.taxonomy_snapshot_id,
                    skel_json,
                    skel.nodes().len() as i64,
                    100i64,
                ],
            )
            .expect("insert legacy taxonomy");

            raw.execute(
                "INSERT INTO acl_grants (
                    tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                    effect, max_sensitivity, operations_json, roles_json,
                    allowed_planes_json, allowed_blocks_json, subject_scope, revoked_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'allow', 3, '[\"read_fact\"]', '[\"agent_runtime\"]',
                           '[\"world\"]', '[\"active_policy\"]', NULL, NULL, 110)",
                rusqlite::params![tenant, "rule_legacy", "agent_legacy", "0001", "EMEA"],
            )
            .expect("insert legacy acl_grant");

            raw.execute(
                "INSERT INTO entities (
                    tenant_id, entity_id, canonical_name, aliases_json,
                    taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                 ) VALUES (?1, ?2, ?3, '[\"legacy-cust\"]', 'emea', '0001', 'customer', 120)",
                rusqlite::params![tenant, "ent_legacy", "Legacy Customer"],
            )
            .expect("insert legacy entity");

            raw.execute(
                "INSERT INTO facts_eavt (
                    tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased
                 ) VALUES (
                    ?1, 'fact_legacy_sub', 'world', 'ent_legacy', 'customer.email',
                    '\"legacy@example.com\"', NULL, 4, 4, ?2, '0001',
                    NULL, ?3, 0, 18, 'legacy_sync',
                    1.0, 100, ?4, 130, ?4, ?5, 0
                 )",
                rusqlite::params![
                    tenant,
                    subject,
                    "ab".repeat(32),
                    INFINITY_TS,
                    "11".repeat(32),
                ],
            )
            .expect("insert legacy subject fact");

            raw.execute(
                "INSERT INTO facts_eavt (
                    tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased
                 ) VALUES (
                    ?1, 'fact_legacy_global', 'world', 'ent_legacy', 'policy.cap',
                    '500', NULL, 4, 2, NULL, '0001',
                    NULL, ?2, 0, 10, 'legacy_sync',
                    1.0, 100, ?3, 135, ?3, ?4, 0
                 )",
                rusqlite::params![tenant, "cd".repeat(32), INFINITY_TS, "22".repeat(32)],
            )
            .expect("insert legacy global fact");

            raw.execute(
                "INSERT INTO quarantine (
                    tenant_id, quarantine_id, kind, status, guard_code,
                    proposed_fact_json, existing_fact_id, existing_value_json,
                    proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                    solely_semantic, episode_sha256, span_start, span_end,
                    extractor_id, branch_prefix_hex, created_at,
                    decided_at, decided_by, decision_note
                 ) VALUES (
                    ?1, 'q_legacy_1', 'proposal', 'pending', 'world_write_blocked',
                    ?2, NULL, '\"old_val\"', NULL, NULL, NULL,
                    0, ?3, 0, 12, 'legacy_ext', '0001', 140, NULL, NULL, NULL
                 )",
                rusqlite::params![
                    tenant,
                    json!({
                        "entity_id": "ent_legacy",
                        "predicate": "customer.email",
                        "value": "updated@example.com",
                        "subject_id": subject
                    })
                    .to_string(),
                    "ef".repeat(32),
                ],
            )
            .expect("insert legacy quarantine");

            raw.execute(
                "INSERT INTO agent_tasks (
                    tenant_id, task_id, principal_id, delegated_subject_id,
                    base_snapshot_id, base_acl_revision, status, created_at, closed_at
                 ) VALUES (?1, 'task_legacy_1', 'agent_legacy', ?2, ?3, 1, 'open', 150, NULL)",
                rusqlite::params![tenant, subject, "00".repeat(32)],
            )
            .expect("insert legacy agent_task");

            raw.execute(
                "INSERT INTO task_proposals (
                    tenant_id, proposal_id, task_id, entity_id, predicate, value_json,
                    plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_sha256, span_start, span_end, extractor_id, confidence,
                    touches_guarded_predicate, referenced_fact_ids_json, disposition,
                    reason_code, created_at
                 ) VALUES (
                    ?1, 'prop_legacy_1', 'task_legacy_1', 'ent_legacy', 'support.note',
                    '\"legacy pii note\"', 'observation', 1, 4, ?2, '0001',
                    ?3, 0, 15, 'legacy_bot', 0.9, 0, '[\"fact_legacy_global\"]',
                    'pending', NULL, 155
                 )",
                rusqlite::params![tenant, subject, "aa".repeat(32)],
            )
            .expect("insert legacy task_proposal");
        }

        // 2. Open the literal v0.1.0-alpha database with SqliteStore::open_file;
        //    ordered migrations 1 -> 2 -> 3 must upgrade it seamlessly with zero data loss.
        let store = SqliteStore::open_file(&db_path)
            .expect("SqliteStore::open_file must upgrade efdcebc SQLite DB cleanly");
        assert_eq!(
            store.current_schema_version().expect("schema version"),
            LATEST_SCHEMA_VERSION
        );

        assert!(store.get_latest_taxonomy(tenant).unwrap().is_some());
        assert_eq!(store.list_acl_grants(tenant, None, false).unwrap().len(), 1);
        assert_eq!(
            store
                .get_entity(tenant, "ent_legacy")
                .unwrap()
                .unwrap()
                .canonical_name,
            "Legacy Customer"
        );

        let sub_fact = store
            .get_fact_by_id(tenant, "fact_legacy_sub")
            .unwrap()
            .expect("legacy subject fact preserved");
        assert_eq!(sub_fact.value_json, Some(json!("legacy@example.com")));
        assert!(sub_fact.search_text.is_none());

        let global_fact = store
            .get_fact_by_id(tenant, "fact_legacy_global")
            .unwrap()
            .expect("legacy global fact preserved");
        assert_eq!(global_fact.value_json, Some(json!(500)));

        let q = store
            .get_quarantine(tenant, "q_legacy_1")
            .unwrap()
            .expect("legacy quarantine preserved");
        assert!(q.subject_id.is_none());
        assert!(!q.erased);

        let props = store.list_task_proposals(tenant, "task_legacy_1").unwrap();
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].proposal_id, "prop_legacy_1");
        assert!(props[0].created_fact_id.is_none());
        assert!(props[0].quarantine_id.is_none());
        assert!(!props[0].erased);

        // 3. Full 7-table subject erasure works on the upgraded legacy database.
        let before = store
            .count_subject_residual_payloads(tenant, subject)
            .unwrap();
        assert_eq!(before.facts, 1);
        assert_eq!(before.quarantine, 1);
        assert_eq!(before.task_proposals, 1);

        let purged = store.purge_subject_records(tenant, subject).unwrap();
        assert_eq!(purged, 3);
        let after = store
            .count_subject_residual_payloads(tenant, subject)
            .unwrap();
        assert_eq!(after.total(), 0);

        // Global non-subject fact must remain intact.
        assert_eq!(
            store
                .get_fact_by_id(tenant, "fact_legacy_global")
                .unwrap()
                .unwrap()
                .value_json,
            Some(json!(500))
        );

        // 4. Closing and reopening is strictly idempotent at LATEST_SCHEMA_VERSION.
        drop(store);
        let reopened =
            SqliteStore::open_file(&db_path).expect("idempotent reopen at latest schema version");
        assert_eq!(
            reopened.current_schema_version().unwrap(),
            LATEST_SCHEMA_VERSION
        );
        assert_eq!(
            reopened
                .count_subject_residual_payloads(tenant, subject)
                .unwrap()
                .total(),
            0
        );
    }

    #[test]
    fn prepared_action_intent_digest_conflict_and_atomic_reconciliation() {
        use geometerdb_core::action::{
            ActionOutcome, ActionPrecondition, ClockSource, ConditionalWriteSupport, ValidityScope,
        };

        let store = SqliteStore::open_in_memory().expect("open in-memory");
        assert_eq!(store.current_schema_version().unwrap(), LATEST_SCHEMA_VERSION);
        let tenant = "t_reconcile";

        let prep = StoredPreparedAction {
            tenant_id: tenant.into(),
            prepared_action_id: "prep_rec_1".into(),
            idempotency_key: "idem_rec_1".into(),
            principal_id: "agent_1".into(),
            delegated_subject_id: Some("cust_1".into()),
            action_kind: "billing.issue_credit".into(),
            target_entity_ids: vec!["ent_cust_1".into()],
            args_digest: Some("ab".repeat(32)),
            context_receipt_id: "ctx_1".into(),
            context_receipt_hash: "11".repeat(32),
            context_envelope_json: Some("{\"context\":true}".into()),
            acl_revision_prepared: 3,
            taxonomy_snapshot_id: "22".repeat(32),
            memory_snapshot_id: "33".repeat(32),
            preconditions: vec![ActionPrecondition {
                fact_id: "f_cap".into(),
                fact_digest: "44".repeat(32),
                entity_id: "ent_policy".into(),
                predicate: "policy.cap".into(),
                expected_valid_from: 100,
                expected_valid_to: INFINITY_TS,
                expected_recorded_at: 100,
                validity_scope: ValidityScope::ExecutionTime,
                external_version_token: Some("etag-9".into()),
            }],
            valid_until_ms: 10_000,
            source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
            status: PreparedActionStatus::Prepared,
            action_receipt_id: None,
            created_at_ms: 1_000,
            finalized_at_ms: None,
            intent_digest: Some("77".repeat(32)),
            authorized_facts_json: Some("[{\"fact_id\":\"f_cap\"}]".into()),
            reconciled_receipt_id: None,
        };

        let inserted = store.insert_prepared_action(&prep).unwrap();
        assert_eq!(inserted.intent_digest.as_deref(), Some("77".repeat(32).as_str()));
        assert_eq!(
            inserted.authorized_facts_json.as_deref(),
            Some("[{\"fact_id\":\"f_cap\"}]")
        );

        // Idempotent replay with identical intent_digest and payload returns original prepared action.
        let mut replay = prep.clone();
        replay.prepared_action_id = "prep_rec_retry".into();
        let replayed = store.insert_prepared_action(&replay).unwrap();
        assert_eq!(replayed.prepared_action_id, "prep_rec_1");

        // Mismatched intent_digest must fail with Conflict even if action_kind/principal/args_digest match.
        let mut bad_intent = prep.clone();
        bad_intent.prepared_action_id = "prep_bad_intent".into();
        bad_intent.intent_digest = Some("88".repeat(32));
        assert!(matches!(
            store.insert_prepared_action(&bad_intent),
            Err(StoreError::Conflict(_))
        ));

        // Mismatched delegated_subject_id, target_entity_ids, or source_enforcement_mode must also Conflict.
        let mut bad_sub = prep.clone();
        bad_sub.prepared_action_id = "prep_bad_sub".into();
        bad_sub.intent_digest = None;
        bad_sub.delegated_subject_id = Some("cust_2".into());
        assert!(matches!(
            store.insert_prepared_action(&bad_sub),
            Err(StoreError::Conflict(_))
        ));

        let mut bad_targets = prep.clone();
        bad_targets.prepared_action_id = "prep_bad_targets".into();
        bad_targets.intent_digest = None;
        bad_targets.target_entity_ids = vec!["ent_other".into()];
        assert!(matches!(
            store.insert_prepared_action(&bad_targets),
            Err(StoreError::Conflict(_))
        ));

        let mut bad_mode = prep.clone();
        bad_mode.prepared_action_id = "prep_bad_mode".into();
        bad_mode.intent_digest = None;
        bad_mode.source_enforcement_mode = ConditionalWriteSupport::AdvisoryOnly;
        assert!(matches!(
            store.insert_prepared_action(&bad_mode),
            Err(StoreError::Conflict(_))
        ));

        // 1. Reconciling while still in `Prepared` status must be rejected.
        let env_first = json!({
            "payload": {
                "receipt_id": "act_orig_1",
                "kind": "action_receipt",
                "prev_receipt_hash": null
            },
            "signature_hex": "aa".repeat(64)
        });
        let orig_commit = StoredActionCommit {
            tenant_id: tenant.into(),
            receipt_id: "act_orig_1".into(),
            context_receipt_id: "ctx_1".into(),
            context_receipt_hash: "11".repeat(32),
            principal_id: "agent_1".into(),
            delegated_subject_id: Some("cust_1".into()),
            action_kind: "billing.issue_credit".into(),
            target_entity_ids: vec!["ent_cust_1".into()],
            acl_revision_prepared: 3,
            acl_revision_committed: 3,
            source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
            outcome: ActionOutcome::AwaitingReconciliation,
            external_commit_ref: None,
            abort_reason: Some("gateway timeout".into()),
            envelope_json: env_first.to_string(),
            context_envelope_json: None,
            committed_at_ms: 2_000,
            prepared_action_id: Some("prep_rec_1".into()),
            received_at_ms: Some(1_990),
            executed_at_ms: Some(1_995),
            clock_source: Some(ClockSource::TrustedConnector {
                connector_id: "billing_eu_1".into(),
            }),
            supersedes_receipt_id: None,
        };
        assert!(matches!(
            store.reconcile_action_atomic(
                tenant,
                "prep_rec_1",
                PreparedActionStatus::Committed,
                &env_first,
                &orig_commit,
            ),
            Err(StoreError::Conflict(_))
        ));

        // 2. Commit into `Reconciling` state.
        let tx_initial = store
            .commit_action_atomic(
                tenant,
                "prep_rec_1",
                PreparedActionStatus::Reconciling,
                &env_first,
                &orig_commit,
            )
            .unwrap();
        assert!(matches!(tx_initial, ActionCommitTxOutcome::CommittedNew(_)));
        let first_audit_hash = store.latest_audit_hash(tenant).unwrap().unwrap();

        let env_reconcile = json!({
            "payload": {
                "receipt_id": "act_rec_2",
                "kind": "action_receipt",
                "prev_receipt_hash": first_audit_hash
            },
            "signature_hex": "bb".repeat(64)
        });
        let mut rec_commit = StoredActionCommit {
            tenant_id: tenant.into(),
            receipt_id: "act_rec_2".into(),
            context_receipt_id: "ctx_1".into(),
            context_receipt_hash: "11".repeat(32),
            principal_id: "agent_1".into(),
            delegated_subject_id: Some("cust_1".into()),
            action_kind: "billing.issue_credit".into(),
            target_entity_ids: vec!["ent_cust_1".into()],
            acl_revision_prepared: 3,
            acl_revision_committed: 3,
            source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
            outcome: ActionOutcome::Committed,
            external_commit_ref: Some("ledger_settled_42".into()),
            abort_reason: None,
            envelope_json: env_reconcile.to_string(),
            context_envelope_json: None,
            committed_at_ms: 3_500,
            prepared_action_id: Some("prep_rec_1".into()),
            received_at_ms: Some(3_495),
            executed_at_ms: Some(3_490),
            clock_source: Some(ClockSource::ServerClock),
            supersedes_receipt_id: Some("wrong_receipt_id".into()),
        };

        // 3. Wrong supersedes_receipt_id must be rejected with Conflict.
        assert!(matches!(
            store.reconcile_action_atomic(
                tenant,
                "prep_rec_1",
                PreparedActionStatus::Committed,
                &env_reconcile,
                &rec_commit,
            ),
            Err(StoreError::Conflict(_))
        ));

        // 4. Valid reconciliation succeeds atomically and appends audit_chain + action_commits.
        rec_commit.supersedes_receipt_id = Some("act_orig_1".into());
        let rec_out = store
            .reconcile_action_atomic(
                tenant,
                "prep_rec_1",
                PreparedActionStatus::Committed,
                &env_reconcile,
                &rec_commit,
            )
            .unwrap();
        assert!(matches!(
            rec_out,
            ActionReconcileTxOutcome::ReconciledNew(ref c) if c.receipt_id == "act_rec_2"
        ));

        let updated_prep = store
            .get_prepared_action(tenant, "prep_rec_1")
            .unwrap()
            .unwrap();
        assert_eq!(updated_prep.status, PreparedActionStatus::Committed);
        assert_eq!(
            updated_prep.action_receipt_id.as_deref(),
            Some("act_orig_1")
        );
        assert_eq!(
            updated_prep.reconciled_receipt_id.as_deref(),
            Some("act_rec_2")
        );
        assert_eq!(updated_prep.finalized_at_ms, Some(3_500));

        // 5. Idempotent replay with matching outcome + external_commit_ref returns AlreadyReconciled.
        let mut replay_rec = rec_commit.clone();
        replay_rec.receipt_id = "act_rec_replay_ignored".into();
        let rec_replay = store
            .reconcile_action_atomic(
                tenant,
                "prep_rec_1",
                PreparedActionStatus::Committed,
                &env_reconcile,
                &replay_rec,
            )
            .unwrap();
        assert!(matches!(
            rec_replay,
            ActionReconcileTxOutcome::AlreadyReconciled(ref c) if c.receipt_id == "act_rec_2"
        ));
        assert_eq!(store.list_audit_chain(tenant).unwrap().len(), 2);

        // 6. Conflicting resolution (different outcome or external_commit_ref) is rejected.
        let mut conflicting_rec = rec_commit.clone();
        conflicting_rec.receipt_id = "act_rec_conflict".into();
        conflicting_rec.outcome = ActionOutcome::AbortedStalePrecondition;
        conflicting_rec.external_commit_ref = None;
        assert!(matches!(
            store.reconcile_action_atomic(
                tenant,
                "prep_rec_1",
                PreparedActionStatus::Aborted,
                &env_reconcile,
                &conflicting_rec,
            ),
            Err(StoreError::Conflict(_))
        ));

        // 7. Chronological commit history & ClockSource metadata round-trip.
        let history = store
            .list_action_commits_for_prepared_action(tenant, "prep_rec_1")
            .unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].receipt_id, "act_orig_1");
        assert_eq!(
            history[0].clock_source,
            Some(ClockSource::TrustedConnector {
                connector_id: "billing_eu_1".into(),
            })
        );
        assert_eq!(history[0].received_at_ms, Some(1_990));
        assert_eq!(history[0].executed_at_ms, Some(1_995));
        assert_eq!(history[0].supersedes_receipt_id, None);

        assert_eq!(history[1].receipt_id, "act_rec_2");
        assert_eq!(history[1].clock_source, Some(ClockSource::ServerClock));
        assert_eq!(history[1].supersedes_receipt_id.as_deref(), Some("act_orig_1"));

        // Verify persisted audit hash chain integrity across original + reconciliation receipts.
        let envelopes: Vec<serde_json::Value> = store
            .list_audit_chain(tenant)
            .unwrap()
            .into_iter()
            .map(|e| e.envelope_json)
            .collect();
        verify_hash_chain(&envelopes).expect("audit chain after reconciliation must verify");
    }

    #[test]
    fn sqlite_v4_freshness_token_tracks_snapshots_facts_and_destroyed_subjects() {
        let store = SqliteStore::open_in_memory().expect("open in-memory");
        assert_eq!(store.current_schema_version().unwrap(), 4);
        assert_eq!(LATEST_SCHEMA_VERSION, 4);
        assert!(store.pool_stats().is_none());

        let tenant = "t_fresh";
        let initial = store.tenant_freshness_token(tenant).unwrap();
        assert_eq!(initial.snapshot_seq, 0);
        assert_eq!(initial.snapshot_root, "");
        assert_eq!(initial.destroyed_subject_count, 0);
        assert_eq!(initial.latest_fact_recorded_at, 0);

        store
            .insert_fact(&sample_fact(
                tenant,
                "f_fresh_1",
                "ent_1",
                "policy.cap",
                json!(250),
                AuthorityTier::Supplied,
                100,
                150,
            ))
            .unwrap();
        let after_insert = store.tenant_freshness_token(tenant).unwrap();
        assert_eq!(after_insert.snapshot_seq, 1);
        assert!(!after_insert.snapshot_root.is_empty());
        assert_eq!(after_insert.destroyed_subject_count, 0);
        assert_eq!(after_insert.latest_fact_recorded_at, 150);

        store
            .upsert_subject_key(&SubjectKeyRecord {
                tenant_id: tenant.into(),
                subject_id: "sub_fresh".into(),
                key_epoch: 1,
                wrapped_key: Some(vec![1, 2, 3]),
                status: SubjectKeyStatus::Active,
                created_at: 200,
                destroyed_at: None,
            })
            .unwrap();
        store.destroy_subject_key(tenant, "sub_fresh", 250).unwrap();

        let after_destroy = store.tenant_freshness_token(tenant).unwrap();
        assert_eq!(after_destroy.snapshot_seq, 1);
        assert_eq!(after_destroy.snapshot_root, after_insert.snapshot_root);
        assert_eq!(after_destroy.destroyed_subject_count, 1);
        assert_eq!(after_destroy.latest_fact_recorded_at, 150);
    }
}
