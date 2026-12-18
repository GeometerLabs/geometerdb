// Purpose: Phase 1 Scoped-Read Benchmark Harness (`geometerdb bench scoped-read`) comparing
//          legacy full-tenant scan, GeometerDB scoped-read + incremental snapshot, and a tuned
//          direct indexed SQLite baseline across 1x / 10x / 100x unrelated tenant growth (ADR 0002).
// Architectural layer: crates/geometerdb-cli (empirical benchmark runner).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, Operation, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::receipt::{
    sign_context_receipt, verify_context_receipt, ContextReceiptPayload, ReceiptFactEntry,
    ATTEST_SCHEMA_VERSION, KIND_CONTEXT_RECEIPT,
};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_core::verify_types::VerifyStatus;
use geometerdb_query::{GeometerDb, RecallRequest};
use geometerdb_sql::{
    prefix_hex_range, SqliteStore, StoredAclGrant, StoredEdge, StoredEntity, StoredFact,
    StoredTaxonomy,
};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::demo::{make_stored_fact, sha256_text_hex, DEMO_SEED_TS_MS};

const BENCH_TENANT_ID: &str = "tenant_bench_scoped";
const TARGET_SUBJECT_ID: &str = "customer_target";
const WARMUP_ITERS: usize = 3;
const WRITE_VISIBLE_CYCLES: usize = 8;

/// Configuration for `geometerdb bench scoped-read`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchConfig {
    pub scales: Vec<usize>,
    pub base_facts: usize,
    pub iterations: usize,
}

/// Latency distribution summary in microseconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStatsUs {
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub min_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
}

/// Per-scale head-to-head benchmark metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaleBenchResult {
    pub scale_multiplier: usize,
    pub unrelated_facts: usize,
    pub total_active_facts: usize,
    pub target_authorized_facts: usize,
    pub seed_duration_ms: f64,
    pub legacy_full_scan: LatencyStatsUs,
    pub geometerdb_scoped: LatencyStatsUs,
    pub direct_indexed_sqlite_with_receipt: LatencyStatsUs,
    pub direct_indexed_sqlite_raw_sql: LatencyStatsUs,
    pub receipt_signing_overhead_p50_us: f64,
    pub speedup_p50: f64,
    pub speedup_p95: f64,
    pub write_to_visible_p50_us: f64,
    pub write_to_visible_p95_us: f64,
    pub acl_revocations_verified: usize,
    pub fact_id_parity_ok: bool,
    pub fact_digest_parity_ok: bool,
    pub snapshot_root_parity_ok: bool,
}

/// Complete multi-scale benchmark report emitted as Markdown or JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedBenchReport {
    pub engine: String,
    pub backend: String,
    pub cache_state: String,
    pub base_facts: usize,
    pub iterations: usize,
    pub results: Vec<ScaleBenchResult>,
    pub scoped_p95_growth_ratio: f64,
    pub legacy_p95_growth_ratio: f64,
    pub all_parity_checks_passed: bool,
    pub untested_boundaries: Vec<String>,
}

/// Execute the full Phase 1 scoped-read benchmark suite across all requested scales.
pub fn run_scoped_read_benchmark(config: &BenchConfig) -> Result<ScopedBenchReport, String> {
    if config.scales.is_empty() {
        return Err("At least one scale multiplier is required (e.g. --scales 1,10,100).".into());
    }
    if config.base_facts == 0 {
        return Err("--base-facts must be greater than 0.".into());
    }
    if config.iterations == 0 {
        return Err("--iterations must be greater than 0.".into());
    }

    let mut results = Vec::with_capacity(config.scales.len());
    for &scale in &config.scales {
        if scale == 0 {
            return Err("Scale multipliers must be positive integers (>= 1).".into());
        }
        let scale_res = run_single_scale(scale, config.base_facts, config.iterations)?;
        results.push(scale_res);
    }

    let first_scoped_p95 = results.first().map(|r| r.geometerdb_scoped.p95_us).unwrap_or(1.0).max(1.0);
    let last_scoped_p95 = results.last().map(|r| r.geometerdb_scoped.p95_us).unwrap_or(1.0);
    let scoped_p95_growth_ratio = last_scoped_p95 / first_scoped_p95;

    let first_legacy_p95 = results.first().map(|r| r.legacy_full_scan.p95_us).unwrap_or(1.0).max(1.0);
    let last_legacy_p95 = results.last().map(|r| r.legacy_full_scan.p95_us).unwrap_or(1.0);
    let legacy_p95_growth_ratio = last_legacy_p95 / first_legacy_p95;

    let all_parity_checks_passed = results.iter().all(|r| {
        r.fact_id_parity_ok && r.fact_digest_parity_ok && r.snapshot_root_parity_ok
    });

    Ok(ScopedBenchReport {
        engine: "geometerdb-cli (Phase 1 Scoped-Read Harness)".to_string(),
        backend: "SQLite WAL (local disk tempfile)".to_string(),
        cache_state: "warm (3 warmup runs per arm)".to_string(),
        base_facts: config.base_facts,
        iterations: config.iterations,
        results,
        scoped_p95_growth_ratio,
        legacy_p95_growth_ratio,
        all_parity_checks_passed,
        untested_boundaries: vec![
            "sqlite_wal_local_disk_only_postgres_rls_bench_is_separate_gate".to_string(),
            "single_process_interleaved_writes_not_multi_host_network_contention".to_string(),
            "warm_page_cache_only_cold_disk_eviction_not_forced".to_string(),
        ],
    })
}

fn run_single_scale(
    scale_multiplier: usize,
    base_facts: usize,
    iterations: usize,
) -> Result<ScaleBenchResult, String> {
    let unrelated_facts = scale_multiplier.saturating_mul(base_facts);
    let dir = tempfile::tempdir().map_err(|e| format!("Failed to create benchmark tempdir: {e}"))?;
    let db_path = dir.path().join(format!("bench_{scale_multiplier}x.db"));
    let signing_key = SigningKey::from_bytes(&[77u8; 32]);
    let sqlite_store = SqliteStore::open_file(&db_path)
        .map_err(|e| format!("Failed to open benchmark SQLite WAL DB: {e}"))?;
    let db = GeometerDb::from_store(Arc::new(sqlite_store.clone()), signing_key)
        .map_err(|e| format!("Failed to initialize benchmark GeometerDb: {e}"))?;
    let pk_hex = db.verifying_key_hex();
    let hmac_salt = db.tenant_hmac_salt(BENCH_TENANT_ID);

    let seed_start = Instant::now();
    let skeleton = build_bench_taxonomy()?;
    let india_prefix = skeleton.get("india_retail").unwrap().prefix.clone();
    let billing_prefix = skeleton.get("india_retail_billing").unwrap().prefix.clone();
    let emea_prefix = skeleton.get("emea_retail").unwrap().prefix.clone();
    let us_prefix = skeleton.get("us_retail").unwrap().prefix.clone();
    let apac_prefix = skeleton.get("apac_retail").unwrap().prefix.clone();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: BENCH_TENANT_ID.into(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton)
                .map_err(|e| format!("Failed to serialize benchmark taxonomy: {e}"))?,
            node_count: skeleton.nodes().len(),
            created_at: DEMO_SEED_TS_MS,
        })
        .map_err(|e| format!("Failed to save benchmark taxonomy: {e}"))?;

    // Target entities + 1-hop governing policy link
    for (eid, name, prefix, kind) in [
        (TARGET_SUBJECT_ID, "Target Customer", billing_prefix.to_hex(), "customer"),
        ("policy_india_credit_v1", "India Retail Credit Policy", india_prefix.to_hex(), "policy"),
        ("policy_india_sla_v1", "India Retail Support SLA", india_prefix.to_hex(), "policy"),
    ] {
        db.store()
            .upsert_entity(&StoredEntity {
                tenant_id: BENCH_TENANT_ID.into(),
                entity_id: eid.into(),
                canonical_name: name.into(),
                aliases: vec![],
                taxonomy_node_uuid: None,
                branch_prefix_hex: Some(prefix),
                entity_kind: kind.into(),
                created_at: DEMO_SEED_TS_MS,
            })
            .map_err(|e| format!("Failed to upsert benchmark entity '{eid}': {e}"))?;
    }

    let ep_sha = sha256_text_hex("bench-erp-sync-episode-v1");
    let target_facts = vec![
        make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            "fact_target_policy_cap",
            EpistemicPlane::World,
            "policy_india_credit_v1",
            "policy.max_credit_inr",
            json!({"max_credit_inr": 5000, "version": "pol-v1", "region": "India Retail"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            "fact_target_policy_sla",
            EpistemicPlane::World,
            "policy_india_sla_v1",
            "policy.credit_approval_sla_hours",
            json!({"sla_hours": 24, "version": "sla-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            "fact_target_credit_remaining",
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            "billing.remaining_credit_inr",
            json!({"remaining_credit_inr": 5000, "etag": "target-bal-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            "fact_target_standing",
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            "account.standing",
            json!({"standing": "active", "tier": "retail"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            "fact_target_region",
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            "account.region",
            json!({"region": "India Retail", "currency": "INR"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
    ];

    for fact in &target_facts {
        db.insert_fact_and_index(fact, Some("credit policy target customer billing allowance"))
            .map_err(|e| format!("Failed to insert target fact '{}': {e}", fact.fact_id))?;
    }

    db.store()
        .insert_edge(&StoredEdge {
            tenant_id: BENCH_TENANT_ID.into(),
            edge_id: "edge_target_policy".into(),
            src_entity_id: TARGET_SUBJECT_ID.into(),
            dst_entity_id: "policy_india_credit_v1".into(),
            relation: "governed_by".into(),
            weight: 1.0,
            fact_id: Some("fact_target_policy_cap".into()),
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some(TARGET_SUBJECT_ID.into()),
            branch_prefix_hex: Some(billing_prefix.to_hex()),
            valid_from: DEMO_SEED_TS_MS,
            valid_to: INFINITY_TS,
            recorded_at: DEMO_SEED_TS_MS,
            superseded_at: INFINITY_TS,
            erased: false,
        })
        .map_err(|e| format!("Failed to insert benchmark edge: {e}"))?;

    // Seed unrelated tenant customers & facts in batches of 5,000 for fast realistic WAL loading.
    let branch_cycle = [
        billing_prefix.to_hex(),
        emea_prefix.to_hex(),
        us_prefix.to_hex(),
        apac_prefix.to_hex(),
    ];
    let chunk_size = 5_000usize;
    let mut batch: Vec<StoredFact> = Vec::with_capacity(chunk_size);
    for i in 0..unrelated_facts {
        let cust_idx = i / 4;
        let cust_id = format!("customer_unrelated_{cust_idx:06}");
        let fact_id = format!("fact_unrelated_{i:07}");
        let branch_hex = branch_cycle[i % branch_cycle.len()].clone();
        let pred = match i % 4 {
            0 => "billing.remaining_credit_inr",
            1 => "account.standing",
            2 => "account.plan_tier",
            _ => "billing.last_invoice_inr",
        };
        let val = json!({"idx": i, "amount": 1000 + (i % 4000)});
        batch.push(make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            &fact_id,
            EpistemicPlane::World,
            &cust_id,
            pred,
            val,
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(&cust_id),
            Some(branch_hex),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ));
        if batch.len() >= chunk_size {
            sqlite_store
                .insert_facts_batch(&batch)
                .map_err(|e| format!("Failed to batch-insert unrelated facts: {e}"))?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        sqlite_store
            .insert_facts_batch(&batch)
            .map_err(|e| format!("Failed to batch-insert trailing unrelated facts: {e}"))?;
    }

    let seed_duration_ms = seed_start.elapsed().as_secs_f64() * 1000.0;
    let total_active_facts = target_facts.len() + unrelated_facts;

    let principal = build_bench_principal(BENCH_TENANT_ID, india_prefix.clone(), TARGET_SUBJECT_ID);
    let as_of = DEMO_SEED_TS_MS + 60_000;
    let mut recall_req = RecallRequest::action_grade("credit policy billing allowance", as_of);
    recall_req.subject_id = Some(TARGET_SUBJECT_ID.to_string());
    recall_req.branch_id = Some("india_retail".to_string());
    recall_req.top_k = 10;

    // Parity verification before timed loops (100% fact IDs, digests, and snapshot root).
    let scoped_check = db
        .recall(&principal, &recall_req)
        .map_err(|e| format!("Scoped recall failed at {scale_multiplier}x: {e}"))?;
    let legacy_check = db
        .recall_full_scan_reference(&principal, &recall_req)
        .map_err(|e| format!("Legacy full-scan recall failed at {scale_multiplier}x: {e}"))?;

    let scoped_ids: Vec<&str> = scoped_check.facts.iter().map(|h| h.fact_id.as_str()).collect();
    let legacy_ids: Vec<&str> = legacy_check.facts.iter().map(|h| h.fact_id.as_str()).collect();
    let scoped_digests: Vec<&str> = scoped_check
        .facts
        .iter()
        .map(|h| h.fact_digest.as_str())
        .collect();
    let legacy_digests: Vec<&str> = legacy_check
        .facts
        .iter()
        .map(|h| h.fact_digest.as_str())
        .collect();

    let fact_id_parity_ok = scoped_ids == legacy_ids && scoped_ids.len() == target_facts.len();
    let fact_digest_parity_ok = scoped_digests == legacy_digests;
    let snapshot_root_parity_ok = scoped_check.receipt.payload.memory_snapshot_id
        == legacy_check.receipt.payload.memory_snapshot_id;

    if !fact_id_parity_ok || !fact_digest_parity_ok || !snapshot_root_parity_ok {
        return Err(format!(
            "Parity assertion FAILED at {scale_multiplier}x scale! \
             fact_id_parity={fact_id_parity_ok} (scoped={}, legacy={}), \
             fact_digest_parity={fact_digest_parity_ok}, \
             snapshot_root_parity={snapshot_root_parity_ok}",
            scoped_ids.len(),
            legacy_ids.len()
        ));
    }

    if verify_context_receipt(&scoped_check.receipt, Some(&pk_hex)) != VerifyStatus::ProvedForModel {
        return Err(format!(
            "Scoped ContextReceipt Ed25519 verification failed at {scale_multiplier}x scale"
        ));
    }

    // Arm 1: Legacy full-tenant scan (`recall_full_scan_reference`)
    for _ in 0..WARMUP_ITERS {
        let _ = db
            .recall_full_scan_reference(&principal, &recall_req)
            .map_err(|e| format!("Legacy warmup error: {e}"))?;
    }
    let mut legacy_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let resp = db
            .recall_full_scan_reference(&principal, &recall_req)
            .map_err(|e| format!("Legacy recall error: {e}"))?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if resp.facts.len() != target_facts.len() {
            return Err("Unexpected fact count during legacy benchmark run".into());
        }
        legacy_samples.push(elapsed_us);
    }

    // Arm 2: GeometerDB scoped-read + incremental snapshot (`recall`)
    for _ in 0..WARMUP_ITERS {
        let _ = db
            .recall(&principal, &recall_req)
            .map_err(|e| format!("Scoped warmup error: {e}"))?;
    }
    let mut scoped_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let resp = db
            .recall(&principal, &recall_req)
            .map_err(|e| format!("Scoped recall error: {e}"))?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if resp.facts.len() != target_facts.len() {
            return Err("Unexpected fact count during scoped benchmark run".into());
        }
        scoped_samples.push(elapsed_us);
    }

    // Arm 3: Tuned direct indexed SQLite baseline (raw indexed SQL vs. indexed SQL + receipt signing)
    let direct_conn = Connection::open(&db_path)
        .map_err(|e| format!("Failed to open direct SQLite baseline connection: {e}"))?;
    let (lo_hex, hi_hex) = prefix_hex_range(&india_prefix.to_hex());
    for _ in 0..WARMUP_ITERS {
        let _ = run_direct_indexed_sqlite_baseline(
            &direct_conn,
            db.signing_key(),
            BENCH_TENANT_ID,
            TARGET_SUBJECT_ID,
            &lo_hex,
            &hi_hex,
            as_of,
            &skeleton.taxonomy_snapshot_id,
            true,
        )?;
    }

    let mut direct_raw_samples = Vec::with_capacity(iterations);
    let mut direct_signed_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t_raw = Instant::now();
        let count_raw = run_direct_indexed_sqlite_baseline(
            &direct_conn,
            db.signing_key(),
            BENCH_TENANT_ID,
            TARGET_SUBJECT_ID,
            &lo_hex,
            &hi_hex,
            as_of,
            &skeleton.taxonomy_snapshot_id,
            false,
        )?;
        direct_raw_samples.push(t_raw.elapsed().as_secs_f64() * 1_000_000.0);
        if count_raw != target_facts.len() {
            return Err(format!(
                "Direct indexed SQLite baseline returned {count_raw} rows, expected {}",
                target_facts.len()
            ));
        }

        let t_signed = Instant::now();
        let count_signed = run_direct_indexed_sqlite_baseline(
            &direct_conn,
            db.signing_key(),
            BENCH_TENANT_ID,
            TARGET_SUBJECT_ID,
            &lo_hex,
            &hi_hex,
            as_of,
            &skeleton.taxonomy_snapshot_id,
            true,
        )?;
        direct_signed_samples.push(t_signed.elapsed().as_secs_f64() * 1_000_000.0);
        if count_signed != target_facts.len() {
            return Err("Direct indexed SQLite signed baseline count mismatch".into());
        }
    }

    // Interleaved write-to-visible latency + ACL revocation check
    let mut write_vis_samples = Vec::with_capacity(WRITE_VISIBLE_CYCLES);
    let mut acl_revocations_verified = 0usize;
    for cycle in 0..WRITE_VISIBLE_CYCLES {
        let write_ts = as_of + 1000 + (cycle as i64) * 100;
        let dyn_fact_id = format!("fact_target_live_write_{cycle}");
        let dyn_fact = make_stored_fact(
            &hmac_salt,
            BENCH_TENANT_ID,
            &dyn_fact_id,
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            &format!("billing.audit_check_{cycle}"),
            json!({"cycle": cycle, "status": "verified"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            write_ts,
            write_ts,
        );

        let t_write = Instant::now();
        db.insert_fact_and_index(&dyn_fact, Some("credit policy target billing audit"))
            .map_err(|e| format!("Interleaved write failed: {e}"))?;

        let mut vis_req = recall_req.clone();
        vis_req.as_of = write_ts + 10;
        vis_req.top_k = 20;
        let vis_resp = db
            .recall(&principal, &vis_req)
            .map_err(|e| format!("Write-to-visible recall failed: {e}"))?;
        let vis_us = t_write.elapsed().as_secs_f64() * 1_000_000.0;

        if !vis_resp.facts.iter().any(|h| h.fact_id == dyn_fact_id) {
            return Err(format!(
                "Write-to-visible check failed: newly inserted fact '{dyn_fact_id}' was not immediately visible"
            ));
        }
        write_vis_samples.push(vis_us);

        // Interleaved ACL grant + revocation to verify immediate monotonic acl_revision bump
        let rule_id = format!("rule_ephemeral_bench_{cycle}");
        let rev_before = db
            .store()
            .get_acl_revision(BENCH_TENANT_ID)
            .map_err(|e| format!("ACL rev read failed: {e}"))?;
        db.store()
            .upsert_acl_grant(&StoredAclGrant {
                tenant_id: BENCH_TENANT_ID.into(),
                rule_id: rule_id.clone(),
                principal_id: "agent_bench_ephemeral".into(),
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
                created_at: write_ts,
            })
            .map_err(|e| format!("Interleaved ACL grant failed: {e}"))?;
        db.store()
            .revoke_acl_grant(BENCH_TENANT_ID, &rule_id, write_ts + 1)
            .map_err(|e| format!("Interleaved ACL revoke failed: {e}"))?;
        let rev_after = db
            .store()
            .get_acl_revision(BENCH_TENANT_ID)
            .map_err(|e| format!("ACL rev post-check failed: {e}"))?;
        if rev_after <= rev_before {
            return Err("ACL revision did not monotonically increase during interleaved revocation".into());
        }
        acl_revocations_verified += 1;

        // Clean up by superseding the cycle fact so steady-state assertions stay crisp
        let _ = db.supersede_fact(BENCH_TENANT_ID, &dyn_fact_id, write_ts + 50);
    }

    let legacy_stats = compute_stats(&mut legacy_samples);
    let scoped_stats = compute_stats(&mut scoped_samples);
    let direct_signed_stats = compute_stats(&mut direct_signed_samples);
    let direct_raw_stats = compute_stats(&mut direct_raw_samples);
    let write_vis_stats = compute_stats(&mut write_vis_samples);

    let receipt_signing_overhead_p50_us =
        (direct_signed_stats.p50_us - direct_raw_stats.p50_us).max(0.0);
    let speedup_p50 = legacy_stats.p50_us / scoped_stats.p50_us.max(0.1);
    let speedup_p95 = legacy_stats.p95_us / scoped_stats.p95_us.max(0.1);

    Ok(ScaleBenchResult {
        scale_multiplier,
        unrelated_facts,
        total_active_facts,
        target_authorized_facts: target_facts.len(),
        seed_duration_ms,
        legacy_full_scan: legacy_stats,
        geometerdb_scoped: scoped_stats,
        direct_indexed_sqlite_with_receipt: direct_signed_stats,
        direct_indexed_sqlite_raw_sql: direct_raw_stats,
        receipt_signing_overhead_p50_us,
        speedup_p50,
        speedup_p95,
        write_to_visible_p50_us: write_vis_stats.p50_us,
        write_to_visible_p95_us: write_vis_stats.p95_us,
        acl_revocations_verified,
        fact_id_parity_ok,
        fact_digest_parity_ok,
        snapshot_root_parity_ok,
    })
}

/// Hand-tuned direct indexed SQLite baseline isolating raw SQL + snapshot root + Ed25519 receipt
/// signing from planner / ACL / PPR / audit-chain overhead.
#[allow(clippy::too_many_arguments)]
fn run_direct_indexed_sqlite_baseline(
    conn: &Connection,
    signing_key: &SigningKey,
    tenant_id: &str,
    subject_id: &str,
    lo_hex: &str,
    hi_hex: &str,
    as_of: i64,
    taxonomy_snapshot_id: &str,
    sign_receipt: bool,
) -> Result<usize, String> {
    let (entries, snapshot_root): (Vec<ReceiptFactEntry>, String) = (|| -> Result<(Vec<ReceiptFactEntry>, String), rusqlite::Error> {
        let mut stmt = conn.prepare_cached(
            "SELECT fact_id, fact_digest, plane, authority_tier, valid_from, valid_to, episode_sha256
             FROM facts_eavt INDEXED BY idx_facts_eavt_tenant_subject_time
             WHERE tenant_id = ?1
               AND subject_id = ?2
               AND erased = 0
               AND superseded_at = ?3
               AND valid_from <= ?4
               AND valid_to > ?4
               AND +branch_prefix_hex >= ?5
               AND +branch_prefix_hex < ?6
             UNION ALL
             SELECT fact_id, fact_digest, plane, authority_tier, valid_from, valid_to, episode_sha256
             FROM facts_eavt INDEXED BY idx_facts_eavt_tenant_global_policy
             WHERE tenant_id = ?1
               AND subject_id IS NULL
               AND erased = 0
               AND superseded_at = ?3
               AND valid_from <= ?4
               AND valid_to > ?4
               AND branch_prefix_hex >= ?5
               AND branch_prefix_hex < ?6",
        )?;
        let rows = stmt.query_map(
            params![tenant_id, subject_id, INFINITY_TS, as_of, lo_hex, hi_hex],
            |row| {
                let ep: Option<String> = row.get(6)?;
                Ok(ReceiptFactEntry {
                    fact_id: row.get(0)?,
                    fact_digest: row.get(1)?,
                    plane: row.get(2)?,
                    authority_tier: row.get::<_, i64>(3)? as u8,
                    valid_from: row.get(4)?,
                    valid_to: row.get(5)?,
                    episode_sha256s: ep.into_iter().collect(),
                    ppr_hop_path: Vec::new(),
                })
            },
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }

        let mut snap_stmt = conn.prepare_cached(
            "SELECT incremental_root FROM snapshot_log
             WHERE tenant_id = ?1
             ORDER BY snapshot_seq DESC
             LIMIT 1",
        )?;
        let root: String = snap_stmt
            .query_row(params![tenant_id], |r| r.get(0))
            .unwrap_or_else(|_| "0".repeat(64));

        Ok((out, root))
    })()
    .map_err(|e| format!("Direct indexed SQLite baseline query failed: {e}"))?;

    let count = entries.len();
    if sign_receipt {
        let payload = ContextReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_CONTEXT_RECEIPT.to_string(),
            receipt_id: "bench_direct_rcpt".to_string(),
            tenant_id: tenant_id.to_string(),
            principal_id: "agent_bench".to_string(),
            delegated_subject_id: Some(subject_id.to_string()),
            as_of,
            recorded_as_of: as_of,
            taxonomy_snapshot_id: taxonomy_snapshot_id.to_string(),
            memory_snapshot_id: snapshot_root,
            prev_receipt_hash: None,
            min_authority: AuthorityTier::HumanApproved.rank(),
            planes: vec!["world".to_string()],
            facts: entries,
            unverified_proposals: Vec::new(),
            query_digest: "11".repeat(32),
            privacy_mode: "standard-vpc".to_string(),
            privacy_note: None,
            sealed_attestation_digest: None,
        };
        let _rcpt = sign_context_receipt(payload, signing_key)
            .map_err(|e| format!("Direct baseline receipt signing failed: {e}"))?;
    }

    Ok(count)
}

fn build_bench_taxonomy() -> Result<TaxonomySkeleton, String> {
    TaxonomySkeleton::compile(vec![
        TaxonomyNodeInput {
            node_uuid: "org".into(),
            label: "Org".into(),
            parent_uuid: None,
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "apac_retail".into(),
            label: "APAC Retail".into(),
            parent_uuid: Some("org".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "emea_retail".into(),
            label: "EMEA Retail".into(),
            parent_uuid: Some("org".into()),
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
            label: "India Retail Billing".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "us_retail".into(),
            label: "US Retail".into(),
            parent_uuid: Some("org".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
    ])
    .map_err(|e| format!("Failed to compile benchmark taxonomy: {e}"))
}

fn build_bench_principal(
    tenant_id: &str,
    india_prefix: PrefixCode,
    subject_id: &str,
) -> PrincipalContext {
    let agent = PrincipalGrant {
        principal_id: "agent_support_1".into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::AgentRuntime],
        branch_grants: vec![BranchGrant {
            rule_id: "bench_allow_india".into(),
            prefix: india_prefix.clone(),
            branch_label: "India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![],
        }],
        allowed_planes: vec![
            EpistemicPlane::World,
            EpistemicPlane::Experience,
            EpistemicPlane::Observation,
        ],
        allowed_blocks: vec!["active_policy".into()],
        max_sensitivity: Sensitivity::Confidential,
        subject_scope: None,
    };
    let customer = PrincipalGrant {
        principal_id: subject_id.into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::Viewer, Role::AgentRuntime],
        branch_grants: vec![BranchGrant {
            rule_id: "bench_cust_india".into(),
            prefix: india_prefix,
            branch_label: "India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::CustomerVisible,
            operations: vec![],
        }],
        allowed_planes: vec![EpistemicPlane::World, EpistemicPlane::Observation],
        allowed_blocks: vec!["active_policy".into()],
        max_sensitivity: Sensitivity::CustomerVisible,
        subject_scope: Some(subject_id.into()),
    };
    PrincipalContext::delegated(agent, customer)
}

fn compute_stats(samples: &mut [f64]) -> LatencyStatsUs {
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    let pct = |p: f64| -> f64 {
        if n == 0 {
            return 0.0;
        }
        let idx = ((p * n as f64).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        samples[idx]
    };
    let sum: f64 = samples.iter().sum();
    LatencyStatsUs {
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        min_us: samples.first().copied().unwrap_or(0.0),
        max_us: samples.last().copied().unwrap_or(0.0),
        mean_us: if n > 0 { sum / n as f64 } else { 0.0 },
    }
}

/// Format the benchmark report as a clean Markdown ledger ready for `bench/scoped-read/RESULTS.md`.
pub fn format_markdown_report(report: &ScopedBenchReport) -> String {
    let mut out = String::new();
    out.push_str("# GeometerDB Phase 1 Scoped-Read Benchmark Results\n\n");
    out.push_str(&format!("- **Backend:** {}\n", report.backend));
    out.push_str(&format!("- **Cache state:** {}\n", report.cache_state));
    out.push_str(&format!(
        "- **Parameters:** `base_facts = {}`, `iterations = {}` per arm\n",
        report.base_facts, report.iterations
    ));
    out.push_str(
        "- **Workload:** 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) held constant while scaling unrelated tenant customers/facts.\n\n",
    );

    out.push_str(
        "| Scale | Unrelated Facts | Legacy Full-Scan p50 / p95 / p99 (ms) | GeometerDB Scoped p50 / p95 / p99 (ms) | Direct Indexed SQLite + Receipt p50 / p95 / p99 (ms) | Speedup (p95) | Receipt Sign Overhead p50 (ms) | Write-to-Visible p50 / p95 (ms) | Parity |\n",
    );
    out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n");

    for r in &report.results {
        let parity = if r.fact_id_parity_ok && r.fact_digest_parity_ok && r.snapshot_root_parity_ok {
            format!("PASS ({}/{})", r.target_authorized_facts, r.target_authorized_facts)
        } else {
            "FAIL".to_string()
        };
        out.push_str(&format!(
            "| {}x | {} | {:.2} / {:.2} / {:.2} | {:.2} / {:.2} / {:.2} | {:.2} / {:.2} / {:.2} | {:.1}x | {:.3} | {:.2} / {:.2} | {} |\n",
            r.scale_multiplier,
            r.unrelated_facts,
            r.legacy_full_scan.p50_us / 1000.0,
            r.legacy_full_scan.p95_us / 1000.0,
            r.legacy_full_scan.p99_us / 1000.0,
            r.geometerdb_scoped.p50_us / 1000.0,
            r.geometerdb_scoped.p95_us / 1000.0,
            r.geometerdb_scoped.p99_us / 1000.0,
            r.direct_indexed_sqlite_with_receipt.p50_us / 1000.0,
            r.direct_indexed_sqlite_with_receipt.p95_us / 1000.0,
            r.direct_indexed_sqlite_with_receipt.p99_us / 1000.0,
            r.speedup_p95,
            r.receipt_signing_overhead_p50_us / 1000.0,
            r.write_to_visible_p50_us / 1000.0,
            r.write_to_visible_p95_us / 1000.0,
            parity,
        ));
    }

    out.push_str("\n## Scaling & Parity Summary\n\n");
    out.push_str(&format!(
        "- **Fact ID, Fact Digest & Snapshot Root Parity:** {}\n",
        if report.all_parity_checks_passed {
            "100% matched across all scales"
        } else {
            "MISMATCH DETECTED"
        }
    ));
    out.push_str(&format!(
        "- **GeometerDB Scoped p95 growth (min scale -> max scale):** {:.2}x (ADR 0002 target: < 2.0x)\n",
        report.scoped_p95_growth_ratio
    ));
    out.push_str(&format!(
        "- **Legacy Full-Scan p95 growth (min scale -> max scale):** {:.2}x\n",
        report.legacy_p95_growth_ratio
    ));
    out.push_str("\n## Untested Boundaries\n\n");
    for b in &report.untested_boundaries {
        out.push_str(&format!("- `{b}`\n"));
    }
    out
}

/// Per-scale scoped-read metrics measured against a live PostgreSQL RLS backend (`SyncPostgresStore`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresScaleBenchResult {
    pub scale_multiplier: usize,
    pub unrelated_facts: usize,
    pub total_active_facts: usize,
    pub target_authorized_facts: usize,
    pub seed_duration_ms: f64,
    pub legacy_full_scan: LatencyStatsUs,
    pub geometerdb_scoped: LatencyStatsUs,
    pub speedup_p50: f64,
    pub speedup_p95: f64,
    pub write_to_visible_p50_us: f64,
    pub write_to_visible_p95_us: f64,
    pub acl_revocations_verified: usize,
    pub fact_id_parity_ok: bool,
    pub fact_digest_parity_ok: bool,
    pub snapshot_root_parity_ok: bool,
}

/// Complete multi-scale PostgreSQL benchmark report emitted as Markdown or JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresScopedBenchReport {
    pub engine: String,
    pub backend: String,
    pub cache_state: String,
    pub base_facts: usize,
    pub iterations: usize,
    pub results: Vec<PostgresScaleBenchResult>,
    pub scoped_p95_growth_ratio: f64,
    pub legacy_p95_growth_ratio: f64,
    pub all_parity_checks_passed: bool,
    pub untested_boundaries: Vec<String>,
}

/// Execute the scoped-read benchmark suite against a live PostgreSQL database via `SyncPostgresStore`.
pub fn run_postgres_scoped_read_benchmark(
    postgres_url: &str,
    config: &BenchConfig,
) -> Result<PostgresScopedBenchReport, String> {
    if config.scales.is_empty() {
        return Err("At least one scale multiplier is required (e.g. --scales 1,10,100).".into());
    }
    if config.base_facts == 0 {
        return Err("--base-facts must be greater than 0.".into());
    }
    if config.iterations == 0 {
        return Err("--iterations must be greater than 0.".into());
    }

    let mut results = Vec::with_capacity(config.scales.len());
    for &scale in &config.scales {
        if scale == 0 {
            return Err("Scale multipliers must be positive integers (>= 1).".into());
        }
        let scale_res =
            run_single_postgres_scale(postgres_url, scale, config.base_facts, config.iterations)?;
        results.push(scale_res);
    }

    let first_scoped_p95 = results
        .first()
        .map(|r| r.geometerdb_scoped.p95_us)
        .unwrap_or(1.0)
        .max(1.0);
    let last_scoped_p95 = results
        .last()
        .map(|r| r.geometerdb_scoped.p95_us)
        .unwrap_or(1.0);
    let scoped_p95_growth_ratio = last_scoped_p95 / first_scoped_p95;

    let first_legacy_p95 = results
        .first()
        .map(|r| r.legacy_full_scan.p95_us)
        .unwrap_or(1.0)
        .max(1.0);
    let last_legacy_p95 = results
        .last()
        .map(|r| r.legacy_full_scan.p95_us)
        .unwrap_or(1.0);
    let legacy_p95_growth_ratio = last_legacy_p95 / first_legacy_p95;

    let all_parity_checks_passed = results.iter().all(|r| {
        r.fact_id_parity_ok && r.fact_digest_parity_ok && r.snapshot_root_parity_ok
    });

    Ok(PostgresScopedBenchReport {
        engine: "geometerdb-cli (Phase 1 Scoped-Read Harness)".to_string(),
        backend: "PostgreSQL RLS (SyncPostgresStore)".to_string(),
        cache_state: "warm (3 warmup runs per arm)".to_string(),
        base_facts: config.base_facts,
        iterations: config.iterations,
        results,
        scoped_p95_growth_ratio,
        legacy_p95_growth_ratio,
        all_parity_checks_passed,
        untested_boundaries: vec![
            "warm_shared_buffers_only_cold_cache_eviction_not_forced".to_string(),
            "single_client_interleaved_writes_not_multi_host_contention".to_string(),
        ],
    })
}

fn run_single_postgres_scale(
    postgres_url: &str,
    scale_multiplier: usize,
    base_facts: usize,
    iterations: usize,
) -> Result<PostgresScaleBenchResult, String> {
    let unrelated_facts = scale_multiplier.saturating_mul(base_facts);
    let signing_key = SigningKey::from_bytes(&[77u8; 32]);
    let db = GeometerDb::open_postgres(postgres_url, signing_key)
        .map_err(|e| format!("Failed to open benchmark PostgreSQL store: {e}"))?;
    let pk_hex = db.verifying_key_hex();

    // Unique tenant per scale run so repeated runs never collide (memory_app has zero DELETE grants).
    let bench_tenant = format!("tenant_bench_pg_{scale_multiplier}x_{}", Uuid::new_v4().simple());
    let hmac_salt = db.tenant_hmac_salt(&bench_tenant);

    let seed_start = Instant::now();
    let skeleton = build_bench_taxonomy()?;
    let india_prefix = skeleton.get("india_retail").unwrap().prefix.clone();
    let billing_prefix = skeleton.get("india_retail_billing").unwrap().prefix.clone();
    let emea_prefix = skeleton.get("emea_retail").unwrap().prefix.clone();
    let us_prefix = skeleton.get("us_retail").unwrap().prefix.clone();
    let apac_prefix = skeleton.get("apac_retail").unwrap().prefix.clone();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: bench_tenant.clone(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton)
                .map_err(|e| format!("Failed to serialize benchmark taxonomy: {e}"))?,
            node_count: skeleton.nodes().len(),
            created_at: DEMO_SEED_TS_MS,
        })
        .map_err(|e| format!("Failed to save benchmark taxonomy: {e}"))?;

    for (eid, name, prefix, kind) in [
        (TARGET_SUBJECT_ID, "Target Customer", billing_prefix.to_hex(), "customer"),
        ("policy_india_credit_v1", "India Retail Credit Policy", india_prefix.to_hex(), "policy"),
        ("policy_india_sla_v1", "India Retail Support SLA", india_prefix.to_hex(), "policy"),
    ] {
        db.store()
            .upsert_entity(&StoredEntity {
                tenant_id: bench_tenant.clone(),
                entity_id: eid.into(),
                canonical_name: name.into(),
                aliases: vec![],
                taxonomy_node_uuid: None,
                branch_prefix_hex: Some(prefix),
                entity_kind: kind.into(),
                created_at: DEMO_SEED_TS_MS,
            })
            .map_err(|e| format!("Failed to upsert benchmark entity '{eid}': {e}"))?;
    }

    let ep_sha = sha256_text_hex("bench-erp-sync-episode-v1");
    let target_facts = vec![
        make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            "fact_target_policy_cap",
            EpistemicPlane::World,
            "policy_india_credit_v1",
            "policy.max_credit_inr",
            json!({"max_credit_inr": 5000, "version": "pol-v1", "region": "India Retail"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            "fact_target_policy_sla",
            EpistemicPlane::World,
            "policy_india_sla_v1",
            "policy.credit_approval_sla_hours",
            json!({"sla_hours": 24, "version": "sla-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            "fact_target_credit_remaining",
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            "billing.remaining_credit_inr",
            json!({"remaining_credit_inr": 5000, "etag": "target-bal-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            "fact_target_standing",
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            "account.standing",
            json!({"standing": "active", "tier": "retail"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
        make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            "fact_target_region",
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            "account.region",
            json!({"region": "India Retail", "currency": "INR"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        ),
    ];

    for fact in &target_facts {
        db.insert_fact_and_index(fact, Some("credit policy target customer billing allowance"))
            .map_err(|e| format!("Failed to insert target fact '{}': {e}", fact.fact_id))?;
    }

    db.store()
        .insert_edge(&StoredEdge {
            tenant_id: bench_tenant.clone(),
            edge_id: "edge_target_policy".into(),
            src_entity_id: TARGET_SUBJECT_ID.into(),
            dst_entity_id: "policy_india_credit_v1".into(),
            relation: "governed_by".into(),
            weight: 1.0,
            fact_id: Some("fact_target_policy_cap".into()),
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some(TARGET_SUBJECT_ID.into()),
            branch_prefix_hex: Some(billing_prefix.to_hex()),
            valid_from: DEMO_SEED_TS_MS,
            valid_to: INFINITY_TS,
            recorded_at: DEMO_SEED_TS_MS,
            superseded_at: INFINITY_TS,
            erased: false,
        })
        .map_err(|e| format!("Failed to insert benchmark edge: {e}"))?;

    let branch_cycle = [
        billing_prefix.to_hex(),
        emea_prefix.to_hex(),
        us_prefix.to_hex(),
        apac_prefix.to_hex(),
    ];
    let mut batch: Vec<StoredFact> = Vec::with_capacity(1000);
    for i in 0..unrelated_facts {
        let cust_idx = i / 4;
        let cust_id = format!("customer_unrelated_{cust_idx:06}");
        let fact_id = format!("fact_unrelated_{i:07}");
        let branch_hex = branch_cycle[i % branch_cycle.len()].clone();
        let pred = match i % 4 {
            0 => "billing.remaining_credit_inr",
            1 => "account.standing",
            2 => "account.plan_tier",
            _ => "billing.last_invoice_inr",
        };
        let val = json!({"idx": i, "amount": 1000 + (i % 4000)});
        let fact = make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            &fact_id,
            EpistemicPlane::World,
            &cust_id,
            pred,
            val,
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(&cust_id),
            Some(branch_hex),
            None,
            Some(&ep_sha),
            DEMO_SEED_TS_MS,
            DEMO_SEED_TS_MS,
        );
        batch.push(fact);
        if batch.len() >= 1000 {
            db.store()
                .insert_facts_batch_tx(&batch)
                .map_err(|e| format!("Failed to batch-insert unrelated PostgreSQL facts: {e}"))?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        db.store()
            .insert_facts_batch_tx(&batch)
            .map_err(|e| format!("Failed to batch-insert unrelated PostgreSQL facts: {e}"))?;
        batch.clear();
    }

    let seed_duration_ms = seed_start.elapsed().as_secs_f64() * 1000.0;
    let total_active_facts = target_facts.len() + unrelated_facts;

    let principal = build_bench_principal(&bench_tenant, india_prefix.clone(), TARGET_SUBJECT_ID);
    let as_of = DEMO_SEED_TS_MS + 60_000;
    let mut recall_req = RecallRequest::action_grade("credit policy billing allowance", as_of);
    recall_req.subject_id = Some(TARGET_SUBJECT_ID.to_string());
    recall_req.branch_id = Some("india_retail".to_string());
    recall_req.top_k = 10;

    let scoped_check = db
        .recall(&principal, &recall_req)
        .map_err(|e| format!("PostgreSQL scoped recall failed at {scale_multiplier}x: {e}"))?;
    let legacy_check = db
        .recall_full_scan_reference(&principal, &recall_req)
        .map_err(|e| format!("PostgreSQL legacy full-scan recall failed at {scale_multiplier}x: {e}"))?;

    let scoped_ids: Vec<&str> = scoped_check.facts.iter().map(|h| h.fact_id.as_str()).collect();
    let legacy_ids: Vec<&str> = legacy_check.facts.iter().map(|h| h.fact_id.as_str()).collect();
    let scoped_digests: Vec<&str> = scoped_check
        .facts
        .iter()
        .map(|h| h.fact_digest.as_str())
        .collect();
    let legacy_digests: Vec<&str> = legacy_check
        .facts
        .iter()
        .map(|h| h.fact_digest.as_str())
        .collect();

    let fact_id_parity_ok = scoped_ids == legacy_ids && scoped_ids.len() == target_facts.len();
    let fact_digest_parity_ok = scoped_digests == legacy_digests;
    let snapshot_root_parity_ok = scoped_check.receipt.payload.memory_snapshot_id
        == legacy_check.receipt.payload.memory_snapshot_id;

    if !fact_id_parity_ok || !fact_digest_parity_ok || !snapshot_root_parity_ok {
        return Err(format!(
            "PostgreSQL parity assertion FAILED at {scale_multiplier}x scale! \
             fact_id_parity={fact_id_parity_ok} (scoped={}, legacy={}), \
             fact_digest_parity={fact_digest_parity_ok}, \
             snapshot_root_parity={snapshot_root_parity_ok}",
            scoped_ids.len(),
            legacy_ids.len()
        ));
    }

    if verify_context_receipt(&scoped_check.receipt, Some(&pk_hex)) != VerifyStatus::ProvedForModel
    {
        return Err(format!(
            "PostgreSQL scoped ContextReceipt Ed25519 verification failed at {scale_multiplier}x scale"
        ));
    }

    // Arm 1: Legacy full-tenant scan
    for _ in 0..WARMUP_ITERS {
        let _ = db
            .recall_full_scan_reference(&principal, &recall_req)
            .map_err(|e| format!("PostgreSQL legacy warmup error: {e}"))?;
    }
    let mut legacy_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let resp = db
            .recall_full_scan_reference(&principal, &recall_req)
            .map_err(|e| format!("PostgreSQL legacy recall error: {e}"))?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if resp.facts.len() != target_facts.len() {
            return Err("Unexpected fact count during PostgreSQL legacy benchmark run".into());
        }
        legacy_samples.push(elapsed_us);
    }

    // Arm 2: GeometerDB scoped-read + incremental snapshot
    for _ in 0..WARMUP_ITERS {
        let _ = db
            .recall(&principal, &recall_req)
            .map_err(|e| format!("PostgreSQL scoped warmup error: {e}"))?;
    }
    let mut scoped_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let resp = db
            .recall(&principal, &recall_req)
            .map_err(|e| format!("PostgreSQL scoped recall error: {e}"))?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if resp.facts.len() != target_facts.len() {
            return Err("Unexpected fact count during PostgreSQL scoped benchmark run".into());
        }
        scoped_samples.push(elapsed_us);
    }

    // Interleaved write-to-visible + ACL revocation checks
    let mut write_vis_samples = Vec::with_capacity(WRITE_VISIBLE_CYCLES);
    let mut acl_revocations_verified = 0usize;
    for cycle in 0..WRITE_VISIBLE_CYCLES {
        let write_ts = as_of + 1000 + (cycle as i64) * 100;
        let dyn_fact_id = format!("fact_target_live_write_{cycle}");
        let dyn_fact = make_stored_fact(
            &hmac_salt,
            &bench_tenant,
            &dyn_fact_id,
            EpistemicPlane::World,
            TARGET_SUBJECT_ID,
            &format!("billing.audit_check_{cycle}"),
            json!({"cycle": cycle, "status": "verified"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(TARGET_SUBJECT_ID),
            Some(billing_prefix.to_hex()),
            None,
            Some(&ep_sha),
            write_ts,
            write_ts,
        );

        let t_write = Instant::now();
        db.insert_fact_and_index(&dyn_fact, Some("credit policy target billing audit"))
            .map_err(|e| format!("PostgreSQL interleaved write failed: {e}"))?;

        let mut vis_req = recall_req.clone();
        vis_req.as_of = write_ts + 10;
        vis_req.top_k = 20;
        let vis_resp = db
            .recall(&principal, &vis_req)
            .map_err(|e| format!("PostgreSQL write-to-visible recall failed: {e}"))?;
        let vis_us = t_write.elapsed().as_secs_f64() * 1_000_000.0;

        if !vis_resp.facts.iter().any(|h| h.fact_id == dyn_fact_id) {
            return Err(format!(
                "PostgreSQL write-to-visible check failed: newly inserted fact '{dyn_fact_id}' was not immediately visible"
            ));
        }
        write_vis_samples.push(vis_us);

        let rule_id = format!("rule_ephemeral_bench_{cycle}");
        let rev_before = db
            .store()
            .get_acl_revision(&bench_tenant)
            .map_err(|e| format!("PostgreSQL ACL rev read failed: {e}"))?;
        db.store()
            .upsert_acl_grant(&StoredAclGrant {
                tenant_id: bench_tenant.clone(),
                rule_id: rule_id.clone(),
                principal_id: "agent_bench_ephemeral".into(),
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
                created_at: write_ts,
            })
            .map_err(|e| format!("PostgreSQL interleaved ACL grant failed: {e}"))?;
        db.store()
            .revoke_acl_grant(&bench_tenant, &rule_id, write_ts + 1)
            .map_err(|e| format!("PostgreSQL interleaved ACL revoke failed: {e}"))?;
        let rev_after = db
            .store()
            .get_acl_revision(&bench_tenant)
            .map_err(|e| format!("PostgreSQL ACL rev post-check failed: {e}"))?;
        if rev_after <= rev_before {
            return Err("PostgreSQL ACL revision did not monotonically increase during interleaved revocation".into());
        }
        acl_revocations_verified += 1;

        let _ = db.supersede_fact(&bench_tenant, &dyn_fact_id, write_ts + 50);
    }

    let legacy_stats = compute_stats(&mut legacy_samples);
    let scoped_stats = compute_stats(&mut scoped_samples);
    let write_vis_stats = compute_stats(&mut write_vis_samples);

    let speedup_p50 = legacy_stats.p50_us / scoped_stats.p50_us.max(0.1);
    let speedup_p95 = legacy_stats.p95_us / scoped_stats.p95_us.max(0.1);

    Ok(PostgresScaleBenchResult {
        scale_multiplier,
        unrelated_facts,
        total_active_facts,
        target_authorized_facts: target_facts.len(),
        seed_duration_ms,
        legacy_full_scan: legacy_stats,
        geometerdb_scoped: scoped_stats,
        speedup_p50,
        speedup_p95,
        write_to_visible_p50_us: write_vis_stats.p50_us,
        write_to_visible_p95_us: write_vis_stats.p95_us,
        acl_revocations_verified,
        fact_id_parity_ok,
        fact_digest_parity_ok,
        snapshot_root_parity_ok,
    })
}

/// Format the PostgreSQL scoped-read benchmark report as a clean Markdown table.
pub fn format_postgres_markdown_report(report: &PostgresScopedBenchReport) -> String {
    let mut out = String::new();
    out.push_str("# GeometerDB Phase 1 Scoped-Read Benchmark Results (PostgreSQL RLS)\n\n");
    out.push_str(&format!("- **Backend:** {}\n", report.backend));
    out.push_str(&format!("- **Cache state:** {}\n", report.cache_state));
    out.push_str(&format!(
        "- **Parameters:** `base_facts = {}`, `iterations = {}` per arm\n",
        report.base_facts, report.iterations
    ));
    out.push_str(
        "- **Workload:** 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) held constant while scaling unrelated tenant customers/facts.\n\n",
    );

    out.push_str(
        "| Scale | Unrelated Facts | Legacy Full-Scan p50 / p95 / p99 (ms) | GeometerDB Scoped p50 / p95 / p99 (ms) | Speedup (p95) | Write-to-Visible p50 / p95 (ms) | Parity |\n",
    );
    out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | --- |\n");

    for r in &report.results {
        let parity = if r.fact_id_parity_ok && r.fact_digest_parity_ok && r.snapshot_root_parity_ok {
            format!("PASS ({}/{})", r.target_authorized_facts, r.target_authorized_facts)
        } else {
            "FAIL".to_string()
        };
        out.push_str(&format!(
            "| {}x | {} | {:.2} / {:.2} / {:.2} | {:.2} / {:.2} / {:.2} | {:.1}x | {:.2} / {:.2} | {} |\n",
            r.scale_multiplier,
            r.unrelated_facts,
            r.legacy_full_scan.p50_us / 1000.0,
            r.legacy_full_scan.p95_us / 1000.0,
            r.legacy_full_scan.p99_us / 1000.0,
            r.geometerdb_scoped.p50_us / 1000.0,
            r.geometerdb_scoped.p95_us / 1000.0,
            r.geometerdb_scoped.p99_us / 1000.0,
            r.speedup_p95,
            r.write_to_visible_p50_us / 1000.0,
            r.write_to_visible_p95_us / 1000.0,
            parity,
        ));
    }

    out.push_str("\n## Scaling & Parity Summary\n\n");
    out.push_str(&format!(
        "- **Fact ID, Fact Digest & Snapshot Root Parity:** {}\n",
        if report.all_parity_checks_passed {
            "100% matched across all scales"
        } else {
            "MISMATCH DETECTED"
        }
    ));
    out.push_str(&format!(
        "- **GeometerDB Scoped p95 growth (min scale -> max scale):** {:.2}x (ADR 0002 target: < 2.0x)\n",
        report.scoped_p95_growth_ratio
    ));
    out.push_str(&format!(
        "- **Legacy Full-Scan p95 growth (min scale -> max scale):** {:.2}x\n",
        report.legacy_p95_growth_ratio
    ));
    out.push_str("\n## Untested Boundaries\n\n");
    for b in &report.untested_boundaries {
        out.push_str(&format!("- `{b}`\n"));
    }
    out
}
