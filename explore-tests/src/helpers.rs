// Purpose: Shared deterministic signing, hashing, taxonomy, entity/episode/fact seeding, and
//          PrincipalContext builders for `geometerdb-explore-tests` scenarios.
// Architectural layer: Standalone verification workspace (`explore-tests/`).

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::GeometerDb;
use geometerdb_sql::{StoredEntity, StoredEpisode, StoredFact, StoredTaxonomy};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Derive a deterministic Ed25519 signing key from a domain separator and exploration generation.
pub fn fresh_signing_key(domain: &[u8], generation: u64) -> SigningKey {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(generation.to_be_bytes());
    let seed: [u8; 32] = h.finalize().into();
    SigningKey::from_bytes(&seed)
}

/// Lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize().as_slice())
}

/// Seed the canonical 3-node India Retail / Billing taxonomy (`org -> india_retail -> india_retail_billing`)
/// and return `(india_prefix, billing_prefix)`.
pub fn seed_india_billing_taxonomy(
    db: &GeometerDb,
    tenant_id: &str,
    created_at: i64,
) -> Result<(PrefixCode, PrefixCode), String> {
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
            label: "Billing".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
    ])
    .map_err(|e| e.to_string())?;

    let india_prefix = skeleton.get("india_retail").unwrap().prefix.clone();
    let billing_prefix = skeleton.get("india_retail_billing").unwrap().prefix.clone();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: tenant_id.into(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton).map_err(|e| e.to_string())?,
            node_count: skeleton.nodes().len(),
            created_at,
        })
        .map_err(|e| e.to_string())?;

    Ok((india_prefix, billing_prefix))
}

/// Insert a plaintext seed episode and return its SHA-256 hex digest.
#[allow(clippy::too_many_arguments)]
pub fn seed_plain_episode(
    db: &GeometerDb,
    tenant_id: &str,
    episode_id: &str,
    source_uri: &str,
    text: &str,
    subject_ids: Vec<String>,
    branch_prefix: &PrefixCode,
    recorded_at: i64,
) -> Result<String, String> {
    let ep_sha = sha256_hex(text.as_bytes());
    db.store()
        .insert_episode(&StoredEpisode {
            tenant_id: tenant_id.into(),
            episode_id: episode_id.into(),
            episode_sha256: ep_sha.clone(),
            source_uri: source_uri.into(),
            content_type: "text/plain".into(),
            content_text: Some(text.into()),
            content_cipher: None,
            subject_ids,
            branch_prefix_hex: Some(branch_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at,
            erased: false,
        })
        .map_err(|e| e.to_string())?;
    Ok(ep_sha)
}

/// Batch-upsert entities `(entity_id, canonical_name, branch_prefix_hex, entity_kind)`.
pub fn seed_entities(
    db: &GeometerDb,
    tenant_id: &str,
    created_at: i64,
    entities: &[(&str, &str, String, &str)],
) -> Result<(), String> {
    for (eid, name, prefix, kind) in entities {
        db.store()
            .upsert_entity(&StoredEntity {
                tenant_id: tenant_id.into(),
                entity_id: (*eid).into(),
                canonical_name: (*name).into(),
                aliases: vec![],
                taxonomy_node_uuid: None,
                branch_prefix_hex: Some(prefix.clone()),
                entity_kind: (*kind).into(),
                created_at,
            })
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Build a delegated `agent ∩ customer` [`PrincipalContext`] on the `India Retail` branch.
pub fn delegated_india_ctx(
    tenant_id: &str,
    agent_id: &str,
    subject_id: &str,
    india_prefix: &PrefixCode,
    agent_planes: Vec<EpistemicPlane>,
    user_planes: Vec<EpistemicPlane>,
    allowed_blocks: Vec<String>,
) -> PrincipalContext {
    let agent = PrincipalGrant {
        principal_id: agent_id.into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::AgentRuntime],
        branch_grants: vec![BranchGrant {
            rule_id: format!("allow_india_{agent_id}"),
            prefix: india_prefix.clone(),
            branch_label: "India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![],
        }],
        allowed_planes: agent_planes,
        allowed_blocks: allowed_blocks.clone(),
        max_sensitivity: Sensitivity::Confidential,
        subject_scope: None,
    };
    let user = PrincipalGrant {
        principal_id: subject_id.into(),
        tenant_id: tenant_id.into(),
        roles: vec![Role::Viewer, Role::AgentRuntime],
        branch_grants: vec![BranchGrant {
            rule_id: format!("allow_india_{subject_id}"),
            prefix: india_prefix.clone(),
            branch_label: "India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::CustomerVisible,
            operations: vec![],
        }],
        allowed_planes: user_planes,
        allowed_blocks,
        max_sensitivity: Sensitivity::CustomerVisible,
        subject_scope: Some(subject_id.into()),
    };
    PrincipalContext::delegated(agent, user)
}

/// Build a single-principal [`PrincipalContext`] with one `Allow` branch grant.
#[allow(clippy::too_many_arguments)]
pub fn single_branch_ctx(
    tenant_id: &str,
    principal_id: &str,
    roles: Vec<Role>,
    rule_id: &str,
    prefix: PrefixCode,
    branch_label: &str,
    max_sensitivity: Sensitivity,
    allowed_planes: Vec<EpistemicPlane>,
    allowed_blocks: Vec<String>,
) -> PrincipalContext {
    PrincipalContext::single(PrincipalGrant {
        principal_id: principal_id.into(),
        tenant_id: tenant_id.into(),
        roles,
        branch_grants: vec![BranchGrant {
            rule_id: rule_id.into(),
            prefix,
            branch_label: branch_label.into(),
            effect: GrantEffect::Allow,
            max_sensitivity,
            operations: vec![],
        }],
        allowed_planes,
        allowed_blocks,
        max_sensitivity,
        subject_scope: None,
    })
}

/// Build a canonical JCS-digested plaintext [`StoredFact`].
#[allow(clippy::too_many_arguments)]
pub fn make_fact(
    tenant_id: &str,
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
    episode_id: &str,
    episode_sha256: &str,
    valid_from: i64,
    recorded_at: i64,
) -> StoredFact {
    let canonical = to_jcs_bytes(&value).expect("JCS canonical value");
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
        &[episode_sha256.to_string()],
    );
    StoredFact {
        tenant_id: tenant_id.into(),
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
        episode_id: Some(episode_id.into()),
        episode_sha256: Some(episode_sha256.to_string()),
        span_start: Some(0),
        span_end: Some(64),
        extractor_id: Some("erp_sync".into()),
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
