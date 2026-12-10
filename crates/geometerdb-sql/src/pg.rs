// Purpose: Production PostgreSQL Row-Level Security (RLS) store using transaction-local `set_config('memory.tenant_id', $1, true)`.
// Architectural layer: crates/geometerdb-sql (PostgreSQL RLS persistence backend).

use std::sync::Arc;

use geometerdb_core::bitemporal::{validate_window, BitemporalError, INFINITY_TS};
use geometerdb_core::receipt::receipt_envelope_hash;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row, Transaction};

use crate::models::{
    authority_from_i64, effect_as_str, effect_from_str, i64_to_u64, opt_i64_to_u64, opt_u64_to_i64,
    plane_from_str, sensitivity_from_i64, u64_to_i64, validate_audit_prev_hash, AuditChainEntry,
    FactQueryFilter, QuarantineItem, QuarantineKind, QuarantineStatus, StoreError, StoredAclGrant,
    StoredEdge, StoredEntity, StoredEpisode, StoredExperience, StoredFact, StoredTaxonomy,
    SubjectKeyRecord, SubjectKeyStatus,
};
use crate::schema::POSTGRES_SCHEMA_SQL;

/// Apply the idempotent PostgreSQL schema and mandatory `FORCE ROW LEVEL SECURITY` migration
/// (`migrations/0001_init_postgres_rls.sql`). Must be executed by the migration/owner role.
pub async fn apply_postgres_migrations(client: &Client) -> Result<(), StoreError> {
    client.batch_execute(POSTGRES_SCHEMA_SQL).await?;
    Ok(())
}

/// Bind `memory.tenant_id` strictly for the duration of the enclosing PostgreSQL transaction
/// (`is_local = true`, parameterized equivalent of `SET LOCAL memory.tenant_id = $1`).
///
/// Guarantees a pooled or reused connection can never inherit a prior request's tenant context.
pub async fn bind_tenant_local(tx: &Transaction<'_>, tenant_id: &str) -> Result<(), StoreError> {
    tx.execute(
        "SELECT set_config('memory.tenant_id', $1, true)",
        &[&tenant_id],
    )
    .await?;
    Ok(())
}

/// Async PostgreSQL store enforcing transaction-local RLS tenant isolation on every operation.
#[derive(Clone)]
pub struct PostgresStore {
    client: Arc<Mutex<Client>>,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStore").finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// Wrap a connected `tokio_postgres::Client` (connected as non-owner role `memory_app`).
    pub fn new(client: Client) -> Self {
        Self {
            client: Arc::new(Mutex::new(client)),
        }
    }

    /// Wrap an existing shared mutex-guarded `tokio_postgres::Client`.
    pub fn from_shared(client: Arc<Mutex<Client>>) -> Self {
        Self { client }
    }

    // -----------------------------------------------------------------------
    // 1. Taxonomies
    // -----------------------------------------------------------------------

    pub async fn save_taxonomy(&self, record: &StoredTaxonomy) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &record.tenant_id).await?;
        let node_count = i64::try_from(record.node_count)
            .map_err(|_| StoreError::InvalidData("node_count exceeds i64::MAX".into()))?;
        tx.execute(
            "INSERT INTO taxonomies (tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id, taxonomy_snapshot_id) DO NOTHING",
            &[
                &record.tenant_id,
                &record.taxonomy_snapshot_id,
                &record.skeleton_json,
                &node_count,
                &record.created_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_latest_taxonomy(
        &self,
        tenant_id: &str,
    ) -> Result<Option<StoredTaxonomy>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, taxonomy_snapshot_id, skeleton_json, node_count, created_at
                 FROM taxonomies
                 WHERE tenant_id = $1
                 ORDER BY created_at DESC, taxonomy_snapshot_id DESC
                 LIMIT 1",
                &[&tenant_id],
            )
            .await?;
        tx.commit().await?;
        match row_opt {
            None => Ok(None),
            Some(row) => {
                let node_count_i64: i64 = row.get(3);
                let node_count = usize::try_from(node_count_i64).map_err(|_| {
                    StoreError::InvalidData(format!("negative node_count: {node_count_i64}"))
                })?;
                Ok(Some(StoredTaxonomy {
                    tenant_id: row.get(0),
                    taxonomy_snapshot_id: row.get(1),
                    skeleton_json: row.get(2),
                    node_count,
                    created_at: row.get(4),
                }))
            }
        }
    }

    // -----------------------------------------------------------------------
    // 2. ACL Grants
    // -----------------------------------------------------------------------

    pub async fn upsert_acl_grant(&self, grant: &StoredAclGrant) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &grant.tenant_id).await?;
        let effect = effect_as_str(grant.effect);
        let max_sens = i32::from(grant.max_sensitivity.rank());
        let operations_json = serde_json::to_string(&grant.operations)?;
        let roles_json = serde_json::to_string(&grant.roles)?;
        let allowed_planes_json = serde_json::to_string(&grant.allowed_planes)?;
        let allowed_blocks_json = serde_json::to_string(&grant.allowed_blocks)?;

        tx.execute(
            "INSERT INTO acl_grants (
                tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                effect, max_sensitivity, operations_json, roles_json,
                allowed_planes_json, allowed_blocks_json, subject_scope,
                revoked_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (tenant_id, rule_id) DO UPDATE SET
                principal_id = EXCLUDED.principal_id,
                branch_prefix_hex = EXCLUDED.branch_prefix_hex,
                branch_label = EXCLUDED.branch_label,
                effect = EXCLUDED.effect,
                max_sensitivity = EXCLUDED.max_sensitivity,
                operations_json = EXCLUDED.operations_json,
                roles_json = EXCLUDED.roles_json,
                allowed_planes_json = EXCLUDED.allowed_planes_json,
                allowed_blocks_json = EXCLUDED.allowed_blocks_json,
                subject_scope = EXCLUDED.subject_scope,
                revoked_at = EXCLUDED.revoked_at",
            &[
                &grant.tenant_id,
                &grant.rule_id,
                &grant.principal_id,
                &grant.branch_prefix_hex,
                &grant.branch_label,
                &effect,
                &max_sens,
                &operations_json,
                &roles_json,
                &allowed_planes_json,
                &allowed_blocks_json,
                &grant.subject_scope,
                &grant.revoked_at,
                &grant.created_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn revoke_acl_grant(
        &self,
        tenant_id: &str,
        rule_id: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let changed = tx
            .execute(
                "UPDATE acl_grants
                 SET revoked_at = $1
                 WHERE tenant_id = $2 AND rule_id = $3 AND revoked_at IS NULL",
                &[&revoked_at, &tenant_id, &rule_id],
            )
            .await?;
        tx.commit().await?;
        Ok(changed > 0)
    }

    pub async fn list_acl_grants(
        &self,
        tenant_id: &str,
        principal_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<StoredAclGrant>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let mut sql = String::from(
            "SELECT tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                    effect, max_sensitivity, operations_json, roles_json,
                    allowed_planes_json, allowed_blocks_json, subject_scope,
                    revoked_at, created_at
             FROM acl_grants
             WHERE tenant_id = $1",
        );
        let mut params: Vec<Box<dyn ToSql + Sync>> = vec![Box::new(tenant_id.to_string())];
        if let Some(pid) = principal_id {
            params.push(Box::new(pid.to_string()));
            sql.push_str(&format!(" AND principal_id = ${}", params.len()));
        }
        if !include_revoked {
            sql.push_str(" AND revoked_at IS NULL");
        }
        sql.push_str(" ORDER BY created_at ASC, rule_id ASC");

        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|b| b.as_ref()).collect();
        let rows = tx.query(&sql, &refs).await?;
        tx.commit().await?;
        rows.iter().map(decode_pg_acl_grant).collect()
    }

    // -----------------------------------------------------------------------
    // 3. Entities
    // -----------------------------------------------------------------------

    pub async fn upsert_entity(&self, entity: &StoredEntity) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &entity.tenant_id).await?;
        let aliases_json = serde_json::to_string(&entity.aliases)?;
        tx.execute(
            "INSERT INTO entities (
                tenant_id, entity_id, canonical_name, aliases_json,
                taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (tenant_id, entity_id) DO UPDATE SET
                canonical_name = EXCLUDED.canonical_name,
                aliases_json = EXCLUDED.aliases_json,
                taxonomy_node_uuid = EXCLUDED.taxonomy_node_uuid,
                branch_prefix_hex = EXCLUDED.branch_prefix_hex,
                entity_kind = EXCLUDED.entity_kind",
            &[
                &entity.tenant_id,
                &entity.entity_id,
                &entity.canonical_name,
                &aliases_json,
                &entity.taxonomy_node_uuid,
                &entity.branch_prefix_hex,
                &entity.entity_kind,
                &entity.created_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_entity(
        &self,
        tenant_id: &str,
        entity_id: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                        taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                 FROM entities
                 WHERE tenant_id = $1 AND entity_id = $2",
                &[&tenant_id, &entity_id],
            )
            .await?;
        tx.commit().await?;
        row_opt.as_ref().map(decode_pg_entity).transpose()
    }

    pub async fn list_entities(&self, tenant_id: &str) -> Result<Vec<StoredEntity>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let rows = tx
            .query(
                "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                        taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                 FROM entities
                 WHERE tenant_id = $1
                 ORDER BY entity_id ASC",
                &[&tenant_id],
            )
            .await?;
        tx.commit().await?;
        rows.iter().map(decode_pg_entity).collect()
    }

    pub async fn find_entity_by_alias(
        &self,
        tenant_id: &str,
        alias_or_name: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        let all = self.list_entities(tenant_id).await?;
        for ent in &all {
            if ent.canonical_name == alias_or_name
                || ent.aliases.iter().any(|a| a == alias_or_name)
            {
                return Ok(Some(ent.clone()));
            }
        }
        let needle_lc = alias_or_name.to_lowercase();
        for ent in all {
            if ent.canonical_name.to_lowercase() == needle_lc
                || ent.aliases.iter().any(|a| a.to_lowercase() == needle_lc)
            {
                return Ok(Some(ent));
            }
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // 4. Bitemporal Facts (EAVT)
    // -----------------------------------------------------------------------

    pub async fn insert_fact(&self, fact: &StoredFact) -> Result<(), StoreError> {
        validate_window(&fact.bitemporal_window())?;
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &fact.tenant_id).await?;

        let plane = fact.plane.as_str();
        let value_str = fact
            .value_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let authority = i32::from(fact.authority_tier.rank());
        let sensitivity = i32::from(fact.sensitivity.rank());
        let span_start = opt_u64_to_i64(fact.span_start, "span_start")?;
        let span_end = opt_u64_to_i64(fact.span_end, "span_end")?;

        tx.execute(
            "INSERT INTO facts_eavt (
                tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                authority_tier, sensitivity, subject_id, branch_prefix_hex,
                episode_id, episode_sha256, span_start, span_end, extractor_id,
                confidence, valid_from, valid_to, recorded_at, superseded_at,
                fact_digest, erased
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11,
                $12, $13, $14, $15, $16,
                $17, $18, $19, $20, $21,
                $22, $23
             )",
            &[
                &fact.tenant_id,
                &fact.fact_id,
                &plane,
                &fact.entity_id,
                &fact.predicate,
                &value_str,
                &fact.value_cipher,
                &authority,
                &sensitivity,
                &fact.subject_id,
                &fact.branch_prefix_hex,
                &fact.episode_id,
                &fact.episode_sha256,
                &span_start,
                &span_end,
                &fact.extractor_id,
                &fact.confidence,
                &fact.valid_from,
                &fact.valid_to,
                &fact.recorded_at,
                &fact.superseded_at,
                &fact.fact_digest,
                &fact.erased,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn supersede_fact(
        &self,
        tenant_id: &str,
        fact_id: &str,
        superseded_at: i64,
    ) -> Result<bool, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let existing = tx
            .query_opt(
                "SELECT recorded_at, superseded_at FROM facts_eavt
                 WHERE tenant_id = $1 AND fact_id = $2",
                &[&tenant_id, &fact_id],
            )
            .await?;

        let Some(row) = existing else {
            tx.commit().await?;
            return Ok(false);
        };
        let recorded_at: i64 = row.get(0);
        let current_superseded: i64 = row.get(1);
        if current_superseded != INFINITY_TS {
            tx.commit().await?;
            return Ok(false);
        }
        if superseded_at < recorded_at {
            return Err(StoreError::Bitemporal(
                BitemporalError::InvalidTransactionWindow {
                    recorded_at,
                    superseded_at,
                },
            ));
        }

        let changed = tx
            .execute(
                "UPDATE facts_eavt
                 SET superseded_at = $1
                 WHERE tenant_id = $2 AND fact_id = $3 AND superseded_at = $4",
                &[&superseded_at, &tenant_id, &fact_id, &INFINITY_TS],
            )
            .await?;
        tx.commit().await?;
        Ok(changed > 0)
    }

    pub async fn get_active_world_fact(
        &self,
        tenant_id: &str,
        entity_id: &str,
        predicate: &str,
        as_of: i64,
    ) -> Result<Option<StoredFact>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                        authority_tier, sensitivity, subject_id, branch_prefix_hex,
                        episode_id, episode_sha256, span_start, span_end, extractor_id,
                        confidence, valid_from, valid_to, recorded_at, superseded_at,
                        fact_digest, erased
                 FROM facts_eavt
                 WHERE tenant_id = $1
                   AND entity_id = $2
                   AND predicate = $3
                   AND plane = 'world'
                   AND erased = FALSE
                   AND valid_from <= $4
                   AND $4 < valid_to
                   AND superseded_at = $5
                 ORDER BY authority_tier DESC, recorded_at DESC, fact_id ASC
                 LIMIT 1",
                &[&tenant_id, &entity_id, &predicate, &as_of, &INFINITY_TS],
            )
            .await?;
        tx.commit().await?;
        row_opt.as_ref().map(decode_pg_fact).transpose()
    }

    pub async fn query_facts(
        &self,
        tenant_id: &str,
        filter: &FactQueryFilter,
    ) -> Result<Vec<StoredFact>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let mut sql = String::from(
            "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                    authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_id, episode_sha256, span_start, span_end, extractor_id,
                    confidence, valid_from, valid_to, recorded_at, superseded_at,
                    fact_digest, erased
             FROM facts_eavt
             WHERE tenant_id = $1 AND erased = FALSE
               AND valid_from <= $2 AND $2 < valid_to",
        );
        let mut params: Vec<Box<dyn ToSql + Sync>> = vec![
            Box::new(tenant_id.to_string()),
            Box::new(filter.as_of),
        ];

        match filter.recorded_as_of {
            None => {
                params.push(Box::new(INFINITY_TS));
                sql.push_str(&format!(" AND superseded_at = ${}", params.len()));
            }
            Some(rec_at) => {
                params.push(Box::new(rec_at));
                let idx = params.len();
                sql.push_str(&format!(" AND recorded_at <= ${idx} AND ${idx} < superseded_at"));
            }
        }

        if let Some(ref planes) = filter.planes {
            if planes.is_empty() {
                tx.commit().await?;
                return Ok(Vec::new());
            }
            let mut placeholders = Vec::with_capacity(planes.len());
            for p in planes {
                params.push(Box::new(p.as_str().to_string()));
                placeholders.push(format!("${}", params.len()));
            }
            sql.push_str(&format!(" AND plane IN ({})", placeholders.join(", ")));
        }

        if let Some(min_auth) = filter.min_authority {
            params.push(Box::new(i32::from(min_auth.rank())));
            sql.push_str(&format!(" AND authority_tier >= ${}", params.len()));
        }

        if let Some(ref entity_id) = filter.entity_id {
            params.push(Box::new(entity_id.clone()));
            sql.push_str(&format!(" AND entity_id = ${}", params.len()));
        }

        if let Some(ref predicate) = filter.predicate {
            params.push(Box::new(predicate.clone()));
            sql.push_str(&format!(" AND predicate = ${}", params.len()));
        }

        if let Some(ref subject_id) = filter.subject_id {
            params.push(Box::new(subject_id.clone()));
            sql.push_str(&format!(" AND subject_id = ${}", params.len()));
        }

        if let Some(ref prefix_hex) = filter.branch_prefix_hex {
            if !prefix_hex.is_empty() {
                let len_i32 = i32::try_from(prefix_hex.len()).map_err(|_| {
                    StoreError::InvalidData("branch_prefix_hex length exceeds i32::MAX".into())
                })?;
                params.push(Box::new(len_i32));
                let len_idx = params.len();
                params.push(Box::new(prefix_hex.clone()));
                let val_idx = params.len();
                sql.push_str(&format!(
                    " AND branch_prefix_hex IS NOT NULL AND substr(branch_prefix_hex, 1, ${len_idx}) = ${val_idx}"
                ));
            }
        }

        sql.push_str(" ORDER BY authority_tier DESC, recorded_at DESC, fact_id ASC");

        if let Some(limit) = filter.limit {
            let lim_i64 = i64::try_from(limit)
                .map_err(|_| StoreError::InvalidData("limit exceeds i64::MAX".into()))?;
            params.push(Box::new(lim_i64));
            sql.push_str(&format!(" LIMIT ${}", params.len()));
        }

        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|b| b.as_ref()).collect();
        let rows = tx.query(&sql, &refs).await?;
        tx.commit().await?;
        rows.iter().map(decode_pg_fact).collect()
    }

    // -----------------------------------------------------------------------
    // 5. Associative Edges
    // -----------------------------------------------------------------------

    pub async fn insert_edge(&self, edge: &StoredEdge) -> Result<(), StoreError> {
        validate_window(&edge.bitemporal_window())?;
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &edge.tenant_id).await?;
        let plane = edge.plane.as_str();
        let authority = i32::from(edge.authority_tier.rank());
        let sensitivity = i32::from(edge.sensitivity.rank());

        tx.execute(
            "INSERT INTO associative_edges (
                tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                valid_from, valid_to, recorded_at, superseded_at, erased
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11, $12,
                $13, $14, $15, $16, $17
             )",
            &[
                &edge.tenant_id,
                &edge.edge_id,
                &edge.src_entity_id,
                &edge.dst_entity_id,
                &edge.relation,
                &edge.weight,
                &edge.fact_id,
                &plane,
                &authority,
                &sensitivity,
                &edge.subject_id,
                &edge.branch_prefix_hex,
                &edge.valid_from,
                &edge.valid_to,
                &edge.recorded_at,
                &edge.superseded_at,
                &edge.erased,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_edges(
        &self,
        tenant_id: &str,
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let rows = match recorded_as_of {
            None => {
                tx.query(
                    "SELECT tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                            fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            valid_from, valid_to, recorded_at, superseded_at, erased
                     FROM associative_edges
                     WHERE tenant_id = $1 AND erased = FALSE
                       AND valid_from <= $2 AND $2 < valid_to
                       AND superseded_at = $3
                     ORDER BY src_entity_id ASC, dst_entity_id ASC, edge_id ASC",
                    &[&tenant_id, &as_of, &INFINITY_TS],
                )
                .await?
            }
            Some(rec_at) => {
                tx.query(
                    "SELECT tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                            fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            valid_from, valid_to, recorded_at, superseded_at, erased
                     FROM associative_edges
                     WHERE tenant_id = $1 AND erased = FALSE
                       AND valid_from <= $2 AND $2 < valid_to
                       AND recorded_at <= $3 AND $3 < superseded_at
                     ORDER BY src_entity_id ASC, dst_entity_id ASC, edge_id ASC",
                    &[&tenant_id, &as_of, &rec_at],
                )
                .await?
            }
        };
        tx.commit().await?;
        rows.iter().map(decode_pg_edge).collect()
    }

    // -----------------------------------------------------------------------
    // 6. Experience Log
    // -----------------------------------------------------------------------

    pub async fn append_experience(&self, exp: &StoredExperience) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &exp.tenant_id).await?;
        let sensitivity = i32::from(exp.sensitivity.rank());
        let details_str = exp
            .details_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        tx.execute(
            "INSERT INTO experience_log (
                tenant_id, experience_id, agent_id, session_id, action, outcome,
                guard_code, receipt_digest, subject_id, branch_prefix_hex,
                sensitivity, details_json, recorded_at, erased
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, $13, $14
             )",
            &[
                &exp.tenant_id,
                &exp.experience_id,
                &exp.agent_id,
                &exp.session_id,
                &exp.action,
                &exp.outcome,
                &exp.guard_code,
                &exp.receipt_digest,
                &exp.subject_id,
                &exp.branch_prefix_hex,
                &sensitivity,
                &details_str,
                &exp.recorded_at,
                &exp.erased,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_experience(
        &self,
        tenant_id: &str,
        session_or_agent: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredExperience>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let lim_i64 = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidData("limit exceeds i64::MAX".into()))?;

        let rows = match session_or_agent {
            None => {
                tx.query(
                    "SELECT tenant_id, experience_id, agent_id, session_id, action, outcome,
                            guard_code, receipt_digest, subject_id, branch_prefix_hex,
                            sensitivity, details_json, recorded_at, erased
                     FROM experience_log
                     WHERE tenant_id = $1 AND erased = FALSE
                     ORDER BY recorded_at DESC, experience_id ASC
                     LIMIT $2",
                    &[&tenant_id, &lim_i64],
                )
                .await?
            }
            Some(key) => {
                tx.query(
                    "SELECT tenant_id, experience_id, agent_id, session_id, action, outcome,
                            guard_code, receipt_digest, subject_id, branch_prefix_hex,
                            sensitivity, details_json, recorded_at, erased
                     FROM experience_log
                     WHERE tenant_id = $1 AND erased = FALSE
                       AND (session_id = $2 OR agent_id = $2)
                     ORDER BY recorded_at DESC, experience_id ASC
                     LIMIT $3",
                    &[&tenant_id, &key, &lim_i64],
                )
                .await?
            }
        };
        tx.commit().await?;
        rows.iter().map(decode_pg_experience).collect()
    }

    // -----------------------------------------------------------------------
    // 7. Episodes
    // -----------------------------------------------------------------------

    pub async fn insert_episode(&self, ep: &StoredEpisode) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &ep.tenant_id).await?;
        let subject_ids_json = serde_json::to_string(&ep.subject_ids)?;
        let sensitivity = i32::from(ep.sensitivity.rank());

        tx.execute(
            "INSERT INTO episodes (
                tenant_id, episode_id, episode_sha256, source_uri, content_type,
                content_text, content_cipher, subject_ids_json, branch_prefix_hex,
                sensitivity, recorded_at, erased
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12
             )",
            &[
                &ep.tenant_id,
                &ep.episode_id,
                &ep.episode_sha256,
                &ep.source_uri,
                &ep.content_type,
                &ep.content_text,
                &ep.content_cipher,
                &subject_ids_json,
                &ep.branch_prefix_hex,
                &sensitivity,
                &ep.recorded_at,
                &ep.erased,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_episode(
        &self,
        tenant_id: &str,
        episode_id: &str,
    ) -> Result<Option<StoredEpisode>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, episode_id, episode_sha256, source_uri, content_type,
                        content_text, content_cipher, subject_ids_json, branch_prefix_hex,
                        sensitivity, recorded_at, erased
                 FROM episodes
                 WHERE tenant_id = $1 AND episode_id = $2",
                &[&tenant_id, &episode_id],
            )
            .await?;
        tx.commit().await?;
        row_opt.as_ref().map(decode_pg_episode).transpose()
    }

    pub async fn list_episodes(&self, tenant_id: &str) -> Result<Vec<StoredEpisode>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let rows = tx
            .query(
                "SELECT tenant_id, episode_id, episode_sha256, source_uri, content_type,
                        content_text, content_cipher, subject_ids_json, branch_prefix_hex,
                        sensitivity, recorded_at, erased
                 FROM episodes
                 WHERE tenant_id = $1 AND erased = FALSE
                 ORDER BY recorded_at DESC, episode_id ASC",
                &[&tenant_id],
            )
            .await?;
        tx.commit().await?;
        rows.iter().map(decode_pg_episode).collect()
    }

    // -----------------------------------------------------------------------
    // 8. Quarantine
    // -----------------------------------------------------------------------

    pub async fn insert_quarantine(&self, item: &QuarantineItem) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &item.tenant_id).await?;

        let kind = item.kind.as_str();
        let status = item.status.as_str();
        let proposed_str = serde_json::to_string(&item.proposed_fact_json)?;
        let existing_str = item
            .existing_value_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let span_start = opt_u64_to_i64(item.span_start, "span_start")?;
        let span_end = opt_u64_to_i64(item.span_end, "span_end")?;

        tx.execute(
            "INSERT INTO quarantine (
                tenant_id, quarantine_id, kind, status, guard_code,
                proposed_fact_json, existing_fact_id, existing_value_json,
                proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                solely_semantic, episode_sha256, span_start, span_end,
                extractor_id, branch_prefix_hex, created_at,
                decided_at, decided_by, decision_note
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8,
                $9, $10, $11,
                $12, $13, $14, $15,
                $16, $17, $18,
                $19, $20, $21
             )",
            &[
                &item.tenant_id,
                &item.quarantine_id,
                &kind,
                &status,
                &item.guard_code,
                &proposed_str,
                &item.existing_fact_id,
                &existing_str,
                &item.proposed_parent_uuid,
                &item.proposed_child_uuid,
                &item.proposed_relation,
                &item.solely_semantic,
                &item.episode_sha256,
                &span_start,
                &span_end,
                &item.extractor_id,
                &item.branch_prefix_hex,
                &item.created_at,
                &item.decided_at,
                &item.decided_by,
                &item.decision_note,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_quarantine(
        &self,
        tenant_id: &str,
        status: Option<QuarantineStatus>,
    ) -> Result<Vec<QuarantineItem>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let rows = match status {
            None => {
                tx.query(
                    "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                            proposed_fact_json, existing_fact_id, existing_value_json,
                            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                            solely_semantic, episode_sha256, span_start, span_end,
                            extractor_id, branch_prefix_hex, created_at,
                            decided_at, decided_by, decision_note
                     FROM quarantine
                     WHERE tenant_id = $1
                     ORDER BY created_at DESC, quarantine_id ASC",
                    &[&tenant_id],
                )
                .await?
            }
            Some(st) => {
                let st_str = st.as_str();
                tx.query(
                    "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                            proposed_fact_json, existing_fact_id, existing_value_json,
                            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                            solely_semantic, episode_sha256, span_start, span_end,
                            extractor_id, branch_prefix_hex, created_at,
                            decided_at, decided_by, decision_note
                     FROM quarantine
                     WHERE tenant_id = $1 AND status = $2
                     ORDER BY created_at DESC, quarantine_id ASC",
                    &[&tenant_id, &st_str],
                )
                .await?
            }
        };
        tx.commit().await?;
        rows.iter().map(decode_pg_quarantine).collect()
    }

    pub async fn get_quarantine(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
    ) -> Result<Option<QuarantineItem>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                        proposed_fact_json, existing_fact_id, existing_value_json,
                        proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                        solely_semantic, episode_sha256, span_start, span_end,
                        extractor_id, branch_prefix_hex, created_at,
                        decided_at, decided_by, decision_note
                 FROM quarantine
                 WHERE tenant_id = $1 AND quarantine_id = $2",
                &[&tenant_id, &quarantine_id],
            )
            .await?;
        tx.commit().await?;
        row_opt.as_ref().map(decode_pg_quarantine).transpose()
    }

    pub async fn update_quarantine_decision(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
        new_status: QuarantineStatus,
        decided_by: &str,
        decided_at: i64,
        decision_note: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let status_str = new_status.as_str();
        let changed = tx
            .execute(
                "UPDATE quarantine
                 SET status = $1, decided_by = $2, decided_at = $3, decision_note = $4
                 WHERE tenant_id = $5 AND quarantine_id = $6 AND status = 'pending'",
                &[
                    &status_str,
                    &decided_by,
                    &decided_at,
                    &decision_note,
                    &tenant_id,
                    &quarantine_id,
                ],
            )
            .await?;
        tx.commit().await?;
        Ok(changed > 0)
    }

    // -----------------------------------------------------------------------
    // 9. Subject Keys & Cryptographic Erasure Purge
    // -----------------------------------------------------------------------

    pub async fn upsert_subject_key(&self, record: &SubjectKeyRecord) -> Result<(), StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, &record.tenant_id).await?;
        let epoch_i64 = u64_to_i64(record.key_epoch, "key_epoch")?;
        let status = record.status.as_str();

        tx.execute(
            "INSERT INTO subject_keys (
                tenant_id, subject_id, key_epoch, wrapped_key, status, created_at, destroyed_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, subject_id, key_epoch) DO UPDATE SET
                wrapped_key = EXCLUDED.wrapped_key,
                status = EXCLUDED.status,
                destroyed_at = EXCLUDED.destroyed_at",
            &[
                &record.tenant_id,
                &record.subject_id,
                &epoch_i64,
                &record.wrapped_key,
                &status,
                &record.created_at,
                &record.destroyed_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_active_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<Option<SubjectKeyRecord>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, subject_id, key_epoch, wrapped_key, status, created_at, destroyed_at
                 FROM subject_keys
                 WHERE tenant_id = $1 AND subject_id = $2 AND status = 'active'
                 ORDER BY key_epoch DESC
                 LIMIT 1",
                &[&tenant_id, &subject_id],
            )
            .await?;
        tx.commit().await?;
        row_opt.as_ref().map(decode_pg_subject_key).transpose()
    }

    pub async fn destroy_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
        destroyed_at: i64,
    ) -> Result<Option<u64>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let row_opt = tx
            .query_opt(
                "SELECT MAX(key_epoch) FROM subject_keys
                 WHERE tenant_id = $1 AND subject_id = $2 AND status = 'active'",
                &[&tenant_id, &subject_id],
            )
            .await?;

        let max_epoch: Option<i64> = row_opt.and_then(|r| r.get(0));
        let Some(epoch_i64) = max_epoch else {
            tx.commit().await?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE subject_keys
             SET wrapped_key = NULL, status = 'destroyed', destroyed_at = $1
             WHERE tenant_id = $2 AND subject_id = $3 AND status = 'active'",
            &[&destroyed_at, &tenant_id, &subject_id],
        )
        .await?;
        tx.commit().await?;
        Ok(Some(i64_to_u64(epoch_i64, "key_epoch")?))
    }

    pub async fn list_destroyed_subjects(&self, tenant_id: &str) -> Result<Vec<String>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let rows = tx
            .query(
                "SELECT DISTINCT subject_id
                 FROM subject_keys
                 WHERE tenant_id = $1 AND status = 'destroyed'
                 ORDER BY subject_id ASC",
                &[&tenant_id],
            )
            .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    pub async fn purge_subject_records(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<u64, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let mut total: u64 = 0;

        total += tx
            .execute(
                "UPDATE facts_eavt
                 SET value_json = NULL, value_cipher = NULL, erased = TRUE
                 WHERE tenant_id = $1 AND subject_id = $2
                   AND (erased = FALSE OR value_json IS NOT NULL OR value_cipher IS NOT NULL)",
                &[&tenant_id, &subject_id],
            )
            .await?;

        total += tx
            .execute(
                "UPDATE associative_edges
                 SET erased = TRUE
                 WHERE tenant_id = $1 AND subject_id = $2 AND erased = FALSE",
                &[&tenant_id, &subject_id],
            )
            .await?;

        total += tx
            .execute(
                "UPDATE experience_log
                 SET details_json = NULL, erased = TRUE
                 WHERE tenant_id = $1 AND subject_id = $2
                   AND (erased = FALSE OR details_json IS NOT NULL)",
                &[&tenant_id, &subject_id],
            )
            .await?;

        let ep_rows = tx
            .query(
                "SELECT episode_id, subject_ids_json
                 FROM episodes
                 WHERE tenant_id = $1
                   AND (erased = FALSE OR content_text IS NOT NULL OR content_cipher IS NOT NULL)",
                &[&tenant_id],
            )
            .await?;

        for row in ep_rows {
            let ep_id: String = row.get(0);
            let raw_json: String = row.get(1);
            let subjects: Vec<String> = serde_json::from_str(&raw_json)?;
            if subjects.iter().any(|s| s == subject_id) {
                total += tx
                    .execute(
                        "UPDATE episodes
                         SET content_text = NULL, content_cipher = NULL, erased = TRUE
                         WHERE tenant_id = $1 AND episode_id = $2",
                        &[&tenant_id, &ep_id],
                    )
                    .await?;
            }
        }

        tx.commit().await?;
        Ok(total)
    }

    // -----------------------------------------------------------------------
    // 10. Audit Receipt Chain
    // -----------------------------------------------------------------------

    pub async fn append_audit_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        kind: &str,
        envelope_json: &Value,
        recorded_at: i64,
    ) -> Result<AuditChainEntry, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;

        let latest = tx
            .query_opt(
                "SELECT seq, receipt_hash FROM audit_chain
                 WHERE tenant_id = $1
                 ORDER BY seq DESC
                 LIMIT 1",
                &[&tenant_id],
            )
            .await?;

        let (next_seq_i64, expected_prev) = match latest {
            Some(row) => {
                let seq: i64 = row.get(0);
                let hash: String = row.get(1);
                (seq + 1, Some(hash))
            }
            None => (1, None),
        };

        validate_audit_prev_hash(envelope_json, expected_prev.as_deref())?;
        let receipt_hash = receipt_envelope_hash(envelope_json)?;
        let envelope_str = serde_json::to_string(envelope_json)?;

        tx.execute(
            "INSERT INTO audit_chain (
                tenant_id, seq, receipt_id, kind, receipt_hash,
                prev_receipt_hash, envelope_json, recorded_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &tenant_id,
                &next_seq_i64,
                &receipt_id,
                &kind,
                &receipt_hash,
                &expected_prev,
                &envelope_str,
                &recorded_at,
            ],
        )
        .await?;
        tx.commit().await?;

        Ok(AuditChainEntry {
            tenant_id: tenant_id.to_string(),
            seq: i64_to_u64(next_seq_i64, "seq")?,
            receipt_id: receipt_id.to_string(),
            kind: kind.to_string(),
            receipt_hash,
            prev_receipt_hash: expected_prev,
            envelope_json: envelope_json.clone(),
            recorded_at,
        })
    }

    pub async fn latest_audit_hash(&self, tenant_id: &str) -> Result<Option<String>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT receipt_hash FROM audit_chain
                 WHERE tenant_id = $1
                 ORDER BY seq DESC
                 LIMIT 1",
                &[&tenant_id],
            )
            .await?;
        tx.commit().await?;
        Ok(row_opt.map(|r| r.get(0)))
    }

    pub async fn list_audit_chain(&self, tenant_id: &str) -> Result<Vec<AuditChainEntry>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let rows = tx
            .query(
                "SELECT tenant_id, seq, receipt_id, kind, receipt_hash,
                        prev_receipt_hash, envelope_json, recorded_at
                 FROM audit_chain
                 WHERE tenant_id = $1
                 ORDER BY seq ASC",
                &[&tenant_id],
            )
            .await?;
        tx.commit().await?;
        rows.iter().map(decode_pg_audit).collect()
    }

    pub async fn get_receipt_by_id(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<AuditChainEntry>, StoreError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await?;
        bind_tenant_local(&tx, tenant_id).await?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, seq, receipt_id, kind, receipt_hash,
                        prev_receipt_hash, envelope_json, recorded_at
                 FROM audit_chain
                 WHERE tenant_id = $1 AND receipt_id = $2",
                &[&tenant_id, &receipt_id],
            )
            .await?;
        tx.commit().await?;
        row_opt.as_ref().map(decode_pg_audit).transpose()
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL row decoders
// ---------------------------------------------------------------------------

fn decode_pg_acl_grant(row: &Row) -> Result<StoredAclGrant, StoreError> {
    let effect_str: String = row.get(5);
    let max_sens_i32: i32 = row.get(6);
    let operations_json: String = row.get(7);
    let roles_json: String = row.get(8);
    let allowed_planes_json: String = row.get(9);
    let allowed_blocks_json: String = row.get(10);

    Ok(StoredAclGrant {
        tenant_id: row.get(0),
        rule_id: row.get(1),
        principal_id: row.get(2),
        branch_prefix_hex: row.get(3),
        branch_label: row.get(4),
        effect: effect_from_str(&effect_str)?,
        max_sensitivity: sensitivity_from_i64(i64::from(max_sens_i32))?,
        operations: serde_json::from_str(&operations_json)?,
        roles: serde_json::from_str(&roles_json)?,
        allowed_planes: serde_json::from_str(&allowed_planes_json)?,
        allowed_blocks: serde_json::from_str(&allowed_blocks_json)?,
        subject_scope: row.get(11),
        revoked_at: row.get(12),
        created_at: row.get(13),
    })
}

fn decode_pg_entity(row: &Row) -> Result<StoredEntity, StoreError> {
    let aliases_json: String = row.get(3);
    Ok(StoredEntity {
        tenant_id: row.get(0),
        entity_id: row.get(1),
        canonical_name: row.get(2),
        aliases: serde_json::from_str(&aliases_json)?,
        taxonomy_node_uuid: row.get(4),
        branch_prefix_hex: row.get(5),
        entity_kind: row.get(6),
        created_at: row.get(7),
    })
}

fn decode_pg_fact(row: &Row) -> Result<StoredFact, StoreError> {
    let plane_str: String = row.get(2);
    let value_str: Option<String> = row.get(5);
    let authority_i32: i32 = row.get(7);
    let sensitivity_i32: i32 = row.get(8);
    let span_start_i64: Option<i64> = row.get(13);
    let span_end_i64: Option<i64> = row.get(14);

    let value_json = value_str
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(StoredFact {
        tenant_id: row.get(0),
        fact_id: row.get(1),
        plane: plane_from_str(&plane_str)?,
        entity_id: row.get(3),
        predicate: row.get(4),
        value_json,
        value_cipher: row.get(6),
        authority_tier: authority_from_i64(i64::from(authority_i32))?,
        sensitivity: sensitivity_from_i64(i64::from(sensitivity_i32))?,
        subject_id: row.get(9),
        branch_prefix_hex: row.get(10),
        episode_id: row.get(11),
        episode_sha256: row.get(12),
        span_start: opt_i64_to_u64(span_start_i64, "span_start")?,
        span_end: opt_i64_to_u64(span_end_i64, "span_end")?,
        extractor_id: row.get(15),
        confidence: row.get(16),
        valid_from: row.get(17),
        valid_to: row.get(18),
        recorded_at: row.get(19),
        superseded_at: row.get(20),
        fact_digest: row.get(21),
        erased: row.get(22),
    })
}

fn decode_pg_edge(row: &Row) -> Result<StoredEdge, StoreError> {
    let plane_str: String = row.get(7);
    let authority_i32: i32 = row.get(8);
    let sensitivity_i32: i32 = row.get(9);

    Ok(StoredEdge {
        tenant_id: row.get(0),
        edge_id: row.get(1),
        src_entity_id: row.get(2),
        dst_entity_id: row.get(3),
        relation: row.get(4),
        weight: row.get(5),
        fact_id: row.get(6),
        plane: plane_from_str(&plane_str)?,
        authority_tier: authority_from_i64(i64::from(authority_i32))?,
        sensitivity: sensitivity_from_i64(i64::from(sensitivity_i32))?,
        subject_id: row.get(10),
        branch_prefix_hex: row.get(11),
        valid_from: row.get(12),
        valid_to: row.get(13),
        recorded_at: row.get(14),
        superseded_at: row.get(15),
        erased: row.get(16),
    })
}

fn decode_pg_experience(row: &Row) -> Result<StoredExperience, StoreError> {
    let sensitivity_i32: i32 = row.get(10);
    let details_str: Option<String> = row.get(11);
    let details_json = details_str
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(StoredExperience {
        tenant_id: row.get(0),
        experience_id: row.get(1),
        agent_id: row.get(2),
        session_id: row.get(3),
        action: row.get(4),
        outcome: row.get(5),
        guard_code: row.get(6),
        receipt_digest: row.get(7),
        subject_id: row.get(8),
        branch_prefix_hex: row.get(9),
        sensitivity: sensitivity_from_i64(i64::from(sensitivity_i32))?,
        details_json,
        recorded_at: row.get(12),
        erased: row.get(13),
    })
}

fn decode_pg_episode(row: &Row) -> Result<StoredEpisode, StoreError> {
    let subject_ids_json: String = row.get(7);
    let sensitivity_i32: i32 = row.get(9);
    Ok(StoredEpisode {
        tenant_id: row.get(0),
        episode_id: row.get(1),
        episode_sha256: row.get(2),
        source_uri: row.get(3),
        content_type: row.get(4),
        content_text: row.get(5),
        content_cipher: row.get(6),
        subject_ids: serde_json::from_str(&subject_ids_json)?,
        branch_prefix_hex: row.get(8),
        sensitivity: sensitivity_from_i64(i64::from(sensitivity_i32))?,
        recorded_at: row.get(10),
        erased: row.get(11),
    })
}

fn decode_pg_quarantine(row: &Row) -> Result<QuarantineItem, StoreError> {
    let kind_str: String = row.get(2);
    let status_str: String = row.get(3);
    let proposed_str: String = row.get(5);
    let existing_str: Option<String> = row.get(7);
    let span_start_i64: Option<i64> = row.get(13);
    let span_end_i64: Option<i64> = row.get(14);

    let proposed_fact_json: Value = serde_json::from_str(&proposed_str)?;
    let existing_value_json = existing_str
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(QuarantineItem {
        tenant_id: row.get(0),
        quarantine_id: row.get(1),
        kind: QuarantineKind::parse(&kind_str)?,
        status: QuarantineStatus::parse(&status_str)?,
        guard_code: row.get(4),
        proposed_fact_json,
        existing_fact_id: row.get(6),
        existing_value_json,
        proposed_parent_uuid: row.get(8),
        proposed_child_uuid: row.get(9),
        proposed_relation: row.get(10),
        solely_semantic: row.get(11),
        episode_sha256: row.get(12),
        span_start: opt_i64_to_u64(span_start_i64, "span_start")?,
        span_end: opt_i64_to_u64(span_end_i64, "span_end")?,
        extractor_id: row.get(15),
        branch_prefix_hex: row.get(16),
        created_at: row.get(17),
        decided_at: row.get(18),
        decided_by: row.get(19),
        decision_note: row.get(20),
    })
}

fn decode_pg_subject_key(row: &Row) -> Result<SubjectKeyRecord, StoreError> {
    let key_epoch_i64: i64 = row.get(2);
    let status_str: String = row.get(4);
    Ok(SubjectKeyRecord {
        tenant_id: row.get(0),
        subject_id: row.get(1),
        key_epoch: i64_to_u64(key_epoch_i64, "key_epoch")?,
        wrapped_key: row.get(3),
        status: SubjectKeyStatus::parse(&status_str)?,
        created_at: row.get(5),
        destroyed_at: row.get(6),
    })
}

fn decode_pg_audit(row: &Row) -> Result<AuditChainEntry, StoreError> {
    let seq_i64: i64 = row.get(1);
    let envelope_str: String = row.get(6);
    Ok(AuditChainEntry {
        tenant_id: row.get(0),
        seq: i64_to_u64(seq_i64, "seq")?,
        receipt_id: row.get(2),
        kind: row.get(3),
        receipt_hash: row.get(4),
        prev_receipt_hash: row.get(5),
        envelope_json: serde_json::from_str(&envelope_str)?,
        recorded_at: row.get(7),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ALL_TENANT_TABLES;
    use geometerdb_core::acl::Sensitivity;
    use geometerdb_core::authority::AuthorityTier;
    use geometerdb_core::epistemic::EpistemicPlane;
    use serde_json::json;

    #[test]
    fn postgres_rls_ddl_enforces_rls_on_all_sixteen_tables() {
        let ddl = POSTGRES_SCHEMA_SQL;

        // 1. Non-owner, non-superuser role `memory_app` with NOBYPASSRLS.
        assert!(
            ddl.contains("CREATE ROLE memory_app") && ddl.contains("NOBYPASSRLS"),
            "migration must provision non-owner NOBYPASSRLS role `memory_app`"
        );
        assert!(
            ddl.contains("NOSUPERUSER"),
            "role `memory_app` must be explicitly NOSUPERUSER"
        );

        // 2. Every single one of the 16 tables must have ENABLE + FORCE RLS + tenant_isolation policy.
        assert_eq!(ALL_TENANT_TABLES.len(), 16);
        for table in ALL_TENANT_TABLES {
            let create_stmt = format!("CREATE TABLE IF NOT EXISTS {table}");
            assert!(
                ddl.contains(&create_stmt),
                "missing table definition for `{table}`"
            );

            let enable_rls = format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;");
            let force_rls = format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY;");
            let policy = format!(
                "CREATE POLICY tenant_isolation ON {table} USING (tenant_id = current_setting('memory.tenant_id')) WITH CHECK (tenant_id = current_setting('memory.tenant_id'));"
            );

            assert!(
                ddl.contains(&enable_rls),
                "missing `{enable_rls}` for table `{table}`"
            );
            assert!(
                ddl.contains(&force_rls),
                "missing `{force_rls}` for table `{table}`"
            );
            assert!(
                ddl.contains(&policy),
                "missing exact tenant_isolation policy for table `{table}`"
            );
        }

        // 3. Least-privilege grants: zero DELETE grants anywhere, and audit_chain is strictly SELECT+INSERT.
        assert!(
            !ddl.contains("GRANT DELETE") && !ddl.contains(", DELETE"),
            "memory_app must never be granted DELETE on any table"
        );
        assert!(
            ddl.contains("GRANT SELECT, INSERT ON audit_chain TO memory_app;"),
            "audit_chain must grant SELECT, INSERT to memory_app"
        );
        assert!(
            !ddl.contains("GRANT SELECT, INSERT, UPDATE ON audit_chain")
                && !ddl.contains("GRANT UPDATE ON audit_chain"),
            "audit_chain must remain strictly append-only (zero UPDATE)"
        );
        assert!(
            ddl.contains("GRANT UPDATE (details_json, erased) ON experience_log TO memory_app;"),
            "experience_log must restrict UPDATE strictly to erasure scrubbing columns"
        );
    }

    #[tokio::test]
    async fn postgres_rls_integration_two_tenant_isolation_when_configured() {
        let Ok(url) = std::env::var("GEOMETERDB_TEST_POSTGRES_URL") else {
            // Skipped when live Postgres is not configured in local environment.
            return;
        };

        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("connect to GEOMETERDB_TEST_POSTGRES_URL");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        apply_postgres_migrations(&client)
            .await
            .expect("apply postgres RLS migrations");

        let store = PostgresStore::new(client);
        let run_tag = uuid::Uuid::new_v4().simple().to_string();
        let tenant_a = format!("tenant_a_{run_tag}");
        let tenant_b = format!("tenant_b_{run_tag}");

        let fact_a = StoredFact {
            tenant_id: tenant_a.clone(),
            fact_id: format!("fact_{run_tag}"),
            plane: EpistemicPlane::World,
            entity_id: "ent_policy".into(),
            predicate: "policy.refund_cap".into(),
            value_json: Some(json!(250)),
            value_cipher: None,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::Internal,
            subject_id: None,
            branch_prefix_hex: Some("00".into()),
            episode_id: None,
            episode_sha256: None,
            span_start: None,
            span_end: None,
            extractor_id: None,
            confidence: 1.0,
            valid_from: 100,
            valid_to: INFINITY_TS,
            recorded_at: 100,
            superseded_at: INFINITY_TS,
            fact_digest: "aa".repeat(32),
            erased: false,
        };
        store.insert_fact(&fact_a).await.expect("insert tenant A fact");

        let a_seen = store
            .query_facts(&tenant_a, &FactQueryFilter::live(200))
            .await
            .expect("query tenant A");
        assert_eq!(a_seen.len(), 1);
        assert_eq!(a_seen[0].fact_id, fact_a.fact_id);

        let b_seen = store
            .query_facts(&tenant_b, &FactQueryFilter::live(200))
            .await
            .expect("query tenant B");
        assert!(b_seen.is_empty(), "tenant B must see zero rows from tenant A");
    }
}
