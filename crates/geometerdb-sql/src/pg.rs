// Purpose: Production PostgreSQL Row-Level Security (RLS) store with rustls TLS, bounded async pooling, auto-reconnect, and transaction-local `set_config('memory.tenant_id', $1, true)`.
// Architectural layer: crates/geometerdb-sql (PostgreSQL RLS persistence backend).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use geometerdb_core::bitemporal::{validate_window, BitemporalError, INFINITY_TS};
use geometerdb_core::incremental_snapshot::{
    bucket_index_for_fact_id, compute_bucket_digest, compute_incremental_snapshot_root,
    empty_bucket_digest, SNAPSHOT_BUCKET_COUNT,
};
use geometerdb_core::receipt::receipt_envelope_hash;
use geometerdb_core::task::{MergeDisposition, TaskStatus};
use serde_json::Value;
use tokio::sync::{Mutex, MutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row, Transaction};

use crate::models::{
    action_outcome_as_str, action_outcome_from_str, authority_from_i64, clock_source_from_opt_json,
    clock_source_to_opt_json, conditional_write_as_str, conditional_write_from_str, effect_as_str,
    effect_from_str, i64_to_u64, json_contains_subject_id, merge_disposition_as_str,
    merge_disposition_from_str, opt_i64_to_u64, opt_u64_to_i64, plane_from_str,
    prepared_action_matches_intent, sensitivity_from_i64, task_status_as_str, task_status_from_str,
    u64_to_i64, validate_audit_prev_hash, ActionCommitTxOutcome, ActionReconcileTxOutcome,
    AuditChainEntry, FactQueryFilter, PostgresPoolConfig, PostgresPoolStats, PostgresSslMode,
    PreparedActionStatus, QuarantineItem, QuarantineKind, QuarantineStatus, ScopedFactQuery,
    SnapshotState, StoreError, StoredAclGrant, StoredActionCommit, StoredAgentTask, StoredEdge,
    StoredEntity, StoredEpisode, StoredExperience, StoredFact, StoredPreparedAction,
    StoredTaskProposal, StoredTaxonomy, SubjectKeyRecord, SubjectKeyStatus, SubjectResidualCounts,
    TaskMergeItemWrite, TenantFreshnessToken,
};
use crate::pg_tls::{parse_postgres_url_tls, RustlsMakeTlsConnect};
use crate::schema::POSTGRES_MIGRATIONS;
use crate::store::GeometerSqlStore;

fn pg_current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Apply all pending ordered, versioned PostgreSQL schema and mandatory `FORCE ROW LEVEL SECURITY`
/// migrations (`POSTGRES_MIGRATIONS`). Must be executed by the migration/owner role.
pub async fn apply_postgres_migrations(client: &Client) -> Result<(), StoreError> {
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
               version INTEGER PRIMARY KEY,
               name TEXT NOT NULL,
               applied_at_ms BIGINT NOT NULL
             );",
        )
        .await?;

    let rows = client
        .query(
            "SELECT version FROM schema_migrations ORDER BY version ASC",
            &[],
        )
        .await?;
    let mut applied: BTreeSet<i32> = BTreeSet::new();
    for row in rows {
        let ver: i32 = row.get(0);
        applied.insert(ver);
    }

    for &(version, name, sql) in POSTGRES_MIGRATIONS {
        if applied.contains(&version) {
            continue;
        }
        client.batch_execute(sql).await?;
        let now_ms = pg_current_unix_ms();
        client
            .execute(
                "INSERT INTO schema_migrations (version, name, applied_at_ms)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (version) DO NOTHING",
                &[&version, &name, &now_ms],
            )
            .await?;
    }

    client
        .batch_execute("GRANT SELECT ON schema_migrations TO memory_app;")
        .await?;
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

/// Internal bounded PostgreSQL connection pool state with TLS connector and reconnect counters.
struct PostgresPoolInner {
    pg_config: tokio_postgres::Config,
    tls_connector: Option<RustlsMakeTlsConnect>,
    ssl_mode: PostgresSslMode,
    max_connections: usize,
    connect_timeout: Duration,
    acquire_timeout: Duration,
    semaphore: Arc<Semaphore>,
    idle: parking_lot::Mutex<Vec<Client>>,
    in_use: AtomicUsize,
    total_connects: AtomicU64,
    total_reconnects: AtomicU64,
}

impl PostgresPoolInner {
    async fn connect_single_client(&self, is_reconnect: bool) -> Result<Client, StoreError> {
        let client = if let Some(ref connector) = self.tls_connector {
            let (client, connection) = tokio::time::timeout(
                self.connect_timeout,
                self.pg_config.connect(connector.clone()),
            )
            .await
            .map_err(|_| {
                StoreError::Pool(format!(
                    "postgres TLS connection timed out after {}ms",
                    self.connect_timeout.as_millis()
                ))
            })??;
            tokio::spawn(async move {
                if let Err(err) = connection.await {
                    tracing::warn!(error = %err, "postgres TLS connection task terminated");
                }
            });
            client
        } else {
            let (client, connection) = tokio::time::timeout(
                self.connect_timeout,
                self.pg_config.connect(tokio_postgres::NoTls),
            )
            .await
            .map_err(|_| {
                StoreError::Pool(format!(
                    "postgres connection timed out after {}ms",
                    self.connect_timeout.as_millis()
                ))
            })??;
            tokio::spawn(async move {
                if let Err(err) = connection.await {
                    tracing::warn!(error = %err, "postgres connection task terminated");
                }
            });
            client
        };

        self.total_connects.fetch_add(1, Ordering::AcqRel);
        if is_reconnect {
            self.total_reconnects.fetch_add(1, Ordering::AcqRel);
        }
        Ok(client)
    }

    async fn acquire(self: &Arc<Self>) -> Result<PooledConn, StoreError> {
        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| {
            StoreError::Pool(format!(
                "timed out after {}ms waiting for a postgres connection (max_connections={})",
                self.acquire_timeout.as_millis(),
                self.max_connections
            ))
        })?
        .map_err(|_| StoreError::Pool("postgres connection pool semaphore closed".into()))?;

        let mut discarded_dead = false;
        let existing = {
            let mut idle = self.idle.lock();
            let mut found = None;
            while let Some(client) = idle.pop() {
                if !client.is_closed() {
                    found = Some(client);
                    break;
                }
                discarded_dead = true;
            }
            found
        };

        let client = match existing {
            Some(c) => c,
            None => self.connect_single_client(discarded_dead).await?,
        };

        self.in_use.fetch_add(1, Ordering::AcqRel);
        Ok(PooledConn {
            pool: Arc::clone(self),
            client: Some(client),
            _permit: permit,
            discarded: false,
        })
    }

    async fn acquire_fresh_reconnect(self: &Arc<Self>) -> Result<PooledConn, StoreError> {
        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| {
            StoreError::Pool(format!(
                "timed out after {}ms waiting for a postgres reconnect slot (max_connections={})",
                self.acquire_timeout.as_millis(),
                self.max_connections
            ))
        })?
        .map_err(|_| StoreError::Pool("postgres connection pool semaphore closed".into()))?;

        let client = self.connect_single_client(true).await?;
        self.in_use.fetch_add(1, Ordering::AcqRel);
        Ok(PooledConn {
            pool: Arc::clone(self),
            client: Some(client),
            _permit: permit,
            discarded: false,
        })
    }

    fn stats(&self) -> PostgresPoolStats {
        PostgresPoolStats {
            max_connections: self.max_connections,
            idle_connections: self.idle.lock().len(),
            in_use_connections: self.in_use.load(Ordering::Acquire),
            total_connects: self.total_connects.load(Ordering::Acquire),
            total_reconnects: self.total_reconnects.load(Ordering::Acquire),
            ssl_mode: self.ssl_mode.as_str().to_string(),
        }
    }
}

/// RAII guard for a checked-out pooled PostgreSQL client. Returns live clients synchronously on drop.
struct PooledConn {
    pool: Arc<PostgresPoolInner>,
    client: Option<Client>,
    _permit: OwnedSemaphorePermit,
    discarded: bool,
}

impl PooledConn {
    fn client(&self) -> &Client {
        self.client
            .as_ref()
            .expect("PooledConn client alive until drop")
    }

    fn client_mut(&mut self) -> &mut Client {
        self.client
            .as_mut()
            .expect("PooledConn client alive until drop")
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            if !self.discarded && !client.is_closed() {
                self.pool.idle.lock().push(client);
            }
        }
        self.pool.in_use.fetch_sub(1, Ordering::AcqRel);
    }
}

enum PoolBackend {
    Pooled(Arc<PostgresPoolInner>),
    SingleClient(Arc<Mutex<Client>>),
}

enum AcquiredConn<'a> {
    Pooled(PooledConn),
    Single(MutexGuard<'a, Client>),
}

impl<'a> AcquiredConn<'a> {
    fn client(&self) -> &Client {
        match self {
            Self::Pooled(conn) => conn.client(),
            Self::Single(guard) => guard,
        }
    }

    fn client_mut(&mut self) -> &mut Client {
        match self {
            Self::Pooled(conn) => conn.client_mut(),
            Self::Single(guard) => guard,
        }
    }

    fn discard(&mut self) {
        if let Self::Pooled(conn) = self {
            conn.discarded = true;
        }
    }
}

fn is_pg_connection_error(err: &tokio_postgres::Error, client_closed: bool) -> bool {
    if err.is_closed() || client_closed {
        return true;
    }
    err.code().is_some_and(|code| {
        matches!(
            code.code(),
            "57P01" // admin_shutdown (e.g. pg_terminate_backend)
                | "57P02" // crash_shutdown
                | "57P03" // cannot_connect_now
                | "08000" // connection_exception
                | "08003" // connection_does_not_exist
                | "08006" // connection_failure
        )
    })
}

/// Open a PostgreSQL transaction on a pooled (or single) connection, retrying once with a fresh
/// connection if `BEGIN` fails because the idle connection was closed or terminated by the server.
macro_rules! with_pg_tx {
    ($self:expr, |$tx:ident| $body:block) => {{
        let mut __conn = $self.acquire().await?;
        let mut __attempt = 0u8;
        loop {
            let __err = match __conn.client_mut().transaction().await {
                Ok($tx) => break $body,
                Err(__err) => __err,
            };
            if __attempt == 0
                && $self.is_pooled()
                && is_pg_connection_error(&__err, __conn.client().is_closed())
            {
                __attempt = 1;
                __conn.discard();
                drop(__conn);
                __conn = $self.acquire_fresh_reconnect().await?;
                continue;
            }
            return Err(StoreError::Postgres(__err));
        }
    }};
}

/// Async PostgreSQL store enforcing transaction-local RLS tenant isolation on every operation,
/// with pure-Rust rustls TLS and bounded async connection pooling.
#[derive(Clone)]
pub struct PostgresStore {
    backend: PoolBackend,
}

impl Clone for PoolBackend {
    fn clone(&self) -> Self {
        match self {
            Self::Pooled(p) => Self::Pooled(Arc::clone(p)),
            Self::SingleClient(c) => Self::SingleClient(Arc::clone(c)),
        }
    }
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStore")
            .field("pool_stats", &self.pool_stats())
            .finish()
    }
}

impl PostgresStore {
    /// Connect to PostgreSQL with default bounded pooling and TLS configuration.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        Self::connect_with_config(url, PostgresPoolConfig::default()).await
    }

    /// Connect to PostgreSQL with explicit pool and TLS configuration, eagerly validating
    /// one initial connection before returning.
    pub async fn connect_with_config(
        url: &str,
        config: PostgresPoolConfig,
    ) -> Result<Self, StoreError> {
        let parsed_tls =
            parse_postgres_url_tls(url, config.ssl_mode, config.ca_cert_path.as_deref())?;
        let mut pg_config: tokio_postgres::Config = parsed_tls.sanitized_url.parse()?;
        let connect_timeout = Duration::from_millis(config.connect_timeout_ms.max(1));
        let acquire_timeout = Duration::from_millis(config.acquire_timeout_ms.max(1));
        pg_config.connect_timeout(connect_timeout);
        pg_config.ssl_mode(match parsed_tls.ssl_mode {
            PostgresSslMode::Disable => tokio_postgres::config::SslMode::Disable,
            PostgresSslMode::Prefer => tokio_postgres::config::SslMode::Prefer,
            PostgresSslMode::Require
            | PostgresSslMode::VerifyCa
            | PostgresSslMode::VerifyFull => tokio_postgres::config::SslMode::Require,
        });

        let tls_connector = RustlsMakeTlsConnect::from_ssl_mode(
            parsed_tls.ssl_mode,
            parsed_tls.ca_cert_path.as_deref(),
        )?;
        let max_connections = config.max_connections.clamp(1, 128);

        let pool = Arc::new(PostgresPoolInner {
            pg_config,
            tls_connector,
            ssl_mode: parsed_tls.ssl_mode,
            max_connections,
            connect_timeout,
            acquire_timeout,
            semaphore: Arc::new(Semaphore::new(max_connections)),
            idle: parking_lot::Mutex::new(Vec::with_capacity(max_connections)),
            in_use: AtomicUsize::new(0),
            total_connects: AtomicU64::new(0),
            total_reconnects: AtomicU64::new(0),
        });

        let initial_client = pool.connect_single_client(false).await?;
        pool.idle.lock().push(initial_client);

        Ok(Self {
            backend: PoolBackend::Pooled(pool),
        })
    }

    /// Wrap a connected `tokio_postgres::Client` (connected as non-owner role `memory_app`).
    pub fn new(client: Client) -> Self {
        Self {
            backend: PoolBackend::SingleClient(Arc::new(Mutex::new(client))),
        }
    }

    /// Wrap an existing shared mutex-guarded `tokio_postgres::Client`.
    pub fn from_shared(client: Arc<Mutex<Client>>) -> Self {
        Self {
            backend: PoolBackend::SingleClient(client),
        }
    }

    /// Return live connection pool statistics (or single-client stats when wrapped externally).
    pub fn pool_stats(&self) -> PostgresPoolStats {
        match &self.backend {
            PoolBackend::Pooled(pool) => pool.stats(),
            PoolBackend::SingleClient(_) => PostgresPoolStats {
                max_connections: 1,
                idle_connections: 0,
                in_use_connections: 1,
                total_connects: 1,
                total_reconnects: 0,
                ssl_mode: "external".to_string(),
            },
        }
    }

    fn is_pooled(&self) -> bool {
        matches!(self.backend, PoolBackend::Pooled(_))
    }

    async fn acquire(&self) -> Result<AcquiredConn<'_>, StoreError> {
        match &self.backend {
            PoolBackend::Pooled(pool) => Ok(AcquiredConn::Pooled(pool.acquire().await?)),
            PoolBackend::SingleClient(client) => Ok(AcquiredConn::Single(client.lock().await)),
        }
    }

    async fn acquire_fresh_reconnect(&self) -> Result<AcquiredConn<'_>, StoreError> {
        match &self.backend {
            PoolBackend::Pooled(pool) => {
                Ok(AcquiredConn::Pooled(pool.acquire_fresh_reconnect().await?))
            }
            PoolBackend::SingleClient(client) => Ok(AcquiredConn::Single(client.lock().await)),
        }
    }

    /// Apply the idempotent PostgreSQL schema and `FORCE ROW LEVEL SECURITY` migration.
    pub async fn apply_migrations(&self) -> Result<(), StoreError> {
        let conn = self.acquire().await?;
        apply_postgres_migrations(conn.client()).await
    }

    /// Return `true` if the core GeometerDB tables (including `prepared_actions`) are already present.
    pub async fn schema_is_initialized(&self) -> Result<bool, StoreError> {
        let mut conn = self.acquire().await?;
        let mut attempt = 0u8;
        loop {
            let res = conn
                .client()
                .query_one(
                    "SELECT to_regclass('public.prepared_actions') IS NOT NULL",
                    &[],
                )
                .await;
            match res {
                Ok(row) => return Ok(row.get(0)),
                Err(err)
                    if attempt == 0
                        && self.is_pooled()
                        && is_pg_connection_error(&err, conn.client().is_closed()) =>
                {
                    attempt = 1;
                    conn.discard();
                    drop(conn);
                    conn = self.acquire_fresh_reconnect().await?;
                }
                Err(err) => return Err(StoreError::Postgres(err)),
            }
        }
    }

    /// Return the highest applied schema version recorded in `schema_migrations`, or `0`
    /// if `schema_migrations` does not exist yet.
    pub async fn current_schema_version(&self) -> Result<i32, StoreError> {
        let mut conn = self.acquire().await?;
        let mut attempt = 0u8;
        loop {
            let exists_res = conn
                .client()
                .query_one(
                    "SELECT to_regclass('public.schema_migrations') IS NOT NULL",
                    &[],
                )
                .await;
            let exists_row = match exists_res {
                Ok(row) => row,
                Err(err)
                    if attempt == 0
                        && self.is_pooled()
                        && is_pg_connection_error(&err, conn.client().is_closed()) =>
                {
                    attempt = 1;
                    conn.discard();
                    drop(conn);
                    conn = self.acquire_fresh_reconnect().await?;
                    continue;
                }
                Err(err) => return Err(StoreError::Postgres(err)),
            };
            let exists: bool = exists_row.get(0);
            if !exists {
                return Ok(0);
            }
            let ver_row = conn
                .client()
                .query_one(
                    "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                    &[],
                )
                .await?;
            return Ok(ver_row.get(0));
        }
    }

    // -----------------------------------------------------------------------
    // 1. Taxonomies
    // -----------------------------------------------------------------------

    pub async fn save_taxonomy(&self, record: &StoredTaxonomy) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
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
            apply_pg_snapshot_delta(&tx, &record.tenant_id, &[], &[], record.created_at).await?;
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn get_latest_taxonomy(
        &self,
        tenant_id: &str,
    ) -> Result<Option<StoredTaxonomy>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    // -----------------------------------------------------------------------
    // 2. ACL Grants
    // -----------------------------------------------------------------------

    pub async fn upsert_acl_grant(&self, grant: &StoredAclGrant) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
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
            bump_pg_acl_revision(
                &tx,
                &grant.tenant_id,
                grant.revoked_at.unwrap_or(grant.created_at),
            )
            .await?;
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn revoke_acl_grant(
        &self,
        tenant_id: &str,
        rule_id: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let changed = tx
                .execute(
                    "UPDATE acl_grants
                     SET revoked_at = $1
                     WHERE tenant_id = $2 AND rule_id = $3 AND revoked_at IS NULL",
                    &[&revoked_at, &tenant_id, &rule_id],
                )
                .await?;
            if changed > 0 {
                bump_pg_acl_revision(&tx, tenant_id, revoked_at).await?;
            }
            tx.commit().await?;
            Ok(changed > 0)
        })
    }

    pub async fn list_acl_grants(
        &self,
        tenant_id: &str,
        principal_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<StoredAclGrant>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let mut sql = String::from(
                "SELECT tenant_id, rule_id, principal_id, branch_prefix_hex, branch_label,
                        effect, max_sensitivity, operations_json, roles_json,
                        allowed_planes_json, allowed_blocks_json, subject_scope,
                        revoked_at, created_at
                 FROM acl_grants
                 WHERE tenant_id = $1",
            );
            let mut params: Vec<Box<dyn ToSql + Sync + Send>> =
                vec![Box::new(tenant_id.to_string())];
            if let Some(pid) = principal_id {
                params.push(Box::new(pid.to_string()));
                sql.push_str(&format!(" AND principal_id = ${}", params.len()));
            }
            if !include_revoked {
                sql.push_str(" AND revoked_at IS NULL");
            }
            sql.push_str(" ORDER BY created_at ASC, rule_id ASC");

            let refs: Vec<&(dyn ToSql + Sync)> = params
                .iter()
                .map(|b| b.as_ref() as &(dyn ToSql + Sync))
                .collect();
            let rows = tx.query(&sql, &refs).await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_acl_grant).collect()
        })
    }

    // -----------------------------------------------------------------------
    // 3. Entities
    // -----------------------------------------------------------------------

    pub async fn upsert_entity(&self, entity: &StoredEntity) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn get_entity(
        &self,
        tenant_id: &str,
        entity_id: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn list_entities(&self, tenant_id: &str) -> Result<Vec<StoredEntity>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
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
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, &fact.tenant_id).await?;

            insert_pg_fact_tx(&tx, fact, false).await?;
            if !fact.erased && fact.superseded_at == INFINITY_TS {
                apply_pg_snapshot_delta(
                    &tx,
                    &fact.tenant_id,
                    &[(&fact.fact_id, &fact.fact_digest)],
                    &[],
                    fact.recorded_at,
                )
                .await?;
            }
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn supersede_fact(
        &self,
        tenant_id: &str,
        fact_id: &str,
        superseded_at: i64,
    ) -> Result<bool, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let existing = tx
                .query_opt(
                    "SELECT recorded_at, superseded_at, erased FROM facts_eavt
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
            let erased: bool = row.get(2);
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
            if changed > 0 && !erased {
                apply_pg_snapshot_delta(&tx, tenant_id, &[], &[fact_id], superseded_at).await?;
            }
            tx.commit().await?;
            Ok(changed > 0)
        })
    }

    pub async fn get_active_world_fact(
        &self,
        tenant_id: &str,
        entity_id: &str,
        predicate: &str,
        as_of: i64,
    ) -> Result<Option<StoredFact>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let row_opt = tx
                .query_opt(
                    "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                            authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            episode_id, episode_sha256, span_start, span_end, extractor_id,
                            confidence, valid_from, valid_to, recorded_at, superseded_at,
                            fact_digest, erased, search_text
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
        })
    }

    async fn fact_history(&self, tenant_id: &str, limit: u32) -> Result<Vec<StoredFact>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let rows = tx
                .query(
                    "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                            authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            episode_id, episode_sha256, span_start, span_end, extractor_id,
                            confidence, valid_from, valid_to, recorded_at, superseded_at,
                            fact_digest, erased, search_text
                     FROM facts_eavt
                     WHERE tenant_id = $1 AND erased = FALSE
                     ORDER BY recorded_at DESC, fact_id ASC LIMIT $2",
                    &[&tenant_id, &i64::from(limit)],
                )
                .await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_fact).collect()
        })
    }

    pub async fn query_facts(
        &self,
        tenant_id: &str,
        filter: &FactQueryFilter,
    ) -> Result<Vec<StoredFact>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let mut sql = String::from(
                "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                        authority_tier, sensitivity, subject_id, branch_prefix_hex,
                        episode_id, episode_sha256, span_start, span_end, extractor_id,
                        confidence, valid_from, valid_to, recorded_at, superseded_at,
                        fact_digest, erased, search_text
                 FROM facts_eavt
                 WHERE tenant_id = $1 AND erased = FALSE
                   AND valid_from <= $2 AND $2 < valid_to",
            );
            let mut params: Vec<Box<dyn ToSql + Sync + Send>> = vec![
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
                    sql.push_str(&format!(
                        " AND recorded_at <= ${idx} AND ${idx} < superseded_at"
                    ));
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

            let refs: Vec<&(dyn ToSql + Sync)> = params
                .iter()
                .map(|b| b.as_ref() as &(dyn ToSql + Sync))
                .collect();
            let rows = tx.query(&sql, &refs).await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_fact).collect()
        })
    }

    // -----------------------------------------------------------------------
    // 5. Associative Edges
    // -----------------------------------------------------------------------

    pub async fn insert_edge(&self, edge: &StoredEdge) -> Result<(), StoreError> {
        validate_window(&edge.bitemporal_window())?;
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn list_edges(
        &self,
        tenant_id: &str,
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    // -----------------------------------------------------------------------
    // 6. Experience Log
    // -----------------------------------------------------------------------

    pub async fn append_experience(&self, exp: &StoredExperience) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn list_experience(
        &self,
        tenant_id: &str,
        session_or_agent: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredExperience>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    // -----------------------------------------------------------------------
    // 7. Episodes
    // -----------------------------------------------------------------------

    pub async fn insert_episode(&self, ep: &StoredEpisode) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn get_episode(
        &self,
        tenant_id: &str,
        episode_id: &str,
    ) -> Result<Option<StoredEpisode>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn list_episodes(&self, tenant_id: &str) -> Result<Vec<StoredEpisode>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    // -----------------------------------------------------------------------
    // 8. Quarantine
    // -----------------------------------------------------------------------

    pub async fn insert_quarantine(&self, item: &QuarantineItem) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, &item.tenant_id).await?;
            insert_pg_quarantine_tx(&tx, item, false).await?;
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn list_quarantine(
        &self,
        tenant_id: &str,
        status: Option<QuarantineStatus>,
    ) -> Result<Vec<QuarantineItem>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let rows = match status {
                None => {
                    tx.query(
                        "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                                proposed_fact_json, existing_fact_id, existing_value_json,
                                proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                                solely_semantic, episode_sha256, span_start, span_end,
                                extractor_id, branch_prefix_hex, created_at,
                                decided_at, decided_by, decision_note, subject_id, erased
                         FROM quarantine
                         WHERE tenant_id = $1 AND erased = FALSE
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
                                decided_at, decided_by, decision_note, subject_id, erased
                         FROM quarantine
                         WHERE tenant_id = $1 AND erased = FALSE AND status = $2
                         ORDER BY created_at DESC, quarantine_id ASC",
                        &[&tenant_id, &st_str],
                    )
                    .await?
                }
            };
            tx.commit().await?;
            rows.iter().map(decode_pg_quarantine).collect()
        })
    }

    pub async fn get_quarantine(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
    ) -> Result<Option<QuarantineItem>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row_opt = tx
                .query_opt(
                    "SELECT tenant_id, quarantine_id, kind, status, guard_code,
                            proposed_fact_json, existing_fact_id, existing_value_json,
                            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
                            solely_semantic, episode_sha256, span_start, span_end,
                            extractor_id, branch_prefix_hex, created_at,
                            decided_at, decided_by, decision_note, subject_id, erased
                     FROM quarantine
                     WHERE tenant_id = $1 AND quarantine_id = $2",
                    &[&tenant_id, &quarantine_id],
                )
                .await?;
            tx.commit().await?;
            row_opt.as_ref().map(decode_pg_quarantine).transpose()
        })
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
        with_pg_tx!(self, |tx| {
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
        })
    }

    // -----------------------------------------------------------------------
    // 9. Subject Keys & Cryptographic Erasure Purge
    // -----------------------------------------------------------------------

    pub async fn upsert_subject_key(&self, record: &SubjectKeyRecord) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn get_active_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<Option<SubjectKeyRecord>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn destroy_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
        destroyed_at: i64,
    ) -> Result<Option<u64>, StoreError> {
        with_pg_tx!(self, |tx| {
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
            emit_pg_invalidation_notify(&tx, tenant_id, "subject_key_destroyed", None).await;
            tx.commit().await?;
            Ok(Some(i64_to_u64(epoch_i64, "key_epoch")?))
        })
    }

    pub async fn list_destroyed_subjects(&self, tenant_id: &str) -> Result<Vec<String>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn purge_subject_records(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<u64, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let mut total: u64 = 0;

            // Capture live subject fact_ids before erasing so incremental snapshot buckets stay exact.
            let erased_live_rows = tx
                .query(
                    "SELECT fact_id, recorded_at FROM facts_eavt
                     WHERE tenant_id = $1 AND subject_id = $2
                       AND erased = FALSE AND superseded_at = $3",
                    &[&tenant_id, &subject_id, &INFINITY_TS],
                )
                .await?;
            let erased_live_fact_ids: Vec<(String, i64)> = erased_live_rows
                .into_iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1)))
                .collect();

            total += tx
                .execute(
                    "UPDATE facts_eavt
                     SET value_json = NULL, value_cipher = NULL, search_text = NULL, erased = TRUE
                     WHERE tenant_id = $1 AND subject_id = $2
                       AND (erased = FALSE OR value_json IS NOT NULL OR value_cipher IS NOT NULL OR search_text IS NOT NULL)",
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

            // Scrub task_proposals belonging to this subject or tasks delegated for this subject.
            total += tx
                .execute(
                    "UPDATE task_proposals
                     SET value_json = '\"[erased]\"', episode_sha256 = '', reason_code = 'erased', erased = TRUE
                     WHERE tenant_id = $1
                       AND (subject_id = $2 OR task_id IN (
                            SELECT task_id FROM agent_tasks
                            WHERE tenant_id = $1 AND delegated_subject_id = $2
                       ))
                       AND (erased = FALSE OR value_json != '\"[erased]\"' OR episode_sha256 != '' OR COALESCE(reason_code, '') != 'erased')",
                    &[&tenant_id, &subject_id],
                )
                .await?;

            // Scrub quarantine rows matching subject_id directly or via parsed JSON payload.
            let q_rows = tx
                .query(
                    "SELECT quarantine_id, subject_id, proposed_fact_json
                     FROM quarantine
                     WHERE tenant_id = $1
                       AND (erased = FALSE OR proposed_fact_json != '{\"erased\":true}' OR existing_value_json IS NOT NULL)",
                    &[&tenant_id],
                )
                .await?;
            for row in q_rows {
                let qid: String = row.get(0);
                let row_sub: Option<String> = row.get(1);
                let raw_json: String = row.get(2);
                let matched = row_sub.as_deref() == Some(subject_id)
                    || serde_json::from_str::<Value>(&raw_json)
                        .ok()
                        .is_some_and(|val| json_contains_subject_id(&val, subject_id));
                if matched {
                    total += tx
                        .execute(
                            "UPDATE quarantine
                             SET proposed_fact_json = '{\"erased\":true}', existing_value_json = NULL, erased = TRUE
                             WHERE tenant_id = $1 AND quarantine_id = $2",
                            &[&tenant_id, &qid],
                        )
                        .await?;
                }
            }

            // Scrub prepared_actions delegated to this subject.
            total += tx
                .execute(
                    "UPDATE prepared_actions
                     SET preconditions_json = '[]',
                         context_envelope_json = NULL,
                         authorized_facts_json = NULL,
                         status = 'erased'
                     WHERE tenant_id = $1 AND delegated_subject_id = $2
                       AND (status != 'erased'
                            OR preconditions_json != '[]'
                            OR context_envelope_json IS NOT NULL
                            OR authorized_facts_json IS NOT NULL)",
                    &[&tenant_id, &subject_id],
                )
                .await?;

            if !erased_live_fact_ids.is_empty() {
                let max_ts = erased_live_fact_ids
                    .iter()
                    .map(|(_, ts)| *ts)
                    .max()
                    .unwrap_or(0);
                let removed_refs: Vec<&str> = erased_live_fact_ids
                    .iter()
                    .map(|(fid, _)| fid.as_str())
                    .collect();
                apply_pg_snapshot_delta(&tx, tenant_id, &[], &removed_refs, max_ts).await?;
            } else if total > 0 {
                emit_pg_invalidation_notify(&tx, tenant_id, "subject_purged", None).await;
            }

            tx.commit().await?;
            Ok(total)
        })
    }

    pub async fn count_subject_residual_payloads(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<SubjectResidualCounts, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let facts: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM facts_eavt
                     WHERE tenant_id = $1 AND subject_id = $2
                       AND (erased = FALSE OR value_json IS NOT NULL OR value_cipher IS NOT NULL OR search_text IS NOT NULL)",
                    &[&tenant_id, &subject_id],
                )
                .await?
                .get(0);

            let edges: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM associative_edges
                     WHERE tenant_id = $1 AND subject_id = $2 AND erased = FALSE",
                    &[&tenant_id, &subject_id],
                )
                .await?
                .get(0);

            let experience: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM experience_log
                     WHERE tenant_id = $1 AND subject_id = $2
                       AND (erased = FALSE OR details_json IS NOT NULL)",
                    &[&tenant_id, &subject_id],
                )
                .await?
                .get(0);

            let ep_rows = tx
                .query(
                    "SELECT subject_ids_json FROM episodes
                     WHERE tenant_id = $1
                       AND (erased = FALSE OR content_text IS NOT NULL OR content_cipher IS NOT NULL)",
                    &[&tenant_id],
                )
                .await?;
            let mut episodes: u64 = 0;
            for row in ep_rows {
                let raw_json: String = row.get(0);
                let subjects: Vec<String> = serde_json::from_str(&raw_json)?;
                if subjects.iter().any(|s| s == subject_id) {
                    episodes += 1;
                }
            }

            let task_proposals: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM task_proposals
                     WHERE tenant_id = $1
                       AND (subject_id = $2 OR task_id IN (
                            SELECT task_id FROM agent_tasks
                            WHERE tenant_id = $1 AND delegated_subject_id = $2
                       ))
                       AND (erased = FALSE OR value_json != '\"[erased]\"' OR episode_sha256 != '' OR COALESCE(reason_code, '') != 'erased')",
                    &[&tenant_id, &subject_id],
                )
                .await?
                .get(0);

            let q_rows = tx
                .query(
                    "SELECT subject_id, proposed_fact_json FROM quarantine
                     WHERE tenant_id = $1
                       AND (erased = FALSE OR proposed_fact_json != '{\"erased\":true}' OR existing_value_json IS NOT NULL)",
                    &[&tenant_id],
                )
                .await?;
            let mut quarantine: u64 = 0;
            for row in q_rows {
                let row_sub: Option<String> = row.get(0);
                let raw_json: String = row.get(1);
                let matched = row_sub.as_deref() == Some(subject_id)
                    || serde_json::from_str::<Value>(&raw_json)
                        .ok()
                        .is_some_and(|val| json_contains_subject_id(&val, subject_id));
                if matched {
                    quarantine += 1;
                }
            }

            let prepared_actions: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM prepared_actions
                     WHERE tenant_id = $1 AND delegated_subject_id = $2
                       AND (status != 'erased'
                            OR preconditions_json != '[]'
                            OR context_envelope_json IS NOT NULL
                            OR authorized_facts_json IS NOT NULL)",
                    &[&tenant_id, &subject_id],
                )
                .await?
                .get(0);

            tx.commit().await?;
            Ok(SubjectResidualCounts {
                facts: i64_to_u64(facts, "facts")?,
                edges: i64_to_u64(edges, "edges")?,
                experience: i64_to_u64(experience, "experience")?,
                episodes,
                task_proposals: i64_to_u64(task_proposals, "task_proposals")?,
                quarantine,
                prepared_actions: i64_to_u64(prepared_actions, "prepared_actions")?,
            })
        })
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
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            // Serialize per-tenant audit_chain seq increments across pooled connections & replicas.
            tx.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
                &[&tenant_id],
            )
            .await?;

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
        })
    }

    pub async fn latest_audit_hash(&self, tenant_id: &str) -> Result<Option<String>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn list_audit_chain(&self, tenant_id: &str) -> Result<Vec<AuditChainEntry>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    pub async fn get_receipt_by_id(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<AuditChainEntry>, StoreError> {
        with_pg_tx!(self, |tx| {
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
        })
    }

    // -----------------------------------------------------------------------
    // 11. Scoped Reads, Incremental Snapshots & Monotonic ACL Revision
    // -----------------------------------------------------------------------

    pub async fn get_fact_by_id(
        &self,
        tenant_id: &str,
        fact_id: &str,
    ) -> Result<Option<StoredFact>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row_opt = tx
                .query_opt(
                    "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                            authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            episode_id, episode_sha256, span_start, span_end, extractor_id,
                            confidence, valid_from, valid_to, recorded_at, superseded_at,
                            fact_digest, erased, search_text
                     FROM facts_eavt
                     WHERE tenant_id = $1 AND fact_id = $2",
                    &[&tenant_id, &fact_id],
                )
                .await?;
            tx.commit().await?;
            row_opt.as_ref().map(decode_pg_fact).transpose()
        })
    }

    pub async fn query_facts_scoped(
        &self,
        tenant_id: &str,
        filter: &ScopedFactQuery,
    ) -> Result<Vec<StoredFact>, StoreError> {
        let mut out = with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            // Split `(subject_id = $N)` and `(subject_id IS NULL)` into two O(log N) indexed seeks
            // so Postgres uses `idx_facts_eavt_tenant_subject_time` and `idx_facts_eavt_tenant_global_policy`.
            let combined = match (&filter.subject_id, filter.include_global_policies) {
                (Some(sub), true) => {
                    let mut combined =
                        run_pg_scoped_arm(&tx, tenant_id, filter, Some(Some(sub.as_str()))).await?;
                    combined.extend(run_pg_scoped_arm(&tx, tenant_id, filter, Some(None)).await?);
                    combined
                }
                (Some(sub), false) => {
                    run_pg_scoped_arm(&tx, tenant_id, filter, Some(Some(sub.as_str()))).await?
                }
                (None, _) => run_pg_scoped_arm(&tx, tenant_id, filter, None).await?,
            };
            tx.commit().await?;
            Ok::<Vec<StoredFact>, StoreError>(combined)
        })?;

        out.sort_by(|a, b| {
            b.authority_tier
                .rank()
                .cmp(&a.authority_tier.rank())
                .then_with(|| b.recorded_at.cmp(&a.recorded_at))
                .then_with(|| a.fact_id.cmp(&b.fact_id))
        });
        Ok(out)
    }

    pub async fn get_entities_by_ids(
        &self,
        tenant_id: &str,
        entity_ids: &[String],
    ) -> Result<Vec<StoredEntity>, StoreError> {
        if entity_ids.is_empty() {
            return Ok(Vec::new());
        }
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let mut out = Vec::new();
            for chunk in entity_ids.chunks(256) {
                let mut params: Vec<Box<dyn ToSql + Sync + Send>> =
                    Vec::with_capacity(chunk.len() + 1);
                params.push(Box::new(tenant_id.to_string()));
                let mut placeholders = Vec::with_capacity(chunk.len());
                for eid in chunk {
                    params.push(Box::new(eid.clone()));
                    placeholders.push(format!("${}", params.len()));
                }
                let sql = format!(
                    "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                            taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                     FROM entities
                     WHERE tenant_id = $1 AND entity_id IN ({})
                     ORDER BY entity_id ASC",
                    placeholders.join(", ")
                );
                let refs: Vec<&(dyn ToSql + Sync)> = params
                    .iter()
                    .map(|b| b.as_ref() as &(dyn ToSql + Sync))
                    .collect();
                let rows = tx.query(&sql, &refs).await?;
                for row in &rows {
                    out.push(decode_pg_entity(row)?);
                }
            }
            tx.commit().await?;
            Ok(out)
        })
    }

    pub async fn list_entities_in_branch_ranges(
        &self,
        tenant_id: &str,
        ranges: &[(String, String)],
        include_unbranched: bool,
    ) -> Result<Vec<StoredEntity>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let mut sql = String::from(
                "SELECT tenant_id, entity_id, canonical_name, aliases_json,
                        taxonomy_node_uuid, branch_prefix_hex, entity_kind, created_at
                 FROM entities
                 WHERE tenant_id = $1",
            );
            let mut params: Vec<Box<dyn ToSql + Sync + Send>> =
                vec![Box::new(tenant_id.to_string())];
            if !ranges.is_empty() {
                let mut clauses = Vec::with_capacity(ranges.len() + 1);
                for (lo, hi) in ranges {
                    params.push(Box::new(lo.clone()));
                    let lo_idx = params.len();
                    params.push(Box::new(hi.clone()));
                    let hi_idx = params.len();
                    clauses.push(format!(
                        "(branch_prefix_hex >= ${lo_idx} AND branch_prefix_hex < ${hi_idx})"
                    ));
                }
                if include_unbranched {
                    clauses.push("branch_prefix_hex IS NULL".to_string());
                }
                sql.push_str(&format!(" AND ({})", clauses.join(" OR ")));
            } else if !include_unbranched {
                sql.push_str(" AND branch_prefix_hex IS NOT NULL");
            }
            sql.push_str(" ORDER BY entity_id ASC");

            let refs: Vec<&(dyn ToSql + Sync)> = params
                .iter()
                .map(|b| b.as_ref() as &(dyn ToSql + Sync))
                .collect();
            let rows = tx.query(&sql, &refs).await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_entity).collect()
        })
    }

    pub async fn list_edges_for_entities(
        &self,
        tenant_id: &str,
        seed_entity_ids: &[String],
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        if seed_entity_ids.is_empty() {
            return Ok(Vec::new());
        }
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let mut seen: BTreeSet<String> = BTreeSet::new();
            let mut out = Vec::new();
            for chunk in seed_entity_ids.chunks(128) {
                let mut params: Vec<Box<dyn ToSql + Sync + Send>> =
                    Vec::with_capacity(chunk.len() + 4);
                params.push(Box::new(tenant_id.to_string()));
                params.push(Box::new(as_of));
                let mut placeholders = Vec::with_capacity(chunk.len());
                for eid in chunk {
                    params.push(Box::new(eid.clone()));
                    placeholders.push(format!("${}", params.len()));
                }
                let in_list = placeholders.join(", ");
                let mut sql = format!(
                    "SELECT tenant_id, edge_id, src_entity_id, dst_entity_id, relation, weight,
                            fact_id, plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            valid_from, valid_to, recorded_at, superseded_at, erased
                     FROM associative_edges
                     WHERE tenant_id = $1 AND erased = FALSE
                       AND valid_from <= $2 AND $2 < valid_to
                       AND (src_entity_id IN ({in_list}) OR dst_entity_id IN ({in_list}))"
                );
                match recorded_as_of {
                    None => {
                        params.push(Box::new(INFINITY_TS));
                        sql.push_str(&format!(" AND superseded_at = ${}", params.len()));
                    }
                    Some(rec) => {
                        params.push(Box::new(rec));
                        let rec_idx = params.len();
                        sql.push_str(&format!(
                            " AND recorded_at <= ${rec_idx} AND ${rec_idx} < superseded_at"
                        ));
                    }
                }
                sql.push_str(" ORDER BY edge_id ASC");
                let refs: Vec<&(dyn ToSql + Sync)> = params
                    .iter()
                    .map(|b| b.as_ref() as &(dyn ToSql + Sync))
                    .collect();
                let rows = tx.query(&sql, &refs).await?;
                for row in &rows {
                    let edge = decode_pg_edge(row)?;
                    if seen.insert(edge.edge_id.clone()) {
                        out.push(edge);
                    }
                }
            }
            tx.commit().await?;
            Ok(out)
        })
    }

    pub async fn get_acl_revision(&self, tenant_id: &str) -> Result<u64, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row_opt = tx
                .query_opt(
                    "SELECT acl_revision FROM acl_revisions WHERE tenant_id = $1",
                    &[&tenant_id],
                )
                .await?;
            tx.commit().await?;
            match row_opt {
                None => Ok(0),
                Some(row) => {
                    let v: i64 = row.get(0);
                    i64_to_u64(v, "acl_revision")
                }
            }
        })
    }

    pub async fn get_current_snapshot(
        &self,
        tenant_id: &str,
    ) -> Result<Option<SnapshotState>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row_opt = tx
                .query_opt(
                    "SELECT tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
                            active_fact_count, recorded_at
                     FROM snapshot_log
                     WHERE tenant_id = $1
                     ORDER BY snapshot_seq DESC
                     LIMIT 1",
                    &[&tenant_id],
                )
                .await?;
            tx.commit().await?;
            match row_opt {
                None => Ok(None),
                Some(row) => {
                    let count: i64 = row.get(4);
                    Ok(Some(SnapshotState {
                        tenant_id: row.get(0),
                        snapshot_seq: row.get(1),
                        taxonomy_snapshot_id: row.get(2),
                        incremental_root: row.get(3),
                        active_fact_count: i64_to_u64(count, "active_fact_count")?,
                        updated_at: row.get(5),
                    }))
                }
            }
        })
    }

    pub async fn get_snapshot_as_of(
        &self,
        tenant_id: &str,
        recorded_as_of: i64,
    ) -> Result<Option<SnapshotState>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row_opt = tx
                .query_opt(
                    "SELECT tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
                            active_fact_count, recorded_at
                     FROM snapshot_log
                     WHERE tenant_id = $1 AND recorded_at <= $2
                     ORDER BY recorded_at DESC, snapshot_seq DESC
                     LIMIT 1",
                    &[&tenant_id, &recorded_as_of],
                )
                .await?;
            tx.commit().await?;
            match row_opt {
                None => Ok(None),
                Some(row) => {
                    let count: i64 = row.get(4);
                    Ok(Some(SnapshotState {
                        tenant_id: row.get(0),
                        snapshot_seq: row.get(1),
                        taxonomy_snapshot_id: row.get(2),
                        incremental_root: row.get(3),
                        active_fact_count: i64_to_u64(count, "active_fact_count")?,
                        updated_at: row.get(5),
                    }))
                }
            }
        })
    }

    // -----------------------------------------------------------------------
    // 14. Action-Time Precondition Commit Ledger & Durable Prepared Actions
    // -----------------------------------------------------------------------

    pub async fn insert_action_commit(&self, commit: &StoredActionCommit) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, &commit.tenant_id).await?;
            insert_pg_action_commit_tx(&tx, commit).await?;
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn get_action_commit(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<StoredActionCommit>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let res = get_pg_action_commit_tx(&tx, tenant_id, receipt_id).await?;
            tx.commit().await?;
            Ok(res)
        })
    }

    pub async fn list_action_commits(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredActionCommit>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let lim = i64::try_from(limit)
                .map_err(|_| StoreError::InvalidData("limit exceeds i64::MAX".into()))?;
            let rows = tx
                .query(
                    "SELECT tenant_id, receipt_id, context_receipt_id, context_receipt_hash,
                            principal_id, delegated_subject_id, action_kind, target_entity_ids_json,
                            acl_revision_prepared, acl_revision_committed, source_enforcement_mode,
                            outcome, external_commit_ref, abort_reason, envelope_json,
                            context_envelope_json, committed_at_ms, prepared_action_id,
                            received_at_ms, executed_at_ms, clock_source, supersedes_receipt_id
                     FROM action_commits
                     WHERE tenant_id = $1
                     ORDER BY committed_at_ms DESC, receipt_id DESC
                     LIMIT $2",
                    &[&tenant_id, &lim],
                )
                .await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_action_commit).collect()
        })
    }

    pub async fn insert_prepared_action(
        &self,
        prepared: &StoredPreparedAction,
    ) -> Result<StoredPreparedAction, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, &prepared.tenant_id).await?;

            if let Some(existing) = get_pg_prepared_action_by_idempotency_tx(
                &tx,
                &prepared.tenant_id,
                &prepared.idempotency_key,
            )
            .await?
            {
                if prepared_action_matches_intent(&existing, prepared) {
                    tx.commit().await?;
                    return Ok(existing);
                }
                return Err(StoreError::Conflict(format!(
                    "idempotency_key '{}' in tenant '{}' is already bound to a different prepared action payload",
                    prepared.idempotency_key, prepared.tenant_id
                )));
            }

            let targets_json = serde_json::to_string(&prepared.target_entity_ids)?;
            let preconditions_json = serde_json::to_string(&prepared.preconditions)?;
            let acl_rev_prep = u64_to_i64(prepared.acl_revision_prepared, "acl_revision_prepared")?;
            let enforcement = conditional_write_as_str(prepared.source_enforcement_mode);
            let status = prepared.status.as_str();

            let changed = tx
                .execute(
                    "INSERT INTO prepared_actions (
                        tenant_id, prepared_action_id, idempotency_key, principal_id,
                        delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                        context_receipt_id, context_receipt_hash, context_envelope_json,
                        acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                        preconditions_json, valid_until_ms, source_enforcement_mode,
                        status, action_receipt_id, created_at_ms, finalized_at_ms,
                        intent_digest, authorized_facts_json, reconciled_receipt_id
                     ) VALUES (
                        $1, $2, $3, $4,
                        $5, $6, $7, $8,
                        $9, $10, $11,
                        $12, $13, $14,
                        $15, $16, $17,
                        $18, $19, $20, $21,
                        $22, $23, $24
                     )
                     ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
                    &[
                        &prepared.tenant_id,
                        &prepared.prepared_action_id,
                        &prepared.idempotency_key,
                        &prepared.principal_id,
                        &prepared.delegated_subject_id,
                        &prepared.action_kind,
                        &targets_json,
                        &prepared.args_digest,
                        &prepared.context_receipt_id,
                        &prepared.context_receipt_hash,
                        &prepared.context_envelope_json,
                        &acl_rev_prep,
                        &prepared.taxonomy_snapshot_id,
                        &prepared.memory_snapshot_id,
                        &preconditions_json,
                        &prepared.valid_until_ms,
                        &enforcement,
                        &status,
                        &prepared.action_receipt_id,
                        &prepared.created_at_ms,
                        &prepared.finalized_at_ms,
                        &prepared.intent_digest,
                        &prepared.authorized_facts_json,
                        &prepared.reconciled_receipt_id,
                    ],
                )
                .await?;

            if changed == 0 {
                let existing = get_pg_prepared_action_by_idempotency_tx(
                    &tx,
                    &prepared.tenant_id,
                    &prepared.idempotency_key,
                )
                .await?
                .ok_or_else(|| {
                    StoreError::Conflict(format!(
                        "idempotency_key '{}' raced during insert_prepared_action",
                        prepared.idempotency_key
                    ))
                })?;
                if prepared_action_matches_intent(&existing, prepared) {
                    tx.commit().await?;
                    return Ok(existing);
                }
                return Err(StoreError::Conflict(format!(
                    "idempotency_key '{}' in tenant '{}' is already bound to a different prepared action payload",
                    prepared.idempotency_key, prepared.tenant_id
                )));
            }

            tx.commit().await?;
            Ok(prepared.clone())
        })
    }

    pub async fn get_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let res = get_pg_prepared_action_tx(&tx, tenant_id, prepared_action_id, false).await?;
            tx.commit().await?;
            Ok(res)
        })
    }

    pub async fn get_prepared_action_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let res =
                get_pg_prepared_action_by_idempotency_tx(&tx, tenant_id, idempotency_key).await?;
            tx.commit().await?;
            Ok(res)
        })
    }

    pub async fn commit_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionCommitTxOutcome, StoreError> {
        if commit.tenant_id != tenant_id {
            return Err(StoreError::TenantMismatch {
                expected: tenant_id.to_string(),
                actual: commit.tenant_id.clone(),
            });
        }
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let prepared = get_pg_prepared_action_tx(&tx, tenant_id, prepared_action_id, true)
                .await?
                .ok_or_else(|| {
                    StoreError::NotFound(format!(
                        "prepared_action '{prepared_action_id}' not found in tenant '{tenant_id}'"
                    ))
                })?;

            if prepared.status != PreparedActionStatus::Prepared {
                if let Some(ref existing_receipt_id) = prepared.action_receipt_id {
                    let existing_commit =
                        get_pg_action_commit_tx(&tx, tenant_id, existing_receipt_id)
                            .await?
                            .ok_or_else(|| {
                                StoreError::InvalidData(format!(
                                    "prepared_action '{prepared_action_id}' references missing action_commit '{existing_receipt_id}'"
                                ))
                            })?;
                    tx.commit().await?;
                    return Ok(ActionCommitTxOutcome::AlreadyFinalized(existing_commit));
                }
                return Err(StoreError::Conflict(format!(
                    "prepared_action '{prepared_action_id}' is already finalized with status '{}' and no action_receipt_id",
                    prepared.status.as_str()
                )));
            }

            let status_str = final_status.as_str();
            let changed = tx
                .execute(
                    "UPDATE prepared_actions
                     SET status = $1, action_receipt_id = $2, finalized_at_ms = $3
                     WHERE tenant_id = $4 AND prepared_action_id = $5 AND status = 'prepared'",
                    &[
                        &status_str,
                        &commit.receipt_id,
                        &commit.committed_at_ms,
                        &tenant_id,
                        &prepared_action_id,
                    ],
                )
                .await?;

            if changed == 0 {
                let reread = get_pg_prepared_action_tx(&tx, tenant_id, prepared_action_id, false)
                    .await?
                    .ok_or_else(|| {
                        StoreError::NotFound(format!(
                            "prepared_action '{prepared_action_id}' not found in tenant '{tenant_id}'"
                        ))
                    })?;
                if let Some(ref existing_receipt_id) = reread.action_receipt_id {
                    let existing_commit =
                        get_pg_action_commit_tx(&tx, tenant_id, existing_receipt_id)
                            .await?
                            .ok_or_else(|| {
                                StoreError::InvalidData(format!(
                                    "prepared_action '{prepared_action_id}' references missing action_commit '{existing_receipt_id}'"
                                ))
                            })?;
                    tx.commit().await?;
                    return Ok(ActionCommitTxOutcome::AlreadyFinalized(existing_commit));
                }
                return Err(StoreError::Conflict(format!(
                    "prepared_action '{prepared_action_id}' raced to status '{}'",
                    reread.status.as_str()
                )));
            }

            // Validate and append audit_chain entry atomically inside the same RLS transaction.
            tx.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
                &[&tenant_id],
            )
            .await?;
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
            validate_audit_prev_hash(audit_envelope_json, expected_prev.as_deref())?;
            let receipt_hash = receipt_envelope_hash(audit_envelope_json)?;
            let envelope_str = serde_json::to_string(audit_envelope_json)?;
            let audit_kind = audit_envelope_json
                .get("payload")
                .and_then(|p| p.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("action_receipt");
            tx.execute(
                "INSERT INTO audit_chain (
                    tenant_id, seq, receipt_id, kind, receipt_hash,
                    prev_receipt_hash, envelope_json, recorded_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &tenant_id,
                    &next_seq_i64,
                    &commit.receipt_id,
                    &audit_kind,
                    &receipt_hash,
                    &expected_prev,
                    &envelope_str,
                    &commit.committed_at_ms,
                ],
            )
            .await?;

            insert_pg_action_commit_tx(&tx, commit).await?;
            tx.commit().await?;
            Ok(ActionCommitTxOutcome::CommittedNew(commit.clone()))
        })
    }

    pub async fn reconcile_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionReconcileTxOutcome, StoreError> {
        if commit.tenant_id != tenant_id {
            return Err(StoreError::TenantMismatch {
                expected: tenant_id.to_string(),
                actual: commit.tenant_id.clone(),
            });
        }
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let prepared = get_pg_prepared_action_tx(&tx, tenant_id, prepared_action_id, true)
                .await?
                .ok_or_else(|| {
                    StoreError::NotFound(format!(
                        "prepared_action '{prepared_action_id}' not found in tenant '{tenant_id}'"
                    ))
                })?;

            if prepared.status == PreparedActionStatus::Reconciling {
                if prepared.action_receipt_id.is_none()
                    || commit.supersedes_receipt_id != prepared.action_receipt_id
                {
                    return Err(StoreError::Conflict(format!(
                        "reconciliation commit supersedes_receipt_id ({:?}) must match prepared action '{prepared_action_id}' action_receipt_id ({:?})",
                        commit.supersedes_receipt_id, prepared.action_receipt_id
                    )));
                }

                let status_str = final_status.as_str();
                let changed = tx
                    .execute(
                        "UPDATE prepared_actions
                         SET status = $1, reconciled_receipt_id = $2, finalized_at_ms = $3
                         WHERE tenant_id = $4 AND prepared_action_id = $5 AND status = 'reconciling'",
                        &[
                            &status_str,
                            &commit.receipt_id,
                            &commit.committed_at_ms,
                            &tenant_id,
                            &prepared_action_id,
                        ],
                    )
                    .await?;
                if changed == 0 {
                    return Err(StoreError::Conflict(format!(
                        "prepared action '{prepared_action_id}' raced out of reconciling state"
                    )));
                }

                // Validate and append audit_chain entry atomically inside the same RLS transaction.
                tx.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
                    &[&tenant_id],
                )
                .await?;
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
                validate_audit_prev_hash(audit_envelope_json, expected_prev.as_deref())?;
                let receipt_hash = receipt_envelope_hash(audit_envelope_json)?;
                let envelope_str = serde_json::to_string(audit_envelope_json)?;
                let audit_kind = audit_envelope_json
                    .get("payload")
                    .and_then(|p| p.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("action_receipt");
                tx.execute(
                    "INSERT INTO audit_chain (
                        tenant_id, seq, receipt_id, kind, receipt_hash,
                        prev_receipt_hash, envelope_json, recorded_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    &[
                        &tenant_id,
                        &next_seq_i64,
                        &commit.receipt_id,
                        &audit_kind,
                        &receipt_hash,
                        &expected_prev,
                        &envelope_str,
                        &commit.committed_at_ms,
                    ],
                )
                .await?;

                insert_pg_action_commit_tx(&tx, commit).await?;
                tx.commit().await?;
                return Ok(ActionReconcileTxOutcome::ReconciledNew(commit.clone()));
            }

            if let Some(ref existing_rid) = prepared.reconciled_receipt_id {
                let existing = get_pg_action_commit_tx(&tx, tenant_id, existing_rid)
                    .await?
                    .ok_or_else(|| {
                        StoreError::InvalidData(format!(
                            "prepared_action '{prepared_action_id}' references missing reconciled action_commit '{existing_rid}'"
                        ))
                    })?;
                if existing.outcome == commit.outcome
                    && existing.external_commit_ref == commit.external_commit_ref
                {
                    tx.commit().await?;
                    return Ok(ActionReconcileTxOutcome::AlreadyReconciled(existing));
                }
                return Err(StoreError::Conflict(
                    "prepared action was already reconciled with a different resolution".to_string(),
                ));
            }

            Err(StoreError::Conflict(format!(
                "prepared action '{prepared_action_id}' in status '{}' cannot be reconciled",
                prepared.status.as_str()
            )))
        })
    }

    pub async fn list_action_commits_for_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Vec<StoredActionCommit>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let rows = tx
                .query(
                    "SELECT ac.tenant_id, ac.receipt_id, ac.context_receipt_id, ac.context_receipt_hash,
                            ac.principal_id, ac.delegated_subject_id, ac.action_kind, ac.target_entity_ids_json,
                            ac.acl_revision_prepared, ac.acl_revision_committed, ac.source_enforcement_mode,
                            ac.outcome, ac.external_commit_ref, ac.abort_reason, ac.envelope_json,
                            ac.context_envelope_json, ac.committed_at_ms, ac.prepared_action_id,
                            ac.received_at_ms, ac.executed_at_ms, ac.clock_source, ac.supersedes_receipt_id
                     FROM action_commits ac
                     WHERE ac.tenant_id = $1
                       AND (
                         ac.prepared_action_id = $2
                         OR ac.receipt_id IN (
                           SELECT pa.action_receipt_id FROM prepared_actions pa
                           WHERE pa.tenant_id = $1 AND pa.prepared_action_id = $2 AND pa.action_receipt_id IS NOT NULL
                           UNION
                           SELECT pa.reconciled_receipt_id FROM prepared_actions pa
                           WHERE pa.tenant_id = $1 AND pa.prepared_action_id = $2 AND pa.reconciled_receipt_id IS NOT NULL
                         )
                       )
                     ORDER BY ac.committed_at_ms ASC, ac.receipt_id ASC",
                    &[&tenant_id, &prepared_action_id],
                )
                .await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_action_commit).collect()
        })
    }

    // -----------------------------------------------------------------------
    // 15. Task-Scoped Agent Writes & Re-Validated Merge
    // -----------------------------------------------------------------------

    pub async fn create_task(&self, task: &StoredAgentTask) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, &task.tenant_id).await?;
            let base_acl_rev = u64_to_i64(task.base_acl_revision, "base_acl_revision")?;
            let status = task_status_as_str(task.status);
            tx.execute(
                "INSERT INTO agent_tasks (
                    tenant_id, task_id, principal_id, delegated_subject_id,
                    base_snapshot_id, base_acl_revision, status, created_at, closed_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                &[
                    &task.tenant_id,
                    &task.task_id,
                    &task.principal_id,
                    &task.delegated_subject_id,
                    &task.base_snapshot_id,
                    &base_acl_rev,
                    &status,
                    &task.created_at,
                    &task.closed_at,
                ],
            )
            .await?;
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn get_task(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Option<StoredAgentTask>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row_opt = tx
                .query_opt(
                    "SELECT tenant_id, task_id, principal_id, delegated_subject_id,
                            base_snapshot_id, base_acl_revision, status, created_at, closed_at
                     FROM agent_tasks
                     WHERE tenant_id = $1 AND task_id = $2",
                    &[&tenant_id, &task_id],
                )
                .await?;
            tx.commit().await?;
            row_opt.as_ref().map(decode_pg_agent_task).transpose()
        })
    }

    pub async fn update_task_status(
        &self,
        tenant_id: &str,
        task_id: &str,
        status: TaskStatus,
        closed_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let status_str = task_status_as_str(status);
            let changed = tx
                .execute(
                    "UPDATE agent_tasks
                     SET status = $1, closed_at = $2
                     WHERE tenant_id = $3 AND task_id = $4",
                    &[&status_str, &closed_at, &tenant_id, &task_id],
                )
                .await?;
            tx.commit().await?;
            Ok(changed > 0)
        })
    }

    pub async fn insert_task_proposal(
        &self,
        proposal: &StoredTaskProposal,
    ) -> Result<(), StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, &proposal.tenant_id).await?;
            let value_str = serde_json::to_string(&proposal.value_json)?;
            let refs_json = serde_json::to_string(&proposal.referenced_fact_ids)?;
            let plane = proposal.plane.as_str();
            let authority = i32::from(proposal.authority_tier.rank());
            let sensitivity = i32::from(proposal.sensitivity.rank());
            let span_start = proposal.span_start.map(i64::from);
            let span_end = proposal.span_end.map(i64::from);
            let disposition = merge_disposition_as_str(proposal.disposition);

            tx.execute(
                "INSERT INTO task_proposals (
                    tenant_id, proposal_id, task_id, entity_id, predicate, value_json,
                    plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_sha256, span_start, span_end, extractor_id, confidence,
                    touches_guarded_predicate, referenced_fact_ids_json, disposition,
                    reason_code, created_at, created_fact_id, quarantine_id, erased
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10, $11,
                    $12, $13, $14, $15, $16,
                    $17, $18, $19, $20, $21, $22, $23, $24
                 )",
                &[
                    &proposal.tenant_id,
                    &proposal.proposal_id,
                    &proposal.task_id,
                    &proposal.entity_id,
                    &proposal.predicate,
                    &value_str,
                    &plane,
                    &authority,
                    &sensitivity,
                    &proposal.subject_id,
                    &proposal.branch_prefix_hex,
                    &proposal.episode_sha256,
                    &span_start,
                    &span_end,
                    &proposal.extractor_id,
                    &proposal.confidence,
                    &proposal.touches_guarded_predicate,
                    &refs_json,
                    &disposition,
                    &proposal.reason_code,
                    &proposal.created_at,
                    &proposal.created_fact_id,
                    &proposal.quarantine_id,
                    &proposal.erased,
                ],
            )
            .await?;
            tx.commit().await?;
            Ok(())
        })
    }

    pub async fn list_task_proposals(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Vec<StoredTaskProposal>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let out = list_pg_task_proposals_tx(&tx, tenant_id, task_id).await?;
            tx.commit().await?;
            Ok(out)
        })
    }

    pub async fn update_task_proposal_disposition(
        &self,
        tenant_id: &str,
        proposal_id: &str,
        disposition: MergeDisposition,
        reason_code: Option<&str>,
    ) -> Result<bool, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let disp_str = merge_disposition_as_str(disposition);
            let changed = tx
                .execute(
                    "UPDATE task_proposals
                     SET disposition = $1,
                         reason_code = CASE WHEN erased THEN 'erased' ELSE $2 END
                     WHERE tenant_id = $3 AND proposal_id = $4",
                    &[&disp_str, &reason_code, &tenant_id, &proposal_id],
                )
                .await?;
            tx.commit().await?;
            Ok(changed > 0)
        })
    }

    pub async fn merge_task_atomic(
        &self,
        tenant_id: &str,
        task_id: &str,
        final_status: TaskStatus,
        closed_at: i64,
        items: &[TaskMergeItemWrite],
    ) -> Result<Vec<StoredTaskProposal>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;

            let row_opt = tx
                .query_opt(
                    "SELECT status FROM agent_tasks
                     WHERE tenant_id = $1 AND task_id = $2
                     FOR UPDATE",
                    &[&tenant_id, &task_id],
                )
                .await?;
            let Some(row) = row_opt else {
                return Err(StoreError::NotFound(format!(
                    "agent task '{task_id}' not found in tenant '{tenant_id}'"
                )));
            };
            let status_str: String = row.get(0);
            let current_status = task_status_from_str(&status_str)?;
            if current_status != TaskStatus::Open {
                let existing = list_pg_task_proposals_tx(&tx, tenant_id, task_id).await?;
                tx.commit().await?;
                return Ok(existing);
            }

            let mut added_for_snapshot: Vec<(&str, &str)> = Vec::new();
            let mut max_fact_ts = closed_at;

            for item in items {
                let mut created_fact_id: Option<&str> = None;
                let mut quarantine_id: Option<&str> = None;

                if let Some(ref fact) = item.fact_to_insert {
                    if fact.tenant_id != tenant_id {
                        return Err(StoreError::TenantMismatch {
                            expected: tenant_id.to_string(),
                            actual: fact.tenant_id.clone(),
                        });
                    }
                    let inserted = insert_pg_fact_tx(&tx, fact, true).await?;
                    if inserted > 0 && !fact.erased && fact.superseded_at == INFINITY_TS {
                        added_for_snapshot
                            .push((fact.fact_id.as_str(), fact.fact_digest.as_str()));
                        if fact.recorded_at > max_fact_ts {
                            max_fact_ts = fact.recorded_at;
                        }
                    }
                    created_fact_id = Some(fact.fact_id.as_str());
                }

                if let Some(ref q) = item.quarantine_to_insert {
                    if q.tenant_id != tenant_id {
                        return Err(StoreError::TenantMismatch {
                            expected: tenant_id.to_string(),
                            actual: q.tenant_id.clone(),
                        });
                    }
                    insert_pg_quarantine_tx(&tx, q, true).await?;
                    quarantine_id = Some(q.quarantine_id.as_str());
                }

                let disp_str = merge_disposition_as_str(item.disposition);
                tx.execute(
                    "UPDATE task_proposals
                     SET disposition = $1,
                         reason_code = CASE WHEN erased THEN 'erased' ELSE $2 END,
                         created_fact_id = CASE WHEN erased THEN NULL ELSE $3 END,
                         quarantine_id = CASE WHEN erased THEN NULL ELSE $4 END
                     WHERE tenant_id = $5 AND task_id = $6 AND proposal_id = $7",
                    &[
                        &disp_str,
                        &item.reason_code,
                        &created_fact_id,
                        &quarantine_id,
                        &tenant_id,
                        &task_id,
                        &item.proposal_id,
                    ],
                )
                .await?;
            }

            if !added_for_snapshot.is_empty() {
                apply_pg_snapshot_delta(&tx, tenant_id, &added_for_snapshot, &[], max_fact_ts)
                    .await?;
            }

            let final_status_str = task_status_as_str(final_status);
            tx.execute(
                "UPDATE agent_tasks
                 SET status = $1, closed_at = $2
                 WHERE tenant_id = $3 AND task_id = $4 AND status = 'open'",
                &[&final_status_str, &closed_at, &tenant_id, &task_id],
            )
            .await?;

            let final_proposals = list_pg_task_proposals_tx(&tx, tenant_id, task_id).await?;
            tx.commit().await?;
            Ok(final_proposals)
        })
    }

    // -----------------------------------------------------------------------
    // 16. Multi-Tenant Discovery (Index Hydration) & Freshness Tokens
    // -----------------------------------------------------------------------

    pub async fn list_tenants(&self) -> Result<Vec<String>, StoreError> {
        with_pg_tx!(self, |tx| {
            let res = tx
                .query(
                    "SELECT DISTINCT tenant_id FROM (
                        SELECT tenant_id FROM facts_eavt
                        UNION
                        SELECT tenant_id FROM taxonomies
                        UNION
                        SELECT tenant_id FROM subject_keys
                     ) AS t
                     ORDER BY tenant_id ASC",
                    &[],
                )
                .await;
            match res {
                Ok(rows) => {
                    tx.commit().await?;
                    Ok(rows.into_iter().map(|r| r.get(0)).collect())
                }
                Err(err) if err.code().is_some_and(|c| c.code() == "42704") => {
                    // Non-BYPASSRLS role (e.g. `memory_app`) cannot enumerate tenants across RLS boundaries.
                    let _ = tx.rollback().await;
                    Ok(Vec::new())
                }
                Err(err) => Err(StoreError::Postgres(err)),
            }
        })
    }

    /// Fetch a lightweight per-tenant freshness token in a single RLS-bound query.
    pub async fn tenant_freshness_token(
        &self,
        tenant_id: &str,
    ) -> Result<TenantFreshnessToken, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let row = tx
                .query_one(
                    "SELECT
                        COALESCE((SELECT snapshot_seq FROM snapshot_log WHERE tenant_id = $1 ORDER BY snapshot_seq DESC LIMIT 1), 0::BIGINT),
                        COALESCE((SELECT incremental_root FROM snapshot_log WHERE tenant_id = $1 ORDER BY snapshot_seq DESC LIMIT 1), ''),
                        (SELECT COUNT(DISTINCT subject_id) FROM subject_keys WHERE tenant_id = $1 AND status = 'destroyed'),
                        COALESCE((SELECT recorded_at FROM facts_eavt WHERE tenant_id = $1 ORDER BY recorded_at DESC LIMIT 1), 0::BIGINT),
                        COALESCE((SELECT superseded_at FROM facts_eavt WHERE tenant_id = $1 AND superseded_at < 9007199254740991 ORDER BY superseded_at DESC LIMIT 1), 0::BIGINT)",
                    &[&tenant_id],
                )
                .await?;
            tx.commit().await?;
            let snapshot_seq_i64: i64 = row.get(0);
            let snapshot_root: String = row.get(1);
            let destroyed_i64: i64 = row.get(2);
            let latest_fact_recorded_at: i64 = row.get(3);
            let latest_fact_superseded_at: i64 = row.get(4);
            Ok(TenantFreshnessToken {
                snapshot_seq: i64_to_u64(snapshot_seq_i64, "snapshot_seq")?,
                snapshot_root,
                destroyed_subject_count: i64_to_u64(destroyed_i64, "destroyed_subject_count")?,
                latest_fact_recorded_at,
                latest_fact_superseded_at,
            })
        })
    }

    pub async fn list_fact_deltas_since(
        &self,
        tenant_id: &str,
        min_recorded_at: i64,
        min_superseded_at: i64,
    ) -> Result<Vec<StoredFact>, StoreError> {
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let rows = tx
                .query(
                    "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                            authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            episode_id, episode_sha256, span_start, span_end, extractor_id,
                            confidence, valid_from, valid_to, recorded_at, superseded_at,
                            fact_digest, erased, search_text
                     FROM facts_eavt
                     WHERE tenant_id = $1 AND recorded_at >= $2
                     UNION
                     SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                            authority_tier, sensitivity, subject_id, branch_prefix_hex,
                            episode_id, episode_sha256, span_start, span_end, extractor_id,
                            confidence, valid_from, valid_to, recorded_at, superseded_at,
                            fact_digest, erased, search_text
                     FROM facts_eavt
                     WHERE tenant_id = $1 AND superseded_at >= $3 AND superseded_at < 9007199254740991",
                    &[&tenant_id, &min_recorded_at, &min_superseded_at],
                )
                .await?;
            tx.commit().await?;
            rows.iter().map(decode_pg_fact).collect()
        })
    }

    pub async fn insert_facts_batch(&self, facts: &[StoredFact]) -> Result<(), StoreError> {
        if facts.is_empty() {
            return Ok(());
        }
        let tenant_id = facts[0].tenant_id.as_str();
        for f in facts {
            if f.tenant_id != tenant_id {
                return Err(StoreError::TenantMismatch {
                    expected: tenant_id.to_string(),
                    actual: f.tenant_id.clone(),
                });
            }
            validate_window(&geometerdb_core::bitemporal::BitemporalWindow {
                valid_from: f.valid_from,
                valid_to: f.valid_to,
                recorded_at: f.recorded_at,
                superseded_at: f.superseded_at,
            })?;
        }
        with_pg_tx!(self, |tx| {
            bind_tenant_local(&tx, tenant_id).await?;
            let stmt = tx
                .prepare(
                    "INSERT INTO facts_eavt (
                        tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                        authority_tier, sensitivity, subject_id, branch_prefix_hex,
                        episode_id, episode_sha256, span_start, span_end, extractor_id,
                        confidence, valid_from, valid_to, recorded_at, superseded_at,
                        fact_digest, erased, search_text
                     ) VALUES (
                        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                        $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24
                     )",
                )
                .await?;
            let mut added: Vec<(&str, &str)> = Vec::new();
            let mut max_recorded_at: i64 = 0;
            for fact in facts {
                let plane = fact.plane.as_str();
                let value_json_str = fact
                    .value_json
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                let auth_i32 = i32::from(fact.authority_tier.rank());
                let sens_i32 = i32::from(fact.sensitivity.rank());
                let span_start = opt_u64_to_i64(fact.span_start, "span_start")?;
                let span_end = opt_u64_to_i64(fact.span_end, "span_end")?;
                tx.execute(
                    &stmt,
                    &[
                        &fact.tenant_id,
                        &fact.fact_id,
                        &plane,
                        &fact.entity_id,
                        &fact.predicate,
                        &value_json_str,
                        &fact.value_cipher,
                        &auth_i32,
                        &sens_i32,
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
                        &fact.search_text,
                    ],
                )
                .await?;
                if !fact.erased && fact.superseded_at == INFINITY_TS {
                    added.push((fact.fact_id.as_str(), fact.fact_digest.as_str()));
                }
                max_recorded_at = max_recorded_at.max(fact.recorded_at);
            }
            if !added.is_empty() {
                apply_pg_snapshot_delta(&tx, tenant_id, &added, &[], max_recorded_at).await?;
            }
            tx.commit().await?;
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Synchronous `GeometerSqlStore` wrapper for interchangeable Postgres parity
// ---------------------------------------------------------------------------

struct RuntimeHolder(Option<tokio::runtime::Runtime>);

impl RuntimeHolder {
    fn rt(&self) -> &tokio::runtime::Runtime {
        self.0
            .as_ref()
            .expect("SyncPostgresStore Tokio runtime alive until drop")
    }
}

impl Drop for RuntimeHolder {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

/// Synchronous `GeometerSqlStore` implementation backed by PostgreSQL with mandatory
/// transaction-local Row-Level Security (`set_config('memory.tenant_id', $1, true)`).
#[derive(Clone)]
pub struct SyncPostgresStore {
    runtime: Arc<RuntimeHolder>,
    inner: PostgresStore,
}

impl std::fmt::Debug for SyncPostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncPostgresStore").finish_non_exhaustive()
    }
}

impl SyncPostgresStore {
    /// Connect to a PostgreSQL instance with default pooling and TLS configuration, backed by a
    /// multi-threaded Tokio runtime (`worker_threads = 4`) so concurrent callers share the pool.
    pub fn connect(url: &str) -> Result<Self, StoreError> {
        Self::connect_with_config(url, PostgresPoolConfig::default())
    }

    /// Connect to a PostgreSQL instance with explicit pooling and TLS configuration.
    pub fn connect_with_config(url: &str, config: PostgresPoolConfig) -> Result<Self, StoreError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|e| {
                StoreError::InvalidData(format!("failed to build SyncPostgresStore runtime: {e}"))
            })?;
        let runtime = Arc::new(RuntimeHolder(Some(rt)));
        let url_owned = url.to_string();

        let connect_fut =
            async move { PostgresStore::connect_with_config(&url_owned, config).await };

        let inner = if tokio::runtime::Handle::try_current().is_ok() {
            let rt_clone = Arc::clone(&runtime);
            std::thread::scope(|s| {
                s.spawn(move || rt_clone.rt().block_on(connect_fut))
                    .join()
                    .expect("SyncPostgresStore connect worker panicked")
            })?
        } else {
            runtime.rt().block_on(connect_fut)?
        };

        Ok(Self { runtime, inner })
    }

    /// Return live connection pool statistics from the underlying pooled `PostgresStore`.
    pub fn pool_stats(&self) -> PostgresPoolStats {
        self.inner.pool_stats()
    }

    /// Apply the idempotent PostgreSQL schema and `FORCE ROW LEVEL SECURITY` migration.
    pub fn apply_migrations(&self) -> Result<(), StoreError> {
        self.run_blocking(self.inner.apply_migrations())
    }

    /// Return `true` if the core GeometerDB tables (including `prepared_actions`) are already present.
    pub fn schema_is_initialized(&self) -> Result<bool, StoreError> {
        self.run_blocking(self.inner.schema_is_initialized())
    }

    /// Return the highest applied schema version recorded in `schema_migrations`, or `0`.
    pub fn current_schema_version(&self) -> Result<i32, StoreError> {
        self.run_blocking(self.inner.current_schema_version())
    }

    /// Access the underlying async `PostgresStore`.
    pub fn inner(&self) -> &PostgresStore {
        &self.inner
    }

    fn run_blocking<F, T>(&self, fut: F) -> T
    where
        F: std::future::Future<Output = T> + Send,
        T: Send,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            let rt = Arc::clone(&self.runtime);
            std::thread::scope(|s| {
                s.spawn(move || rt.rt().block_on(fut))
                    .join()
                    .expect("SyncPostgresStore worker thread panicked")
            })
        } else {
            self.runtime.rt().block_on(fut)
        }
    }
}

impl GeometerSqlStore for SyncPostgresStore {
    fn save_taxonomy(&self, record: &StoredTaxonomy) -> Result<(), StoreError> {
        self.run_blocking(self.inner.save_taxonomy(record))
    }

    fn get_latest_taxonomy(&self, tenant_id: &str) -> Result<Option<StoredTaxonomy>, StoreError> {
        self.run_blocking(self.inner.get_latest_taxonomy(tenant_id))
    }

    fn upsert_acl_grant(&self, grant: &StoredAclGrant) -> Result<(), StoreError> {
        self.run_blocking(self.inner.upsert_acl_grant(grant))
    }

    fn revoke_acl_grant(
        &self,
        tenant_id: &str,
        rule_id: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError> {
        self.run_blocking(self.inner.revoke_acl_grant(tenant_id, rule_id, revoked_at))
    }

    fn list_acl_grants(
        &self,
        tenant_id: &str,
        principal_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<StoredAclGrant>, StoreError> {
        self.run_blocking(
            self.inner
                .list_acl_grants(tenant_id, principal_id, include_revoked),
        )
    }

    fn upsert_entity(&self, entity: &StoredEntity) -> Result<(), StoreError> {
        self.run_blocking(self.inner.upsert_entity(entity))
    }

    fn get_entity(
        &self,
        tenant_id: &str,
        entity_id: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        self.run_blocking(self.inner.get_entity(tenant_id, entity_id))
    }

    fn list_entities(&self, tenant_id: &str) -> Result<Vec<StoredEntity>, StoreError> {
        self.run_blocking(self.inner.list_entities(tenant_id))
    }

    fn find_entity_by_alias(
        &self,
        tenant_id: &str,
        alias_or_name: &str,
    ) -> Result<Option<StoredEntity>, StoreError> {
        self.run_blocking(self.inner.find_entity_by_alias(tenant_id, alias_or_name))
    }

    fn insert_fact(&self, fact: &StoredFact) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_fact(fact))
    }

    fn supersede_fact(
        &self,
        tenant_id: &str,
        fact_id: &str,
        superseded_at: i64,
    ) -> Result<bool, StoreError> {
        self.run_blocking(self.inner.supersede_fact(tenant_id, fact_id, superseded_at))
    }

    fn get_active_world_fact(
        &self,
        tenant_id: &str,
        entity_id: &str,
        predicate: &str,
        as_of: i64,
    ) -> Result<Option<StoredFact>, StoreError> {
        self.run_blocking(
            self.inner
                .get_active_world_fact(tenant_id, entity_id, predicate, as_of),
        )
    }

    fn fact_history(&self, tenant_id: &str, limit: u32) -> Result<Vec<StoredFact>, StoreError> {
        self.run_blocking(self.inner.fact_history(tenant_id, limit))
    }

    fn query_facts(
        &self,
        tenant_id: &str,
        filter: &FactQueryFilter,
    ) -> Result<Vec<StoredFact>, StoreError> {
        self.run_blocking(self.inner.query_facts(tenant_id, filter))
    }

    fn insert_edge(&self, edge: &StoredEdge) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_edge(edge))
    }

    fn list_edges(
        &self,
        tenant_id: &str,
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        self.run_blocking(self.inner.list_edges(tenant_id, as_of, recorded_as_of))
    }

    fn append_experience(&self, exp: &StoredExperience) -> Result<(), StoreError> {
        self.run_blocking(self.inner.append_experience(exp))
    }

    fn list_experience(
        &self,
        tenant_id: &str,
        session_or_agent: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredExperience>, StoreError> {
        self.run_blocking(
            self.inner
                .list_experience(tenant_id, session_or_agent, limit),
        )
    }

    fn insert_episode(&self, ep: &StoredEpisode) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_episode(ep))
    }

    fn get_episode(
        &self,
        tenant_id: &str,
        episode_id: &str,
    ) -> Result<Option<StoredEpisode>, StoreError> {
        self.run_blocking(self.inner.get_episode(tenant_id, episode_id))
    }

    fn list_episodes(&self, tenant_id: &str) -> Result<Vec<StoredEpisode>, StoreError> {
        self.run_blocking(self.inner.list_episodes(tenant_id))
    }

    fn insert_quarantine(&self, item: &QuarantineItem) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_quarantine(item))
    }

    fn list_quarantine(
        &self,
        tenant_id: &str,
        status: Option<QuarantineStatus>,
    ) -> Result<Vec<QuarantineItem>, StoreError> {
        self.run_blocking(self.inner.list_quarantine(tenant_id, status))
    }

    fn get_quarantine(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
    ) -> Result<Option<QuarantineItem>, StoreError> {
        self.run_blocking(self.inner.get_quarantine(tenant_id, quarantine_id))
    }

    fn update_quarantine_decision(
        &self,
        tenant_id: &str,
        quarantine_id: &str,
        new_status: QuarantineStatus,
        decided_by: &str,
        decided_at: i64,
        decision_note: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.run_blocking(self.inner.update_quarantine_decision(
            tenant_id,
            quarantine_id,
            new_status,
            decided_by,
            decided_at,
            decision_note,
        ))
    }

    fn upsert_subject_key(&self, record: &SubjectKeyRecord) -> Result<(), StoreError> {
        self.run_blocking(self.inner.upsert_subject_key(record))
    }

    fn get_active_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<Option<SubjectKeyRecord>, StoreError> {
        self.run_blocking(self.inner.get_active_subject_key(tenant_id, subject_id))
    }

    fn destroy_subject_key(
        &self,
        tenant_id: &str,
        subject_id: &str,
        destroyed_at: i64,
    ) -> Result<Option<u64>, StoreError> {
        self.run_blocking(
            self.inner
                .destroy_subject_key(tenant_id, subject_id, destroyed_at),
        )
    }

    fn list_destroyed_subjects(&self, tenant_id: &str) -> Result<Vec<String>, StoreError> {
        self.run_blocking(self.inner.list_destroyed_subjects(tenant_id))
    }

    fn purge_subject_records(&self, tenant_id: &str, subject_id: &str) -> Result<u64, StoreError> {
        self.run_blocking(self.inner.purge_subject_records(tenant_id, subject_id))
    }

    fn count_subject_residual_payloads(
        &self,
        tenant_id: &str,
        subject_id: &str,
    ) -> Result<SubjectResidualCounts, StoreError> {
        self.run_blocking(
            self.inner
                .count_subject_residual_payloads(tenant_id, subject_id),
        )
    }

    fn append_audit_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        kind: &str,
        envelope_json: &Value,
        recorded_at: i64,
    ) -> Result<AuditChainEntry, StoreError> {
        self.run_blocking(self.inner.append_audit_receipt(
            tenant_id,
            receipt_id,
            kind,
            envelope_json,
            recorded_at,
        ))
    }

    fn latest_audit_hash(&self, tenant_id: &str) -> Result<Option<String>, StoreError> {
        self.run_blocking(self.inner.latest_audit_hash(tenant_id))
    }

    fn list_audit_chain(&self, tenant_id: &str) -> Result<Vec<AuditChainEntry>, StoreError> {
        self.run_blocking(self.inner.list_audit_chain(tenant_id))
    }

    fn get_receipt_by_id(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<AuditChainEntry>, StoreError> {
        self.run_blocking(self.inner.get_receipt_by_id(tenant_id, receipt_id))
    }

    fn get_fact_by_id(
        &self,
        tenant_id: &str,
        fact_id: &str,
    ) -> Result<Option<StoredFact>, StoreError> {
        self.run_blocking(self.inner.get_fact_by_id(tenant_id, fact_id))
    }

    fn query_facts_scoped(
        &self,
        tenant_id: &str,
        filter: &ScopedFactQuery,
    ) -> Result<Vec<StoredFact>, StoreError> {
        self.run_blocking(self.inner.query_facts_scoped(tenant_id, filter))
    }

    fn get_entities_by_ids(
        &self,
        tenant_id: &str,
        entity_ids: &[String],
    ) -> Result<Vec<StoredEntity>, StoreError> {
        self.run_blocking(self.inner.get_entities_by_ids(tenant_id, entity_ids))
    }

    fn list_entities_in_branch_ranges(
        &self,
        tenant_id: &str,
        ranges: &[(String, String)],
        include_unbranched: bool,
    ) -> Result<Vec<StoredEntity>, StoreError> {
        self.run_blocking(self.inner.list_entities_in_branch_ranges(
            tenant_id,
            ranges,
            include_unbranched,
        ))
    }

    fn list_edges_for_entities(
        &self,
        tenant_id: &str,
        seed_entity_ids: &[String],
        as_of: i64,
        recorded_as_of: Option<i64>,
    ) -> Result<Vec<StoredEdge>, StoreError> {
        self.run_blocking(self.inner.list_edges_for_entities(
            tenant_id,
            seed_entity_ids,
            as_of,
            recorded_as_of,
        ))
    }

    fn get_acl_revision(&self, tenant_id: &str) -> Result<u64, StoreError> {
        self.run_blocking(self.inner.get_acl_revision(tenant_id))
    }

    fn get_current_snapshot(&self, tenant_id: &str) -> Result<Option<SnapshotState>, StoreError> {
        self.run_blocking(self.inner.get_current_snapshot(tenant_id))
    }

    fn get_snapshot_as_of(
        &self,
        tenant_id: &str,
        recorded_as_of: i64,
    ) -> Result<Option<SnapshotState>, StoreError> {
        self.run_blocking(self.inner.get_snapshot_as_of(tenant_id, recorded_as_of))
    }

    fn insert_action_commit(&self, commit: &StoredActionCommit) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_action_commit(commit))
    }

    fn get_action_commit(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<StoredActionCommit>, StoreError> {
        self.run_blocking(self.inner.get_action_commit(tenant_id, receipt_id))
    }

    fn list_action_commits(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredActionCommit>, StoreError> {
        self.run_blocking(self.inner.list_action_commits(tenant_id, limit))
    }

    fn insert_prepared_action(
        &self,
        prepared: &StoredPreparedAction,
    ) -> Result<StoredPreparedAction, StoreError> {
        self.run_blocking(self.inner.insert_prepared_action(prepared))
    }

    fn get_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError> {
        self.run_blocking(
            self.inner
                .get_prepared_action(tenant_id, prepared_action_id),
        )
    }

    fn get_prepared_action_by_idempotency(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<StoredPreparedAction>, StoreError> {
        self.run_blocking(
            self.inner
                .get_prepared_action_by_idempotency(tenant_id, idempotency_key),
        )
    }

    fn commit_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionCommitTxOutcome, StoreError> {
        self.run_blocking(self.inner.commit_action_atomic(
            tenant_id,
            prepared_action_id,
            final_status,
            audit_envelope_json,
            commit,
        ))
    }

    fn reconcile_action_atomic(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
        final_status: PreparedActionStatus,
        audit_envelope_json: &Value,
        commit: &StoredActionCommit,
    ) -> Result<ActionReconcileTxOutcome, StoreError> {
        self.run_blocking(self.inner.reconcile_action_atomic(
            tenant_id,
            prepared_action_id,
            final_status,
            audit_envelope_json,
            commit,
        ))
    }

    fn list_action_commits_for_prepared_action(
        &self,
        tenant_id: &str,
        prepared_action_id: &str,
    ) -> Result<Vec<StoredActionCommit>, StoreError> {
        self.run_blocking(
            self.inner
                .list_action_commits_for_prepared_action(tenant_id, prepared_action_id),
        )
    }

    fn create_task(&self, task: &StoredAgentTask) -> Result<(), StoreError> {
        self.run_blocking(self.inner.create_task(task))
    }

    fn get_task(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Option<StoredAgentTask>, StoreError> {
        self.run_blocking(self.inner.get_task(tenant_id, task_id))
    }

    fn update_task_status(
        &self,
        tenant_id: &str,
        task_id: &str,
        status: TaskStatus,
        closed_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        self.run_blocking(
            self.inner
                .update_task_status(tenant_id, task_id, status, closed_at),
        )
    }

    fn insert_task_proposal(&self, proposal: &StoredTaskProposal) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_task_proposal(proposal))
    }

    fn list_task_proposals(
        &self,
        tenant_id: &str,
        task_id: &str,
    ) -> Result<Vec<StoredTaskProposal>, StoreError> {
        self.run_blocking(self.inner.list_task_proposals(tenant_id, task_id))
    }

    fn update_task_proposal_disposition(
        &self,
        tenant_id: &str,
        proposal_id: &str,
        disposition: MergeDisposition,
        reason_code: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.run_blocking(self.inner.update_task_proposal_disposition(
            tenant_id,
            proposal_id,
            disposition,
            reason_code,
        ))
    }

    fn merge_task_atomic(
        &self,
        tenant_id: &str,
        task_id: &str,
        final_status: TaskStatus,
        closed_at: i64,
        items: &[TaskMergeItemWrite],
    ) -> Result<Vec<StoredTaskProposal>, StoreError> {
        self.run_blocking(
            self.inner
                .merge_task_atomic(tenant_id, task_id, final_status, closed_at, items),
        )
    }

    fn list_tenants(&self) -> Result<Vec<String>, StoreError> {
        self.run_blocking(self.inner.list_tenants())
    }

    fn current_schema_version(&self) -> Result<i32, StoreError> {
        self.run_blocking(self.inner.current_schema_version())
    }

    fn tenant_freshness_token(&self, tenant_id: &str) -> Result<TenantFreshnessToken, StoreError> {
        self.run_blocking(self.inner.tenant_freshness_token(tenant_id))
    }

    fn list_fact_deltas_since(
        &self,
        tenant_id: &str,
        min_recorded_at: i64,
        min_superseded_at: i64,
    ) -> Result<Option<Vec<StoredFact>>, StoreError> {
        self.run_blocking(
            self.inner
                .list_fact_deltas_since(tenant_id, min_recorded_at, min_superseded_at),
        )
        .map(Some)
    }

    fn insert_facts_batch_tx(&self, facts: &[StoredFact]) -> Result<(), StoreError> {
        self.run_blocking(self.inner.insert_facts_batch(facts))
    }

    fn pool_stats(&self) -> Option<PostgresPoolStats> {
        Some(self.pool_stats())
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL transaction-local internal helpers
// ---------------------------------------------------------------------------

async fn emit_pg_invalidation_notify(
    tx: &Transaction<'_>,
    tenant_id: &str,
    event: &str,
    snapshot_seq: Option<i64>,
) {
    let payload = serde_json::json!({
        "tenant_id": tenant_id,
        "event": event,
        "snapshot_seq": snapshot_seq,
    })
    .to_string();
    if payload.len() > 7500 {
        tracing::debug!(
            tenant_id = %tenant_id,
            event = %event,
            "skipping pg_notify because payload exceeds PostgreSQL NOTIFY limit"
        );
        return;
    }
    if let Err(err) = tx
        .execute("SELECT pg_notify('geometerdb_invalidation', $1)", &[&payload])
        .await
    {
        tracing::debug!(
            error = %err,
            tenant_id = %tenant_id,
            event = %event,
            "best-effort pg_notify failed"
        );
    }
}

async fn bump_pg_acl_revision(
    tx: &Transaction<'_>,
    tenant_id: &str,
    updated_at: i64,
) -> Result<u64, StoreError> {
    tx.execute(
        "INSERT INTO acl_revisions (tenant_id, acl_revision, updated_at)
         VALUES ($1, 1, $2)
         ON CONFLICT (tenant_id) DO UPDATE SET
           acl_revision = acl_revisions.acl_revision + 1,
           updated_at = EXCLUDED.updated_at",
        &[&tenant_id, &updated_at],
    )
    .await?;
    let row = tx
        .query_one(
            "SELECT acl_revision FROM acl_revisions WHERE tenant_id = $1",
            &[&tenant_id],
        )
        .await?;
    let rev: i64 = row.get(0);
    i64_to_u64(rev, "acl_revision")
}

async fn apply_pg_snapshot_delta(
    tx: &Transaction<'_>,
    tenant_id: &str,
    added: &[(&str, &str)],
    removed_fact_ids: &[&str],
    recorded_at: i64,
) -> Result<SnapshotState, StoreError> {
    // Serialize per-tenant snapshot bucket & snapshot_log updates across pooled connections & replicas.
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
        &[&tenant_id],
    )
    .await?;

    let mut touched_buckets: BTreeMap<u8, (Vec<(&str, &str)>, Vec<&str>)> = BTreeMap::new();
    for &(fid, digest) in added {
        let b = bucket_index_for_fact_id(fid);
        touched_buckets.entry(b).or_default().0.push((fid, digest));
    }
    for &fid in removed_fact_ids {
        let b = bucket_index_for_fact_id(fid);
        touched_buckets.entry(b).or_default().1.push(fid);
    }

    for (bucket_id, (adds, removes)) in touched_buckets {
        let bid_i32 = i32::from(bucket_id);
        let existing_opt = tx
            .query_opt(
                "SELECT fact_digests_json FROM snapshot_buckets
                 WHERE tenant_id = $1 AND bucket_id = $2",
                &[&tenant_id, &bid_i32],
            )
            .await?;
        let mut map: BTreeMap<String, String> = match existing_opt {
            Some(row) => {
                let raw: String = row.get(0);
                serde_json::from_str(&raw)?
            }
            None => BTreeMap::new(),
        };
        for fid in removes {
            map.remove(fid);
        }
        for (fid, digest) in adds {
            map.insert(fid.to_string(), digest.to_string());
        }
        let mut digests: Vec<String> = map.values().cloned().collect();
        digests.sort();
        let b_digest = compute_bucket_digest(&digests);
        let active_count = i64::try_from(map.len())
            .map_err(|_| StoreError::InvalidData("bucket count overflow".into()))?;
        let new_json = serde_json::to_string(&map)?;
        tx.execute(
            "INSERT INTO snapshot_buckets (tenant_id, bucket_id, fact_digests_json, bucket_digest, active_count)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id, bucket_id) DO UPDATE SET
               fact_digests_json = EXCLUDED.fact_digests_json,
               bucket_digest = EXCLUDED.bucket_digest,
               active_count = EXCLUDED.active_count",
            &[&tenant_id, &bid_i32, &new_json, &b_digest, &active_count],
        )
        .await?;
    }

    let empty = empty_bucket_digest();
    let mut bucket_digests: [String; SNAPSHOT_BUCKET_COUNT] =
        std::array::from_fn(|_| empty.clone());
    let mut total_active: u64 = 0;
    let bucket_rows = tx
        .query(
            "SELECT bucket_id, bucket_digest, active_count
             FROM snapshot_buckets
             WHERE tenant_id = $1",
            &[&tenant_id],
        )
        .await?;
    for row in bucket_rows {
        let bid: i32 = row.get(0);
        let dig: String = row.get(1);
        let cnt: i64 = row.get(2);
        if (0..SNAPSHOT_BUCKET_COUNT as i32).contains(&bid) {
            bucket_digests[bid as usize] = dig;
            total_active += i64_to_u64(cnt, "active_count")?;
        }
    }

    let taxonomy_snapshot_id: String = tx
        .query_opt(
            "SELECT taxonomy_snapshot_id FROM taxonomies
             WHERE tenant_id = $1
             ORDER BY created_at DESC, taxonomy_snapshot_id DESC
             LIMIT 1",
            &[&tenant_id],
        )
        .await?
        .map(|r| r.get(0))
        .unwrap_or_else(|| "0".repeat(64));

    let incremental_root = compute_incremental_snapshot_root(&taxonomy_snapshot_id, &bucket_digests);
    let next_seq: i64 = tx
        .query_one(
            "SELECT COALESCE(MAX(snapshot_seq), 0) + 1 FROM snapshot_log WHERE tenant_id = $1",
            &[&tenant_id],
        )
        .await?
        .get(0);
    let total_active_i64 = u64_to_i64(total_active, "active_fact_count")?;

    tx.execute(
        "INSERT INTO snapshot_log (
            tenant_id, snapshot_seq, taxonomy_snapshot_id, incremental_root,
            active_fact_count, recorded_at
         ) VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &tenant_id,
            &next_seq,
            &taxonomy_snapshot_id,
            &incremental_root,
            &total_active_i64,
            &recorded_at,
        ],
    )
    .await?;

    emit_pg_invalidation_notify(tx, tenant_id, "snapshot_delta", Some(next_seq)).await;

    Ok(SnapshotState {
        tenant_id: tenant_id.to_string(),
        snapshot_seq: next_seq,
        taxonomy_snapshot_id,
        incremental_root,
        active_fact_count: total_active,
        updated_at: recorded_at,
    })
}

async fn insert_pg_fact_tx(
    tx: &Transaction<'_>,
    fact: &StoredFact,
    on_conflict_do_nothing: bool,
) -> Result<u64, StoreError> {
    validate_window(&fact.bitemporal_window())?;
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

    let sql = if on_conflict_do_nothing {
        "INSERT INTO facts_eavt (
            tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
            authority_tier, sensitivity, subject_id, branch_prefix_hex,
            episode_id, episode_sha256, span_start, span_end, extractor_id,
            confidence, valid_from, valid_to, recorded_at, superseded_at,
            fact_digest, erased, search_text
         ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11,
            $12, $13, $14, $15, $16,
            $17, $18, $19, $20, $21,
            $22, $23, $24
         )
         ON CONFLICT (tenant_id, fact_id) DO NOTHING"
    } else {
        "INSERT INTO facts_eavt (
            tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
            authority_tier, sensitivity, subject_id, branch_prefix_hex,
            episode_id, episode_sha256, span_start, span_end, extractor_id,
            confidence, valid_from, valid_to, recorded_at, superseded_at,
            fact_digest, erased, search_text
         ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11,
            $12, $13, $14, $15, $16,
            $17, $18, $19, $20, $21,
            $22, $23, $24
         )"
    };
    let changed = tx
        .execute(
            sql,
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
                &fact.search_text,
            ],
        )
        .await?;
    Ok(changed)
}

async fn insert_pg_quarantine_tx(
    tx: &Transaction<'_>,
    item: &QuarantineItem,
    on_conflict_do_nothing: bool,
) -> Result<u64, StoreError> {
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

    let sql = if on_conflict_do_nothing {
        "INSERT INTO quarantine (
            tenant_id, quarantine_id, kind, status, guard_code,
            proposed_fact_json, existing_fact_id, existing_value_json,
            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
            solely_semantic, episode_sha256, span_start, span_end,
            extractor_id, branch_prefix_hex, created_at,
            decided_at, decided_by, decision_note, subject_id, erased
         ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8,
            $9, $10, $11,
            $12, $13, $14, $15,
            $16, $17, $18,
            $19, $20, $21, $22, $23
         )
         ON CONFLICT (tenant_id, quarantine_id) DO NOTHING"
    } else {
        "INSERT INTO quarantine (
            tenant_id, quarantine_id, kind, status, guard_code,
            proposed_fact_json, existing_fact_id, existing_value_json,
            proposed_parent_uuid, proposed_child_uuid, proposed_relation,
            solely_semantic, episode_sha256, span_start, span_end,
            extractor_id, branch_prefix_hex, created_at,
            decided_at, decided_by, decision_note, subject_id, erased
         ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8,
            $9, $10, $11,
            $12, $13, $14, $15,
            $16, $17, $18,
            $19, $20, $21, $22, $23
         )"
    };
    let changed = tx
        .execute(
            sql,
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
                &item.subject_id,
                &item.erased,
            ],
        )
        .await?;
    Ok(changed)
}

async fn insert_pg_action_commit_tx(
    tx: &Transaction<'_>,
    commit: &StoredActionCommit,
) -> Result<(), StoreError> {
    let targets_json = serde_json::to_string(&commit.target_entity_ids)?;
    let acl_rev_prep = u64_to_i64(commit.acl_revision_prepared, "acl_revision_prepared")?;
    let acl_rev_comm = u64_to_i64(commit.acl_revision_committed, "acl_revision_committed")?;
    let enforcement = conditional_write_as_str(commit.source_enforcement_mode);
    let outcome = action_outcome_as_str(commit.outcome);
    let clock_source_json = clock_source_to_opt_json(commit.clock_source.as_ref())?;

    tx.execute(
        "INSERT INTO action_commits (
            tenant_id, receipt_id, context_receipt_id, context_receipt_hash,
            principal_id, delegated_subject_id, action_kind, target_entity_ids_json,
            acl_revision_prepared, acl_revision_committed, source_enforcement_mode,
            outcome, external_commit_ref, abort_reason, envelope_json,
            context_envelope_json, committed_at_ms, prepared_action_id,
            received_at_ms, executed_at_ms, clock_source, supersedes_receipt_id
         ) VALUES (
            $1, $2, $3, $4,
            $5, $6, $7, $8,
            $9, $10, $11,
            $12, $13, $14, $15,
            $16, $17, $18,
            $19, $20, $21, $22
         )",
        &[
            &commit.tenant_id,
            &commit.receipt_id,
            &commit.context_receipt_id,
            &commit.context_receipt_hash,
            &commit.principal_id,
            &commit.delegated_subject_id,
            &commit.action_kind,
            &targets_json,
            &acl_rev_prep,
            &acl_rev_comm,
            &enforcement,
            &outcome,
            &commit.external_commit_ref,
            &commit.abort_reason,
            &commit.envelope_json,
            &commit.context_envelope_json,
            &commit.committed_at_ms,
            &commit.prepared_action_id,
            &commit.received_at_ms,
            &commit.executed_at_ms,
            &clock_source_json,
            &commit.supersedes_receipt_id,
        ],
    )
    .await?;
    Ok(())
}

async fn get_pg_action_commit_tx(
    tx: &Transaction<'_>,
    tenant_id: &str,
    receipt_id: &str,
) -> Result<Option<StoredActionCommit>, StoreError> {
    let row_opt = tx
        .query_opt(
            "SELECT tenant_id, receipt_id, context_receipt_id, context_receipt_hash,
                    principal_id, delegated_subject_id, action_kind, target_entity_ids_json,
                    acl_revision_prepared, acl_revision_committed, source_enforcement_mode,
                    outcome, external_commit_ref, abort_reason, envelope_json,
                    context_envelope_json, committed_at_ms, prepared_action_id,
                    received_at_ms, executed_at_ms, clock_source, supersedes_receipt_id
             FROM action_commits
             WHERE tenant_id = $1 AND receipt_id = $2",
            &[&tenant_id, &receipt_id],
        )
        .await?;
    row_opt.as_ref().map(decode_pg_action_commit).transpose()
}

async fn get_pg_prepared_action_tx(
    tx: &Transaction<'_>,
    tenant_id: &str,
    prepared_action_id: &str,
    for_update: bool,
) -> Result<Option<StoredPreparedAction>, StoreError> {
    let sql = if for_update {
        "SELECT tenant_id, prepared_action_id, idempotency_key, principal_id,
                delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                context_receipt_id, context_receipt_hash, context_envelope_json,
                acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                preconditions_json, valid_until_ms, source_enforcement_mode,
                status, action_receipt_id, created_at_ms, finalized_at_ms,
                intent_digest, authorized_facts_json, reconciled_receipt_id
         FROM prepared_actions
         WHERE tenant_id = $1 AND prepared_action_id = $2
         FOR UPDATE"
    } else {
        "SELECT tenant_id, prepared_action_id, idempotency_key, principal_id,
                delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                context_receipt_id, context_receipt_hash, context_envelope_json,
                acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                preconditions_json, valid_until_ms, source_enforcement_mode,
                status, action_receipt_id, created_at_ms, finalized_at_ms,
                intent_digest, authorized_facts_json, reconciled_receipt_id
         FROM prepared_actions
         WHERE tenant_id = $1 AND prepared_action_id = $2"
    };
    let row_opt = tx.query_opt(sql, &[&tenant_id, &prepared_action_id]).await?;
    row_opt.as_ref().map(decode_pg_prepared_action).transpose()
}

async fn get_pg_prepared_action_by_idempotency_tx(
    tx: &Transaction<'_>,
    tenant_id: &str,
    idempotency_key: &str,
) -> Result<Option<StoredPreparedAction>, StoreError> {
    let row_opt = tx
        .query_opt(
            "SELECT tenant_id, prepared_action_id, idempotency_key, principal_id,
                    delegated_subject_id, action_kind, target_entity_ids_json, args_digest,
                    context_receipt_id, context_receipt_hash, context_envelope_json,
                    acl_revision_prepared, taxonomy_snapshot_id, memory_snapshot_id,
                    preconditions_json, valid_until_ms, source_enforcement_mode,
                    status, action_receipt_id, created_at_ms, finalized_at_ms,
                    intent_digest, authorized_facts_json, reconciled_receipt_id
             FROM prepared_actions
             WHERE tenant_id = $1 AND idempotency_key = $2",
            &[&tenant_id, &idempotency_key],
        )
        .await?;
    row_opt.as_ref().map(decode_pg_prepared_action).transpose()
}

async fn list_pg_task_proposals_tx(
    tx: &Transaction<'_>,
    tenant_id: &str,
    task_id: &str,
) -> Result<Vec<StoredTaskProposal>, StoreError> {
    let rows = tx
        .query(
            "SELECT tenant_id, proposal_id, task_id, entity_id, predicate, value_json,
                    plane, authority_tier, sensitivity, subject_id, branch_prefix_hex,
                    episode_sha256, span_start, span_end, extractor_id, confidence,
                    touches_guarded_predicate, referenced_fact_ids_json, disposition,
                    reason_code, created_at, created_fact_id, quarantine_id, erased
             FROM task_proposals
             WHERE tenant_id = $1 AND task_id = $2
             ORDER BY created_at ASC, proposal_id ASC",
            &[&tenant_id, &task_id],
        )
        .await?;
    rows.iter().map(decode_pg_task_proposal).collect()
}

async fn run_pg_scoped_arm(
    tx: &Transaction<'_>,
    tenant_id: &str,
    filter: &ScopedFactQuery,
    subject_arm: Option<Option<&str>>,
) -> Result<Vec<StoredFact>, StoreError> {
    let mut sql = String::from(
        "SELECT tenant_id, fact_id, plane, entity_id, predicate, value_json, value_cipher,
                authority_tier, sensitivity, subject_id, branch_prefix_hex,
                episode_id, episode_sha256, span_start, span_end, extractor_id,
                confidence, valid_from, valid_to, recorded_at, superseded_at,
                fact_digest, erased, search_text
         FROM facts_eavt
         WHERE tenant_id = $1",
    );
    let mut params: Vec<Box<dyn ToSql + Sync + Send>> = vec![Box::new(tenant_id.to_string())];

    if !filter.include_erased {
        sql.push_str(" AND erased = FALSE");
    }

    match subject_arm {
        Some(Some(sub)) => {
            params.push(Box::new(sub.to_string()));
            sql.push_str(&format!(
                " AND subject_id IS NOT NULL AND subject_id = ${}",
                params.len()
            ));
        }
        Some(None) => {
            sql.push_str(" AND subject_id IS NULL");
        }
        None => {}
    }

    params.push(Box::new(filter.as_of));
    let as_of_idx = params.len();
    sql.push_str(&format!(
        " AND valid_from <= ${as_of_idx} AND ${as_of_idx} < valid_to"
    ));

    match filter.recorded_as_of {
        None => {
            sql.push_str(" AND superseded_at = 9007199254740991");
        }
        Some(rec_at) => {
            params.push(Box::new(rec_at));
            let rec_idx = params.len();
            sql.push_str(&format!(
                " AND recorded_at <= ${rec_idx} AND ${rec_idx} < superseded_at"
            ));
        }
    }

    if !filter.branch_prefix_ranges.is_empty() {
        let mut clauses = Vec::with_capacity(filter.branch_prefix_ranges.len() + 1);
        for (lo, hi) in &filter.branch_prefix_ranges {
            params.push(Box::new(lo.clone()));
            let lo_idx = params.len();
            params.push(Box::new(hi.clone()));
            let hi_idx = params.len();
            clauses.push(format!(
                "(branch_prefix_hex >= ${lo_idx} AND branch_prefix_hex < ${hi_idx})"
            ));
        }
        if filter.include_unbranched {
            clauses.push("branch_prefix_hex IS NULL".to_string());
        }
        sql.push_str(&format!(" AND ({})", clauses.join(" OR ")));
    } else if !filter.include_unbranched {
        sql.push_str(" AND branch_prefix_hex IS NOT NULL");
    }

    if let Some(ref entity_ids) = filter.entity_ids {
        if entity_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut placeholders = Vec::with_capacity(entity_ids.len());
        for eid in entity_ids {
            params.push(Box::new(eid.clone()));
            placeholders.push(format!("${}", params.len()));
        }
        sql.push_str(&format!(" AND entity_id IN ({})", placeholders.join(", ")));
    }

    let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|b| b.as_ref() as &(dyn ToSql + Sync)).collect();
    let rows = tx.query(&sql, &refs).await?;
    rows.iter().map(decode_pg_fact).collect()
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
        search_text: row.get(23),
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
        subject_id: row.get(21),
        erased: row.get(22),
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

fn decode_pg_action_commit(row: &Row) -> Result<StoredActionCommit, StoreError> {
    let targets_json: String = row.get(7);
    let acl_rev_prep: i64 = row.get(8);
    let acl_rev_comm: i64 = row.get(9);
    let enforcement_str: String = row.get(10);
    let outcome_str: String = row.get(11);
    let clock_source_str: Option<String> = row.get(20);

    Ok(StoredActionCommit {
        tenant_id: row.get(0),
        receipt_id: row.get(1),
        context_receipt_id: row.get(2),
        context_receipt_hash: row.get(3),
        principal_id: row.get(4),
        delegated_subject_id: row.get(5),
        action_kind: row.get(6),
        target_entity_ids: serde_json::from_str(&targets_json)?,
        acl_revision_prepared: i64_to_u64(acl_rev_prep, "acl_revision_prepared")?,
        acl_revision_committed: i64_to_u64(acl_rev_comm, "acl_revision_committed")?,
        source_enforcement_mode: conditional_write_from_str(&enforcement_str)?,
        outcome: action_outcome_from_str(&outcome_str)?,
        external_commit_ref: row.get(12),
        abort_reason: row.get(13),
        envelope_json: row.get(14),
        context_envelope_json: row.get(15),
        committed_at_ms: row.get(16),
        prepared_action_id: row.get(17),
        received_at_ms: row.get(18),
        executed_at_ms: row.get(19),
        clock_source: clock_source_from_opt_json(clock_source_str.as_deref())?,
        supersedes_receipt_id: row.get(21),
    })
}

fn decode_pg_prepared_action(row: &Row) -> Result<StoredPreparedAction, StoreError> {
    let targets_json: String = row.get(6);
    let acl_rev_prep: i64 = row.get(11);
    let preconditions_json: String = row.get(14);
    let enforcement_str: String = row.get(16);
    let status_str: String = row.get(17);

    Ok(StoredPreparedAction {
        tenant_id: row.get(0),
        prepared_action_id: row.get(1),
        idempotency_key: row.get(2),
        principal_id: row.get(3),
        delegated_subject_id: row.get(4),
        action_kind: row.get(5),
        target_entity_ids: serde_json::from_str(&targets_json)?,
        args_digest: row.get(7),
        context_receipt_id: row.get(8),
        context_receipt_hash: row.get(9),
        context_envelope_json: row.get(10),
        acl_revision_prepared: i64_to_u64(acl_rev_prep, "acl_revision_prepared")?,
        taxonomy_snapshot_id: row.get(12),
        memory_snapshot_id: row.get(13),
        preconditions: serde_json::from_str(&preconditions_json)?,
        valid_until_ms: row.get(15),
        source_enforcement_mode: conditional_write_from_str(&enforcement_str)?,
        status: PreparedActionStatus::parse(&status_str)?,
        action_receipt_id: row.get(18),
        created_at_ms: row.get(19),
        finalized_at_ms: row.get(20),
        intent_digest: row.get(21),
        authorized_facts_json: row.get(22),
        reconciled_receipt_id: row.get(23),
    })
}

fn decode_pg_agent_task(row: &Row) -> Result<StoredAgentTask, StoreError> {
    let base_acl_rev: i64 = row.get(5);
    let status_str: String = row.get(6);

    Ok(StoredAgentTask {
        tenant_id: row.get(0),
        task_id: row.get(1),
        principal_id: row.get(2),
        delegated_subject_id: row.get(3),
        base_snapshot_id: row.get(4),
        base_acl_revision: i64_to_u64(base_acl_rev, "base_acl_revision")?,
        status: task_status_from_str(&status_str)?,
        created_at: row.get(7),
        closed_at: row.get(8),
    })
}

fn decode_pg_task_proposal(row: &Row) -> Result<StoredTaskProposal, StoreError> {
    let value_str: String = row.get(5);
    let plane_str: String = row.get(6);
    let authority_i32: i32 = row.get(7);
    let sensitivity_i32: i32 = row.get(8);
    let span_start_i64: Option<i64> = row.get(12);
    let span_end_i64: Option<i64> = row.get(13);
    let refs_json: String = row.get(17);
    let disposition_str: String = row.get(18);

    let span_start = match span_start_i64 {
        None => None,
        Some(v) => Some(
            u32::try_from(v)
                .map_err(|_| StoreError::InvalidData(format!("span_start out of range: {v}")))?,
        ),
    };
    let span_end = match span_end_i64 {
        None => None,
        Some(v) => Some(
            u32::try_from(v)
                .map_err(|_| StoreError::InvalidData(format!("span_end out of range: {v}")))?,
        ),
    };

    Ok(StoredTaskProposal {
        tenant_id: row.get(0),
        proposal_id: row.get(1),
        task_id: row.get(2),
        entity_id: row.get(3),
        predicate: row.get(4),
        value_json: serde_json::from_str(&value_str)?,
        plane: plane_from_str(&plane_str)?,
        authority_tier: authority_from_i64(i64::from(authority_i32))?,
        sensitivity: sensitivity_from_i64(i64::from(sensitivity_i32))?,
        subject_id: row.get(9),
        branch_prefix_hex: row.get(10),
        episode_sha256: row.get(11),
        span_start,
        span_end,
        extractor_id: row.get(14),
        confidence: row.get(15),
        touches_guarded_predicate: row.get(16),
        referenced_fact_ids: serde_json::from_str(&refs_json)?,
        disposition: merge_disposition_from_str(&disposition_str)?,
        reason_code: row.get(19),
        created_at: row.get(20),
        created_fact_id: row.get(21),
        quarantine_id: row.get(22),
        erased: row.get(23),
    })
}

#[cfg(test)]
impl PostgresStore {
    async fn current_backend_pid(&self) -> Result<i32, StoreError> {
        let conn = self.acquire().await?;
        let row = conn
            .client()
            .query_one("SELECT pg_backend_pid()", &[])
            .await?;
        Ok(row.get(0))
    }

    async fn terminate_backend(&self, pid: i32) -> Result<bool, StoreError> {
        let conn = self.acquire().await?;
        let row = conn
            .client()
            .query_one("SELECT pg_terminate_backend($1)", &[&pid])
            .await?;
        let terminated: bool = row.get(0);
        if terminated {
            // Wait until PostgreSQL removes the terminated backend so the server-side
            // disconnect has definitely been emitted before returning.
            for _ in 0..100 {
                let alive_row = conn
                    .client()
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = $1)",
                        &[&pid],
                    )
                    .await?;
                let alive: bool = alive_row.get(0);
                if !alive {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        Ok(terminated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{
        ALL_TENANT_TABLES, LATEST_SCHEMA_VERSION, POSTGRES_MIGRATIONS, POSTGRES_SCHEMA_SQL,
    };
    use geometerdb_core::acl::Sensitivity;
    use geometerdb_core::authority::AuthorityTier;
    use geometerdb_core::epistemic::EpistemicPlane;
    use serde_json::json;

    #[test]
    fn postgres_rls_ddl_enforces_rls_on_all_seventeen_tables() {
        let ddl = POSTGRES_SCHEMA_SQL;

        // 0. Ordered versioned PostgreSQL migrations must match LATEST_SCHEMA_VERSION and never grant DELETE.
        assert_eq!(POSTGRES_MIGRATIONS.len(), LATEST_SCHEMA_VERSION as usize);
        let versions: Vec<i32> = POSTGRES_MIGRATIONS.iter().map(|(v, _, _)| *v).collect();
        assert_eq!(versions, vec![1, 2, 3, 4]);
        let (_, v4_name, v4_sql) = POSTGRES_MIGRATIONS[3];
        assert_eq!(v4_name, "0004_production_freshness_and_fts");
        assert!(
            v4_sql.contains("idx_facts_eavt_tenant_recorded")
                && v4_sql.contains("ADD COLUMN IF NOT EXISTS search_tsv tsvector")
                && v4_sql.contains("trg_facts_eavt_search_tsv")
                && v4_sql.contains("NEW.search_tsv := NULL")
                && v4_sql.contains("USING GIN (search_tsv)")
                && v4_sql.contains("WHERE erased = FALSE"),
            "v4 migration must provision tenant freshness index, erasure-safe tsvector trigger, and partial GIN index"
        );
        assert!(
            ddl.contains("CREATE TABLE IF NOT EXISTS schema_migrations")
                && ddl.contains("GRANT SELECT ON schema_migrations TO memory_app;"),
            "v1 migration must provision global schema_migrations ledger readable by memory_app"
        );
        for (_, name, sql) in POSTGRES_MIGRATIONS {
            assert!(
                !sql.contains("GRANT DELETE") && !sql.contains(", DELETE"),
                "migration {name} must never grant DELETE to memory_app"
            );
        }

        // 1. Non-owner, non-superuser role `memory_app` with NOBYPASSRLS.
        assert!(
            ddl.contains("CREATE ROLE memory_app") && ddl.contains("NOBYPASSRLS"),
            "migration must provision non-owner NOBYPASSRLS role `memory_app`"
        );
        assert!(
            ddl.contains("NOSUPERUSER"),
            "role `memory_app` must be explicitly NOSUPERUSER"
        );

        // 2. Every single one of the 17 tables must have ENABLE + FORCE RLS + tenant_isolation policy.
        assert_eq!(ALL_TENANT_TABLES.len(), 17);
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
            ddl.contains("GRANT SELECT, INSERT, UPDATE ON prepared_actions TO memory_app;"),
            "prepared_actions must grant SELECT, INSERT, UPDATE to memory_app"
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

    #[test]
    fn sync_postgres_store_implements_geometer_sql_store_trait() {
        fn assert_store<S: GeometerSqlStore + Clone + Send + Sync>() {}
        assert_store::<SyncPostgresStore>();
    }

    #[tokio::test]
    async fn postgres_rls_integration_two_tenant_isolation_when_configured() {
        let Ok(url) = std::env::var("GEOMETERDB_TEST_POSTGRES_URL") else {
            // Skipped when live Postgres is not configured in local environment.
            return;
        };

        let store = PostgresStore::connect(&url)
            .await
            .expect("connect to GEOMETERDB_TEST_POSTGRES_URL");

        store
            .apply_migrations()
            .await
            .expect("apply postgres RLS migrations");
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
            search_text: None,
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

    #[tokio::test]
    async fn postgres_pool_reconnects_after_backend_termination() {
        let Ok(url) = std::env::var("GEOMETERDB_TEST_POSTGRES_URL") else {
            // Skipped when live Postgres is not configured in local environment.
            return;
        };

        let admin = PostgresStore::connect_with_config(
            &url,
            PostgresPoolConfig {
                max_connections: 1,
                ..Default::default()
            },
        )
        .await
        .expect("connect admin store");
        admin
            .apply_migrations()
            .await
            .expect("apply postgres RLS migrations");

        let store = PostgresStore::connect_with_config(
            &url,
            PostgresPoolConfig {
                max_connections: 1,
                ..Default::default()
            },
        )
        .await
        .expect("connect pooled store");

        let initial_stats = store.pool_stats();
        assert_eq!(initial_stats.max_connections, 1);
        assert_eq!(initial_stats.total_connects, 1);
        assert_eq!(initial_stats.total_reconnects, 0);

        let pid_before = store.current_backend_pid().await.expect("pid before");
        let admin_pid = admin.current_backend_pid().await.expect("admin pid");
        assert_ne!(
            pid_before, admin_pid,
            "admin and pooled store must use distinct PostgreSQL backends"
        );

        let run_tag = uuid::Uuid::new_v4().simple().to_string();
        let tenant = format!("tenant_reconnect_{run_tag}");

        // Phase 1: terminate the pooled backend and give the background connection task
        // a brief window to receive Postgres FATAL 57P01 / TCP FIN (idle-eviction path).
        let terminated_first = admin
            .terminate_backend(pid_before)
            .await
            .expect("terminate first pooled backend");
        assert!(
            terminated_first,
            "pg_terminate_backend({pid_before}) must terminate the pooled backend"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let token_before = store
            .tenant_freshness_token(&tenant)
            .await
            .expect("tenant_freshness_token must transparently reconnect after backend termination");
        assert_eq!(token_before.snapshot_seq, 0);

        let pid_after_first = store
            .current_backend_pid()
            .await
            .expect("pid after first reconnect");
        assert_ne!(
            pid_after_first, pid_before,
            "pooled store must establish a brand-new backend PID after termination"
        );

        let stats_after_first = store.pool_stats();
        assert!(
            stats_after_first.total_reconnects >= 1,
            "expected total_reconnects >= 1 after backend termination, got {stats_after_first:?}"
        );
        assert!(
            stats_after_first.total_connects >= 2,
            "expected total_connects >= 2 after backend termination, got {stats_after_first:?}"
        );
        assert_eq!(stats_after_first.in_use_connections, 0);
        assert_eq!(stats_after_first.idle_connections, 1);

        // Phase 2: terminate the reconnected backend and immediately run a real write + read
        // without sleeping, verifying transparent recovery across acquire-eviction and
        // transaction-open retry paths.
        let terminated_second = admin
            .terminate_backend(pid_after_first)
            .await
            .expect("terminate second pooled backend");
        assert!(
            terminated_second,
            "pg_terminate_backend({pid_after_first}) must terminate the reconnected backend"
        );

        let fact = StoredFact {
            tenant_id: tenant.clone(),
            fact_id: format!("fact_reconnect_{run_tag}"),
            plane: EpistemicPlane::World,
            entity_id: "ent_reconnect".into(),
            predicate: "pool.reconnect_verified".into(),
            value_json: Some(json!(true)),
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
            fact_digest: "bb".repeat(32),
            erased: false,
            search_text: None,
        };
        store
            .insert_fact(&fact)
            .await
            .expect("insert_fact must transparently reconnect after immediate backend termination");

        let seen = store
            .query_facts(&tenant, &FactQueryFilter::live(200))
            .await
            .expect("query_facts after reconnect");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].fact_id, fact.fact_id);

        let token_after = store
            .tenant_freshness_token(&tenant)
            .await
            .expect("tenant_freshness_token after insert");
        assert!(token_after.snapshot_seq >= 1);

        let pid_after_second = store
            .current_backend_pid()
            .await
            .expect("pid after second reconnect");
        assert_ne!(
            pid_after_second, pid_after_first,
            "pooled store must establish another fresh backend PID after second termination"
        );

        let final_stats = store.pool_stats();
        assert!(
            final_stats.total_reconnects >= 2,
            "expected total_reconnects >= 2 after two backend terminations, got {final_stats:?}"
        );
        assert!(
            final_stats.total_connects >= 3,
            "expected total_connects >= 3 after two backend terminations, got {final_stats:?}"
        );
        assert_eq!(final_stats.in_use_connections, 0);
        assert_eq!(final_stats.idle_connections, 1);
    }
}
