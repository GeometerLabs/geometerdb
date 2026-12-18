// Purpose: Top-level `geometerdb` CLI binary with plain-English ergonomics for local SQLite
//          or PostgreSQL RLS setup, scoped queries, Phase 2 durable action preparation/commit/replay,
//          Phase 3 task-scoped proposals & re-validated merges, offline receipt verification,
//          and the Phase 1 scoped-read benchmark runner.
// Architectural layer: crates/geometerdb-cli (binary entry point).

mod bench_scoped;
mod demo;
mod mcp;
mod serve;
mod showcase;
mod workbench;
mod starters;
mod scenarios;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::DateTime;
use clap::{Args, Parser, Subcommand, ValueEnum};
use geometerdb_core::acl::Sensitivity;
use geometerdb_core::action::{
    compute_args_digest, ActionOutcome, ClockSource, ConditionalWriteSupport, ExternalOutcome,
    ReconciliationResolution, RequiredEvidence, ValidityScope,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::receipt::receipt_envelope_hash;
use geometerdb_core::task::MergeDisposition;
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, ActionReconcileRequest, GeometerDb, ProposalInput,
    QueryError, RecallRequest,
};
use geometerdb_sql::QuarantineStatus;
use geometerdb_verify::{
    verify_action_receipt_with_context_and_keyring, verify_action_receipt_with_context_json,
    verify_any_json, verify_any_json_with_keyring,
};
use serde_json::Value;

use crate::bench_scoped::{
    format_markdown_report, format_postgres_markdown_report, run_postgres_scoped_read_benchmark,
    run_scoped_read_benchmark, BenchConfig,
};
use crate::demo::{
    build_principal_context_allowing_revoked, build_principal_context_from_store,
    load_or_create_signing_key, now_unix_ms, seed_billing_credit_demo, DEMO_TENANT_ID,
};

/// GeometerDB — verifiable, policy-aware database for AI agents.
#[derive(Debug, Parser)]
#[command(
    name = "geometerdb",
    version,
    about = "Verifiable, policy-aware database for the facts an AI agent relies on before acting — and for validating what it proposes to change afterward."
)]
struct Cli {
    /// Optional PostgreSQL connection URL (overrides `--db` SQLite path when set).
    #[arg(long = "postgres-url", global = true, env = "GEOMETERDB_POSTGRES_URL")]
    postgres_url: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a GeometerDB SQLite or PostgreSQL database (optionally seeding a demo).
    Init {
        /// Path to the local SQLite WAL database file (ignored when `--postgres-url` is set).
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        /// Optional built-in demo dataset to seed (supported: `billing-credit`).
        #[arg(long)]
        demo: Option<String>,
        /// Choose support, ecommerce, hr or finance for a new local database.
        #[arg(long, conflicts_with="demo")]
        template: Option<starters::Template>,
    },
    /// Import trusted facts from CSV or JSON. Use --dry-run to validate without writing.
    Import {
        file: PathBuf,
        #[arg(long, default_value="./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value="default")]
        tenant: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Run agent safety scenarios against disposable in-memory databases.
    Test {
        #[arg(long, default_value="support")]
        template: starters::Template,
        /// Add custom JSON cases.
        #[arg(long)]
        cases: Option<PathBuf>,
        /// Write a machine-readable report.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write an offline HTML report.
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Show snapshot root, ACL revision, active fact count, pending reviews, and action commits.
    Status {
        /// Path to the SQLite database file (ignored when `--postgres-url` is set).
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        /// Tenant identifier to inspect.
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
    },
    /// Run a scoped, policy-authorized recall query and issue a signed ContextReceipt.
    Query {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        /// Acting agent or principal ID (e.g. `agent_support_1`).
        #[arg(long)]
        agent: String,
        /// Optional delegated user or customer subject ID (`act-as` scope, e.g. `customer_418`).
        #[arg(long = "for")]
        for_subject: Option<String>,
        /// Optional taxonomy branch ID (e.g. `india_retail`).
        #[arg(long)]
        branch: Option<String>,
        /// Natural-language or keyword question for lexical + graph retrieval.
        #[arg(long)]
        ask: String,
        /// Maximum number of authorized facts to return.
        #[arg(long, default_value_t = 10)]
        top_k: usize,
        /// Optional file path to save the signed ContextReceipt JSON.
        #[arg(long)]
        save_receipt: Option<PathBuf>,
    },
    /// Pre-action safety check (`prepare_action`): persist a prepared action, preconditions, and TTL.
    CheckAction {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        /// Acting agent ID (e.g. `agent_support_1`).
        #[arg(long)]
        agent: String,
        /// Optional delegated customer or employee scope (`act-as`).
        #[arg(long = "for")]
        for_subject: Option<String>,
        /// Optional taxonomy branch ID (e.g. `india_retail`).
        #[arg(long)]
        branch: Option<String>,
        /// Logical action identifier (e.g. `billing.issue_credit`).
        #[arg(long)]
        action: String,
        /// Target entity ID(s) affected by this action (repeatable).
        #[arg(long = "target", required = true)]
        targets: Vec<String>,
        /// Plain-English description of what the agent wants to check.
        #[arg(long)]
        ask: String,
        /// Mandatory evidence (`<ENTITY_ID:PREDICATE[:case|exec]>`, repeatable).
        #[arg(long = "require")]
        require: Vec<String>,
        /// Optional JSON object string binding action arguments via SHA-256 JCS digest.
        #[arg(long = "args-json")]
        args_json: Option<String>,
        /// Optional idempotency key for deduplicating action preparation retries.
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
        /// Precondition TTL window in milliseconds.
        #[arg(long, default_value_t = 60_000)]
        ttl_ms: i64,
        /// Downstream conditional-write capability (`enforced_cas`, `advisory_only`, `unknown`).
        #[arg(long, value_enum, default_value_t = CliEnforcementMode::AdvisoryOnly)]
        enforcement: CliEnforcementMode,
        /// Optional path to save the full prepared action JSON.
        #[arg(long = "out", alias = "save-prep")]
        out: Option<PathBuf>,
    },
    /// Record and validate an action outcome by prepared action ID and sign an ActionReceipt.
    CommitAction {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        /// Prepared action ID returned by `geometerdb check-action`.
        #[arg(long = "id")]
        id: String,
        /// Downstream execution outcome (`committed`, `aborted`, or `reconciling`).
        #[arg(long, value_enum, default_value_t = CliExternalOutcome::Committed)]
        outcome: CliExternalOutcome,
        /// External transaction or ledger reference (used with `--outcome committed`).
        #[arg(long = "ref", alias = "commit-ref")]
        commit_ref: Option<String>,
        /// External abort or timeout reason (used with `--outcome aborted` or `reconciling`).
        #[arg(long)]
        reason: Option<String>,
        /// Optional JSON arguments to hash and verify against the prepared `args_digest`.
        #[arg(long = "args-json")]
        args_json: Option<String>,
        /// Commit timestamp in Unix milliseconds (defaults to current epoch ms).
        #[arg(long = "committed-at")]
        committed_at: Option<i64>,
        /// Optional downstream execution timestamp in Unix milliseconds (used with `--connector-id`).
        #[arg(long = "executed-at")]
        executed_at: Option<i64>,
        /// Optional trusted downstream connector identifier attesting `--executed-at`.
        #[arg(long = "connector-id")]
        connector_id: Option<String>,
        /// Optional path to write the signed ActionReceipt JSON.
        #[arg(long = "out", alias = "save-receipt")]
        out: Option<PathBuf>,
    },
    /// Settle an `AwaitingReconciliation` action with a confirmed downstream outcome and superseding ActionReceipt.
    ReconcileAction {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        /// Prepared action ID currently awaiting reconciliation.
        #[arg(long = "id")]
        id: String,
        /// Confirmed downstream settlement (`committed` or `aborted`).
        #[arg(long, value_enum)]
        outcome: CliReconcileOutcome,
        /// External transaction or ledger reference (required when `--outcome committed`).
        #[arg(long = "ref", alias = "commit-ref")]
        commit_ref: Option<String>,
        /// Confirmed abort reason (optional when `--outcome aborted`).
        #[arg(long)]
        reason: Option<String>,
        /// Optional downstream execution timestamp in Unix milliseconds (used with `--connector-id`).
        #[arg(long = "executed-at")]
        executed_at: Option<i64>,
        /// Optional trusted downstream connector identifier attesting `--executed-at`.
        #[arg(long = "connector-id")]
        connector_id: Option<String>,
        /// Optional path to write the signed resolution ActionReceipt JSON.
        #[arg(long = "out", alias = "save-receipt")]
        out: Option<PathBuf>,
    },
    /// Reconstruct a disputed action's timeline and verify its receipts offline in under a second.
    ExplainAction {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        /// Action receipt ID (e.g. `act_...`).
        action_receipt_id: String,
    },
    /// Phase 3 task-scoped proposed writes and re-validated merge (`open`, `propose`, `merge`).
    Task {
        #[command(subcommand)]
        sub: TaskCommands,
    },
    /// Verify a signed GeometerDB receipt offline using `geometerdb-verify`.
    Verify {
        /// Path to a signed receipt JSON file (ContextReceipt, ActionReceipt, ErasureReceipt, etc.).
        receipt: PathBuf,
        /// Optional paired ContextReceipt JSON path (cross-checked when verifying an ActionReceipt).
        #[arg(long)]
        context: Option<PathBuf>,
        /// Expected Ed25519 signer public key (64-char lowercase hex; repeatable for multi-key verification).
        #[arg(long)]
        pubkey: Vec<String>,
        /// Optional path to a TrustedKeyRing JSON file (supports active, retired, and revoked keys).
        #[arg(long)]
        keyring: Option<PathBuf>,
    },
    /// Generate a cryptographically random Ed25519 signing key for PostgreSQL or key rotation.
    Keygen {
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run reproducible GeometerDB benchmarks.
    Bench {
        #[command(subcommand)]
        sub: BenchCommands,
    },
    /// Run a self-contained 4-act live walkthrough (safe action, stale policy block, prompt-injection quarantine, erasure).
    Demo,
    /// Start the local HTTP API server and embedded GeometerDB Studio web inspector.
    Serve {
        /// Path to the local SQLite WAL database file (ignored when `--postgres-url` is set).
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        /// Host address to bind the HTTP server on.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// TCP port to bind the HTTP server on.
        #[arg(long, default_value_t = 7432)]
        port: u16,
        /// Active tenant identifier.
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Seed the interactive showcase scenario on startup so Studio opens populated.
        #[arg(long, default_value_t = false)]
        demo: bool,
        /// Bind agent calls to this identity.
        #[arg(long, default_value="support_bot")]
        agent: String,
    },
    /// Run a local stdio MCP (Model Context Protocol) JSON-RPC 2.0 server for coding & AI agents.
    Mcp {
        /// Path to the local SQLite WAL database file (ignored when `--postgres-url` is set).
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        /// Active tenant identifier.
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Seed the interactive showcase scenario on startup.
        #[arg(long, default_value_t = false)]
        demo: bool,
        /// Bind agent calls to this identity.
        #[arg(long, default_value="support_bot")]
        agent: String,
        /// Expose trusted administrative tools. Never give this profile to an untrusted agent.
        #[arg(long)]
        admin: bool,
    },
    /// Write an official fact (or working note with `--note`) directly into GeometerDB.
    Put {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Target entity ID (e.g. `policy_india_credit` or `cust_418`).
        entity: String,
        /// Predicate name (e.g. `policy.max_credit_usd`).
        predicate: String,
        /// Value parsed as JSON, falling back to a plain JSON string.
        value: String,
        /// Save as a working note (`Opinion`) instead of an official world fact.
        #[arg(long, default_value_t = false)]
        note: bool,
        /// Customer / data-subject identifier for delegation and erasure.
        #[arg(long = "customer", alias = "for")]
        customer: Option<String>,
        /// Taxonomy branch ID (auto-created under `org` if missing).
        #[arg(long)]
        branch: Option<String>,
        /// Source provenance citation text.
        #[arg(long)]
        source: Option<String>,
        /// Extra lexical search keywords for BM25 recall.
        #[arg(long = "search-text")]
        search_text: Option<String>,
        /// Optional validity expiration timestamp (Unix milliseconds).
        #[arg(long = "valid-until")]
        valid_until: Option<i64>,
    },
    /// Grant an agent scoped branch, customer, or administrative access.
    Allow {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Agent or principal identifier (e.g. `support_bot`).
        agent: String,
        /// Taxonomy branch ID to grant access to (repeatable; defaults to `org`).
        #[arg(long = "branch")]
        branches: Vec<String>,
        /// Restrict access strictly to a single customer / data-subject ID.
        #[arg(long = "for", alias = "customer")]
        customer: Option<String>,
        /// Grant administrative roles (policy admin, privacy officer, curator).
        #[arg(long, default_value_t = false)]
        admin: bool,
    },
    /// Revoke all active ACL grants for an agent (bumping `acl_revision`).
    Revoke {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Agent or principal identifier to revoke.
        agent: String,
    },
    /// Run a scoped recall query and return authorized facts with a signed ContextReceipt.
    Ask {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Natural-language or keyword question.
        question: String,
        /// Execute under a specific agent's stored ACL grants.
        #[arg(long = "as", alias = "agent")]
        agent: Option<String>,
        /// Scope recall strictly to a customer / data-subject ID.
        #[arg(long = "for", alias = "customer")]
        customer: Option<String>,
        /// Restrict recall to a taxonomy branch.
        #[arg(long)]
        branch: Option<String>,
        /// Maximum number of authorized facts to return.
        #[arg(long = "top-k", default_value_t = 10)]
        top_k: usize,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Submit a guarded, source-cited agent write proposal (merged or quarantined).
    Propose {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Proposing agent identifier.
        #[arg(long = "as", alias = "agent")]
        agent: String,
        /// Target entity identifier.
        entity: String,
        /// Target predicate name.
        predicate: String,
        /// Proposed value parsed as JSON, falling back to a plain JSON string.
        value: String,
        /// Source provenance citation text.
        #[arg(long)]
        source: Option<String>,
        /// Customer / data-subject identifier.
        #[arg(long = "for", alias = "customer")]
        customer: Option<String>,
        /// Taxonomy branch identifier.
        #[arg(long)]
        branch: Option<String>,
        /// Request official `World` plane promotion (always quarantined for human review).
        #[arg(long, default_value_t = false)]
        official: bool,
    },
    /// Cryptographically erase a customer across all 7 tables and emit a signed ErasureReceipt.
    Forget {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Customer / data-subject identifier to erase.
        customer: String,
        /// Erasure request reference or reason.
        #[arg(long, default_value = "user-request")]
        reason: String,
        /// Optional path to write the signed ErasureReceipt JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum TaskCommands {
    /// Open a new agent task pinned to the tenant's live snapshot root and ACL revision.
    Open {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        #[arg(long)]
        agent: String,
        #[arg(long = "for")]
        for_subject: Option<String>,
    },
    /// Attach a source-cited write proposal to an open task (never mutates `world` directly).
    Propose(TaskProposeArgs),
    /// Re-validate live ACLs, delegation, and snapshot freshness to merge or quarantine task proposals.
    Merge {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        #[arg(long, default_value = DEMO_TENANT_ID)]
        tenant: String,
        #[arg(long)]
        agent: String,
        #[arg(long = "for")]
        for_subject: Option<String>,
        #[arg(long)]
        task: String,
    },
}

#[derive(Debug, Args)]
struct TaskProposeArgs {
    #[arg(long, default_value = "./geometer.db")]
    db: PathBuf,
    #[arg(long, default_value = DEMO_TENANT_ID)]
    tenant: String,
    #[arg(long)]
    agent: String,
    #[arg(long = "for")]
    for_subject: Option<String>,
    /// Open task ID returned by `geometerdb task open`.
    #[arg(long)]
    task: String,
    /// Target entity ID (e.g. `customer_418`).
    #[arg(long)]
    entity: String,
    /// Predicate name (e.g. `support.ticket_note` or `billing.remaining_credit_usd`).
    #[arg(long)]
    predicate: String,
    /// Value as JSON (falls back to a plain JSON string if not valid JSON).
    #[arg(long)]
    value: String,
    /// Target epistemic plane (`observation`, `opinion`, `world`, `experience`).
    #[arg(long, value_enum, default_value_t = CliPlane::Observation)]
    plane: CliPlane,
    /// Source episode SHA-256 hex digest citing the ticket/document supporting this proposal.
    #[arg(long, default_value = "")]
    episode_sha256: String,
    #[arg(long)]
    span_start: Option<u32>,
    #[arg(long)]
    span_end: Option<u32>,
    /// Optional taxonomy branch ID (e.g. `india_retail_billing`).
    #[arg(long)]
    branch: Option<String>,
    /// Referenced fact ID(s) that must remain unchanged for the proposal to stay fresh.
    #[arg(long = "ref-fact")]
    ref_facts: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum BenchCommands {
    /// Phase 1 head-to-head scoped-read scaling benchmark (1x -> 10x -> 100x unrelated tenant facts).
    ScopedRead {
        /// Comma-separated scale multipliers (default: `1,10,100`).
        #[arg(long, value_delimiter = ',', default_values_t = vec![1usize, 10, 100])]
        scales: Vec<usize>,
        /// Unrelated tenant facts at 1x scale (default: 1000).
        #[arg(long, default_value_t = 1000)]
        base_facts: usize,
        /// Timed iterations per arm at each scale (default: 25).
        #[arg(long, default_value_t = 25)]
        iterations: usize,
        /// Emit machine-readable JSON instead of the Markdown results table.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliEnforcementMode {
    #[value(name = "enforced_cas")]
    EnforcedCas,
    #[value(name = "advisory_only")]
    AdvisoryOnly,
    #[value(name = "unknown")]
    Unknown,
}

impl From<CliEnforcementMode> for ConditionalWriteSupport {
    fn from(m: CliEnforcementMode) -> Self {
        match m {
            CliEnforcementMode::EnforcedCas => ConditionalWriteSupport::EnforcedCas,
            CliEnforcementMode::AdvisoryOnly => ConditionalWriteSupport::AdvisoryOnly,
            CliEnforcementMode::Unknown => ConditionalWriteSupport::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliExternalOutcome {
    #[value(name = "committed")]
    Committed,
    #[value(name = "aborted")]
    Aborted,
    #[value(name = "reconciling")]
    Reconciling,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliReconcileOutcome {
    #[value(name = "committed")]
    Committed,
    #[value(name = "aborted")]
    Aborted,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPlane {
    #[value(name = "world")]
    World,
    #[value(name = "experience")]
    Experience,
    #[value(name = "observation")]
    Observation,
    #[value(name = "opinion")]
    Opinion,
}

impl From<CliPlane> for EpistemicPlane {
    fn from(p: CliPlane) -> Self {
        match p {
            CliPlane::World => EpistemicPlane::World,
            CliPlane::Experience => EpistemicPlane::Experience,
            CliPlane::Observation => EpistemicPlane::Observation,
            CliPlane::Opinion => EpistemicPlane::Opinion,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(exit) => exit,
        Err(msg) => {
            eprintln!("Error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let pg_url = cli.postgres_url.as_deref();
    match cli.command {
        Commands::Init { db, demo, template } => {
            if template.is_some() || demo.is_some() {
                if pg_url.is_some() || db.exists() {
                    return Err("Use a new local --db path and unset GEOMETERDB_POSTGRES_URL for sample data. For an isolated walkthrough run geometerdb demo.".into());
                }
            }
            if let Some(template) = template {
                let (handle, _) = open_facade_db(&db, None, DEMO_TENANT_ID)?;
                starters::seed(&handle, template)?;
                println!("Ready. Try geometerdb ask --db {} --agent {} \"{}\" ", db.display(), template.agent(), template.predicate());
                Ok(ExitCode::SUCCESS)
            } else {
                cmd_init(&db, pg_url, demo.as_deref())
            }
        }
        Commands::Import {file, db, tenant, dry_run} => {
            let rows = starters::read(&file)?;
            if dry_run {
                println!("Validated {} facts. No database opened.",rows.len());
            } else {
                let (handle, _) = open_facade_db(&db, pg_url, &tenant)?;
                starters::import(&handle, rows)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Test {template, cases, out, html} => scenarios::run(template, cases, out, html),
        Commands::Status { db, tenant } => cmd_status(&db, pg_url, &tenant),
        Commands::Query {
            db,
            tenant,
            agent,
            for_subject,
            branch,
            ask,
            top_k,
            save_receipt,
        } => cmd_query(
            &db,
            pg_url,
            &tenant,
            &agent,
            for_subject.as_deref(),
            branch.as_deref(),
            &ask,
            top_k,
            save_receipt.as_deref(),
        ),
        Commands::CheckAction {
            db,
            tenant,
            agent,
            for_subject,
            branch,
            action,
            targets,
            ask,
            require,
            args_json,
            idempotency_key,
            ttl_ms,
            enforcement,
            out,
        } => cmd_check_action(
            &db,
            pg_url,
            &tenant,
            &agent,
            for_subject.as_deref(),
            branch.as_deref(),
            &action,
            targets,
            &ask,
            require,
            args_json.as_deref(),
            idempotency_key,
            ttl_ms,
            enforcement.into(),
            out.as_deref(),
        ),
        Commands::CommitAction {
            db,
            tenant,
            id,
            outcome,
            commit_ref,
            reason,
            args_json,
            committed_at,
            executed_at,
            connector_id,
            out,
        } => cmd_commit_action(
            &db,
            pg_url,
            &tenant,
            &id,
            outcome,
            commit_ref,
            reason,
            args_json.as_deref(),
            committed_at,
            executed_at,
            connector_id,
            out.as_deref(),
        ),
        Commands::ReconcileAction {
            db,
            tenant,
            id,
            outcome,
            commit_ref,
            reason,
            executed_at,
            connector_id,
            out,
        } => cmd_reconcile_action(
            &db,
            pg_url,
            &tenant,
            &id,
            outcome,
            commit_ref,
            reason,
            executed_at,
            connector_id,
            out.as_deref(),
        ),
        Commands::ExplainAction {
            db,
            tenant,
            action_receipt_id,
        } => cmd_explain_action(&db, pg_url, &tenant, &action_receipt_id),
        Commands::Task { sub } => match sub {
            TaskCommands::Open {
                db,
                tenant,
                agent,
                for_subject,
            } => cmd_task_open(&db, pg_url, &tenant, &agent, for_subject.as_deref()),
            TaskCommands::Propose(args) => cmd_task_propose(args, pg_url),
            TaskCommands::Merge {
                db,
                tenant,
                agent,
                for_subject,
                task,
            } => cmd_task_merge(&db, pg_url, &tenant, &agent, for_subject.as_deref(), &task),
        },
        Commands::Verify {
            receipt,
            context,
            pubkey,
            keyring,
        } => cmd_verify(&receipt, context.as_deref(), &pubkey, keyring.as_deref()),
        Commands::Keygen { json } => cmd_keygen(json),
        Commands::Bench { sub } => match sub {
            BenchCommands::ScopedRead {
                scales,
                base_facts,
                iterations,
                json,
            } => cmd_bench_scoped_read(pg_url, scales, base_facts, iterations, json),
        },
        Commands::Demo => {
            showcase::run_demo()?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve {
            db,
            host,
            port,
            tenant,
            demo, agent,
        } => cmd_serve(&db, pg_url, &host, port, &tenant, demo, &agent),
        Commands::Mcp { db, tenant, demo, agent, admin } => cmd_mcp(&db, pg_url, &tenant, demo, &agent, admin),
        Commands::Put {
            db,
            tenant,
            entity,
            predicate,
            value,
            note,
            customer,
            branch,
            source,
            search_text,
            valid_until,
        } => cmd_put(
            &db,
            pg_url,
            &tenant,
            &entity,
            &predicate,
            &value,
            note,
            customer.as_deref(),
            branch.as_deref(),
            source.as_deref(),
            search_text.as_deref(),
            valid_until,
        ),
        Commands::Allow {
            db,
            tenant,
            agent,
            branches,
            customer,
            admin,
        } => cmd_allow(
            &db,
            pg_url,
            &tenant,
            &agent,
            branches,
            customer.as_deref(),
            admin,
        ),
        Commands::Revoke { db, tenant, agent } => cmd_revoke(&db, pg_url, &tenant, &agent),
        Commands::Ask {
            db,
            tenant,
            question,
            agent,
            customer,
            branch,
            top_k,
            json,
        } => cmd_ask(
            &db,
            pg_url,
            &tenant,
            &question,
            agent.as_deref(),
            customer.as_deref(),
            branch.as_deref(),
            top_k,
            json,
        ),
        Commands::Propose {
            db,
            tenant,
            agent,
            entity,
            predicate,
            value,
            source,
            customer,
            branch,
            official,
        } => cmd_propose(
            &db,
            pg_url,
            &tenant,
            &agent,
            &entity,
            &predicate,
            &value,
            source.as_deref(),
            customer.as_deref(),
            branch.as_deref(),
            official,
        ),
        Commands::Forget {
            db,
            tenant,
            customer,
            reason,
            out,
        } => cmd_forget(&db, pg_url, &tenant, &customer, &reason, out.as_deref()),
    }
}

// Require an explicit persistent signer via GEOMETERDB_SIGNING_KEY_HEX for PostgreSQL (fail closed).
fn cli_postgres_key() -> Result<(ed25519_dalek::SigningKey, PathBuf, bool), String> {
    let key = geometerdb::db::load_postgres_signing_key_from_env().map_err(format_query_error)?;
    Ok((key, PathBuf::from(geometerdb::SIGNING_KEY_ENV_VAR), false))
}

fn open_db(
    db_path: &Path,
    postgres_url: Option<&str>,
) -> Result<(GeometerDb, PathBuf, bool), String> {
    let (signing_key, key_path, key_created) = if postgres_url.is_some() {
        cli_postgres_key()?
    } else {
        load_or_create_signing_key(db_path)?
    };
    let db = match postgres_url {
        Some(url) => GeometerDb::open_postgres(url, signing_key).map_err(format_query_error)?,
        None => GeometerDb::open_sqlite(db_path, signing_key).map_err(format_query_error)?,
    };
    Ok((db, key_path, key_created))
}

fn describe_backend(db_path: &Path, postgres_url: Option<&str>) -> String {
    match postgres_url {
        Some(_) => "PostgreSQL RLS (via --postgres-url / GEOMETERDB_POSTGRES_URL)".to_string(),
        None => db_path.display().to_string(),
    }
}

fn parse_required_evidence(spec: &str) -> Result<RequiredEvidence, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (entity_id, predicate, scope) = match parts.as_slice() {
        [entity, pred] => (*entity, *pred, ValidityScope::ExecutionTime),
        [entity, pred, scope_str] => {
            let scope = match scope_str.trim().to_ascii_lowercase().as_str() {
                "case" | "case_time" => ValidityScope::CaseTime,
                "exec" | "execution" | "execution_time" => ValidityScope::ExecutionTime,
                other => {
                    return Err(format!(
                        "Invalid validity scope '{other}' in --require '{spec}'. Expected `:case` or `:exec`."
                    ));
                }
            };
            (*entity, *pred, scope)
        }
        _ => {
            return Err(format!(
                "Invalid --require value '{spec}'. Expected `<ENTITY_ID:PREDICATE[:case|exec]>` (e.g. `policy_india_credit_v1:policy.max_credit_usd:exec`)."
            ));
        }
    };

    let entity_id = entity_id.trim();
    let predicate = predicate.trim();
    if entity_id.is_empty() || predicate.is_empty() {
        return Err(format!(
            "Invalid --require value '{spec}': both entity ID and predicate must be non-empty."
        ));
    }

    Ok(RequiredEvidence {
        entity_id: entity_id.to_string(),
        predicate: predicate.to_string(),
        validity_scope: scope,
        min_authority: None,
    })
}

fn cmd_init(
    db_path: &Path,
    postgres_url: Option<&str>,
    demo: Option<&str>,
) -> Result<ExitCode, String> {
    let (db, key_path, key_created) = open_db(db_path, postgres_url)?;

    println!("Initialized GeometerDB");
    println!("  Database:   {}", describe_backend(db_path, postgres_url));
    println!(
        "  SigningKey: {} ({})",
        key_path.display(),
        if key_created {
            "created"
        } else {
            "reused existing"
        }
    );
    let pubkey_hex = db.verifying_key_hex();
    println!("  PublicKey:  {pubkey_hex}");
    if let Ok(kid) = geometerdb::key_id_for_pubkey_hex(&pubkey_hex) {
        println!("  KeyID:      {kid}");
    }

    let db_arg = db_path.display();
    if let Some(demo_name) = demo {
        match demo_name.trim().to_ascii_lowercase().as_str() {
            "billing-credit" => {
                let summary = seed_billing_credit_demo(&db)?;
                println!("\nSeeded Demo: billing-credit");
                println!("  Tenant:             {}", summary.tenant_id);
                println!(
                    "  Taxonomy Snapshot:  {}",
                    short_hex(&summary.taxonomy_snapshot_id)
                );
                println!(
                    "  Branches:           Org -> India Retail (0x{}) -> Billing & Credits (0x{}), Support (0x{}); Payroll (0x{}, restricted)",
                    summary.india_retail_prefix_hex,
                    summary.billing_prefix_hex,
                    summary.support_prefix_hex,
                    summary.payroll_prefix_hex
                );
                println!(
                    "  Seeded Facts:       {} active world facts (policy_india_credit_v1, customer_418, customer_419, restricted Payroll)",
                    summary.seeded_fact_ids.len()
                );
                println!("  Source Episode:     {}", short_hex(&summary.episode_sha256));
                println!("  ACL Revision:       {}", summary.acl_revision);
                println!("  Snapshot Root:      {}", short_hex(&summary.snapshot_root));
                println!("\nNext 3 commands to try:");
                println!("  1. geometerdb status --db {db_arg}");
                println!(
                    "  2. geometerdb check-action --db {db_arg} --agent agent_support_1 --for customer_418 --branch india_retail --action billing.issue_credit --target customer_418 --target policy_india_credit_v1 --require policy_india_credit_v1:policy.max_credit_usd --require customer_418:billing.remaining_credit_usd:exec --args-json '{{\"amount_usd\":5000}}' --ask \"Can I issue a 5000 USD credit?\""
                );
                println!(
                    "  3. geometerdb commit-action --db {db_arg} --id <PREPARED_ACTION_ID> --outcome committed --ref ledger_tx_1001 --args-json '{{\"amount_usd\":5000}}' --out ./action_receipt.json"
                );
                println!("\nThen verify offline:");
                println!("     geometerdb verify ./action_receipt.json");
            }
            other => {
                return Err(format!(
                    "Unknown demo '{other}'. Currently supported demos: `billing-credit`."
                ));
            }
        }
    } else {
        println!("\nNext 3 commands to try:");
        println!("  1. geometerdb demo");
        println!("  2. geometerdb status --db {db_arg}");
        println!("  3. geometerdb bench scoped-read --scales 1,10,100");
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_status(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
) -> Result<ExitCode, String> {
    if postgres_url.is_none() && !db_path.exists() {
        return Err(format!(
            "Database file '{}' does not exist yet. Run `geometerdb init --db {} --demo billing-credit` first.",
            db_path.display(),
            db_path.display()
        ));
    }
    let (db, _, _) = open_db(db_path, postgres_url)?;
    let schema_version = db.schema_version().map_err(format_query_error)?;
    let snap = db
        .store()
        .get_current_snapshot(tenant)
        .map_err(|e| format!("Failed to read snapshot state: {e}"))?;
    let acl_rev = db
        .store()
        .get_acl_revision(tenant)
        .map_err(|e| format!("Failed to read ACL revision: {e}"))?;
    let pending_quarantine = db
        .store()
        .list_quarantine(tenant, Some(QuarantineStatus::Pending))
        .map_err(|e| format!("Failed to read quarantine queue: {e}"))?;
    let commits = db
        .store()
        .list_action_commits(tenant, 10_000)
        .map_err(|e| format!("Failed to read action commits: {e}"))?;
    let taxonomy = db
        .store()
        .get_latest_taxonomy(tenant)
        .map_err(|e| format!("Failed to read taxonomy: {e}"))?;

    println!("GeometerDB Status");
    println!("  Database:           {}", describe_backend(db_path, postgres_url));
    println!("  Schema Version:     v{schema_version}");
    println!("  Tenant:             {tenant}");
    println!("  Privacy Mode:       standard-vpc");
    let pubkey_hex = db.verifying_key_hex();
    println!("  Signer Public Key:  {pubkey_hex}");
    if let Ok(kid) = geometerdb::key_id_for_pubkey_hex(&pubkey_hex) {
        println!("  Signer Key ID:      {kid}");
    }
    match snap {
        Some(s) => {
            println!("  Snapshot Seq:       {}", s.snapshot_seq);
            println!("  Incremental Root:   {}", s.incremental_root);
            println!("  Active Fact Count:  {}", s.active_fact_count);
            println!("  Last Snapshot At:   {}", format_ts_ms(s.updated_at));
        }
        None => {
            println!("  Snapshot Seq:       0 (no facts written yet)");
            println!("  Incremental Root:   <empty>");
            println!("  Active Fact Count:  0");
        }
    }
    match taxonomy {
        Some(t) => println!(
            "  Taxonomy:           {} node(s) (snapshot {})",
            t.node_count,
            short_hex(&t.taxonomy_snapshot_id)
        ),
        None => println!("  Taxonomy:           <none>"),
    }
    println!("  ACL Revision:       {acl_rev}");
    println!("  Pending Quarantine: {}", pending_quarantine.len());
    println!("  Action Commits:     {}", commits.len());
    if let Some(latest) = commits.first() {
        println!(
            "  Latest Action:      {} -> {} ({})",
            latest.receipt_id,
            latest.outcome.as_str(),
            latest.action_kind
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_query(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
    branch: Option<&str>,
    ask: &str,
    top_k: usize,
    save_receipt: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;
    let as_of = now_unix_ms();
    let principal = build_principal_context_from_store(&db, tenant, agent, for_subject)?;

    let mut req = RecallRequest::action_grade(ask, as_of);
    req.subject_id = for_subject.map(str::to_string);
    req.branch_id = branch.map(str::to_string);
    req.top_k = top_k.max(1);

    let resp = db.recall(&principal, &req).map_err(format_query_error)?;
    let receipt_val = serde_json::to_value(&resp.receipt)
        .map_err(|e| format!("Failed to encode receipt: {e}"))?;
    let receipt_hash = receipt_envelope_hash(&receipt_val)
        .map_err(|e| format!("Failed to hash receipt envelope: {e}"))?;

    println!("SCOPED RECALL RESULT");
    println!(
        "  Principal:       {}{}",
        agent,
        for_subject
            .map(|s| format!(" (acting for {s})"))
            .unwrap_or_default()
    );
    println!("  Query:           \"{ask}\"");
    println!("  Authorized Hits: {}", resp.facts.len());
    println!("  Receipt ID:      {}", resp.receipt.payload.receipt_id);
    println!("  Receipt Digest:  {receipt_hash}");
    println!(
        "  Snapshot Root:   {}",
        short_hex(&resp.receipt.payload.memory_snapshot_id)
    );

    if resp.facts.is_empty() {
        println!("\n  No authorized action-grade facts matched this scope.");
    } else {
        println!("\nAuthorized Facts:");
        for (idx, hit) in resp.facts.iter().enumerate() {
            println!(
                "  {}. [{}] {}:{} = {}",
                idx + 1,
                hit.fact_id,
                hit.entity_id,
                hit.predicate,
                hit.value
            );
            println!(
                "     plane={} authority={} sensitivity={:?} digest={} source={}",
                hit.plane.as_str(),
                hit.authority_tier.as_str(),
                hit.sensitivity,
                short_hex(&hit.fact_digest),
                hit.episode_sha256
                    .as_deref()
                    .map(short_hex)
                    .unwrap_or_else(|| "none".to_string())
            );
        }
    }

    if let Some(path) = save_receipt {
        let json_str = serde_json::to_string_pretty(&resp.receipt)
            .map_err(|e| format!("Failed to format receipt JSON: {e}"))?;
        std::fs::write(path, json_str)
            .map_err(|e| format!("Could not write receipt to '{}': {e}", path.display()))?;
        println!("\nSaved signed ContextReceipt to {}", path.display());
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_check_action(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
    branch: Option<&str>,
    action: &str,
    targets: Vec<String>,
    ask: &str,
    require_specs: Vec<String>,
    args_json_raw: Option<&str>,
    idempotency_key: Option<String>,
    ttl_ms: i64,
    enforcement: ConditionalWriteSupport,
    out_path: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;
    let as_of = now_unix_ms();
    let principal = build_principal_context_from_store(&db, tenant, agent, for_subject)?;

    let required_evidence = require_specs
        .iter()
        .map(|spec| parse_required_evidence(spec))
        .collect::<Result<Vec<_>, _>>()?;

    let args_json: Option<Value> = match args_json_raw {
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .map_err(|e| format!("Invalid --args-json payload: {e}"))?;
            Some(parsed)
        }
        None => None,
    };

    let mut recall = RecallRequest::action_grade(ask, as_of);
    recall.subject_id = for_subject.map(str::to_string);
    recall.branch_id = branch.map(str::to_string);
    recall.top_k = 10;
    recall.seed_entity_ids = targets.clone();

    let prep_req = ActionPrepRequest {
        recall,
        action_kind: action.to_string(),
        target_entity_ids: targets.clone(),
        ttl_ms,
        source_enforcement_mode: enforcement,
        required_evidence,
        args_json,
        idempotency_key,
        case_as_of: None,
    };

    let prep = db
        .prepare_action(&principal, &prep_req)
        .map_err(format_query_error)?;

    let verdict_banner = if prep.authorized_facts.is_empty() {
        "NEEDS REVIEW (no authorized action-grade facts found for this scope)"
    } else if prep.source_enforcement_mode == ConditionalWriteSupport::EnforcedCas {
        "ALLOW WITH PRECONDITIONS (downstream CAS enforced)"
    } else {
        "PROCEED WITH WARNING (downstream target is NOT CAS-enforced)"
    };

    println!("Prepared Action ID: {}", prep.prepared_action_id);
    println!("PRE-ACTION CHECK");
    println!("  Verdict:          {verdict_banner}");
    println!("  Action:           {action}");
    println!(
        "  Principal:        {}{}",
        agent,
        for_subject
            .map(|s| format!(" (acting for {s})"))
            .unwrap_or_default()
    );
    println!("  Targets:          {}", targets.join(", "));
    println!("  Idempotency Key:  {}", prep.idempotency_key);
    if let Some(ref digest) = prep.args_digest {
        println!("  Args Digest:      {digest}");
    }
    println!("  Enforcement Mode: {}", prep.source_enforcement_mode.as_str());
    println!("  ACL Revision:     {}", prep.acl_revision_prepared);
    println!(
        "  Valid Until:      {} (TTL {} ms)",
        format_ts_ms(prep.valid_until_ms),
        ttl_ms
    );
    println!(
        "  Context Receipt:  {} (hash {})",
        prep.context_receipt.payload.receipt_id,
        short_hex(&prep.context_receipt_hash)
    );
    println!("  Summary:          {}", prep.plain_english_summary);

    println!("\nPreconditions ({}):", prep.preconditions.len());
    for (idx, pre) in prep.preconditions.iter().enumerate() {
        let tok = pre
            .external_version_token
            .as_deref()
            .map(|t| format!("  etag/version={t}"))
            .unwrap_or_default();
        println!(
            "  {}. {} ({}:{}) [{}]  digest={}{}",
            idx + 1,
            pre.fact_id,
            pre.entity_id,
            pre.predicate,
            pre.validity_scope.as_str(),
            short_hex(&pre.fact_digest),
            tok
        );
    }

    if let Some(path) = out_path {
        let json_str = serde_json::to_string_pretty(&prep)
            .map_err(|e| format!("Failed to serialize prepared action JSON: {e}"))?;
        std::fs::write(path, json_str)
            .map_err(|e| format!("Could not write prepared action to '{}': {e}", path.display()))?;
        println!("\nSaved prepared action JSON to {}", path.display());
    }

    println!(
        "\nNext step — record downstream outcome:\n  geometerdb commit-action --id {} --outcome committed --ref ledger_tx_1001",
        prep.prepared_action_id
    );

    Ok(ExitCode::SUCCESS)
}

fn resolve_clock_provenance(
    connector_id: Option<String>,
    executed_at: Option<i64>,
) -> (Option<ClockSource>, Option<i64>) {
    match connector_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(cid) => (
            Some(ClockSource::TrustedConnector { connector_id: cid }),
            executed_at,
        ),
        None => (Some(ClockSource::ServerClock), None),
    }
}

fn format_clock_source(source: Option<&ClockSource>) -> String {
    match source {
        Some(ClockSource::TrustedConnector { connector_id }) => {
            format!("trusted_connector ({connector_id})")
        }
        Some(ClockSource::ServerClock) | None => "server_clock".to_string(),
    }
}

fn outcome_banner_label(outcome: ActionOutcome) -> &'static str {
    match outcome {
        ActionOutcome::Committed => "COMMITTED",
        ActionOutcome::CommittedUnconditionalWarning => "COMMITTED_UNCONDITIONAL_WARNING",
        ActionOutcome::AbortedStalePrecondition => "ABORTED_STALE_PRECONDITION",
        ActionOutcome::AbortedRevokedAcl => "ABORTED_REVOKED_ACL",
        ActionOutcome::AbortedExpired => "ABORTED_EXPIRED",
        ActionOutcome::AwaitingReconciliation => "AWAITING_RECONCILIATION",
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_commit_action(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    prepared_action_id: &str,
    outcome: CliExternalOutcome,
    commit_ref: Option<String>,
    reason: Option<String>,
    args_json_raw: Option<&str>,
    committed_at: Option<i64>,
    executed_at: Option<i64>,
    connector_id: Option<String>,
    out_path: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;

    let external_outcome = match outcome {
        CliExternalOutcome::Committed => ExternalOutcome::ConfirmedCommitted { commit_ref },
        CliExternalOutcome::Aborted => ExternalOutcome::ConfirmedAborted {
            reason: reason.unwrap_or_else(|| "external_aborted".to_string()),
        },
        CliExternalOutcome::Reconciling => ExternalOutcome::AwaitingReconciliation {
            reason: reason.unwrap_or_else(|| "external_timeout".to_string()),
        },
    };

    let args_digest = match args_json_raw {
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .map_err(|e| format!("Invalid --args-json payload: {e}"))?;
            Some(
                compute_args_digest(&parsed)
                    .map_err(|e| format!("Failed to compute args digest: {e}"))?,
            )
        }
        None => None,
    };

    let received_at_ms = committed_at.unwrap_or_else(now_unix_ms);
    let (clock_source, effective_executed_at) = resolve_clock_provenance(connector_id, executed_at);

    let commit_req = ActionCommitRequest {
        tenant_id: tenant.to_string(),
        prepared_action_id: prepared_action_id.to_string(),
        external_outcome,
        committed_at_ms: received_at_ms,
        received_at_ms: Some(received_at_ms),
        executed_at_ms: effective_executed_at,
        clock_source,
        args_digest,
        principal_id: None,
        delegated_subject_id: None,
    };

    let resp = db
        .commit_action(&commit_req)
        .map_err(format_query_error)?;
    let payload = &resp.action_receipt.payload;

    let outcome_label = outcome_banner_label(resp.outcome);

    println!("ACTION COMMIT RESULT");
    println!(
        "  Outcome:             {} ({outcome_label})",
        resp.outcome.as_str()
    );
    println!(
        "  Prepared Action ID:  {}",
        payload
            .prepared_action_id
            .as_deref()
            .unwrap_or(prepared_action_id)
    );
    println!("  Action Receipt ID:   {}", payload.receipt_id);
    println!("  Audit Seq:           {}", resp.audit_seq);
    println!(
        "  Received At:         {}",
        format_ts_ms(payload.received_at_ms.unwrap_or(payload.committed_at_ms))
    );
    if let Some(exec_ms) = payload.executed_at_ms {
        println!("  Executed At:         {}", format_ts_ms(exec_ms));
    }
    println!(
        "  Clock Source:        {}",
        format_clock_source(payload.clock_source.as_ref())
    );
    if let Some(ref note) = payload.reconciliation_note {
        println!("  Reconciliation Note: {note}");
    }
    println!("  Verdict:             {}", resp.plain_english_verdict);
    println!("  Receipt Digest:      {}", resp.action_receipt_hash);
    println!(
        "  ACL Revision:        {} -> {}",
        payload.acl_revision_prepared, payload.acl_revision_committed
    );
    if let Some(ref ext_ref) = payload.external_commit_ref {
        println!("  External Ref:        {ext_ref}");
    }
    if let Some(ref abort_reason) = payload.abort_reason {
        println!("  Abort Reason:        {abort_reason}");
    }

    if !resp.warnings.is_empty() {
        println!("\nWARNINGS:");
        for w in &resp.warnings {
            println!("  ! {w}");
        }
    }

    if let Some(path) = out_path {
        let json_str = serde_json::to_string_pretty(&resp.action_receipt)
            .map_err(|e| format!("Failed to format ActionReceipt JSON: {e}"))?;
        std::fs::write(path, json_str)
            .map_err(|e| format!("Could not write ActionReceipt to '{}': {e}", path.display()))?;
        println!("\nSaved signed ActionReceipt to {}", path.display());
    }

    if postgres_url.is_some() {
        println!(
            "\nInspect timeline anytime:\n  geometerdb explain-action {}",
            payload.receipt_id
        );
    } else {
        println!(
            "\nInspect timeline anytime:\n  geometerdb explain-action --db {} {}",
            db_path.display(),
            payload.receipt_id
        );
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_reconcile_action(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    prepared_action_id: &str,
    outcome: CliReconcileOutcome,
    commit_ref: Option<String>,
    reason: Option<String>,
    executed_at: Option<i64>,
    connector_id: Option<String>,
    out_path: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;

    let resolution = match outcome {
        CliReconcileOutcome::Committed => {
            let trimmed_ref = commit_ref
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "Missing required `--ref <COMMIT_REF>` when `--outcome committed` is specified."
                        .to_string()
                })?;
            ReconciliationResolution::ConfirmedCommitted {
                commit_ref: trimmed_ref,
            }
        }
        CliReconcileOutcome::Aborted => {
            let detail = reason
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "confirmed_aborted_during_reconciliation".to_string());
            ReconciliationResolution::ConfirmedAborted { reason: detail }
        }
    };

    let received_at_ms = now_unix_ms();
    let (clock_source, effective_executed_at) = resolve_clock_provenance(connector_id, executed_at);

    let reconcile_req = ActionReconcileRequest {
        tenant_id: tenant.to_string(),
        prepared_action_id: prepared_action_id.to_string(),
        resolution,
        received_at_ms,
        executed_at_ms: effective_executed_at,
        clock_source,
        principal_id: None,
        delegated_subject_id: None,
    };

    let resp = db
        .reconcile_action(&reconcile_req)
        .map_err(format_query_error)?;
    let payload = &resp.action_receipt.payload;
    let outcome_label = outcome_banner_label(resp.outcome);
    let supersedes_id = resp
        .supersedes_receipt_id
        .as_deref()
        .or(payload.supersedes_receipt_id.as_deref())
        .unwrap_or("<none>");

    println!("ACTION RECONCILIATION RESULT");
    println!(
        "  Outcome:                {} ({outcome_label})",
        resp.outcome.as_str()
    );
    println!(
        "  Prepared Action ID:     {}",
        payload
            .prepared_action_id
            .as_deref()
            .unwrap_or(prepared_action_id)
    );
    println!("  Resolution Receipt ID:  {}", payload.receipt_id);
    println!("  Supersedes Receipt ID:  {supersedes_id}");
    println!("  Audit Seq:              {}", resp.audit_seq);
    println!(
        "  Received At:            {}",
        format_ts_ms(payload.received_at_ms.unwrap_or(payload.committed_at_ms))
    );
    if let Some(exec_ms) = payload.executed_at_ms {
        println!("  Executed At:            {}", format_ts_ms(exec_ms));
    }
    println!(
        "  Clock Source:           {}",
        format_clock_source(payload.clock_source.as_ref())
    );
    if let Some(ref note) = payload.reconciliation_note {
        println!("  Reconciliation Note:    {note}");
    }
    println!("  Verdict:                {}", resp.plain_english_verdict);
    println!("  Receipt Digest:         {}", resp.action_receipt_hash);
    if let Some(ref ext_ref) = payload.external_commit_ref {
        println!("  External Ref:           {ext_ref}");
    }
    if let Some(ref abort_reason) = payload.abort_reason {
        println!("  Abort Reason:           {abort_reason}");
    }

    if !resp.warnings.is_empty() {
        println!("\nWARNINGS:");
        for w in &resp.warnings {
            println!("  ! {w}");
        }
    }

    if let Some(path) = out_path {
        let json_str = serde_json::to_string_pretty(&resp.action_receipt)
            .map_err(|e| format!("Failed to format resolution ActionReceipt JSON: {e}"))?;
        std::fs::write(path, json_str).map_err(|e| {
            format!(
                "Could not write resolution ActionReceipt to '{}': {e}",
                path.display()
            )
        })?;
        println!("\nSaved signed resolution ActionReceipt to {}", path.display());
    }

    if postgres_url.is_some() {
        println!(
            "\nInspect timeline anytime:\n  geometerdb explain-action {}",
            payload.receipt_id
        );
    } else {
        println!(
            "\nInspect timeline anytime:\n  geometerdb explain-action --db {} {}",
            db_path.display(),
            payload.receipt_id
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_explain_action(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    action_receipt_id: &str,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;
    let exp = db
        .explain_action(tenant, action_receipt_id)
        .map_err(format_query_error)?;

    let action_json = serde_json::to_string(&exp.action_receipt)
        .map_err(|e| format!("Failed to serialize action receipt for offline verification: {e}"))?;
    let ctx_json = match exp.context_receipt.as_ref() {
        Some(c) => Some(
            serde_json::to_string(c)
                .map_err(|e| format!("Failed to serialize paired context receipt: {e}"))?,
        ),
        None => None,
    };

    let verify_report = verify_action_receipt_with_context_json(
        &action_json,
        ctx_json.as_deref(),
        Some(&db.verifying_key_hex()),
    );

    println!("ACTION INCIDENT RECONSTRUCTION");
    println!(
        "  Action Receipt:   {}",
        exp.action_receipt.payload.receipt_id
    );
    if let Some(ref prep_id) = exp.action_receipt.payload.prepared_action_id {
        println!("  Prepared Action:  {prep_id}");
    }
    println!(
        "  Context Receipt:  {}",
        exp.action_receipt.payload.context_receipt_id
    );
    println!(
        "  Action Kind:      {}",
        exp.action_receipt.payload.action_kind
    );
    println!("  Outcome:          {}", exp.outcome.as_str());
    if let Some(ref supersedes) = exp.action_receipt.payload.supersedes_receipt_id {
        println!("  Supersedes:       {supersedes}");
    }
    println!(
        "  Received At:      {}",
        format_ts_ms(
            exp.action_receipt
                .payload
                .received_at_ms
                .unwrap_or(exp.action_receipt.payload.committed_at_ms)
        )
    );
    if let Some(exec_ms) = exp.action_receipt.payload.executed_at_ms {
        println!("  Executed At:      {}", format_ts_ms(exec_ms));
    }
    println!(
        "  Clock Source:     {}",
        format_clock_source(exp.action_receipt.payload.clock_source.as_ref())
    );
    if let Some(ref note) = exp.action_receipt.payload.reconciliation_note {
        println!("  Reconciliation:   {note}");
    }
    println!(
        "  ACL Changed?:     {}",
        if exp.acl_changed_between_read_and_commit {
            "YES (permissions or delegation changed between read and commit)"
        } else {
            "no"
        }
    );
    println!("  Preconditions:    {}", exp.precondition_count);

    if exp.related_action_receipts.len() > 1 {
        println!(
            "\nRelated Action Receipts ({}):",
            exp.related_action_receipts.len()
        );
        for (idx, r) in exp.related_action_receipts.iter().enumerate() {
            let p = &r.payload;
            let supersedes_part = p
                .supersedes_receipt_id
                .as_deref()
                .map(|s| format!(" supersedes={s}"))
                .unwrap_or_default();
            let ref_part = p
                .external_commit_ref
                .as_deref()
                .map(|ext| format!(" ref={ext}"))
                .unwrap_or_default();
            let clock_part = format!(" clock={}", format_clock_source(p.clock_source.as_ref()));
            println!(
                "  {}. {} outcome={} at={}{}{}{}",
                idx + 1,
                p.receipt_id,
                p.outcome.as_str(),
                format_ts_ms(p.received_at_ms.unwrap_or(p.committed_at_ms)),
                supersedes_part,
                ref_part,
                clock_part
            );
        }
    }

    println!("\nTimeline:");
    for step in &exp.plain_english_timeline {
        println!("  {step}");
    }

    println!("\nOffline Cryptographic Verification (geometerdb-verify):");
    println!(
        "  Status:           {} ({})",
        if verify_report.status.is_verified() {
            "VERIFIED"
        } else {
            "FAILED"
        },
        verify_report.status.as_str()
    );
    println!(
        "  Checked Claims:   {} check(s) passed",
        verify_report.checked_claims.len()
    );
    if !verify_report.failures.is_empty() {
        println!("  Failures:");
        for f in &verify_report.failures {
            println!("    - {f}");
        }
    }
    println!("  Untested Boundaries:");
    for b in &verify_report.untested_boundaries {
        println!("    - {b}");
    }

    if verify_report.status.is_verified() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn cmd_task_open(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;
    let principal = build_principal_context_from_store(&db, tenant, agent, for_subject)?;
    let now = now_unix_ms();
    let task = db
        .open_task(&principal, now)
        .map_err(format_query_error)?;

    println!("OPENED AGENT TASK");
    println!("  Task ID:           {}", task.task_id);
    println!("  Tenant:            {}", task.tenant_id);
    println!(
        "  Principal:         {}{}",
        task.principal_id,
        task.delegated_subject_id
            .as_deref()
            .map(|s| format!(" (acting for {s})"))
            .unwrap_or_default()
    );
    println!("  Base Snapshot:     {}", short_hex(&task.base_snapshot_id));
    println!("  Base ACL Revision: {}", task.base_acl_revision);
    println!("  Status:            {}", task.status.as_str());
    Ok(ExitCode::SUCCESS)
}

fn cmd_task_propose(
    args: TaskProposeArgs,
    postgres_url: Option<&str>,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(&args.db, postgres_url)?;
    let principal = build_principal_context_from_store(
        &db,
        &args.tenant,
        &args.agent,
        args.for_subject.as_deref(),
    )?;

    let value_json: Value =
        serde_json::from_str(&args.value).unwrap_or_else(|_| Value::String(args.value.clone()));

    let branch_prefix_hex = if let Some(ref branch_id) = args.branch {
        let tax = db
            .store()
            .get_latest_taxonomy(&args.tenant)
            .map_err(|e| format!("Failed to read taxonomy: {e}"))?
            .ok_or_else(|| format!("No taxonomy found in tenant '{}'", args.tenant))?;
        let skel: geometerdb_core::taxonomy::TaxonomySkeleton =
            serde_json::from_str(&tax.skeleton_json)
                .map_err(|e| format!("Failed to parse taxonomy skeleton: {e}"))?;
        let node = skel
            .get(branch_id)
            .ok_or_else(|| format!("Taxonomy branch '{branch_id}' not found."))?;
        Some(node.prefix.to_hex())
    } else {
        principal
            .effective
            .branch_grants
            .first()
            .map(|g| g.prefix.to_hex())
    };

    let input = ProposalInput {
        entity_id: args.entity,
        predicate: args.predicate,
        value_json,
        plane: args.plane.into(),
        authority_tier: AuthorityTier::ExtractedProposed,
        sensitivity: Sensitivity::CustomerVisible,
        subject_id: args.for_subject.clone(),
        branch_prefix_hex,
        episode_sha256: args.episode_sha256,
        span_start: args.span_start,
        span_end: args.span_end,
        extractor_id: Some(args.agent.clone()),
        confidence: 0.90,
        touches_guarded_predicate: false,
        referenced_fact_ids: args.ref_facts,
    };

    let prop = db
        .propose_write(&principal, &args.task, input, now_unix_ms())
        .map_err(format_query_error)?;

    println!("PROPOSAL ATTACHED TO TASK (not yet merged)");
    println!("  Proposal ID:       {}", prop.proposal_id);
    println!("  Task ID:           {}", prop.task_id);
    println!("  Target:            {}:{}", prop.entity_id, prop.predicate);
    println!("  Plane:             {}", prop.plane.as_str());
    println!("  Guarded Predicate: {}", prop.touches_guarded_predicate);
    println!(
        "  Source Episode:    {}",
        if prop.episode_sha256.is_empty() {
            "<missing — will be quarantined on merge>".to_string()
        } else {
            short_hex(&prop.episode_sha256)
        }
    );
    println!("  Disposition:       {}", prop.disposition.as_str());
    Ok(ExitCode::SUCCESS)
}

fn cmd_task_merge(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
    task_id: &str,
) -> Result<ExitCode, String> {
    let (db, _, _) = open_db(db_path, postgres_url)?;
    let principal = build_principal_context_allowing_revoked(&db, tenant, agent, for_subject)?;
    let now = now_unix_ms();
    let report = db
        .merge_task(&principal, task_id, now, now)
        .map_err(format_query_error)?;

    println!("TASK RE-VALIDATED MERGE REPORT");
    println!("  Task ID:      {}", report.task_id);
    println!("  Status:       {}", report.status.as_str());
    println!(
        "  ACL Revision: {} -> {}",
        report.base_acl_revision, report.current_acl_revision
    );
    println!(
        "  Snapshot:     {} -> {}",
        short_hex(&report.base_snapshot_id),
        short_hex(&report.current_snapshot_id)
    );
    println!("\nProposal Dispositions ({}):", report.results.len());
    for (idx, item) in report.results.iter().enumerate() {
        let label = match item.disposition {
            MergeDisposition::Accepted => "ACCEPTED",
            MergeDisposition::Quarantined => "QUARANTINED (human review required)",
            MergeDisposition::RejectedStale => "REJECTED (stale base facts)",
            MergeDisposition::RejectedRevoked => "REJECTED (ACL or delegation revoked)",
            MergeDisposition::Pending => "PENDING",
        };
        println!("  {}. {} -> {}", idx + 1, item.proposal_id, label);
        println!("     Reason: {}", item.reason_code);
        if let Some(ref fid) = item.created_fact_id {
            println!("     Created Fact ID: {fid}");
        }
        if let Some(ref qid) = item.quarantine_id {
            println!("     Quarantine ID:   {qid}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn resolve_verify_keyring(
    pubkeys: &[String],
    keyring_path: Option<&Path>,
) -> Result<Option<geometerdb::TrustedKeyRing>, String> {
    let cleaned_pubkeys: Vec<String> = pubkeys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    if let Some(kr_path) = keyring_path {
        let raw_kr = std::fs::read_to_string(kr_path).map_err(|e| {
            format!(
                "Could not read keyring file '{}': {e}",
                kr_path.display()
            )
        })?;
        let mut kr = geometerdb::TrustedKeyRing::from_json(&raw_kr)
            .map_err(|e| format!("Invalid keyring file '{}': {e}", kr_path.display()))?;
        for pk in &cleaned_pubkeys {
            kr.add_active(pk.clone(), None)
                .map_err(|e| format!("Failed merging --pubkey '{pk}' into keyring: {e}"))?;
        }
        Ok(Some(kr))
    } else if cleaned_pubkeys.len() > 1 {
        let kr = geometerdb::TrustedKeyRing::from_pubkeys(&cleaned_pubkeys)
            .map_err(|e| format!("Invalid --pubkey list: {e}"))?;
        Ok(Some(kr))
    } else {
        Ok(None)
    }
}

fn cmd_verify(
    receipt_path: &Path,
    context_path: Option<&Path>,
    pubkeys: &[String],
    keyring_path: Option<&Path>,
) -> Result<ExitCode, String> {
    let receipt_json = std::fs::read_to_string(receipt_path).map_err(|e| {
        format!(
            "Could not read receipt file '{}': {e}",
            receipt_path.display()
        )
    })?;

    let ctx_json = match context_path {
        Some(ctx_p) => Some(std::fs::read_to_string(ctx_p).map_err(|e| {
            format!(
                "Could not read paired context receipt file '{}': {e}",
                ctx_p.display()
            )
        })?),
        None => None,
    };

    let resolved_keyring = resolve_verify_keyring(pubkeys, keyring_path)?;

    let report = if let Some(ref kr) = resolved_keyring {
        if let Some(ref ctx) = ctx_json {
            verify_action_receipt_with_context_and_keyring(&receipt_json, Some(ctx.as_str()), kr)
        } else {
            verify_any_json_with_keyring(&receipt_json, kr)
        }
    } else {
        let single_pk = pubkeys.first().map(|s| s.trim());
        if let Some(ref ctx) = ctx_json {
            verify_action_receipt_with_context_json(&receipt_json, Some(ctx.as_str()), single_pk)
        } else {
            verify_any_json(&receipt_json, single_pk)
        }
    };

    println!("OFFLINE RECEIPT VERIFICATION (geometerdb-verify)");
    println!(
        "  Status:     {} ({})",
        if report.status.is_verified() {
            "VERIFIED"
        } else {
            "FAILED"
        },
        report.status.as_str()
    );
    println!("  Kind:       {}", report.kind);
    if let Some(ref id) = report.receipt_id {
        println!("  Receipt ID: {id}");
    }

    println!("\nChecked Claims ({}):", report.checked_claims.len());
    for claim in &report.checked_claims {
        println!("  [ok] {claim}");
    }

    if !report.failures.is_empty() {
        println!("\nFailures ({}):", report.failures.len());
        for failure in &report.failures {
            println!("  [FAIL] {failure}");
        }
    }

    println!(
        "\nUntested Boundaries ({}):",
        report.untested_boundaries.len()
    );
    for boundary in &report.untested_boundaries {
        println!("  [boundary] {boundary}");
    }

    if report.status.is_verified() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn cmd_keygen(as_json: bool) -> Result<ExitCode, String> {
    let signing_key = geometerdb::db::generate_random_signing_key().map_err(format_query_error)?;
    let seed_hex = hex::encode(signing_key.as_bytes());
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let kid = geometerdb::key_id_for_pubkey_hex(&pubkey_hex)?;
    let keyring_example = geometerdb::TrustedKeyRing {
        keys: vec![geometerdb::TrustedKeyEntry {
            kid: Some(kid.clone()),
            pubkey_hex: pubkey_hex.clone(),
            status: geometerdb::KeyStatus::Active,
            label: Some("primary".to_string()),
            not_before_ms: None,
            not_after_ms: None,
        }],
    };

    if as_json {
        let out = serde_json::to_string_pretty(&serde_json::json!({
            "signing_key_hex": seed_hex,
            "verifying_key_hex": pubkey_hex,
            "key_id": kid,
            "keyring_example": keyring_example,
        }))
        .map_err(|e| format!("Failed to serialize keygen JSON: {e}"))?;
        println!("{out}");
    } else {
        let keyring_json = serde_json::to_string_pretty(&keyring_example)
            .map_err(|e| format!("Failed to serialize keyring example JSON: {e}"))?;
        println!("Generated GeometerDB Ed25519 Signing Key");
        println!("  Key ID:      {kid}");
        println!("  Public Key:  {pubkey_hex}");
        println!(
            "\nExport for PostgreSQL deployments (store securely in a secrets manager; never commit):"
        );
        println!("  export {}=\"{seed_hex}\"", geometerdb::SIGNING_KEY_ENV_VAR);
        println!("\nSingle-key TrustedKeyRing JSON (for `geometerdb verify --keyring` or POST /v1/verify):");
        println!("{keyring_json}");
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_bench_scoped_read(
    postgres_url: Option<&str>,
    scales: Vec<usize>,
    base_facts: usize,
    iterations: usize,
    as_json: bool,
) -> Result<ExitCode, String> {
    let config = BenchConfig {
        scales,
        base_facts,
        iterations,
    };

    if let Some(url) = postgres_url {
        let report = run_postgres_scoped_read_benchmark(url, &config)?;
        if as_json {
            let out = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("Failed to serialize PostgreSQL benchmark JSON: {e}"))?;
            println!("{out}");
        } else {
            print!("{}", format_postgres_markdown_report(&report));
        }
        return if report.all_parity_checks_passed {
            Ok(ExitCode::SUCCESS)
        } else {
            Ok(ExitCode::FAILURE)
        };
    }

    let report = run_scoped_read_benchmark(&config)?;
    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("Failed to serialize benchmark JSON: {e}"))?;
        println!("{out}");
    } else {
        print!("{}", format_markdown_report(&report));
    }

    if report.all_parity_checks_passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn open_facade_db(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
) -> Result<(geometerdb::GeometerDb, String), String> {
    let (base, backend) = match postgres_url {
        Some(url) => (
            geometerdb::GeometerDb::open_postgres(url).map_err(format_query_error)?,
            "postgres".to_string(),
        ),
        None => (
            geometerdb::GeometerDb::open(db_path).map_err(format_query_error)?,
            "sqlite".to_string(),
        ),
    };
    let scoped = if tenant == base.tenant_id() {
        base
    } else {
        base.tenant(tenant).map_err(format_query_error)?
    };
    Ok((scoped, backend))
}

fn parse_json_or_string(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

fn session_db(path: &Path, pg: Option<&str>, tenant: &str, demo: bool) -> Result<(geometerdb::GeometerDb,String),String> {
    if !demo { return open_facade_db(path,pg,tenant); }
    let db = geometerdb::GeometerDb::in_memory().map_err(format_query_error)?;
    eprintln!("{}", showcase::seed_interactive_showcase(&db)?);
    db.allow("support_418").in_branch("india_retail").for_customer("cust_418").save().map_err(format_query_error)?;
    db.put_fact("finance","margin_target",serde_json::json!(15)).in_branch("finance").save().map_err(format_query_error)?;
    db.allow("finance_bot").in_branch("finance").save().map_err(format_query_error)?;
    Ok((db, "sqlite".into()))
}

fn cmd_serve(
    db_path: &Path, postgres_url: Option<&str>, host: &str, port: u16,
    tenant: &str, seed_demo: bool, agent: &str,
) -> Result<ExitCode, String> {
    let (db, backend) = session_db(db_path, postgres_url, tenant,seed_demo)?;
    serve::run_server(db, backend, host, port, seed_demo, agent)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_mcp(
    db_path: &Path, postgres_url: Option<&str>, tenant: &str,
    seed_demo: bool, agent: &str, admin: bool,
) -> Result<ExitCode, String> {
    let (db, _) = session_db(db_path, postgres_url, tenant,seed_demo)?;
    mcp::run_mcp_stdio(db, agent,admin)?;
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_put(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    entity: &str,
    predicate: &str,
    raw_value: &str,
    note: bool,
    customer: Option<&str>,
    branch: Option<&str>,
    source: Option<&str>,
    search_text: Option<&str>,
    valid_until: Option<i64>,
) -> Result<ExitCode, String> {
    let (db, _) = open_facade_db(db_path, postgres_url, tenant)?;
    let value = parse_json_or_string(raw_value);
    let mut builder = db.put_fact(entity, predicate, value);
    if note {
        builder = builder.note();
    } else {
        builder = builder.official();
    }
    if let Some(c) = customer {
        builder = builder.for_customer(c);
    }
    if let Some(b) = branch {
        builder = builder.in_branch(b);
    }
    if let Some(s) = source {
        builder = builder.source(s);
    }
    if let Some(st) = search_text {
        builder = builder.search_text(st);
    }
    if let Some(vu) = valid_until {
        builder = builder.valid_until(vu);
    }

    let fact = builder.save().map_err(format_query_error)?;
    println!("SAVED FACT");
    println!("  Fact ID:    {}", fact.fact_id);
    println!("  Tier:       {}", if fact.official { "Official (World)" } else { "Note (Opinion)" });
    println!("  Target:     {}:{}", fact.entity, fact.predicate);
    println!("  Value:      {}", fact.value);
    if let Some(ref b) = fact.branch {
        println!("  Branch:     {b}");
    }
    if let Some(ref c) = fact.customer {
        println!("  Customer:   {c}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_allow(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
    branches: Vec<String>,
    customer: Option<&str>,
    admin: bool,
) -> Result<ExitCode, String> {
    let (db, _) = open_facade_db(db_path, postgres_url, tenant)?;
    let mut builder = db.allow(agent);
    for b in &branches {
        builder = builder.in_branch(b.as_str());
    }
    if let Some(c) = customer {
        builder = builder.for_customer(c);
    }
    if admin {
        builder = builder.admin();
    }
    let rev = builder.save().map_err(format_query_error)?;

    println!("GRANTED ACL");
    println!("  Agent:         {agent}");
    println!(
        "  Branches:      {}",
        if branches.is_empty() {
            "org".to_string()
        } else {
            branches.join(", ")
        }
    );
    if let Some(c) = customer {
        println!("  Customer:      {c}");
    }
    println!("  Admin:         {admin}");
    println!("  ACL Revision:  {rev}");
    Ok(ExitCode::SUCCESS)
}

fn cmd_revoke(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
) -> Result<ExitCode, String> {
    let (db, _) = open_facade_db(db_path, postgres_url, tenant)?;
    let rev = db.revoke(agent).map_err(format_query_error)?;
    println!("REVOKED ACL");
    println!("  Agent:         {agent}");
    println!("  ACL Revision:  {rev}");
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_ask(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    question: &str,
    agent: Option<&str>,
    customer: Option<&str>,
    branch: Option<&str>,
    top_k: usize,
    as_json: bool,
) -> Result<ExitCode, String> {
    let (db, _) = open_facade_db(db_path, postgres_url, tenant)?;
    let mut builder = db.ask(question).top_k(top_k.max(1));
    if let Some(a) = agent {
        builder = builder.as_agent(a);
    }
    if let Some(c) = customer {
        builder = builder.for_customer(c);
    }
    if let Some(b) = branch {
        builder = builder.in_branch(b);
    }
    let res = builder.run().map_err(format_query_error)?;

    if as_json {
        let out = serde_json::to_string_pretty(&res)
            .map_err(|e| format!("Failed to serialize AskResult JSON: {e}"))?;
        println!("{out}");
        return Ok(ExitCode::SUCCESS);
    }

    println!("ASK RESULT");
    println!("  Question:    \"{question}\"");
    if let Some(a) = agent {
        println!("  Agent:       {a}");
    }
    if let Some(c) = customer {
        println!("  Customer:    {c}");
    }
    if let Some(b) = branch {
        println!("  Branch:      {b}");
    }
    println!("  Receipt ID:  {}", res.receipt.payload.receipt_id);
    println!("  Facts ({}):", res.facts.len());
    if res.facts.is_empty() {
        println!("    (no authorized facts matched this scope)");
    } else {
        for (i, f) in res.facts.iter().enumerate() {
            println!(
                "    {}. [{}] {}:{} = {} ({})",
                i + 1,
                if f.official { "Official" } else { "Note" },
                f.entity,
                f.predicate,
                f.value,
                f.fact_id
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_propose(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    agent: &str,
    entity: &str,
    predicate: &str,
    raw_value: &str,
    source: Option<&str>,
    customer: Option<&str>,
    branch: Option<&str>,
    official: bool,
) -> Result<ExitCode, String> {
    let (db, _) = open_facade_db(db_path, postgres_url, tenant)?;
    let value = parse_json_or_string(raw_value);
    let mut builder = db.propose(agent, entity, predicate, value);
    if let Some(s) = source {
        builder = builder.from_source(s);
    }
    if let Some(c) = customer {
        builder = builder.for_customer(c);
    }
    if let Some(b) = branch {
        builder = builder.in_branch(b);
    }
    if official {
        builder = builder.as_official();
    }
    let res = builder.submit_and_merge().map_err(format_query_error)?;

    println!("PROPOSAL RESULT");
    println!("  Task ID:       {}", res.task_id);
    println!("  Proposal ID:   {}", res.proposal_id);
    println!("  Disposition:   {}", res.disposition.as_str());
    println!("  Reason:        {}", res.reason_code);
    if let Some(ref fid) = res.fact_id {
        println!("  Fact ID:       {fid}");
    }
    if let Some(ref qid) = res.quarantine_id {
        println!("  Quarantine ID: {qid}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_forget(
    db_path: &Path,
    postgres_url: Option<&str>,
    tenant: &str,
    customer: &str,
    reason: &str,
    out_path: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _) = open_facade_db(db_path, postgres_url, tenant)?;
    let receipt = db.forget(customer, reason).map_err(format_query_error)?;
    let json_pretty = serde_json::to_string_pretty(&receipt)
        .map_err(|e| format!("Failed to serialize ErasureReceipt JSON: {e}"))?;
    let report =
        geometerdb::GeometerDb::verify_receipt_json(&json_pretty, Some(&db.verifying_key_hex()));

    println!("CUSTOMER ERASURE COMPLETE");
    println!("  Customer:          {customer}");
    println!("  Reason Ref:        {reason}");
    println!("  Receipt ID:        {}", receipt.payload.receipt_id);
    println!(
        "  Residual Probes:   sql={}, bm25={}, vector={}, ppr={}",
        receipt.payload.probe_sql_hits,
        receipt.payload.probe_bm25_hits,
        receipt.payload.probe_vector_hits,
        receipt.payload.probe_ppr_hits
    );
    println!(
        "  Offline Verify:    {} ({})",
        if report.status.is_verified() {
            "VERIFIED"
        } else {
            "FAILED"
        },
        report.status.as_str()
    );

    if let Some(path) = out_path {
        std::fs::write(path, &json_pretty)
            .map_err(|e| format!("Could not write ErasureReceipt to '{}': {e}", path.display()))?;
        println!("  Saved Receipt To:  {}", path.display());
    }

    if report.status.is_verified() && receipt.payload.all_probes_zero() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn short_hex(s: &str) -> String {
    if s.len() <= 16 {
        s.to_string()
    } else {
        format!("{}...", &s[..16])
    }
}

fn format_ts_ms(ms: i64) -> String {
    match DateTime::from_timestamp_millis(ms) {
        Some(dt) => format!("{} ({ms} ms)", dt.format("%Y-%m-%dT%H:%M:%SZ")),
        None => format!("{ms} ms"),
    }
}

/// Convert engine errors into clear plain-English explanations without raw opaque enum dumps.
fn format_query_error(err: QueryError) -> String {
    match err {
        QueryError::AclDenied {
            reason_code,
            explanation,
        } => format!(
            "Access denied ({reason_code}): {explanation}. Check that the agent and delegated user have active grants for this branch and operation."
        ),
        QueryError::NotFound(detail) => format!(
            "Record not found: {detail}. Verify the ID and tenant name with `geometerdb status`."
        ),
        QueryError::Conflict(detail) => format!("Conflict: {detail}."),
        QueryError::InvalidArgument(detail) => format!("Invalid request: {detail}."),
        QueryError::Sql(e) => format!("Database error: {e}"),
        QueryError::Io(e) => format!("File I/O error: {e}"),
        QueryError::Serialization(e) => format!("JSON formatting/parsing error: {e}"),
        other => format!("Operation failed: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_keygen_and_multi_pubkey_or_keyring_verify() {
        let keygen_cli = Cli::try_parse_from(["geometerdb", "keygen", "--json"])
            .expect("parse keygen --json");
        assert!(matches!(keygen_cli.command, Commands::Keygen { json: true }));

        let pk1 = "11".repeat(32);
        let pk2 = "22".repeat(32);
        let verify_cli = Cli::try_parse_from([
            "geometerdb",
            "verify",
            "receipt.json",
            "--pubkey",
            &pk1,
            "--pubkey",
            &pk2,
            "--keyring",
            "keyring.json",
        ])
        .expect("parse verify with repeatable pubkey and keyring");
        match verify_cli.command {
            Commands::Verify {
                receipt,
                context,
                pubkey,
                keyring,
            } => {
                assert_eq!(receipt, PathBuf::from("receipt.json"));
                assert!(context.is_none());
                assert_eq!(pubkey, vec![pk1, pk2]);
                assert_eq!(keyring, Some(PathBuf::from("keyring.json")));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn resolve_verify_keyring_merges_pubkeys_and_rejects_status_conflicts() {
        let pk1 = "11".repeat(32);
        let pk2 = "22".repeat(32);

        // Single pubkey without keyring stays on single-key path (None).
        assert!(resolve_verify_keyring(&[pk1.clone()], None)
            .unwrap()
            .is_none());

        // Multiple pubkeys build an Active TrustedKeyRing.
        let multi = resolve_verify_keyring(&[pk1.clone(), pk2.clone()], None)
            .expect("multi-pubkey keyring")
            .expect("some keyring");
        assert_eq!(multi.keys.len(), 2);

        // Merging a --pubkey that is revoked in the keyring file MUST error.
        let dir = tempfile::tempdir().expect("tempdir");
        let kr_path = dir.path().join("keyring.json");
        let raw_kr = serde_json::json!({
            "keys": [
                { "pubkey_hex": pk1, "status": "revoked" }
            ]
        });
        std::fs::write(&kr_path, raw_kr.to_string()).expect("write keyring");

        let err = resolve_verify_keyring(&[pk1.clone()], Some(&kr_path))
            .expect_err("merging revoked key as active must fail");
        assert!(err.contains("conflicting status"));

        // Merging a distinct --pubkey into the keyring succeeds.
        let merged = resolve_verify_keyring(&[pk2.clone()], Some(&kr_path))
            .expect("merging distinct active key succeeds")
            .expect("some keyring");
        assert_eq!(merged.keys.len(), 2);
    }
}
