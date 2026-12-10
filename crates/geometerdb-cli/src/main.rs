// Purpose: Top-level `geometerdb` CLI binary with plain-English ergonomics for local setup,
//          scoped queries, Phase 2 action precondition checks/commits/incident replay,
//          Phase 3 task-scoped proposals & re-validated merges, offline receipt verification,
//          and the Phase 1 scoped-read benchmark runner.
// Architectural layer: crates/geometerdb-cli (binary entry point).

mod bench_scoped;
mod demo;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::DateTime;
use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use geometerdb_core::acl::Sensitivity;
use geometerdb_core::action::{ActionOutcome, ConditionalWriteSupport};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::receipt::receipt_envelope_hash;
use geometerdb_core::task::MergeDisposition;
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, ActionPrepResponse, GeometerDb, ProposalInput,
    QueryError, RecallRequest,
};
use geometerdb_sql::{GeometerSqlStore, QuarantineStatus};
use geometerdb_verify::{verify_action_receipt_with_context_json, verify_any_json};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bench_scoped::{format_markdown_report, run_scoped_read_benchmark, BenchConfig};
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
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a local GeometerDB SQLite database (optionally seeding a 30-second demo).
    Init {
        /// Path to the local SQLite WAL database file.
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        /// Optional built-in demo dataset to seed (supported: `billing-credit`).
        #[arg(long)]
        demo: Option<String>,
    },
    /// Show snapshot root, ACL revision, active fact count, pending reviews, and action commits.
    Status {
        /// Path to the SQLite database file.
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
    /// Pre-action safety check (`prepare_action`): emit authorized facts, preconditions, and TTL.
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
        /// Precondition TTL window in milliseconds.
        #[arg(long, default_value_t = 60_000)]
        ttl_ms: i64,
        /// Downstream conditional-write capability (`enforced_cas`, `advisory_only`, `unknown`).
        #[arg(long, value_enum, default_value_t = CliEnforcementMode::EnforcedCas)]
        enforcement: CliEnforcementMode,
        /// Optional path to save the prepared action bundle for `commit-action --prep`.
        #[arg(long)]
        save_prep: Option<PathBuf>,
    },
    /// Record and validate an action outcome (`commit_action_outcome`) and sign an ActionReceipt.
    CommitAction {
        #[arg(long, default_value = "./geometer.db")]
        db: PathBuf,
        /// Path to the saved action preparation JSON from `check-action --save-prep`.
        #[arg(long)]
        prep: PathBuf,
        /// Whether the downstream target's conditional CAS / ETag write succeeded (`true` or `false`).
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        cas_ok: bool,
        /// External transaction or ledger reference returned by the downstream system.
        #[arg(long)]
        commit_ref: Option<String>,
        /// Optional external abort reason reported by the downstream system.
        #[arg(long)]
        abort_reason: Option<String>,
        /// Override enforcement mode reported at commit time (defaults to the prepared mode).
        #[arg(long, value_enum)]
        enforcement: Option<CliEnforcementMode>,
        /// Optional path to save the signed ActionReceipt JSON.
        #[arg(long)]
        save_receipt: Option<PathBuf>,
        /// Optional path to also save the paired ContextReceipt JSON for offline cross-verification.
        #[arg(long)]
        save_context: Option<PathBuf>,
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
        /// Optional expected Ed25519 signer public key (64-char lowercase hex).
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Run reproducible GeometerDB benchmarks.
    Bench {
        #[command(subcommand)]
        sub: BenchCommands,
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
    /// Predicate name (e.g. `support.ticket_note` or `billing.remaining_credit_inr`).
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

/// Self-contained JSON bundle written by `check-action --save-prep` and consumed by `commit-action --prep`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedActionPrep {
    tenant_id: String,
    principal_id: String,
    delegated_subject_id: Option<String>,
    action_kind: String,
    target_entity_ids: Vec<String>,
    prep: ActionPrepResponse,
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
    match cli.command {
        Commands::Init { db, demo } => cmd_init(&db, demo.as_deref()),
        Commands::Status { db, tenant } => cmd_status(&db, &tenant),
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
            ttl_ms,
            enforcement,
            save_prep,
        } => cmd_check_action(
            &db,
            &tenant,
            &agent,
            for_subject.as_deref(),
            branch.as_deref(),
            &action,
            targets,
            &ask,
            ttl_ms,
            enforcement.into(),
            save_prep.as_deref(),
        ),
        Commands::CommitAction {
            db,
            prep,
            cas_ok,
            commit_ref,
            abort_reason,
            enforcement,
            save_receipt,
            save_context,
        } => cmd_commit_action(
            &db,
            &prep,
            cas_ok,
            commit_ref,
            abort_reason,
            enforcement.map(Into::into),
            save_receipt.as_deref(),
            save_context.as_deref(),
        ),
        Commands::ExplainAction {
            db,
            tenant,
            action_receipt_id,
        } => cmd_explain_action(&db, &tenant, &action_receipt_id),
        Commands::Task { sub } => match sub {
            TaskCommands::Open {
                db,
                tenant,
                agent,
                for_subject,
            } => cmd_task_open(&db, &tenant, &agent, for_subject.as_deref()),
            TaskCommands::Propose(args) => cmd_task_propose(args),
            TaskCommands::Merge {
                db,
                tenant,
                agent,
                for_subject,
                task,
            } => cmd_task_merge(&db, &tenant, &agent, for_subject.as_deref(), &task),
        },
        Commands::Verify {
            receipt,
            context,
            pubkey,
        } => cmd_verify(&receipt, context.as_deref(), pubkey.as_deref()),
        Commands::Bench { sub } => match sub {
            BenchCommands::ScopedRead {
                scales,
                base_facts,
                iterations,
                json,
            } => cmd_bench_scoped_read(scales, base_facts, iterations, json),
        },
    }
}

fn open_db(db_path: &Path) -> Result<(GeometerDb, PathBuf), String> {
    let (signing_key, key_path, _) = load_or_create_signing_key(db_path)?;
    let db = GeometerDb::open_sqlite(db_path, signing_key).map_err(format_query_error)?;
    Ok((db, key_path))
}

fn cmd_init(db_path: &Path, demo: Option<&str>) -> Result<ExitCode, String> {
    let (signing_key, key_path, key_created) = load_or_create_signing_key(db_path)?;
    let db = GeometerDb::open_sqlite(db_path, signing_key).map_err(format_query_error)?;

    println!("Initialized GeometerDB");
    println!("  Database:   {}", db_path.display());
    println!(
        "  SigningKey: {} ({})",
        key_path.display(),
        if key_created { "created" } else { "reused existing" }
    );
    println!("  PublicKey:  {}", db.verifying_key_hex());

    let db_arg = db_path.display();
    if let Some(demo_name) = demo {
        match demo_name.trim().to_ascii_lowercase().as_str() {
            "billing-credit" => {
                let summary = seed_billing_credit_demo(&db)?;
                println!("\nSeeded Demo: billing-credit");
                println!("  Tenant:             {}", summary.tenant_id);
                println!("  Taxonomy Snapshot:  {}", short_hex(&summary.taxonomy_snapshot_id));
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
                    "  2. geometerdb check-action --db {db_arg} --agent agent_support_1 --for customer_418 --branch india_retail --action billing.issue_credit --target customer_418 --target policy_india_credit_v1 --ask \"Can I issue a 5000 INR credit?\" --save-prep ./prep.json"
                );
                println!(
                    "  3. geometerdb commit-action --db {db_arg} --prep ./prep.json --cas-ok true --commit-ref ledger_tx_1001 --save-receipt ./action_receipt.json --save-context ./context_receipt.json"
                );
                println!("\nThen verify offline:");
                println!(
                    "     geometerdb verify ./action_receipt.json --context ./context_receipt.json"
                );
            }
            other => {
                return Err(format!(
                    "Unknown demo '{other}'. Currently supported demos: `billing-credit`."
                ));
            }
        }
    } else {
        println!("\nNext 3 commands to try:");
        println!("  1. geometerdb init --db {db_arg} --demo billing-credit");
        println!("  2. geometerdb status --db {db_arg}");
        println!("  3. geometerdb bench scoped-read --scales 1,10,100");
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_status(db_path: &Path, tenant: &str) -> Result<ExitCode, String> {
    if !db_path.exists() {
        return Err(format!(
            "Database file '{}' does not exist yet. Run `geometerdb init --db {} --demo billing-credit` first.",
            db_path.display(),
            db_path.display()
        ));
    }
    let (db, _) = open_db(db_path)?;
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
    println!("  Database:           {}", db_path.display());
    println!("  Tenant:             {tenant}");
    println!("  Privacy Mode:       standard-vpc");
    println!("  Signer Public Key:  {}", db.verifying_key_hex());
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
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
    branch: Option<&str>,
    ask: &str,
    top_k: usize,
    save_receipt: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _) = open_db(db_path)?;
    let as_of = now_unix_ms();
    let _ = db
        .hydrate_bm25_for_tenant(tenant, as_of)
        .map_err(format_query_error)?;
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
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
    branch: Option<&str>,
    action: &str,
    targets: Vec<String>,
    ask: &str,
    ttl_ms: i64,
    enforcement: ConditionalWriteSupport,
    save_prep: Option<&Path>,
) -> Result<ExitCode, String> {
    let (db, _) = open_db(db_path)?;
    let as_of = now_unix_ms();
    let _ = db
        .hydrate_bm25_for_tenant(tenant, as_of)
        .map_err(format_query_error)?;
    let principal = build_principal_context_from_store(&db, tenant, agent, for_subject)?;

    let prep_req = ActionPrepRequest {
        tenant_id: tenant.to_string(),
        action_kind: action.to_string(),
        query_text: ask.to_string(),
        target_entity_ids: targets.clone(),
        subject_id: for_subject.map(str::to_string),
        branch_id: branch.map(str::to_string),
        as_of,
        recorded_as_of: None,
        ttl_ms,
        source_enforcement_mode: enforcement,
        top_k: 10,
    };

    let prep = db
        .prepare_action(&principal, &prep_req)
        .map_err(format_query_error)?;

    let verdict_banner = if prep.authorized_facts.is_empty() {
        "NEEDS REVIEW (no authorized action-grade facts found for this scope)"
    } else if enforcement == ConditionalWriteSupport::EnforcedCas {
        "ALLOW WITH PRECONDITIONS (downstream CAS enforced)"
    } else {
        "PROCEED WITH WARNING (downstream target is NOT CAS-enforced)"
    };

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
    println!("  Enforcement Mode: {}", enforcement.as_str());
    println!("  ACL Revision:     {}", prep.acl_revision);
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
            "  {}. {} ({}:{})  digest={}{}",
            idx + 1,
            pre.fact_id,
            pre.entity_id,
            pre.predicate,
            short_hex(&pre.fact_digest),
            tok
        );
    }

    if let Some(path) = save_prep {
        let saved = SavedActionPrep {
            tenant_id: tenant.to_string(),
            principal_id: agent.to_string(),
            delegated_subject_id: for_subject.map(str::to_string),
            action_kind: action.to_string(),
            target_entity_ids: targets,
            prep,
        };
        let json_str = serde_json::to_string_pretty(&saved)
            .map_err(|e| format!("Failed to serialize prepared action bundle: {e}"))?;
        std::fs::write(path, json_str)
            .map_err(|e| format!("Could not write prep file '{}': {e}", path.display()))?;
        println!("\nSaved prepared action bundle to {}", path.display());
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_commit_action(
    db_path: &Path,
    prep_path: &Path,
    cas_ok: bool,
    commit_ref: Option<String>,
    abort_reason: Option<String>,
    enforcement_override: Option<ConditionalWriteSupport>,
    save_receipt: Option<&Path>,
    save_context: Option<&Path>,
) -> Result<ExitCode, String> {
    let raw_prep = std::fs::read_to_string(prep_path).map_err(|e| {
        format!(
            "Could not read prepared action file '{}': {e}. Run `geometerdb check-action --save-prep {}` first.",
            prep_path.display(),
            prep_path.display()
        )
    })?;
    let saved: SavedActionPrep = serde_json::from_str(&raw_prep).map_err(|e| {
        format!(
            "Prepared action file '{}' is not valid GeometerDB prep JSON: {e}",
            prep_path.display()
        )
    })?;

    let (db, _) = open_db(db_path)?;
    let principal = build_principal_context_allowing_revoked(
        &db,
        &saved.tenant_id,
        &saved.principal_id,
        saved.delegated_subject_id.as_deref(),
    )?;

    let enforcement = enforcement_override.unwrap_or(saved.prep.source_enforcement_mode);
    let committed_at_ms = now_unix_ms();

    let commit_req = ActionCommitRequest {
        tenant_id: saved.tenant_id.clone(),
        action_kind: saved.action_kind.clone(),
        target_entity_ids: saved.target_entity_ids.clone(),
        context_receipt: saved.prep.context_receipt.clone(),
        acl_revision_prepared: saved.prep.acl_revision,
        preconditions: saved.prep.preconditions.clone(),
        valid_until_ms: saved.prep.valid_until_ms,
        committed_at_ms,
        source_enforcement_mode: enforcement,
        external_cas_succeeded: cas_ok,
        external_commit_ref: commit_ref,
        external_abort_reason: abort_reason,
    };

    let resp = db
        .commit_action_outcome(&principal, &commit_req)
        .map_err(format_query_error)?;

    let outcome_label = match resp.outcome {
        ActionOutcome::Committed => "COMMITTED",
        ActionOutcome::CommittedUnconditionalWarning => "COMMITTED_UNCONDITIONAL_WARNING",
        ActionOutcome::AbortedStalePrecondition => "ABORTED_STALE_PRECONDITION",
        ActionOutcome::AbortedRevokedAcl => "ABORTED_REVOKED_ACL",
        ActionOutcome::AbortedExpired => "ABORTED_EXPIRED",
    };

    println!("ACTION COMMIT RESULT");
    println!("  Outcome:          {} ({outcome_label})", resp.outcome.as_str());
    println!("  Verdict:          {}", resp.plain_english_verdict);
    println!(
        "  Action Receipt:   {}",
        resp.action_receipt.payload.receipt_id
    );
    println!("  Receipt Digest:   {}", resp.action_receipt_hash);
    println!(
        "  ACL Revision:     {} -> {}",
        resp.action_receipt.payload.acl_revision_prepared,
        resp.action_receipt.payload.acl_revision_committed
    );
    if let Some(ref ext_ref) = resp.action_receipt.payload.external_commit_ref {
        println!("  External Ref:     {ext_ref}");
    }
    if let Some(ref reason) = resp.action_receipt.payload.abort_reason {
        println!("  Abort Reason:     {reason}");
    }

    if !resp.warnings.is_empty() {
        println!("\nWARNINGS:");
        for w in &resp.warnings {
            println!("  ! {w}");
        }
    }

    if let Some(path) = save_receipt {
        let json_str = serde_json::to_string_pretty(&resp.action_receipt)
            .map_err(|e| format!("Failed to format ActionReceipt JSON: {e}"))?;
        std::fs::write(path, json_str)
            .map_err(|e| format!("Could not write ActionReceipt to '{}': {e}", path.display()))?;
        println!("\nSaved signed ActionReceipt to {}", path.display());
    }
    if let Some(path) = save_context {
        let json_str = serde_json::to_string_pretty(&saved.prep.context_receipt)
            .map_err(|e| format!("Failed to format ContextReceipt JSON: {e}"))?;
        std::fs::write(path, json_str).map_err(|e| {
            format!(
                "Could not write paired ContextReceipt to '{}': {e}",
                path.display()
            )
        })?;
        println!("Saved paired ContextReceipt to {}", path.display());
    }

    println!(
        "\nInspect timeline anytime:\n  geometerdb explain-action --db {} {}",
        db_path.display(),
        resp.action_receipt.payload.receipt_id
    );

    Ok(ExitCode::SUCCESS)
}

fn cmd_explain_action(
    db_path: &Path,
    tenant: &str,
    action_receipt_id: &str,
) -> Result<ExitCode, String> {
    let (db, _) = open_db(db_path)?;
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
    println!(
        "  Context Receipt:  {}",
        exp.action_receipt.payload.context_receipt_id
    );
    println!(
        "  Action Kind:      {}",
        exp.action_receipt.payload.action_kind
    );
    println!("  Outcome:          {}", exp.outcome.as_str());
    println!(
        "  ACL Changed?:     {}",
        if exp.acl_changed_between_read_and_commit {
            "YES (permissions or delegation changed between read and commit)"
        } else {
            "no"
        }
    );
    println!("  Preconditions:    {}", exp.precondition_count);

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
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
) -> Result<ExitCode, String> {
    let (db, _) = open_db(db_path)?;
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

fn cmd_task_propose(args: TaskProposeArgs) -> Result<ExitCode, String> {
    let (db, _) = open_db(&args.db)?;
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
    tenant: &str,
    agent: &str,
    for_subject: Option<&str>,
    task_id: &str,
) -> Result<ExitCode, String> {
    let (db, _) = open_db(db_path)?;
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

fn cmd_verify(
    receipt_path: &Path,
    context_path: Option<&Path>,
    pubkey: Option<&str>,
) -> Result<ExitCode, String> {
    let receipt_json = std::fs::read_to_string(receipt_path).map_err(|e| {
        format!(
            "Could not read receipt file '{}': {e}",
            receipt_path.display()
        )
    })?;

    let report = if let Some(ctx_p) = context_path {
        let ctx_json = std::fs::read_to_string(ctx_p).map_err(|e| {
            format!(
                "Could not read paired context receipt file '{}': {e}",
                ctx_p.display()
            )
        })?;
        verify_action_receipt_with_context_json(&receipt_json, Some(&ctx_json), pubkey)
    } else {
        verify_any_json(&receipt_json, pubkey)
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

fn cmd_bench_scoped_read(
    scales: Vec<usize>,
    base_facts: usize,
    iterations: usize,
    as_json: bool,
) -> Result<ExitCode, String> {
    let report = run_scoped_read_benchmark(&BenchConfig {
        scales,
        base_facts,
        iterations,
    })?;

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
        QueryError::InvalidArgument(detail) => format!("Invalid request: {detail}."),
        QueryError::Sql(e) => format!("Database error: {e}"),
        QueryError::Io(e) => format!("File I/O error: {e}"),
        QueryError::Serialization(e) => format!("JSON formatting/parsing error: {e}"),
        other => format!("Operation failed: {other}"),
    }
}
