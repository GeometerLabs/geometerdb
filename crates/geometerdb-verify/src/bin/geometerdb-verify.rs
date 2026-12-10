// Purpose: Standalone offline CLI binary (`geometerdb-verify`) for verifying context receipts, action receipts, manifests, erasure attestations, and chains.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use geometerdb_verify::{
    verify_action_receipt_with_context_json, verify_any_json, verify_chain_json,
    verify_context_receipt_json, verify_erasure_receipt_json, verify_snapshot_manifest_json,
    VerificationResult, VerifyStatus, KIND_ACTION_RECEIPT, KIND_CONTEXT_RECEIPT,
    KIND_ERASURE_RECEIPT, KIND_RECEIPT_CHAIN, KIND_SNAPSHOT_MANIFEST,
};

#[derive(Debug, Parser)]
#[command(
    name = "geometerdb-verify",
    version,
    about = "Standalone offline verifier for GeometerDB signed context receipts, action receipts, snapshot manifests, and erasure attestations."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Path to JSON file to verify (use '-' to read from stdin).
    file: String,

    /// Optional pinned Ed25519 signer public key (64 hex characters).
    #[arg(long)]
    pubkey: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ActionVerifyArgs {
    /// Path to ActionReceipt JSON file to verify (use '-' to read from stdin).
    file: String,

    /// Optional paired ContextReceipt JSON file to cross-check hash and scope bindings.
    #[arg(long)]
    context: Option<String>,

    /// Optional pinned Ed25519 signer public key (64 hex characters).
    #[arg(long)]
    pubkey: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Verify a signed ContextReceipt JSON file.
    Receipt(VerifyArgs),
    /// Verify a signed ActionReceipt JSON file, optionally paired with its ContextReceipt.
    Action(ActionVerifyArgs),
    /// Verify a signed SnapshotManifest JSON file and recompute its Merkle root.
    Manifest(VerifyArgs),
    /// Verify a signed ErasureReceipt JSON file and its 4-path zero-recall probes.
    Erasure(VerifyArgs),
    /// Verify a JSON array of chained receipts and every prev_receipt_hash link.
    Chain(VerifyArgs),
    /// Auto-detect attestation kind (or receipt chain) and verify it.
    Auto(ActionVerifyArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match &cli.command {
        Command::Receipt(a) => {
            run_simple(KIND_CONTEXT_RECEIPT, a, verify_context_receipt_json)
        }
        Command::Manifest(a) => {
            run_simple(KIND_SNAPSHOT_MANIFEST, a, verify_snapshot_manifest_json)
        }
        Command::Erasure(a) => {
            run_simple(KIND_ERASURE_RECEIPT, a, verify_erasure_receipt_json)
        }
        Command::Chain(a) => run_simple(KIND_RECEIPT_CHAIN, a, verify_chain_json),
        Command::Action(a) => run_action_or_auto(KIND_ACTION_RECEIPT, a, true),
        Command::Auto(a) => run_action_or_auto("auto", a, false),
    }
}

fn run_simple(
    kind_hint: &str,
    args: &VerifyArgs,
    verifier: fn(&str, Option<&str>) -> VerificationResult,
) -> ExitCode {
    let input = match read_input(&args.file) {
        Ok(content) => content,
        Err(err) => {
            let res = read_error(kind_hint, &args.file, err);
            print_result(&res, args.json);
            return exit_code_for_status(res.status);
        }
    };

    let result = verifier(&input, args.pubkey.as_deref());
    print_result(&result, args.json);
    exit_code_for_status(result.status)
}

fn run_action_or_auto(
    kind_hint: &str,
    args: &ActionVerifyArgs,
    force_action: bool,
) -> ExitCode {
    let input = match read_input(&args.file) {
        Ok(content) => content,
        Err(err) => {
            let res = read_error(kind_hint, &args.file, err);
            print_result(&res, args.json);
            return exit_code_for_status(res.status);
        }
    };

    let context_input = match &args.context {
        Some(ctx_path) => match read_input(ctx_path) {
            Ok(content) => Some(content),
            Err(err) => {
                let res = read_error(kind_hint, ctx_path, err);
                print_result(&res, args.json);
                return exit_code_for_status(res.status);
            }
        },
        None => None,
    };

    let result = if force_action || context_input.is_some() {
        if !force_action {
            // In `auto` mode with `--context`, only route to action verifier when payload.kind == "action_receipt".
            let is_action = serde_json::from_str::<serde_json::Value>(&input)
                .ok()
                .and_then(|v| {
                    v.get("payload")
                        .and_then(|p| p.get("kind"))
                        .and_then(|k| k.as_str())
                        .map(|k| k == KIND_ACTION_RECEIPT)
                })
                .unwrap_or(false);
            if is_action {
                verify_action_receipt_with_context_json(
                    &input,
                    context_input.as_deref(),
                    args.pubkey.as_deref(),
                )
            } else {
                verify_any_json(&input, args.pubkey.as_deref())
            }
        } else {
            verify_action_receipt_with_context_json(
                &input,
                context_input.as_deref(),
                args.pubkey.as_deref(),
            )
        }
    } else {
        verify_any_json(&input, args.pubkey.as_deref())
    };

    print_result(&result, args.json);
    exit_code_for_status(result.status)
}

fn read_error(kind_hint: &str, path: &str, err: io::Error) -> VerificationResult {
    VerificationResult {
        status: VerifyStatus::Error,
        kind: kind_hint.to_string(),
        receipt_id: None,
        checked_claims: Vec::new(),
        failures: vec![format!("failed to read '{path}': {err}")],
        untested_boundaries: Vec::new(),
    }
}

fn read_input(path: &str) -> io::Result<String> {
    if path == "-" {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        Ok(buf)
    } else {
        fs::read_to_string(path)
    }
}

fn print_result(result: &VerificationResult, as_json: bool) {
    if as_json {
        match serde_json::to_string_pretty(result) {
            Ok(s) => println!("{s}"),
            Err(err) => eprintln!("failed to serialize verification result: {err}"),
        }
        return;
    }

    println!("status: {}", result.status);
    println!("kind: {}", result.kind);
    if let Some(ref id) = result.receipt_id {
        println!("receipt_id: {id}");
    }
    if !result.checked_claims.is_empty() {
        println!("checked_claims:");
        for claim in &result.checked_claims {
            println!("  - {claim}");
        }
    }
    if !result.failures.is_empty() {
        println!("failures:");
        for failure in &result.failures {
            println!("  - {failure}");
        }
    }
    if !result.untested_boundaries.is_empty() {
        println!("untested_boundaries:");
        for boundary in &result.untested_boundaries {
            println!("  - {boundary}");
        }
    }
}

fn exit_code_for_status(status: VerifyStatus) -> ExitCode {
    match status {
        VerifyStatus::ProvedForModel => ExitCode::SUCCESS,
        VerifyStatus::Counterexample => ExitCode::from(1),
        VerifyStatus::Refused => ExitCode::from(2),
        VerifyStatus::Error => ExitCode::from(3),
        VerifyStatus::Finding | VerifyStatus::BoundedNonFinding | VerifyStatus::Unknown => {
            ExitCode::from(4)
        }
    }
}
