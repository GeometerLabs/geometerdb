// Purpose: Shared policy-parameterized offline verifier CLI runner (`run_cli_with_policy`) for
//          `geometerdb-verify` and downstream enterprise verifier CLIs.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::types::{
    VerificationResult, VerifyStatus, KIND_ACTION_RECEIPT, KIND_CONTEXT_RECEIPT,
    KIND_ERASURE_RECEIPT, KIND_RECEIPT_CHAIN, KIND_SNAPSHOT_MANIFEST,
};
use crate::verify::{
    verify_action_receipt_with_context_json_with_policy, verify_any_json_with_policy,
    verify_chain_json_with_policy, verify_context_receipt_json_with_policy,
    verify_erasure_receipt_json_with_policy, verify_snapshot_manifest_json, PrivacyModePolicy,
};

#[derive(Debug, Parser)]
#[command(version)]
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

/// Run the offline verifier CLI with a custom binary name, description, and [`PrivacyModePolicy`].
pub fn run_cli_with_policy(
    bin_name: &'static str,
    about: &'static str,
    policy: &dyn PrivacyModePolicy,
) -> ExitCode {
    let matches = Cli::command().name(bin_name).about(about).get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.exit());

    match &cli.command {
        Command::Receipt(a) => run_simple(KIND_CONTEXT_RECEIPT, a, |input, pk| {
            verify_context_receipt_json_with_policy(input, pk, policy)
        }),
        Command::Manifest(a) => {
            run_simple(KIND_SNAPSHOT_MANIFEST, a, verify_snapshot_manifest_json)
        }
        Command::Erasure(a) => run_simple(KIND_ERASURE_RECEIPT, a, |input, pk| {
            verify_erasure_receipt_json_with_policy(input, pk, policy)
        }),
        Command::Chain(a) => run_simple(KIND_RECEIPT_CHAIN, a, |input, pk| {
            verify_chain_json_with_policy(input, pk, policy)
        }),
        Command::Action(a) => run_action_or_auto(KIND_ACTION_RECEIPT, a, true, policy),
        Command::Auto(a) => run_action_or_auto("auto", a, false, policy),
    }
}

fn run_simple<F>(kind_hint: &str, args: &VerifyArgs, verifier: F) -> ExitCode
where
    F: FnOnce(&str, Option<&str>) -> VerificationResult,
{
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
    policy: &dyn PrivacyModePolicy,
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
                verify_action_receipt_with_context_json_with_policy(
                    &input,
                    context_input.as_deref(),
                    args.pubkey.as_deref(),
                    policy,
                )
            } else {
                verify_any_json_with_policy(&input, args.pubkey.as_deref(), policy)
            }
        } else {
            verify_action_receipt_with_context_json_with_policy(
                &input,
                context_input.as_deref(),
                args.pubkey.as_deref(),
                policy,
            )
        }
    } else {
        verify_any_json_with_policy(&input, args.pubkey.as_deref(), policy)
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
