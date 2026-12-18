// Purpose: Shared policy-parameterized offline verifier CLI runner (`run_cli_with_policy`) for
//          `geometerdb-verify` and downstream enterprise verifier CLIs.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::keyring::TrustedKeyRing;
use crate::types::{
    VerificationResult, VerifyStatus, KIND_ACTION_RECEIPT, KIND_CONTEXT_RECEIPT,
    KIND_ERASURE_RECEIPT, KIND_RECEIPT_CHAIN, KIND_SNAPSHOT_MANIFEST,
};
use crate::verify::{
    apply_keyring_to_document_result, verify_action_receipt_with_context_and_keyring_and_policy,
    verify_action_receipt_with_context_json_with_policy, verify_any_json_with_keyring_and_policy,
    verify_any_json_with_policy, verify_chain_json_with_policy,
    verify_context_receipt_json_with_policy, verify_erasure_receipt_json_with_policy,
    verify_snapshot_manifest_json, PrivacyModePolicy,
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

    /// Optional pinned Ed25519 signer public key (64 hex characters; repeat for multiple trusted keys).
    #[arg(long)]
    pubkey: Vec<String>,

    /// Optional path to a TrustedKeyRing JSON file for multi-key rotation and revocation verification.
    #[arg(long)]
    keyring: Option<String>,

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

    /// Optional pinned Ed25519 signer public key (64 hex characters; repeat for multiple trusted keys).
    #[arg(long)]
    pubkey: Vec<String>,

    /// Optional path to a TrustedKeyRing JSON file for multi-key rotation and revocation verification.
    #[arg(long)]
    keyring: Option<String>,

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

enum KeyPinning<'a> {
    None,
    SinglePubkey(&'a str),
    KeyRing(TrustedKeyRing),
}

fn resolve_key_pinning<'a>(
    pubkeys: &'a [String],
    keyring_path: Option<&str>,
) -> Result<KeyPinning<'a>, String> {
    if let Some(path) = keyring_path {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("failed to read keyring '{path}': {err}"))?;
        let mut ring = TrustedKeyRing::from_json(&raw)?;
        merge_pubkeys_into_keyring(&mut ring, pubkeys)?;
        return Ok(KeyPinning::KeyRing(ring));
    }

    match pubkeys.len() {
        0 => Ok(KeyPinning::None),
        1 => Ok(KeyPinning::SinglePubkey(pubkeys[0].as_str())),
        _ => {
            let normalized: Vec<String> =
                pubkeys.iter().map(|pk| pk.to_ascii_lowercase()).collect();
            let ring = TrustedKeyRing::from_pubkeys(&normalized)?;
            Ok(KeyPinning::KeyRing(ring))
        }
    }
}

fn merge_pubkeys_into_keyring(
    ring: &mut TrustedKeyRing,
    pubkeys: &[String],
) -> Result<(), String> {
    for pk in pubkeys {
        let normalized = pk.to_ascii_lowercase();
        ring.add_active(normalized, None)?;
    }
    Ok(())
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

    let pinning = match resolve_key_pinning(&args.pubkey, args.keyring.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            let res = cli_error(kind_hint, msg);
            print_result(&res, args.json);
            return exit_code_for_status(res.status);
        }
    };

    let result = match pinning {
        KeyPinning::None => verifier(&input, None),
        KeyPinning::SinglePubkey(pk) => verifier(&input, Some(pk)),
        KeyPinning::KeyRing(ring) => {
            let mut res = verifier(&input, None);
            apply_keyring_to_document_result(&mut res, &input, &ring);
            res
        }
    };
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

    let pinning = match resolve_key_pinning(&args.pubkey, args.keyring.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            let res = cli_error(kind_hint, msg);
            print_result(&res, args.json);
            return exit_code_for_status(res.status);
        }
    };

    let route_to_action = if force_action {
        true
    } else if context_input.is_some() {
        // In `auto` mode with `--context`, only route to action verifier when payload.kind == "action_receipt".
        serde_json::from_str::<serde_json::Value>(&input)
            .ok()
            .and_then(|v| {
                v.get("payload")
                    .and_then(|p| p.get("kind"))
                    .and_then(|k| k.as_str())
                    .map(|k| k == KIND_ACTION_RECEIPT)
            })
            .unwrap_or(false)
    } else {
        false
    };

    let result = match (route_to_action, pinning) {
        (true, KeyPinning::KeyRing(ring)) => verify_action_receipt_with_context_and_keyring_and_policy(
            &input,
            context_input.as_deref(),
            &ring,
            policy,
        ),
        (true, KeyPinning::SinglePubkey(pk)) => verify_action_receipt_with_context_json_with_policy(
            &input,
            context_input.as_deref(),
            Some(pk),
            policy,
        ),
        (true, KeyPinning::None) => verify_action_receipt_with_context_json_with_policy(
            &input,
            context_input.as_deref(),
            None,
            policy,
        ),
        (false, KeyPinning::KeyRing(ring)) => {
            verify_any_json_with_keyring_and_policy(&input, &ring, policy)
        }
        (false, KeyPinning::SinglePubkey(pk)) => {
            verify_any_json_with_policy(&input, Some(pk), policy)
        }
        (false, KeyPinning::None) => verify_any_json_with_policy(&input, None, policy),
    };

    print_result(&result, args.json);
    exit_code_for_status(result.status)
}

fn cli_error(kind_hint: &str, message: String) -> VerificationResult {
    VerificationResult {
        status: VerifyStatus::Error,
        kind: kind_hint.to_string(),
        receipt_id: None,
        checked_claims: Vec::new(),
        failures: vec![message],
        untested_boundaries: Vec::new(),
    }
}

fn read_error(kind_hint: &str, path: &str, err: io::Error) -> VerificationResult {
    cli_error(kind_hint, format!("failed to read '{path}': {err}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    const PK_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const PK_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn cli_parses_single_repeated_pubkey_and_keyring_flags() {
        let single = Cli::try_parse_from([
            "geometerdb-verify",
            "receipt",
            "r.json",
            "--pubkey",
            PK_1,
        ])
        .expect("single --pubkey");
        match single.command {
            Command::Receipt(args) => {
                assert_eq!(args.pubkey, vec![PK_1.to_string()]);
                assert!(args.keyring.is_none());
            }
            _ => panic!("expected Receipt command"),
        }

        let multi = Cli::try_parse_from([
            "geometerdb-verify",
            "action",
            "a.json",
            "--context",
            "c.json",
            "--pubkey",
            PK_1,
            "--pubkey",
            PK_2,
            "--keyring",
            "ring.json",
        ])
        .expect("repeated --pubkey and --keyring");
        match multi.command {
            Command::Action(args) => {
                assert_eq!(args.pubkey, vec![PK_1.to_string(), PK_2.to_string()]);
                assert_eq!(args.keyring.as_deref(), Some("ring.json"));
                assert_eq!(args.context.as_deref(), Some("c.json"));
            }
            _ => panic!("expected Action command"),
        }
    }

    #[test]
    fn resolve_key_pinning_handles_single_multiple_and_contradiction() {
        let none = resolve_key_pinning(&[], None).unwrap();
        assert!(matches!(none, KeyPinning::None));

        let single_vec = vec![PK_1.to_string()];
        let single = resolve_key_pinning(&single_vec, None).unwrap();
        assert!(matches!(single, KeyPinning::SinglePubkey(pk) if pk == PK_1));

        let multi_vec = vec![PK_1.to_string(), PK_2.to_string()];
        let multi = resolve_key_pinning(&multi_vec, None).unwrap();
        match multi {
            KeyPinning::KeyRing(ring) => {
                assert_eq!(ring.keys.len(), 2);
                assert!(ring.lookup(PK_1).is_some());
                assert!(ring.lookup(PK_2).is_some());
            }
            _ => panic!("expected KeyRing for multiple --pubkey values"),
        }

        // Merging --pubkey as Active into a keyring where that key is Revoked must fail.
        let mut ring = TrustedKeyRing::with_active(PK_1).unwrap();
        ring.add_revoked(PK_2, None).unwrap();
        let err = merge_pubkeys_into_keyring(&mut ring, &[PK_2.to_string()]).unwrap_err();
        assert!(err.contains("conflicting status"));
    }
}
