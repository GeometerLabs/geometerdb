// Purpose: Standalone offline CLI binary (`geometerdb-verify`) for verifying context receipts, action receipts, manifests, erasure attestations, and chains.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::process::ExitCode;

use geometerdb_verify::{run_cli_with_policy, OpenPrivacyModePolicy};

fn main() -> ExitCode {
    run_cli_with_policy(
        "geometerdb-verify",
        "Standalone offline verifier for GeometerDB signed context receipts, action receipts, snapshot manifests, and erasure attestations.",
        &OpenPrivacyModePolicy,
    )
}
