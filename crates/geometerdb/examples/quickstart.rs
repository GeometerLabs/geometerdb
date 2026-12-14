// Purpose: Minimal GeometerDB Rust quickstart: seed policy & customer facts, grant branch ACL,
//          check & commit a credit action, and offline-verify the signed Ed25519 ActionReceipt.
// Run with: cargo run -p geometerdb --example quickstart

use geometerdb::prelude::*;
use geometerdb::VerifyStatus;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = GeometerDb::in_memory()?;

    db.put_fact(
        "policy_india_credit",
        "policy.max_credit_inr",
        json!({"max_credit_inr": 5000, "version": "v1"}),
    )
    .official()
    .in_branch("india_retail")
    .save()?;

    db.put_fact(
        "cust_418",
        "billing.remaining_credit_inr",
        json!({"remaining_credit_inr": 5000, "etag": "c418-v1"}),
    )
    .official()
    .for_customer("cust_418")
    .in_branch("india_retail")
    .save()?;

    db.allow("support_bot").in_branch("india_retail").save()?;

    let checked = db
        .check_action("support_bot", "billing.issue_credit")
        .for_customer("cust_418")
        .in_branch("india_retail")
        .require_live("policy_india_credit", "policy.max_credit_inr")
        .require_live("cust_418", "billing.remaining_credit_inr")
        .args(json!({"customer": "cust_418", "amount_inr": 2500}))
        .run()?;

    let committed = db
        .commit(&checked.id)
        .confirmed("ledger_tx_1001")
        .args(json!({"customer": "cust_418", "amount_inr": 2500}))
        .run()?;

    let report = committed.verify_offline(Some(&db.verifying_key_hex()));
    assert_eq!(committed.outcome, ActionOutcome::Committed);
    assert_eq!(report.status, VerifyStatus::ProvedForModel);

    println!(
        "Outcome: {:?} | Receipt: {} | Offline Ed25519 verify: OK ({} checks)",
        committed.outcome,
        committed.receipt_id,
        report.checked_claims.len()
    );
    Ok(())
}
