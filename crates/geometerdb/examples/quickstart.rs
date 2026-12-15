// Run with: cargo run -p geometerdb --example quickstart
use geometerdb::prelude::*;
use geometerdb::VerifyStatus;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = GeometerDb::in_memory()?;
    db.put_fact("billing", "refund_limit", json!(5000)).save()?;
    db.allow("support").save()?;

    let refund = |amount: i64| {
        db.check_action("support", "refund")
            .rule(Rule::lte("amount", "billing", "refund_limit"))
            .args(json!({"amount": amount}))
    };
    let denied = refund(5001).execute(|_, _| unreachable!("over limit"));
    println!("{}", denied.unwrap_err());

    // A legacy ledger that cannot atomically enforce a version check.
    let mut posted = Vec::new();
    let result = refund(2500).execute(|checked, args| {
        posted.push((checked.id.clone(), args["amount"].as_i64().unwrap()));
        ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("tx_1".into()),
        }
    })?;
    assert_eq!(posted.len(), 1);
    assert_eq!(result.outcome, ActionOutcome::CommittedUnconditionalWarning);
    assert_eq!(
        result.verify_offline(Some(&db.verifying_key_hex())).status,
        VerifyStatus::ProvedForModel
    );
    println!(
        "$2,500 posted. Verified receipt {} warns that the tool used no version check.",
        result.receipt_id
    );
    Ok(())
}
