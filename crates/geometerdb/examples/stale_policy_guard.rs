// Run with: cargo run -p geometerdb --example stale_policy_guard
use geometerdb::prelude::*;
use geometerdb::VerifyStatus;

struct Billing {
    version: u64,
    limit: i64,
    credited: i64,
}

impl Billing {
    fn publish(&self, db: &GeometerDb) -> Result<(), geometerdb::QueryError> {
        db.put_fact(
            "billing",
            "policy",
            json!({"limit":self.limit, "version":self.version}),
        )
        .save()?;
        Ok(())
    }

    // The check and mutation are one operation under exclusive access.
    fn credit(&mut self, version: &str, amount: i64) -> ExternalOutcome {
        if version != self.version.to_string() || amount <= 0 || amount > self.limit {
            return ExternalOutcome::ConfirmedAborted {
                reason: "policy changed or credit invalid".into(),
            };
        }
        self.credited += amount;
        ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("ledger_tx_1".into()),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = GeometerDb::in_memory()?;
    let mut billing = Billing {
        version: 1,
        limit: 5000,
        credited: 0,
    };
    billing.publish(&db)?;
    db.allow("support").save()?;

    let result = db
        .check_action("support", "credit")
        .rule(Rule::lte("amount", "billing", "policy").field("limit"))
        .args(json!({"amount":5000}))
        .enforced_cas()
        .execute(|checked, args| {
            let policy = checked
                .preconditions
                .iter()
                .find(|p| p.entity_id == "billing" && p.predicate == "policy")
                .unwrap();
            let expected = policy.external_version_token.as_deref().unwrap();
            // Finance changes the policy after preflight and before the conditional write.
            billing.limit = 2000;
            billing.version += 1;
            billing.publish(&db).unwrap();
            billing.credit(expected, args["amount"].as_i64().unwrap())
        })?;
    assert_eq!(result.outcome, ActionOutcome::AbortedStalePrecondition);
    assert_eq!(billing.credited, 0);
    assert_eq!(
        result.verify_offline(Some(&db.verifying_key_hex())).status,
        VerifyStatus::ProvedForModel
    );
    println!(
        "Policy changed from $5,000 to $2,000. No credit issued. Receipt {}",
        result.receipt_id
    );
    Ok(())
}
