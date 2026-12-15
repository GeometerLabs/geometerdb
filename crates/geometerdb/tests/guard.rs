// Behavioral tests of the high-level action and tool APIs.
use geometerdb::prelude::*;
use geometerdb::{CheckActionBuilder, QueryError, VerifyStatus};

fn setup() -> GeometerDb {
    let db = GeometerDb::in_memory().unwrap();
    db.put_fact("customer_418", "billing.cap", json!(5000))
        .for_customer("customer_418")
        .in_branch("billing")
        .save()
        .unwrap();
    db.allow("support")
        .in_branch("billing")
        .for_customer("customer_418")
        .save()
        .unwrap();
    db
}

fn credit(db: &GeometerDb, amount: Value, op: RuleOp) -> CheckActionBuilder<'_> {
    db.check_action("support", "credit")
        .in_branch("billing")
        .for_customer("customer_418")
        .rule(Rule::new("amount", op, "customer_418", "billing.cap"))
        .args(json!({"amount":amount}))
        .idempotency_key("request-1")
}

#[test]
fn denied_amounts_never_dispatch_or_consume_keys() {
    let db = setup();
    for value in [
        json!(5001),
        json!(500000),
        json!(null),
        json!(1.1),
        json!("2"),
    ] {
        let denied = credit(&db, value, RuleOp::Lte).execute(|_, _| panic!("tool called"));
        assert!(
            matches!(denied, Err(QueryError::InvalidArgument(s)) if s.starts_with("RULE_DENIED:"))
        );
    }
    assert!(db
        .engine()
        .store()
        .get_prepared_action_by_idempotency("default", "request-1")
        .unwrap()
        .is_none());
    let result = credit(&db, json!(5000), RuleOp::Lte)
        .execute(|checked, args| {
            assert_eq!(checked.preconditions.len(), 1);
            assert_eq!(
                checked.preconditions[0].validity_scope,
                ValidityScope::ExecutionTime
            );
            assert_eq!(args["amount"], 5000);
            ExternalOutcome::ConfirmedCommitted {
                commit_ref: Some("tx1".into()),
            }
        })
        .unwrap();
    assert_eq!(result.outcome, ActionOutcome::CommittedUnconditionalWarning);
    assert_eq!(
        result.verify_offline(Some(&db.verifying_key_hex())).status,
        VerifyStatus::ProvedForModel
    );
    assert!(matches!(
        credit(&db, json!(5000), RuleOp::Lte).execute(|_, _| panic!("duplicate")),
        Err(QueryError::Conflict(_))
    ));
}

#[test]
fn replays_and_bindings_account_for_all_rules_and_arguments() {
    let db = setup();
    let initial = credit(&db, json!(300), RuleOp::Lte).run().unwrap();
    let args = json!({"amount":300});
    assert!(db.recheck(&initial.id, &args).is_ok());
    assert!(db.recheck(&initial.id, &json!({"amount":301})).is_err());
    assert_eq!(
        initial.id,
        credit(&db, json!(300), RuleOp::Lte).run().unwrap().id
    );
    assert!(matches!(
        credit(&db, json!(300), RuleOp::Lt).run(),
        Err(QueryError::Conflict(_))
    ));
    assert!(matches!(
        credit(&db, json!(301), RuleOp::Lte).run(),
        Err(QueryError::Conflict(_))
    ));
    assert!(db.commit(&initial.id).confirmed("tx1").run().is_err());
    assert!(db
        .commit(&initial.id)
        .confirmed("tx1")
        .args(json!({"amount":301}))
        .run()
        .is_err());
    db.put_fact("customer_418", "billing.cap", json!(25))
        .for_customer("customer_418")
        .in_branch("billing")
        .save()
        .unwrap();
    assert!(matches!(
        db.recheck(&initial.id, &args),
        Err(QueryError::Forbidden(_))
    ));
    let stale = db
        .commit(&initial.id)
        .args(args.clone())
        .aborted("limit changed")
        .run()
        .unwrap();
    assert_eq!(stale.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(matches!(
        db.recheck(&initial.id, &args),
        Err(QueryError::Conflict(_))
    ));
}

#[test]
fn missing_unauthorized_or_changed_evidence_refuses_dispatch() {
    let db = setup();
    db.put_fact("finance", "cap", json!(42))
        .in_branch("finance")
        .save()
        .unwrap();
    for entity in ["finance", "unknown"] {
        let result = db
            .check_action("support", "credit")
            .rule(Rule::lte("amount", entity, "cap"))
            .args(json!({"amount":1}))
            .execute(|_, _| panic!("unauthorized"));
        assert!(matches!(
            result,
            Err(QueryError::MissingRequiredEvidence(_))
        ));
    }
    let action = credit(&db, json!(300), RuleOp::Lte).run().unwrap();
    db.revoke("support").unwrap();
    assert!(matches!(
        db.recheck(&action.id, &json!({"amount":300})),
        Err(QueryError::Forbidden(_))
    ));
}

#[test]
fn unauthorized_proposal_fails_before_adding_a_branch_or_source() {
    let db = setup();
    let before = db.status().unwrap();
    assert!(matches!(
        db.propose("support", "a", "b", json!(1))
            .in_branch("untrusted")
            .submit_and_merge(),
        Err(QueryError::Forbidden(_))
    ));
    assert_eq!(db.status().unwrap(), before);
}
