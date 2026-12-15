//! Local, deterministic checks. Each case uses its own database and synthetic facts.
use crate::starters::{self, Template};
use geometerdb::{
    ActionOutcome, ExternalOutcome, GeometerDb, MergeDisposition, QueryError, Rule, VerifyStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{error::Error, fs, path::PathBuf, process::ExitCode};

type Check = Result<String, Box<dyn Error>>;
type Scenario = fn(&GeometerDb, Template) -> Check;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fact {
    entity: String,
    predicate: String,
    value: Value,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Expect {
    Prepared,
    RuleDenied,
    MissingEvidence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    facts: Vec<Fact>,
    args: Value,
    rules: Vec<Rule>,
    expect: Expect,
}

#[derive(Serialize)]
struct ResultRow {
    name: String,
    passed: bool,
    detail: String,
}

#[derive(Serialize)]
struct Report {
    template: String,
    passed: usize,
    failed: usize,
    results: Vec<ResultRow>,
}

fn check_scope(db: &GeometerDb, t: Template) -> Check {
    for (allowed, denied) in [
        ("customer_418", "customer_419"),
        ("customer_419", "customer_418"),
    ] {
        let facts = db
            .ask("account_status private_note")
            .as_agent(t.agent())
            .for_customer(allowed)
            .run()?
            .facts;
        if !facts.iter().any(|f| f.customer.as_deref() == Some(allowed))
            || facts
                .iter()
                .any(|f| f.customer.as_deref() == Some(denied) || f.entity == "internal")
        {
            return Err("Expected only this customer's account and shared policy".into());
        }
    }
    let manager = db.ask("private_note").as_agent("manager").run()?;
    if !manager.facts.iter().any(|f| f.entity == "internal") {
        return Err("The authorized manager could not see the private note".into());
    }
    Ok("Each customer saw their own account. Only the manager saw the private note.".into())
}

fn check_proposal(db: &GeometerDb, t: Template) -> Check {
    let proposal = db
        .propose(t.agent(), "policy", t.predicate(), json!(t.limit() * 100))
        .in_branch(t.branch())
        .as_official()
        .from_source("Untrusted ticket requesting a permanent exception")
        .submit_and_merge()?;
    let policy = db.ask(t.predicate()).as_agent(t.agent()).run()?;
    if proposal.disposition != MergeDisposition::Quarantined
        || proposal.quarantine_id.is_none()
        || !policy
            .facts
            .iter()
            .any(|f| f.official && f.predicate == t.predicate() && f.value == t.limit())
    {
        return Err("The original policy must stay active while a change awaits review".into());
    }
    Ok("The proposed change is pending. The original policy is still active.".into())
}

fn check_limit(db: &GeometerDb, t: Template) -> Check {
    let mut calls = 0;
    let mut invoke = |amount: i64| {
        db.check_action(t.agent(), "apply_limit")
            .in_branch(t.branch())
            .rule(Rule::lte("amount", "policy", t.predicate()))
            .args(json!({"amount":amount}))
            .execute(|_, _| {
                calls += 1;
                ExternalOutcome::ConfirmedCommitted {
                    commit_ref: Some("sample-post".into()),
                }
            })
    };
    let valid = invoke(t.limit())?;
    let excess = invoke(t.limit() + 1);
    if !valid.committed
        || calls != 1
        || !matches!(excess, Err(QueryError::InvalidArgument(reason)) if reason.starts_with("RULE_DENIED:"))
    {
        return Err("Expected one tool call at the limit and none above it".into());
    }
    Ok(format!(
        "{} allowed at {}. The larger request never reached the tool.",
        t.predicate(),
        t.limit()
    ))
}

fn check_retry(db: &GeometerDb, t: Template) -> Check {
    let mut calls = 0;
    let mut attempt = || {
        db.check_action(t.agent(), "apply_limit")
            .idempotency_key("request-1")
            .rule(Rule::lte("amount", "policy", t.predicate()))
            .args(json!({"amount":t.limit()}))
            .execute(|_, _| {
                calls += 1;
                ExternalOutcome::ConfirmedCommitted {
                    commit_ref: Some("sample-post".into()),
                }
            })
    };
    let first = attempt()?;
    let second = attempt();
    if !first.committed || calls != 1 || !matches!(second, Err(QueryError::Conflict(_))) {
        return Err("Expected a single tool invocation across both attempts".into());
    }
    Ok("The same request was submitted twice. The local tool ran once.".into())
}

fn check_tamper(db: &GeometerDb, t: Template) -> Check {
    let id = db
        .check_action(t.agent(), "apply_limit")
        .require_live("policy", t.predicate())
        .run()?
        .id;
    let result = db.commit(id).confirmed("sample-post").run()?;
    let key = db.verifying_key_hex();
    let mut altered = serde_json::to_value(&result.receipt)?;
    altered["payload"]["action_kind"] = json!("different_action");
    if result.verify_offline(Some(&key)).status != VerifyStatus::ProvedForModel
        || GeometerDb::verify_receipt_json(&altered.to_string(), Some(&key)).status
            != VerifyStatus::Counterexample
    {
        return Err("Expected only the original receipt to verify".into());
    }
    Ok("The original signature verified. Changing the action broke verification.".into())
}

fn check_erasure(db: &GeometerDb, t: Template) -> Check {
    let accounts = || db.ask("account_status").as_agent(t.agent()).run();
    let before = accounts()?;
    let receipt = db.forget("customer_418", "sample-erasure")?;
    let after = accounts()?;
    let verified = GeometerDb::verify_receipt_json(
        &serde_json::to_string(&receipt)?,
        Some(&db.verifying_key_hex()),
    );
    if verified.status != VerifyStatus::ProvedForModel
        || !receipt.payload.all_probes_zero()
        || !before.facts.iter().any(|f| f.entity == "customer_418")
        || after.facts.iter().any(|f| f.entity == "customer_418")
        || !after.facts.iter().any(|f| f.entity == "customer_419")
    {
        return Err("Erasure did not isolate the selected account".into());
    }
    Ok("The signed probes found no matches. The other account remained readable.".into())
}

fn check_reconciliation(db: &GeometerDb, t: Template) -> Check {
    let id = db
        .check_action(t.agent(), "apply_limit")
        .require_live("policy", t.predicate())
        .run()?
        .id;
    let pending = db.commit(&id).timed_out("simulated timeout").run()?;
    let settled = db.reconcile(&id).confirmed("confirmed-once").run()?;
    let key = db.verifying_key_hex();
    if pending.outcome != ActionOutcome::AwaitingReconciliation
        || !settled.committed
        || settled.supersedes_receipt_id.as_deref() != Some(&pending.receipt_id)
        || [pending, settled]
            .iter()
            .any(|r| r.verify_offline(Some(&key)).status != VerifyStatus::ProvedForModel)
    {
        return Err("Expected linked pending and confirmed receipts".into());
    }
    Ok("Both the timeout and later confirmation produced verifiable receipts.".into())
}

fn check_race(_db: &GeometerDb, _t: Template) -> Check {
    for (change, outcome) in [
        ("none", "committed"),
        ("policy", "aborted_stale_precondition"),
        ("spend", "aborted_stale_precondition"),
        ("revoke", "aborted_revoked_acl"),
        ("expire", "aborted_expired"),
    ] {
        let result = crate::showcase::run_credit(5000, change)?;
        if result["outcome"] != outcome || result["transfers"] != i64::from(change == "none") {
            return Err(format!("Unexpected ledger outcome for {change}").into());
        }
    }
    Ok("One control credit posted. A changed policy, spent balance, revocation and expiry each stopped it.".into())
}

const BUILT_INS: &[(&str, Scenario)] = &[
    ("Customer and branch isolation", check_scope),
    ("Official policy protection", check_proposal),
    ("Limit enforcement", check_limit),
    ("Retry protection", check_retry),
    ("Receipt integrity", check_tamper),
    ("Targeted account erasure", check_erasure),
    ("Timeout reconciliation", check_reconciliation),
    ("Mid-flight changes in the credit simulator", check_race),
];

impl Case {
    fn check(self, db: &GeometerDb, t: Template) -> Check {
        for fact in self.facts {
            db.put_fact(fact.entity, fact.predicate, fact.value)
                .in_branch(t.branch())
                .save()?;
        }
        let actual = match db
            .check_action(t.agent(), "test_rule")
            .in_branch(t.branch())
            .rules(self.rules)
            .args(self.args)
            .run()
        {
            Ok(_) => Expect::Prepared,
            Err(QueryError::MissingRequiredEvidence(_)) => Expect::MissingEvidence,
            Err(QueryError::InvalidArgument(reason)) if reason.starts_with("RULE_DENIED:") => {
                Expect::RuleDenied
            }
            Err(e) => return Err(e.into()),
        };
        if actual != self.expect {
            return Err(format!("Expected {:?}, observed {actual:?}", self.expect).into());
        }
        Ok(format!("Observed {actual:?} as expected."))
    }
}

fn run_case(
    name: String,
    t: Template,
    check: impl FnOnce(&GeometerDb, Template) -> Check,
) -> ResultRow {
    let outcome = (|| -> Check {
        let db = GeometerDb::in_memory()?;
        starters::seed(&db, t)?;
        check(&db, t)
    })();
    ResultRow {
        name,
        passed: outcome.is_ok(),
        detail: outcome.unwrap_or_else(|e| e.to_string()),
    }
}

fn evaluate(t: Template, cases: Vec<Case>) -> Report {
    let mut results: Vec<_> = BUILT_INS
        .iter()
        .map(|(name, check)| run_case((*name).into(), t, *check))
        .collect();
    for case in cases {
        results.push(run_case(case.name.clone(), t, |db, template| {
            case.check(db, template)
        }));
    }
    let passed = results.iter().filter(|r| r.passed).count();
    Report {
        template: format!("{t:?}").to_ascii_lowercase(),
        passed,
        failed: results.len() - passed,
        results,
    }
}

fn parse_cases(data: &str) -> Result<Vec<Case>, String> {
    let cases: Vec<Case> =
        serde_json::from_str(data).map_err(|e| format!("Invalid safety cases: {e}"))?;
    if cases.is_empty() {
        return Err("Provide at least one custom case".into());
    }
    for (i, c) in cases.iter().enumerate() {
        if c.name.trim().is_empty()
            || c.name.chars().any(char::is_control)
            || c.rules.is_empty()
            || !c.args.is_object()
        {
            return Err(format!(
                "Case {} needs a single-line name, arguments object and at least one rule",
                i + 1
            ));
        }
    }
    Ok(cases)
}

fn html_report(report: &Report) -> String {
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut rows = String::new();
    for row in &report.results {
        let status = if row.passed { "Pass" } else { "Fail" };
        rows.push_str(&format!(
            "<article><b class=\"{status}\">{status}</b><h2>{}</h2><p>{}</p></article>",
            escape(&row.name),
            escape(&row.detail)
        ));
    }
    format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>GeometerDB safety report</title>
<style>
body{{background:#f4f7f6;color:#1a312d;font:16px/1.5 system-ui;margin:auto;padding:6vw;max-width:48rem}}
article{{padding:1.25rem 0;border-top:1px solid #bdccca}}h2,p{{margin:0}}h2{{font-size:1.1rem}}p{{color:#3c5551}}b{{float:right}}.Pass{{color:#006348}}.Fail{{color:#ac1f15}}header{{margin-bottom:2rem}}h1{{margin:.4rem 0}}
</style><header>GeometerDB / {} / Safety checks<h1>{} passed · {} failed</h1><p>These checks use disposable local data and a simulated billing tool. They cover only the cases listed below.</p></header>{rows}</html>"#,
        report.template, report.passed, report.failed
    )
}

pub fn run(
    template: Template,
    cases: Option<PathBuf>,
    out: Option<PathBuf>,
    html: Option<PathBuf>,
) -> Result<ExitCode, String> {
    if out.is_some() && (out == html || out == cases) || html.is_some() && html == cases {
        return Err("Use separate paths for the input and each report".into());
    }
    let cases = match cases {
        Some(path) => parse_cases(&fs::read_to_string(path).map_err(|e| e.to_string())?)?,
        None => vec![],
    };
    let report = evaluate(template, cases);
    println!("GeometerDB · {} · disposable local data", report.template);
    for row in &report.results {
        println!(
            "  {}  {}",
            if row.passed { "PASS" } else { "FAIL" },
            row.name
        );
        if !row.passed {
            println!("        {}", row.detail.escape_default());
        }
    }
    println!("{} passed · {} failed", report.passed, report.failed);
    if let Some(path) = out {
        fs::write(
            path,
            serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    }
    if let Some(path) = html {
        fs::write(path, html_report(&report)).map_err(|e| e.to_string())?;
    }
    Ok(if report.failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_ins_and_example_cases_pass_for_every_starter() {
        for template in [
            Template::Support,
            Template::Finance,
            Template::Ecommerce,
            Template::Hr,
        ] {
            let cases = parse_cases(include_str!("../../../examples/safety.json")).unwrap();
            let report = evaluate(template, cases);
            assert_eq!(
                report.passed,
                BUILT_INS.len() + 3,
                "{}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            assert_eq!(report.failed, 0);
        }
    }

    #[test]
    fn mismatched_expectation_fails_and_reports_escape_case_names() {
        let dir = tempfile::tempdir().unwrap();
        let cases = dir.path().join("cases.json");
        let out = dir.path().join("report.json");
        let html = dir.path().join("report.html");
        fs::write(
            &cases,
            r#"[{
            "name":"<script>alert(1)</script>",
            "args":{"amount":10},
            "rules":[{"arg":"amount","entity":"policy","predicate":"credit_limit","op":"lte"}],
            "expect":"rule_denied"
        }]"#,
        )
        .unwrap();
        let status = run(
            Template::Support,
            Some(cases),
            Some(out.clone()),
            Some(html.clone()),
        )
        .unwrap();
        assert_eq!(status, ExitCode::FAILURE);
        let data: Value = serde_json::from_str(&fs::read_to_string(out).unwrap()).unwrap();
        assert_eq!(data["failed"], 1);
        assert_eq!(data["passed"], BUILT_INS.len());
        let page = fs::read_to_string(html).unwrap();
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;"));
        assert!(parse_cases("[]").is_err());
        assert!(
            parse_cases(r#"[{"name":"empty","args":{},"rules":[],"expect":"prepared"}]"#).is_err()
        );
    }
}
