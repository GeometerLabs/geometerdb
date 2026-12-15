//! Admin-only projections for the local inspector. Never serve decision traces to agents.
use geometerdb::db::{resolve_branch_name, stored_fact_to_fact};
use geometerdb::{GeometerDb, QuarantineStatus, QueryError};
use geometerdb_core::acl::{acl_explain, AclTarget, Operation};
use geometerdb_core::taxonomy::PrefixCode;
use geometerdb_sql::{FactQueryFilter, ProposedFactSpec};
use serde_json::{json, Value};

const MAX_ROWS: usize = 1000;

fn required<'a>(body: &'a Value, name: &str) -> Result<&'a str, String> {
    body[name]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("Missing {name}"))
}

pub fn run(db: &GeometerDb, op: &str, body: Value) -> Result<Value, String> {
    match op {
        "credit" => crate::showcase::run_credit(
            body["amount"]
                .as_i64()
                .filter(|x| *x > 0)
                .ok_or("Enter a positive whole amount")?,
            required(&body, "change")?,
        ),
        "view" => view(db, required(&body, "agent")?, &body).map_err(|e| e.to_string()),
        "history" => history(db).map_err(|e| e.to_string()),
        "keep-note" => keep_note(db, required(&body, "id")?).map_err(|e| e.to_string()),
        _ => Err("Unknown Studio operation".into()),
    }
}

fn history(db: &GeometerDb) -> Result<Value, QueryError> {
    let skel = db.load_taxonomy_skeleton_opt()?;
    let rows = db
        .engine()
        .store()
        .fact_history(db.tenant_id(), MAX_ROWS as u32 + 1)?;
    let truncated = rows.len() > MAX_ROWS;
    let mut facts = Vec::new();
    for row in rows.into_iter().take(MAX_ROWS) {
        let end = row.superseded_at;
        let mut fact = serde_json::to_value(stored_fact_to_fact(row, skel.as_ref()))?;
        fact["superseded_at_ms"] = json!(end);
        facts.push(fact);
    }
    Ok(json!({"facts":facts, "truncated":truncated}))
}

fn view(db: &GeometerDb, agent: &str, body: &Value) -> Result<Value, QueryError> {
    let customer = body["customer"].as_str().filter(|s| !s.is_empty());
    let branch = body["branch"].as_str().filter(|s| !s.is_empty());
    let actor = db.resolve_principal(agent, customer, true)?;
    let skel = db.load_taxonomy_skeleton_opt()?;
    let now = crate::demo::now_unix_ms();
    let mut filter = FactQueryFilter::live(now);
    filter.limit = Some(MAX_ROWS + 1);
    let rows = db.engine().store().query_facts(db.tenant_id(), &filter)?;
    let truncated = rows.len() > MAX_ROWS;
    let mut decisions = Vec::new();
    let mut facts = Vec::new();
    for row in rows.into_iter().take(MAX_ROWS) {
        let prefix = row
            .branch_prefix_hex
            .as_ref()
            .map(hex::decode)
            .transpose()?
            .map(PrefixCode);
        let decision = acl_explain(
            &actor,
            &AclTarget {
                tenant_id: row.tenant_id.clone(),
                branch_prefix: prefix,
                sensitivity: row.sensitivity,
                plane: row.plane,
                subject_id: row.subject_id.clone(),
                operation: Operation::ReadFact,
            },
        );
        let fact = stored_fact_to_fact(row, skel.as_ref());
        let scoped = branch.is_none_or(|b| {
            skel.as_ref()
                .zip(fact.branch.as_deref())
                .is_some_and(|(s, id)| s.is_ancestor(b, id))
        });
        let allowed = decision.allowed && scoped;
        decisions.push(json!({"fact_id":fact.fact_id,"entity":fact.entity,"predicate":fact.predicate,
            "allowed":allowed, "reason":if scoped {decision.explanation.as_str()} else {"Outside selected branch"},
            "code":decision.reason_code}));
        if allowed {
            facts.push(fact);
        }
    }
    // A recall receipt covers the actual search results only, not the admin ACL table.
    let mut ask = db
        .ask(body["question"].as_str().unwrap_or("credit"))
        .as_agent(agent)
        .at(now)
        .top_k(MAX_ROWS);
    if let Some(c) = customer {
        ask = ask.for_customer(c);
    }
    if let Some(b) = branch {
        ask = ask.in_branch(b);
    }
    let recall = match ask.run() {
        Ok(res) => Some(res),
        Err(QueryError::AclDenied { .. }) => None,
        Err(e) => return Err(e),
    };
    Ok(
        json!({"decisions":decisions,"facts":facts,"truncated":truncated,
        "receipt":recall.as_ref().map(|r|&r.receipt),"matches":recall.as_ref().map(|r|&r.facts)}),
    )
}

fn keep_note(db: &GeometerDb, id: &str) -> Result<Value, QueryError> {
    let item = db
        .engine()
        .store()
        .get_quarantine(db.tenant_id(), id)?
        .filter(|q| !q.erased && q.status == QuarantineStatus::Pending)
        .ok_or_else(|| QueryError::Conflict("This item is no longer pending".into()))?;
    let spec: ProposedFactSpec = serde_json::from_value(item.proposed_fact_json)?;
    let skeleton = db.load_taxonomy_skeleton_opt()?;
    let prefix = spec
        .branch_prefix_hex
        .as_deref()
        .or(item.branch_prefix_hex.as_deref());
    let branch = resolve_branch_name(prefix, skeleton.as_ref())
        .filter(|b| skeleton.as_ref().is_some_and(|s| s.get(b).is_some()))
        .ok_or_else(|| {
            QueryError::InvalidArgument("Cannot retain a note without its original branch".into())
        })?;
    // Keep untrusted text out of official evidence. Retain a reference rather than
    // copying a potentially malicious instruction into free-text search.
    let mut note = db
        .put_fact(
            spec.entity_id,
            format!("review.{id}"),
            json!({"proposal":id,"predicate":spec.predicate}),
        )
        .in_branch(branch)
        .note()
        .source(format!("Quarantine review {id}"));
    if let Some(c) = spec.subject_id.or(item.subject_id) {
        note = note.for_customer(c);
    }
    let saved = note.save()?;
    db.resolve_quarantine(
        id,
        false,
        &format!("Retained as a working note ({})", saved.fact_id),
    )?;
    Ok(json!({"ok":true,"fact":saved}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_and_view_preserve_scope_when_adding_an_earlier_sibling() {
        let db = GeometerDb::in_memory().unwrap();
        for value in [10, 20] {
            db.put_fact("c", "cap", json!(value))
                .for_customer("c")
                .in_branch("support")
                .save()
                .unwrap();
        }
        db.allow("bot").in_branch("support").save().unwrap();
        db.put_fact("pay", "salary", json!(70))
            .in_branch("hr")
            .save()
            .unwrap();
        let v = run(&db, "view", json!({"agent":"bot"})).unwrap();
        assert_eq!(v["facts"].as_array().unwrap().len(), 1);
        assert_eq!(v["facts"][0]["value"], 20);
        assert_eq!(history(&db).unwrap()["facts"].as_array().unwrap().len(), 3);
        db.forget("c", "test").unwrap();
        assert_eq!(history(&db).unwrap()["facts"].as_array().unwrap().len(), 1);
    }
}
