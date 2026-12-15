//! Trusted operator imports and disposable starter data. No inferred permissions.
use clap::ValueEnum;
use geometerdb::GeometerDb;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashSet, io::Read, path::Path};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Template {
    Support,
    Ecommerce,
    Hr,
    Finance,
}

impl Template {
    pub fn agent(self) -> &'static str {
        match self {
            Self::Support => "support_bot",
            Self::Ecommerce => "shop_bot",
            Self::Hr => "hr_bot",
            Self::Finance => "finance_bot",
        }
    }
    pub fn branch(self) -> &'static str {
        match self {
            Self::Support => "billing",
            Self::Ecommerce => "orders",
            Self::Hr => "people",
            Self::Finance => "expenses",
        }
    }
    pub fn predicate(self) -> &'static str {
        match self {
            Self::Support => "credit_limit",
            Self::Ecommerce => "return_window_days",
            Self::Hr => "leave_days",
            Self::Finance => "expense_limit",
        }
    }
    pub fn limit(self) -> i64 {
        match self {
            Self::Support => 5000,
            Self::Ecommerce => 30,
            Self::Hr => 20,
            Self::Finance => 10000,
        }
    }
}

pub fn seed(db: &GeometerDb, t: Template) -> Result<(), String> {
    db.put_fact("policy", t.predicate(), json!(t.limit()))
        .in_branch(t.branch())
        .source(format!("{t:?} starter policy"))
        .save()
        .map_err(|e| e.to_string())?;
    for customer in ["customer_418", "customer_419"] {
        db.put_fact(customer, "account_status", json!("active"))
            .in_branch(t.branch())
            .for_customer(customer)
            .save()
            .map_err(|e| e.to_string())?;
    }
    db.put_fact("internal", "private_note", json!("Managers only"))
        .in_branch("management")
        .save()
        .map_err(|e| e.to_string())?;
    db.allow(t.agent())
        .in_branch(t.branch())
        .save()
        .map_err(|e| e.to_string())?;
    db.allow("manager")
        .in_branch("management")
        .save()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    entity: String,
    predicate: String,
    value: Value,
    branch: Option<String>,
    customer: Option<String>,
    source: Option<String>,
    official: Option<bool>,
}

pub fn read(path: &Path) -> Result<Vec<Row>, String> {
    let mut data = String::new();
    let max = 8 * 1024 * 1024;
    std::fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_string(&mut data))
        .map_err(|e| e.to_string())?;
    if data.len() > max as usize {
        return Err("Split input into files under 8 MiB".into());
    }
    parse(
        data.trim_start_matches('\u{feff}'),
        path.extension().and_then(|s| s.to_str()).unwrap_or(""),
    )
}

fn parse(data: &str, format: &str) -> Result<Vec<Row>, String> {
    let rows: Vec<Row> = match format.to_ascii_lowercase().as_str() {
        "csv" => csv(data)?,
        "json" => serde_json::from_str(data)
            .map_err(|e| format!("Expected a JSON array of facts: {e}"))?,
        _ => return Err("Choose a .csv or .json file".into()),
    };
    if rows.is_empty() {
        return Err("No facts found".into());
    }
    let mut seen = HashSet::new();
    for (i, row) in rows.iter().enumerate() {
        if row.entity.trim().is_empty()
            || row.predicate.trim().is_empty()
            || [&row.branch, &row.customer]
                .into_iter()
                .flatten()
                .any(|v| v.trim().is_empty())
        {
            return Err(format!("Fact {} has an empty name or scope", i + 1));
        }
        geometerdb_core::jcs::to_jcs_bytes(&row.value)
            .map_err(|e| format!("Fact {}: {e}", i + 1))?;
        if !seen.insert((
            &row.entity,
            &row.predicate,
            &row.customer,
            row.official.unwrap_or(true),
        )) {
            return Err(format!(
                "Duplicate fact at row {}. Provide a unique entity, predicate and customer.",
                i + 1
            ));
        }
    }
    Ok(rows)
}

// CSV supports CRLF, multiline quoted cells and doubled quotes. Reject misplaced
// quotes to prevent a shifted column from silently changing a customer's scope.
fn csv(data: &str) -> Result<Vec<Row>, String> {
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut chars = data.chars().peekable();
    let mut quoted = false;
    let mut ended = false;
    let mut header: Vec<String> = Vec::new();
    let mut rows = Vec::new();
    loop {
        let c = chars.next();
        if quoted {
            match c {
                None => return Err("Unclosed quoted CSV cell".into()),
                Some('"') if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                Some('"') => {
                    quoted = false;
                    ended = true;
                }
                Some(v) => cell.push(v),
            }
            continue;
        }
        match c {
            Some('"') if !ended && cell.is_empty() => quoted = true,
            Some(',' | '\r' | '\n') | None => {
                if c == Some('\r') && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                cells.push(std::mem::take(&mut cell));
                ended = false;
                if c == Some(',') {
                    continue;
                }
                if cells.len() == 1 && cells[0].is_empty() {
                    cells.clear();
                } else if header.is_empty() {
                    header = std::mem::take(&mut cells);
                    if header.iter().collect::<HashSet<_>>().len() != header.len() {
                        return Err("Duplicate CSV header".into());
                    }
                } else {
                    if cells.len() != header.len() {
                        return Err(format!(
                            "Wrong column count in CSV record {}",
                            rows.len() + 2
                        ));
                    }
                    let mut obj = serde_json::Map::new();
                    for (k, v) in header.iter().zip(cells.drain(..)) {
                        let val = match k.as_str() {
                            "official" if !v.is_empty() => Value::Bool(
                                v.parse().map_err(|_| "official must be true or false")?,
                            ),
                            "value" => serde_json::from_str(&v).unwrap_or(Value::String(v)),
                            "branch" | "customer" | "source" | "official" if v.is_empty() => {
                                continue
                            }
                            _ => Value::String(v),
                        };
                        obj.insert(k.clone(), val);
                    }
                    rows.push(
                        serde_json::from_value(Value::Object(obj))
                            .map_err(|e| format!("CSV record {}: {e}", rows.len() + 2))?,
                    );
                }
                if c.is_none() {
                    break;
                }
            }
            Some(v) if !ended && v != '"' => cell.push(v),
            _ => return Err("Invalid quotation in CSV".into()),
        }
    }
    Ok(rows)
}

pub fn import(db: &GeometerDb, rows: Vec<Row>) -> Result<(), String> {
    let count = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        let mut b = db.put_fact(r.entity, r.predicate, r.value);
        if let Some(false) = r.official {
            b = b.note();
        }
        if let Some(branch) = r.branch {
            b = b.in_branch(branch);
        }
        if let Some(customer) = r.customer {
            b = b.for_customer(customer);
        }
        if let Some(source) = r.source {
            b = b.source(source);
        }
        b.save()
            .map_err(|e| format!("Saved {i} of {count} facts. Fact {} failed: {e}", i + 1))?;
    }
    println!("Imported {count} facts. No access grants changed.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn csv_scope_and_json_types() {
        let data="entity,predicate,value,source,official\r\nc,cap,20,\"Bill, \"\"May\"\"\nline 2\",false\r\n";
        let r = parse(data, "csv").unwrap().pop().unwrap();
        assert_eq!(r.source.unwrap(), "Bill, \"May\"\nline 2");
        assert_eq!(r.value, json!(20));
        assert_eq!(r.official, Some(false));
        for bad in [
            "entity,predicate,value\na,b,\"c",
            "entity,predicate,value\na,b,2,3",
            "entity,value,value\na,b,2",
            "entity,predicate,value\na,b,2\na,b,4",
        ] {
            assert!(parse(bad, "csv").is_err());
        }
        assert!(parse(
            r#"[{"entity":"p","predicate":"limit","value":20,"custmer":"x"}]"#,
            "json"
        )
        .is_err());
    }
}
