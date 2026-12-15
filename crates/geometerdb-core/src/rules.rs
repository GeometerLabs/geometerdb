// Purpose: deterministic, typed comparisons between tool arguments and official facts.
// Architectural layer: crates/geometerdb-core (no expression evaluation or I/O).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Operators for a single comparison. Ordering is defined only for integer operands.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
}

/// An argument compared to an official fact. Both keys are literal, single-level
/// JSON object keys. There is no expression language, interpolation or coercion.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub arg: String,
    pub op: RuleOp,
    pub entity: String,
    pub predicate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl Rule {
    pub fn new(
        arg: impl Into<String>,
        op: RuleOp,
        entity: impl Into<String>,
        predicate: impl Into<String>,
    ) -> Self {
        Self {
            arg: arg.into(),
            op,
            entity: entity.into(),
            predicate: predicate.into(),
            field: None,
        }
    }

    /// Require an integer argument at or below the fact value.
    pub fn lte(
        arg: impl Into<String>,
        entity: impl Into<String>,
        predicate: impl Into<String>,
    ) -> Self {
        Self::new(arg, RuleOp::Lte, entity, predicate)
    }

    /// Compare against one key in a structured fact, e.g. `{"limit": 5000, "version": "v1"}`.
    pub fn field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    /// Check a resolved fact value, rejecting missing data, mixed types, floats
    /// and nested values even for inequality. Use integers in the smallest units.
    pub fn check(&self, args: &Value, fact: &Value) -> Result<(), &'static str> {
        if self.arg.trim().is_empty()
            || self.entity.trim().is_empty()
            || self.predicate.trim().is_empty()
            || self.field.as_ref().is_some_and(|k| k.trim().is_empty())
        {
            return Err("rule keys must be non-empty");
        }
        let a = args.get(&self.arg).ok_or("missing argument")?;
        let b = match &self.field {
            Some(key) => fact.get(key).ok_or("missing field in official fact")?,
            None => fact,
        };
        let passed = match (a, b) {
            (Value::Number(_), Value::Number(_)) => {
                let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) else {
                    return Err("expected signed 64-bit integers");
                };
                match self.op {
                    RuleOp::Eq => x == y,
                    RuleOp::Ne => x != y,
                    RuleOp::Lt => x < y,
                    RuleOp::Lte => x <= y,
                    RuleOp::Gt => x > y,
                    RuleOp::Gte => x >= y,
                }
            }
            (Value::String(_), Value::String(_)) | (Value::Bool(_), Value::Bool(_)) => {
                match self.op {
                    RuleOp::Eq => a == b,
                    RuleOp::Ne => a != b,
                    _ => return Err("ordering requires integers"),
                }
            }
            _ => return Err("expected matching integers, strings or booleans"),
        };
        if passed {
            Ok(())
        } else {
            Err("comparison failed")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compares_without_coercion_or_loss_of_precision() {
        for (op, equal, smaller, larger) in [
            (RuleOp::Eq, true, false, false),
            (RuleOp::Ne, false, true, true),
            (RuleOp::Lt, false, true, false),
            (RuleOp::Lte, true, true, false),
            (RuleOp::Gt, false, false, true),
            (RuleOp::Gte, true, false, true),
        ] {
            let rule = Rule::new("amount", op, "policy", "cap").field("inr");
            let test = |amount| {
                rule.check(&json!({"amount": amount}), &json!({"inr": 2}))
                    .is_ok()
            };
            assert_eq!(test(2), equal);
            assert_eq!(test(1), smaller);
            assert_eq!(test(3), larger);
            assert!(rule.check(&json!({"amount":2}), &json!({})).is_err());
        }
        let cap = Rule::lte("x", "a", "b");
        assert!(cap
            .check(&json!({"x":i64::MAX}), &json!(i64::MAX - 1))
            .is_err());
        let ne = Rule::new("x", RuleOp::Ne, "policy", "status");
        for item in [
            json!("2"),
            json!(2.0),
            json!(null),
            json!([]),
            json!({}),
            json!(false),
        ] {
            assert!(ne.check(&json!({"x":item}), &json!(2)).is_err());
        }
        assert!(ne.check(&json!({"x":true}), &json!(false)).is_ok());
        assert!(ne.check(&json!({"x":"active"}), &json!("paused")).is_ok());
        assert!(cap.check(&json!({"x":"active"}), &json!("paused")).is_err());
        assert!(serde_json::from_value::<Rule>(json!({
            "arg":"x", "op":"unknown", "entity":"a", "predicate":"b"
        }))
        .is_err());
    }
}
