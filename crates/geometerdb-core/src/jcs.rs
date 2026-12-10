// Purpose: Pure-Rust RFC 8785 JSON Canonicalization Scheme (JCS).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use serde_json::Value;
use thiserror::Error;

/// Errors returned during RFC 8785 JSON canonicalization.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JcsError {
    #[error("non-finite floating-point number (NaN or Infinity) is forbidden in JCS")]
    NonFiniteNumber,
    #[error("unrepresentable JSON number: {0}")]
    InvalidNumber(String),
}

/// Canonicalize a `serde_json::Value` to an RFC 8785 JCS UTF-8 string.
///
/// Guarantees:
/// - Object keys are sorted strictly by UTF-16 code unit order (RFC 8785 §3.2.3).
/// - No insignificant whitespace is emitted.
/// - Strings are escaped according to RFC 8785 §3.2.2.2.
/// - Exact integers (`i64`/`u64`) are serialized without precision loss; floating-point numbers
///   follow ES6 / RFC 8785 §3.2.2.3 formatting and reject `NaN` / `Infinity`.
pub fn to_jcs_string(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

/// Canonicalize a `serde_json::Value` to RFC 8785 JCS UTF-8 bytes.
pub fn to_jcs_bytes(value: &Value) -> Result<Vec<u8>, JcsError> {
    Ok(to_jcs_string(value)?.into_bytes())
}

fn write_jcs(value: &Value, out: &mut String) -> Result<(), JcsError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = num.as_f64() {
                let formatted = format_jcs_f64(f)?;
                out.push_str(&formatted);
            } else {
                return Err(JcsError::InvalidNumber(num.to_string()));
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(key, out);
                out.push(':');
                write_jcs(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2 string escaping.
fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format an IEEE-754 `f64` according to RFC 8785 §3.2.2.3 (ECMAScript `Number.toString`).
pub fn format_jcs_f64(f: f64) -> Result<String, JcsError> {
    if !f.is_finite() {
        return Err(JcsError::NonFiniteNumber);
    }
    if f == 0.0 {
        return Ok("0".to_string());
    }

    let neg = f.is_sign_negative();
    let abs = f.abs();

    // Rust's Display for f64 uses shortest round-trip decimal representation (Dragonbox/Ryū).
    // Extract canonical mantissa digits and base-10 exponent from scientific formatting.
    let sci = format!("{:e}", abs);
    let (mantissa_raw, exp_str) = sci
        .split_once('e')
        .ok_or_else(|| JcsError::InvalidNumber(sci.clone()))?;
    let exp: i32 = exp_str
        .parse()
        .map_err(|_| JcsError::InvalidNumber(sci.clone()))?;

    let mut digits: String = mantissa_raw.chars().filter(|&c| c != '.').collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }

    let k = digits.len() as i32;
    let n = exp + 1; // value = 0.<digits> * 10^n

    let mut body = String::new();
    if k <= n && n <= 21 {
        body.push_str(&digits);
        for _ in 0..(n - k) {
            body.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        body.push_str(&digits[..split]);
        body.push('.');
        body.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        body.push_str("0.");
        for _ in 0..(-n) {
            body.push('0');
        }
        body.push_str(&digits);
    } else {
        // Exponential notation
        body.push_str(&digits[..1]);
        if k > 1 {
            body.push('.');
            body.push_str(&digits[1..]);
        }
        body.push('e');
        let e = n - 1;
        if e >= 0 {
            body.push('+');
            body.push_str(&e.to_string());
        } else {
            body.push('-');
            body.push_str(&(-e).to_string());
        }
    }

    if neg {
        Ok(format!("-{}", body))
    } else {
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_by_utf16_code_units() {
        // RFC 8785 §3.2.3 test vector:
        // U+1F600 (surrogate pair 0xD83D 0xDE00) sorts BEFORE U+FB33 (0xFB33) in UTF-16,
        // even though U+1F600 > U+FB33 in Unicode scalar / UTF-8 order!
        let mut map = serde_json::Map::new();
        map.insert("\u{fb33}".to_string(), json!("hebrew"));
        map.insert("\u{1f600}".to_string(), json!("emoji"));
        map.insert("\u{0080}".to_string(), json!("ctrl"));
        map.insert("\r".to_string(), json!("cr"));
        map.insert("1".to_string(), json!("one"));
        let val = Value::Object(map);

        let jcs = to_jcs_string(&val).expect("jcs");
        assert_eq!(
            jcs,
            "{\"\\r\":\"cr\",\"1\":\"one\",\"\u{0080}\":\"ctrl\",\"\u{1f600}\":\"emoji\",\"\u{fb33}\":\"hebrew\"}"
        );
    }

    #[test]
    fn formats_numbers_and_rejects_non_finite() {
        assert_eq!(format_jcs_f64(-0.0).unwrap(), "0");
        assert_eq!(format_jcs_f64(0.0).unwrap(), "0");
        assert_eq!(format_jcs_f64(100.0).unwrap(), "100");
        assert_eq!(format_jcs_f64(0.000001).unwrap(), "0.000001");
        assert_eq!(format_jcs_f64(0.0000001).unwrap(), "1e-7");
        assert_eq!(format_jcs_f64(1e20).unwrap(), "100000000000000000000");
        assert_eq!(format_jcs_f64(1e21).unwrap(), "1e+21");
        assert_eq!(format_jcs_f64(-12.34).unwrap(), "-12.34");
        assert_eq!(format_jcs_f64(f64::NAN), Err(JcsError::NonFiniteNumber));
        assert_eq!(format_jcs_f64(f64::INFINITY), Err(JcsError::NonFiniteNumber));
        assert_eq!(
            format_jcs_f64(f64::NEG_INFINITY),
            Err(JcsError::NonFiniteNumber)
        );
    }

    #[test]
    fn preserves_i64_max_and_nested_canonicalization() {
        let v = json!({
            "b": [true, false, null, "hi\n\t\u{0001}"],
            "a": i64::MAX
        });
        let jcs = to_jcs_string(&v).expect("jcs");
        assert_eq!(
            jcs,
            format!("{{\"a\":{},\"b\":[true,false,null,\"hi\\n\\t\\u0001\"]}}", i64::MAX)
        );
        assert_eq!(to_jcs_bytes(&v).unwrap(), jcs.as_bytes());
    }
}
