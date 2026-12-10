// Purpose: Pure-Rust RFC 8785 JSON Canonicalization Scheme (JCS) encoder with UTF-16 key ordering.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use serde::Serialize;
use serde_json::{Number, Value};
use thiserror::Error;

/// Errors returned during RFC 8785 JSON canonicalization.
#[derive(Debug, Error)]
pub enum JcsError {
    /// JSON values containing non-finite floats (`NaN`, `Infinity`) cannot be canonicalized.
    #[error("cannot canonicalize non-finite JSON number")]
    NonFiniteNumber,

    /// Underlying `serde_json` conversion failed.
    #[error("failed to convert value to JSON: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Canonicalize a `serde_json::Value` into an RFC 8785 JCS UTF-8 string.
///
/// Object keys are sorted strictly by UTF-16 code unit order per RFC 8785 §3.2.3.
/// No insignificant whitespace is emitted, strings follow RFC 8785 §3.2.2.2 escaping,
/// and numbers follow ECMAScript / RFC 8785 §3.2.2.3 serialization.
pub fn to_jcs_string(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Canonicalize a `serde_json::Value` into RFC 8785 JCS UTF-8 bytes.
pub fn to_jcs_bytes(value: &Value) -> Result<Vec<u8>, JcsError> {
    Ok(to_jcs_string(value)?.into_bytes())
}

/// Serialize any `Serialize` type into RFC 8785 JCS UTF-8 bytes.
pub fn serialize_to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    let json_val = serde_json::to_value(value)?;
    to_jcs_bytes(&json_val)
}

fn write_value(value: &Value, out: &mut String) -> Result<(), JcsError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => write_number(num, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push('{');
            for (i, (key, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                // RFC 8785 §3.2.2.2: lowercase 4-digit hex escape for remaining control chars.
                let code = c as u32;
                let hex_digits = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex_digits[((code >> 4) & 0x0f) as usize] as char);
                out.push(hex_digits[(code & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(num: &Number, out: &mut String) -> Result<(), JcsError> {
    if let Some(i) = num.as_i64() {
        out.push_str(&i.to_string());
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        out.push_str(&u.to_string());
        return Ok(());
    }
    let f = num.as_f64().ok_or(JcsError::NonFiniteNumber)?;
    write_es6_f64(f, out)
}

/// Format an IEEE 754 binary64 number per ECMAScript `Number::toString` (RFC 8785 §3.2.2.3).
fn write_es6_f64(f: f64, out: &mut String) -> Result<(), JcsError> {
    if !f.is_finite() {
        return Err(JcsError::NonFiniteNumber);
    }
    // RFC 8785 §3.2.2.3: both +0.0 and -0.0 serialize as "0".
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    let abs_f = if f.is_sign_negative() {
        out.push('-');
        -f
    } else {
        f
    };

    // Rust's `{:e}` uses Dragonbox/Ryu shortest round-trip decimal digits without trailing zeros.
    let sci = format!("{abs_f:e}");
    let (mantissa, exp_str) = sci.split_once('e').ok_or(JcsError::NonFiniteNumber)?;
    let exp: i32 = exp_str.parse().map_err(|_| JcsError::NonFiniteNumber)?;

    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let k = digits.len() as i32;
    // Value is 0.<digits> * 10^n (ECMAScript §7.1.12.1 notation).
    let n = exp + 1;

    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if k == 1 {
        out.push_str(&digits);
        write_es6_exponent(n - 1, out);
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(&digits[1..]);
        write_es6_exponent(n - 1, out);
    }

    Ok(())
}

fn write_es6_exponent(exp: i32, out: &mut String) {
    out.push('e');
    if exp >= 0 {
        out.push('+');
        out.push_str(&exp.to_string());
    } else {
        out.push('-');
        out.push_str(&exp.unsigned_abs().to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_by_utf16_code_units_rfc8785() {
        // RFC 8785 §3.2.3 sorting example:
        // U+000D < '1' (0x0031) < U+0080 < U+00F6 < U+20AC < U+1F600 (0xD83D 0xDE00) < U+FB33
        // Note: in UTF-8/scalar order U+FB33 < U+1F600, whereas in UTF-16 0xD83D < 0xFB33.
        let val = json!({
            "\u{20ac}": "Euro Sign",
            "\r": "Carriage Return",
            "1": "One",
            "\u{0080}": "Control",
            "\u{00f6}": "Latin Small Letter O With Diaeresis",
            "\u{1f600}": "Emoji: Grinning Face",
            "\u{fb33}": "Hebrew Letter Dalet With Dagesh"
        });
        let jcs = to_jcs_string(&val).expect("canonicalize");
        assert_eq!(
            jcs,
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{0080}\":\"Control\",\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
    }

    #[test]
    fn formats_es6_numbers_and_escapes_control_chars() {
        let val = json!({
            "neg_zero": -0.0,
            "int_float": 1.0,
            "small": 1e-6,
            "tiny": 1e-7,
            "big": 1e20,
            "huge": 1e21,
            "ctrl": "\u{0000}\u{0008}\t\n\u{000c}\r\u{001f}/\"\\"
        });
        let jcs = to_jcs_string(&val).expect("canonicalize");
        assert_eq!(
            jcs,
            r#"{"big":100000000000000000000,"ctrl":"\u0000\b\t\n\f\r\u001f/\"\\","huge":1e+21,"int_float":1,"neg_zero":0,"small":0.000001,"tiny":1e-7}"#
        );
    }
}
