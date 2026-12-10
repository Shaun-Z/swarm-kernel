//! Canonical JSON and the request digest (SPEC §12.4).
//!
//! `C` is RFC 8785 restricted to I-JSON integers (the protocol has no floating-point
//! values): object members sorted by their names' UTF-16 code units, no insignificant
//! whitespace, strings in the RFC 8785 escaping. `request_digest` =
//! `"sha256:" + hex(SHA-256(C({"method": m, "params": p})))`.

use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use swarm_kernel_core::ids::MAX_SAFE_INTEGER;

use crate::text::Digest;

/// A value outside the canonical subset: a non-integer number or an integer beyond
/// the exact range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("value has no canonical form in the protocol subset")]
pub struct CanonicalError;

/// Appends the canonical form of `value` to `out`.
pub fn write(value: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            let text = if let Some(u) = n.as_u64() {
                (u <= MAX_SAFE_INTEGER).then(|| u.to_string())
            } else if let Some(i) = n.as_i64() {
                (i.unsigned_abs() <= MAX_SAFE_INTEGER).then(|| i.to_string())
            } else {
                None
            };
            out.extend_from_slice(text.ok_or(CanonicalError)?.as_bytes());
        }
        Value::String(s) => string(s, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => object(map, out)?,
    }
    Ok(())
}

fn object(map: &Map<String, Value>, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    let mut members: Vec<(Vec<u16>, &String, &Value)> = map
        .iter()
        .map(|(k, v)| (k.encode_utf16().collect(), k, v))
        .collect();
    members.sort_by(|a, b| a.0.cmp(&b.0));
    out.push(b'{');
    for (i, (_, k, v)) in members.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        string(k, out)?;
        out.push(b':');
        write(v, out)?;
    }
    out.push(b'}');
    Ok(())
}

/// RFC 8785 §3.2.2.2: `"` and `\` escaped, the five short control escapes, other
/// controls below U+0020 as lowercase `\u00xx`, everything else literal.
fn string(s: &str, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if u32::from(c) < 0x20 => {
                let b = u8::try_from(u32::from(c)).map_err(|_| CanonicalError)?;
                let hi = HEX.get(usize::from(b >> 4)).ok_or(CanonicalError)?;
                let lo = HEX.get(usize::from(b & 0xf)).ok_or(CanonicalError)?;
                out.extend_from_slice(b"\\u00");
                out.push(*hi);
                out.push(*lo);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
    Ok(())
}

/// The canonical bytes of `value`.
pub fn to_vec(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

/// SHA-256 of `C({"method": method, "params": params})`.
pub fn request_digest_bytes(
    method: &str,
    params: &Map<String, Value>,
) -> Result<[u8; 32], CanonicalError> {
    let mut out = Vec::new();
    // Members in canonical order: "method" < "params".
    out.extend_from_slice(b"{\"method\":");
    string(method, &mut out)?;
    out.extend_from_slice(b",\"params\":");
    object(params, &mut out)?;
    out.push(b'}');
    Ok(Sha256::digest(&out).into())
}

/// The request digest of SPEC §12.4 as its wire text.
pub fn request_digest(method: &str, params: &Map<String, Value>) -> Result<Digest, CanonicalError> {
    request_digest_bytes(method, params).map(|d| Digest::sha256(&d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn c(v: Value) -> String {
        String::from_utf8(to_vec(&v).unwrap()).unwrap()
    }

    #[test]
    fn sorts_by_utf16_and_escapes_as_rfc8785() {
        assert_eq!(
            c(json!({"b": 1, "a": [true, null, -3]})),
            r#"{"a":[true,null,-3],"b":1}"#
        );
        // U+FB01 (one UTF-16 unit 0xFB01) sorts after U+1F600 (surrogates 0xD83D...),
        // although its UTF-8 bytes sort first.
        assert_eq!(
            c(json!({"\u{fb01}": 1, "\u{1f600}": 2})),
            "{\"\u{1f600}\":2,\"\u{fb01}\":1}"
        );
        assert_eq!(
            c(json!("a\"\\\u{8}\u{c}\n\r\t\u{1}\u{1f}/é")),
            "\"a\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f/é\""
        );
        assert!(to_vec(&json!(1.5)).is_err());
        assert!(to_vec(&json!(9_007_199_254_740_992_u64)).is_err());
    }

    #[test]
    fn request_digest_is_over_method_and_params() {
        let params = json!({"swarm_id": "swarm_x", "operation_id": "op-1"});
        let Value::Object(map) = params else {
            unreachable!()
        };
        let canonical =
            r#"{"method":"driver.attach","params":{"operation_id":"op-1","swarm_id":"swarm_x"}}"#;
        let want: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        assert_eq!(request_digest_bytes("driver.attach", &map).unwrap(), want);
        assert_eq!(
            request_digest("driver.attach", &map).unwrap().as_str(),
            Digest::sha256(&want).as_str()
        );
    }
}
