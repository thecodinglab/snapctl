//! Keeping secrets and our identity out of logs, dumps and error messages
//! (architecture §10).
//!
//! - Request dumps hide the bearer token, the auth key (`password`) and the
//!   approval `response`, in the body and in the query.
//! - Logged replies additionally hide the approval exchange (`challenge`,
//!   `response`), the approved key (`auth_info.data`), tokens, and our
//!   `local_id` (replaced by `<LID>`).
//! - The body of a failed credential exchange (`/api/v2/session…`) is never
//!   shown, only its size; its problem keeps only allowlisted fields
//!   ([`crate::error::Problem::credential_safe`]), as any text in it could
//!   echo the key.

use serde_json::Value;

use crate::types::LocalId;

pub const REDACTED: &str = "<redacted>";

/// Request body keys whose values are secrets.
pub const REQUEST_SECRET_KEYS: &[&str] = &["password", "auth_key", "session_id", "response"];

/// Request query keys whose values are secrets (the approval poll's
/// challenge response, protocol §6.2).
pub const SECRET_QUERY_KEYS: &[&str] = &["response"];

/// Reply keys whose values are secrets: request secrets a reply might echo,
/// and the reply fields of the approval and session exchanges.
pub const REPLY_SECRET_KEYS: &[&str] = &[
    "password",
    "auth_key",
    "session_id",
    "data",
    "challenge",
    "response",
    "token",
];

/// The login fields of a network folder profile (protocol §7.6): encoded, but
/// with a key that is no secret.
pub const PROFILE_SECRET_KEYS: &[&str] = &["user", "password", "domain"];

/// `v` with the values of `keys` (at any depth) replaced by `<redacted>`.
/// `null` values stay `null`.
pub fn json(v: &Value, keys: &[&str]) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let v = if keys.contains(&k.as_str()) && !v.is_null() {
                        Value::String(REDACTED.into())
                    } else {
                        json(v, keys)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|i| json(i, keys)).collect()),
        other => other.clone(),
    }
}

/// Pretty JSON with a two-space indent, but arrays that hold no objects or
/// arrays on one line (so a task's byte arrays stay readable). The format of
/// the request dump (architecture §13.2).
pub fn pretty(v: &Value) -> String {
    let mut out = String::new();
    write_pretty(v, 0, &mut out);
    out
}

fn write_pretty(v: &Value, indent: usize, out: &mut String) {
    let pad = |n: usize| "  ".repeat(n);
    match v {
        Value::Object(map) if !map.is_empty() => {
            out.push_str("{\n");
            let n = map.len();
            for (i, (k, v)) in map.iter().enumerate() {
                out.push_str(&pad(indent + 1));
                out.push_str(&Value::String(k.clone()).to_string());
                out.push_str(": ");
                write_pretty(v, indent + 1, out);
                if i + 1 < n {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad(indent));
            out.push('}');
        }
        Value::Array(items)
            if items
                .iter()
                .any(|i| matches!(i, Value::Object(_) | Value::Array(_))) =>
        {
            out.push_str("[\n");
            let n = items.len();
            for (i, item) in items.iter().enumerate() {
                out.push_str(&pad(indent + 1));
                write_pretty(item, indent + 1, out);
                if i + 1 < n {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad(indent));
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// A reply body for `-vv` logs: compact JSON with [`REPLY_SECRET_KEYS`]
/// redacted and our `local_id` (in either case) replaced by `<LID>`; a non-JSON
/// body only by its size.
pub fn reply_for_log(body: &[u8], us: &LocalId) -> String {
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => hide_id(&json(&v, REPLY_SECRET_KEYS).to_string(), us),
        Err(_) => format!("<{} bytes, not JSON>", body.len()),
    }
}

/// `text` with our `local_id` replaced by `<LID>`.
pub fn hide_id(text: &str, us: &LocalId) -> String {
    let hex = us.to_hex();
    text.replace(&hex, "<LID>")
        .replace(&hex.to_ascii_lowercase(), "<LID>")
}

/// An error reply's body for messages, cut to `max` bytes: redacted compact
/// JSON, or the text itself. For a credential exchange (`sensitive`) only the
/// size is shown: any string in it could echo the key.
pub fn excerpt(body: &[u8], max: usize, sensitive: bool) -> String {
    if sensitive {
        return format!("<{} bytes withheld>", body.len());
    }
    let mut text = match serde_json::from_slice::<Value>(body) {
        Ok(v) => json(&v, REPLY_SECRET_KEYS).to_string(),
        Err(_) => String::from_utf8_lossy(body).into_owned(),
    };
    if text.len() > max {
        let mut cut = max;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push('…');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json as j;

    const US: LocalId = LocalId([0xAB; 16]);

    #[test]
    fn pretty_keeps_scalar_arrays_on_one_line() {
        let v = j!({"a": [1, 2, 3], "b": [{"c": []}], "d": {}});
        assert_eq!(
            pretty(&v),
            "{\n  \"a\": [1,2,3],\n  \"b\": [\n    {\n      \"c\": []\n    }\n  ],\n  \"d\": {}\n}"
        );
    }

    #[test]
    fn replies_are_logged_without_secrets_or_our_id() {
        let body = j!({
            "session_id": "tok",
            "auth_info": {"status": 0, "data": "s3cret"},
            "metadata": [{"address": {"source": "front",
                "uri": format!("/x?local_id={}", US.to_hex())}}],
        })
        .to_string();
        let text = reply_for_log(body.as_bytes(), &US);
        assert!(!text.contains("tok") && !text.contains("s3cret"), "{text}");
        assert!(!text.contains(&US.to_hex()), "{text}");
        assert!(text.contains("local_id=<LID>"), "{text}");
        let lower = format!("{{\"path\": \"{}\"}}", US.to_hex().to_ascii_lowercase());
        assert_eq!(reply_for_log(lower.as_bytes(), &US), r#"{"path":"<LID>"}"#);
        assert_eq!(reply_for_log(b"\xFF\xD8", &US), "<2 bytes, not JSON>");
    }

    #[test]
    fn excerpts() {
        for raw in [
            r#"{"error": "bad", "parameters": {"password": "s3cret-key", "timeout_minute": 1}}"#,
            r#"{"auth_info": {"status": 0, "data": "s3cret-key"}}"#,
            r#"[{"challenge": "s3cret-key", "response": "s3cret-key"}]"#,
        ] {
            let text = excerpt(raw.as_bytes(), 512, false);
            assert!(!text.contains("s3cret-key"), "{text}");
            assert!(text.contains(REDACTED), "{text}");
        }
        assert_eq!(excerpt(b"<html>x</html>", 512, false), "<html>x</html>");
        assert_eq!(excerpt(b"key=s3cret", 512, true), "<10 bytes withheld>");
        assert_eq!(
            excerpt(br#"{"title": "s3cret"}"#, 512, true),
            "<19 bytes withheld>"
        );
        let long = "é".repeat(1000);
        assert!(excerpt(long.as_bytes(), 512, false).len() <= 516);
    }
}
