//! The crate's error type.
//!
//! Library code returns [`Result<T>`]; the binary wraps [`Error`] in `anyhow`.
//! The variants fall into four groups: local failures, the network, replies
//! of the scanner, and decoded, actionable conditions (architecture §9). The
//! `Display` texts are meant for the user and say what to do where there is
//! something to do.
//!
//! [`Error::delivery`] tells whether the request that failed may have reached
//! the scanner and taken effect; the flows use it to decide whether a lock or
//! a started job needs cleaning up.

use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::protocol::sense::{ErrorCode, Sense};
use crate::types::{LocalId, Sha256};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    // Local.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// config.toml, state.json and their paths.
    #[error("config/state: {0}")]
    State(String),

    // Network.
    #[error("discovery: {0}")]
    Discovery(String),

    /// No connection to the scanner: TCP connect or the TLS handshake failed
    /// (other than for the certificate key). The request was not sent.
    #[error("cannot connect to the scanner at {scanner}: {detail}")]
    Connect { scanner: String, detail: String },

    /// The TLS handshake failed (protocol §3); the request was not sent.
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),

    #[error(
        "no certificate key pinned for {scanner}: run `snapctl pair` (or `snapctl cert --pin` \
         to only pin the key)"
    )]
    NotPinned { scanner: String },

    /// The presented key differs from the pinned one (protocol §3.1). Never
    /// replaced automatically.
    #[error(
        "certificate key mismatch for {scanner}: pinned SPKI {pinned}, presented {presented}. \
         If the scanner's key changed legitimately (firmware update, reset), run \
         `snapctl cert --repin`"
    )]
    PinMismatch {
        scanner: String,
        pinned: Sha256,
        presented: Sha256,
    },

    /// Broken HTTP framing, or the connection failed after the request was sent.
    #[error("HTTP: {0}")]
    Http(String),

    #[error("timed out: {0}")]
    Timeout(String),

    /// The user cancelled (Ctrl-C) a foreground request or wait.
    #[error("cancelled")]
    Cancelled,

    // Replies of the scanner.
    /// A non-2xx reply (protocol §4.2).
    #[error("{0}")]
    Api(Box<ApiError>),

    /// A `detected` sense string (protocol §12.2).
    #[error("scanner: {0}")]
    Sense(Sense),

    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// A reply (or a value inside one) that doesn't have the expected shape.
    #[error("malformed {what}: {detail}")]
    Malformed { what: &'static str, detail: String },

    /// A well-formed reply that breaks the protocol.
    #[error("unexpected reply: {0}")]
    Unexpected(String),

    // Decoded, actionable.
    /// `session create` was refused for the key (protocol §6.3).
    #[error("{}", if *had_key {
        "the scanner refused the stored key: approve this PC again with `snapctl pair --reapprove`"
    } else {
        "the scanner needs a key approved on its touch panel: run `snapctl pair`"
    })]
    AuthKeyRequired { had_key: bool },

    /// `auth_info.status` 1 (protocol §6.2).
    #[error("the approval was denied on the scanner's touch panel")]
    ApprovalDenied,

    /// `auth_info.status` 2: the panel's prompt timed out (protocol §6.2).
    #[error("the approval expired on the scanner's touch panel; run `snapctl pair` again")]
    ApprovalExpired,

    /// Nobody approved within our own time limit.
    #[error("nobody approved this PC on the scanner's touch panel within {secs} s")]
    ApprovalTimeout { secs: u64 },

    /// The scan lock was refused with 0x0999 while another host (or none) was
    /// selected on the panel (protocol §8.2).
    #[error(
        "the scanner refused the scan lock (error_code 0x0999): this PC isn't the host \
         selected on the scanner's touch panel (selected: {}). Select this PC on the panel, \
         then scan again",
        selected.map_or_else(|| "none".to_string(), |id| id.redacted())
    )]
    NotSelected { selected: Option<LocalId> },

    /// The scanner is locked (hardware-status byte 19, protocol §5.2).
    #[error("the scanner is in use (locked by another host); try again when it is free")]
    Busy,

    /// After a profile upload the counts don't add up (protocol §7.3).
    #[error(
        "after the profile upload the scanner holds {total} profile(s), {own} of them this \
         PC's; expected {expected_total} ({expected_own} this PC's). Before: {total_before} \
         ({own_before} this PC's)"
    )]
    ProfileCheck {
        total_before: u64,
        own_before: usize,
        expected_total: u64,
        expected_own: usize,
        total: u64,
        own: usize,
    },
}

/// Whether a failed request may have reached the scanner and taken effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// It was never sent: a local check, the connection or the TLS handshake
    /// failed, or the user cancelled before it went out.
    NotSent,
    /// The scanner answered with an error: the request was refused.
    Refused,
    /// It was sent and the reply was lost or unreadable: it may have been
    /// applied.
    Unknown,
}

impl Error {
    pub fn delivery(&self) -> Delivery {
        match self {
            Error::InvalidArgument(_)
            | Error::State(_)
            | Error::Discovery(_)
            | Error::Connect { .. }
            | Error::Tls(_)
            | Error::NotPinned { .. }
            | Error::PinMismatch { .. }
            | Error::Cancelled => Delivery::NotSent,
            Error::Api(_) => Delivery::Refused,
            _ => Delivery::Unknown,
        }
    }

    /// The non-2xx reply, if this is one.
    pub fn api(&self) -> Option<&ApiError> {
        match self {
            Error::Api(e) => Some(e),
            _ => None,
        }
    }

    pub(crate) fn malformed(what: &'static str, detail: impl Into<String>) -> Error {
        Error::Malformed {
            what,
            detail: detail.into(),
        }
    }
}

/// A non-2xx reply: its status, its problem+json body if it has one, and a
/// redacted excerpt of the body otherwise.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    pub status: u16,
    /// The request path.
    pub path: String,
    pub problem: Option<Problem>,
    pub excerpt: String,
}

impl ApiError {
    /// The `error_code`, if the body has one. Its meaning depends on the
    /// endpoint (protocol §12.1).
    pub fn code(&self) -> Option<ErrorCode> {
        self.problem
            .as_ref()
            .and_then(|p| p.error_code)
            .map(ErrorCode)
    }

    pub fn title(&self) -> Option<&str> {
        self.problem
            .as_ref()
            .map(|p| p.title.as_str())
            .filter(|t| !t.is_empty())
    }

    /// HTTP 500 with this `error_code`.
    pub fn is_device_code(&self, code: ErrorCode) -> bool {
        self.status == 500 && self.code() == Some(code)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}", self.status)?;
        if let Some(title) = self.title() {
            write!(f, " {title}")?;
        }
        let path = self
            .problem
            .as_ref()
            .map(|p| p.instance.as_str())
            .filter(|i| !i.is_empty())
            .unwrap_or(&self.path);
        write!(f, " from {path}")?;
        match self.code() {
            Some(code) if code.0 != 0 => {
                write!(f, ", error_code {code}")?;
                if let Some(text) = code.scan_message() {
                    write!(f, ": {text}")?;
                }
            }
            _ => {}
        }
        if self.problem.is_none() && !self.excerpt.is_empty() {
            write!(f, ": {}", self.excerpt)?;
        }
        Ok(())
    }
}

/// An RFC 7807 `application/problem+json` body as the scanner sends it
/// (protocol §4.2): `{"error_code": 0, "instance": "/api/v2/...", "status": 401,
/// "title": "no_session", "type": "about:blank"}`, plus `mode` on some replies
/// and `extension` on `GET profiles`.
///
/// Decoding is lenient: numbers may arrive as numeric strings, and any field
/// may be missing. Secret-looking values in unknown fields are redacted.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Problem {
    /// `None` if the body has no (numeric) `error_code`.
    pub error_code: Option<i64>,
    pub instance: String,
    pub status: Option<u16>,
    pub title: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub mode: Option<String>,
    pub extension: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A number, or a string holding one.
pub(crate) fn lenient_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// The `title`s of protocol §4.2.
const KNOWN_TITLES: &[&str] = &[
    "not_found",
    "method_not_allowed",
    "invalid_parameter",
    "no_session",
    "internal_error",
    "authentication_error",
];

/// The `mode`s a credential exchange sends (protocol §6.2, §6.3), and the
/// empty `mode` of a 405.
const CREDENTIAL_MODES: &[&str] = &["create", "delete", "cancel", ""];

impl Problem {
    /// Only what can't echo a secret, for the problem of a credential
    /// exchange (`session/…`): the numbers, and `title`, `type` and `mode`
    /// if they hold a documented value (else they are left empty). `instance`,
    /// `extension` and unknown fields are dropped.
    pub fn credential_safe(self) -> Problem {
        let allowed = |s: String, values: &[&str]| {
            if values.contains(&s.as_str()) {
                s
            } else {
                String::new()
            }
        };
        Problem {
            error_code: self.error_code,
            instance: String::new(),
            status: self.status,
            title: allowed(self.title, KNOWN_TITLES),
            kind: allowed(self.kind, &["about:blank"]),
            mode: self.mode.filter(|m| CREDENTIAL_MODES.contains(&m.as_str())),
            extension: None,
            extra: Map::new(),
        }
    }

    /// The problem in `body`, or `None` if it isn't one (not a JSON object, or
    /// none of `title`, `status`, `error_code`).
    pub fn parse(body: &[u8]) -> Option<Problem> {
        let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(body) else {
            return None;
        };
        let text = |v: Option<Value>| match v {
            Some(Value::String(s)) => s,
            _ => String::new(),
        };
        let error_code = map.remove("error_code").as_ref().and_then(lenient_i64);
        let status = map
            .remove("status")
            .as_ref()
            .and_then(lenient_i64)
            .and_then(|n| u16::try_from(n).ok());
        let title = text(map.remove("title"));
        if error_code.is_none() && status.is_none() && title.is_empty() {
            return None;
        }
        let instance = text(map.remove("instance"));
        let kind = text(map.remove("type"));
        let mode = match map.remove("mode") {
            Some(Value::String(s)) => Some(s),
            _ => None,
        };
        let extension = map
            .remove("extension")
            .map(|v| crate::redact::json(&v, crate::redact::REPLY_SECRET_KEYS));
        let extra = match crate::redact::json(&Value::Object(map), crate::redact::REPLY_SECRET_KEYS)
        {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        Some(Problem {
            error_code,
            instance,
            status,
            title,
            kind,
            mode,
            extension,
            extra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_scanners_401_body() {
        let body = br#"{
"error_code": 0,
"instance": "/api/v2/init-function/connector-info",
"status": 401,
"title": "no_session",
"type": "about:blank"
}"#;
        let p = Problem::parse(body).unwrap();
        assert_eq!(p.status, Some(401));
        assert_eq!(p.error_code, Some(0));
        assert_eq!(p.title, "no_session");
        assert_eq!(p.kind, "about:blank");
        assert_eq!(p.mode, None);
    }

    #[test]
    fn keeps_mode_extension_and_unknown_fields() {
        let body =
            br#"{"error_code":1,"extension":{"total_number":3},"instance":"/api/v2/profiles",
            "mode":"","status":500,"title":"internal_error","type":"about:blank","new_field":1}"#;
        let p = Problem::parse(body).unwrap();
        assert_eq!(p.mode.as_deref(), Some(""));
        assert_eq!(p.extension, Some(serde_json::json!({"total_number": 3})));
        assert_eq!(p.extra.get("new_field"), Some(&Value::from(1)));
    }

    #[test]
    fn error_codes_are_lenient() {
        let p = Problem::parse(br#"{"error_code": "2457", "status": "500"}"#).unwrap();
        assert_eq!(p.error_code, Some(0x0999));
        assert_eq!(p.status, Some(500));
        // A code-only body is a problem too.
        let p = Problem::parse(br#"{"error_code": 85}"#).unwrap();
        assert_eq!(p.error_code, Some(85));
        assert_eq!(p.status, None);
        // A non-numeric code is absent, not zero.
        let p = Problem::parse(br#"{"error_code": "x", "title": "t"}"#).unwrap();
        assert_eq!(p.error_code, None);
    }

    #[test]
    fn non_problems_are_none() {
        assert!(Problem::parse(b"{\"session_id\":\"x\"}").is_none());
        assert!(Problem::parse(b"<html>").is_none());
        assert!(Problem::parse(b"[1]").is_none());
    }

    #[test]
    fn secrets_in_problems_are_redacted() {
        let p = Problem::parse(
            br#"{"title": "t", "password": "s3cret", "auth_info": {"data": "s3cret"}}"#,
        )
        .unwrap();
        let text = format!("{p:?}");
        assert!(!text.contains("s3cret"), "{text}");
    }

    fn api(status: u16, body: &str) -> ApiError {
        ApiError {
            status,
            path: "/api/v2/scan-control/".into(),
            problem: Problem::parse(body.as_bytes()),
            excerpt: String::new(),
        }
    }

    #[test]
    fn api_error_display() {
        let e = api(
            500,
            r#"{"error_code": 85, "instance": "/api/v2/scan-control/", "status": 500, "title": "internal_error"}"#,
        );
        assert_eq!(
            e.to_string(),
            "HTTP 500 internal_error from /api/v2/scan-control/, error_code 85: multifeed: more \
             than one sheet was fed at once"
        );
        assert!(e.is_device_code(ErrorCode::MULTIFEED));
        let e = api(
            401,
            r#"{"error_code": 0, "status": 401, "title": "no_session"}"#,
        );
        assert_eq!(
            e.to_string(),
            "HTTP 401 no_session from /api/v2/scan-control/"
        );
        let e = ApiError {
            excerpt: "<html>Forbidden</html>".into(),
            ..api(403, "<html>")
        };
        assert_eq!(
            e.to_string(),
            "HTTP 403 from /api/v2/scan-control/: <html>Forbidden</html>"
        );
    }

    #[test]
    fn delivery_classification() {
        assert_eq!(
            Error::InvalidArgument("x".into()).delivery(),
            Delivery::NotSent
        );
        assert_eq!(Error::Cancelled.delivery(), Delivery::NotSent);
        assert_eq!(
            Error::Connect {
                scanner: "s".into(),
                detail: "refused".into()
            }
            .delivery(),
            Delivery::NotSent
        );
        assert_eq!(
            Error::Api(Box::new(api(500, "{}"))).delivery(),
            Delivery::Refused
        );
        assert_eq!(Error::Timeout("x".into()).delivery(), Delivery::Unknown);
        assert_eq!(Error::Http("x".into()).delivery(), Delivery::Unknown);
        assert_eq!(Error::malformed("reply", "x").delivery(), Delivery::Unknown);
    }

    #[test]
    fn actionable_texts() {
        let e = Error::NotSelected {
            selected: Some(LocalId([0xB1; 16])),
        };
        assert!(e.to_string().contains("selected: B1B1…"), "{e}");
        assert!(
            Error::AuthKeyRequired { had_key: true }
                .to_string()
                .contains("--reapprove")
        );
        assert!(
            !Error::AuthKeyRequired { had_key: false }
                .to_string()
                .contains("--reapprove")
        );
    }
}
