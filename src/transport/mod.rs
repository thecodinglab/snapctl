//! HTTP requests and responses, and the [`Transport`] seam (protocol §3, §4).
//!
//! - [`Request`] / [`Response`]: plain data. Requests are built by `api`.
//! - [`Transport`]: what [`api::Client`](crate::api::Client) sends through:
//!   - [`https::HttpsTransport`]: TCP + TLS to the scanner, one connection per
//!     request;
//!   - [`sim::Simulator`]: an in-process scanner (`--dry-run`, tests);
//!   - [`sim::Recorder`]: records or prints requests on their way to another
//!     transport;
//!   - [`sim::Script`]: scripted replies, for error paths in tests.
//! - [`http1`]: the HTTP/1.1 codec; [`tls`]: SPKI pinning.

pub mod http1;
pub mod https;
pub mod sim;
pub mod tls;

use std::fmt;
use std::time::Instant;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::cancel::Cancel;
use crate::error::Result;
use crate::redact::{self, REDACTED};
use crate::types::Token;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
        }
    }
}

/// A request body.
#[derive(Clone, PartialEq)]
pub enum Body {
    None,
    /// Sent as compact JSON (`serde_json`, keys sorted) with `Content-Type:
    /// application/json; charset=UTF-8` (protocol §4.1).
    Json(Value),
    /// A body sent verbatim with its own `Content-Type`: the profile upload's
    /// multipart form (protocol §7.3). `json` is its `json_data` part, for the
    /// dump.
    Form {
        json: Value,
        content_type: String,
        bytes: Vec<u8>,
    },
}

/// One HTTP request. `path` is absolute (`/api/v2/...`); `query` is kept in
/// order and joined without URL encoding (protocol §4.1).
#[derive(Clone, PartialEq)]
pub struct Request {
    pub method: Method,
    pub path: String,
    pub query: Vec<(String, String)>,
    /// `Authorization: Bearer <token>` (protocol §6.3).
    pub bearer: Option<Token>,
    pub body: Body,
}

impl Request {
    pub fn get(path: impl Into<String>, query: Vec<(String, String)>) -> Request {
        Request {
            method: Method::Get,
            path: path.into(),
            query,
            bearer: None,
            body: Body::None,
        }
    }

    /// A POST with a JSON body.
    pub fn post(path: impl Into<String>, body: Value) -> Request {
        Request {
            method: Method::Post,
            path: path.into(),
            query: Vec::new(),
            bearer: None,
            body: Body::Json(body),
        }
    }

    pub fn with_bearer(mut self, token: &Token) -> Request {
        self.bearer = Some(token.clone());
        self
    }

    /// `path?k=v&k2=v2`, no URL encoding.
    pub fn target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            let q: Vec<String> = self.query.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("{}?{}", self.path, q.join("&"))
        }
    }

    /// Checks that nothing can split or extend the request line and headers:
    /// `path` starts with `/`; `path` and every query key and value are
    /// visible ASCII without spaces or `#`; the path has no `?`; keys have no
    /// `&`, `=` or `?`, values no `&`. The token and a form's content type are
    /// visible ASCII (spaces allowed in the content type).
    pub fn validate(&self) -> std::result::Result<(), String> {
        let visible = |s: &str| s.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
        if !self.path.starts_with('/') || !visible(&self.path) || self.path.contains('?') {
            return Err(format!("bad request path {:?}", self.path));
        }
        for (k, v) in &self.query {
            if k.is_empty() || !visible(k) || k.contains(['&', '=', '?']) {
                return Err(format!("bad query key {k:?}"));
            }
            if !visible(v) || v.contains('&') {
                return Err(format!("bad query value for {k:?}"));
            }
        }
        if let Some(token) = &self.bearer
            && (token.expose().is_empty() || !token.expose().bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err("bad bearer token".into());
        }
        if let Body::Form { content_type, .. } = &self.body
            && !content_type
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err("bad Content-Type".into());
        }
        Ok(())
    }

    /// The human-readable dump of `--dry-run` and `-vv` (architecture §10):
    /// `METHOD target`, then `Authorization: Bearer <redacted>` if there is a
    /// token, then the JSON body pretty-printed (scalar arrays on one line),
    /// then for a form `<N bytes of CONTENT-TYPE>`. Secrets are redacted in the
    /// query and the body.
    pub fn dump(&self) -> String {
        let query: Vec<String> = self
            .query
            .iter()
            .map(|(k, v)| {
                if redact::SECRET_QUERY_KEYS.contains(&k.as_str()) {
                    format!("{k}={REDACTED}")
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        let mut out = format!("{} {}", self.method.as_str(), self.path);
        if !query.is_empty() {
            out.push('?');
            out.push_str(&query.join("&"));
        }
        if self.bearer.is_some() {
            out.push_str(&format!("\nAuthorization: Bearer {REDACTED}"));
        }
        let json = match &self.body {
            Body::None => None,
            Body::Json(v) => Some(v),
            Body::Form { json, .. } => Some(json),
        };
        if let Some(v) = json {
            out.push('\n');
            out.push_str(&redact::pretty(&redact::json(
                v,
                redact::REQUEST_SECRET_KEYS,
            )));
        }
        if let Body::Form {
            content_type,
            bytes,
            ..
        } = &self.body
        {
            out.push_str(&format!("\n<{} bytes of {content_type}>", bytes.len()));
        }
        out
    }
}

/// The dump: a request never shows its secrets, not even in `{:?}`.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.dump())
    }
}

/// One HTTP response.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Response {
    pub status: u16,
    /// Header names as received; look up with [`Response::header`].
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// A response with a pretty-printed JSON body, like the scanner's.
    pub fn json(status: u16, body: &Value) -> Response {
        Response {
            status,
            headers: vec![(
                "Content-Type".into(),
                "application/json; charset=UTF-8".into(),
            )],
            body: serde_json::to_vec_pretty(body).expect("a Value serializes"),
        }
    }

    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn parse_json<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

/// How one request is sent.
#[derive(Clone, Copy, Debug, Default)]
pub struct SendOptions<'a> {
    /// For a cancellable request: once set, the request is refused before any
    /// I/O, or abandoned while waiting for data, with `Error::Cancelled`.
    pub cancel: Option<&'a Cancel>,
    /// An earlier end than the transport's own request deadline.
    pub deadline: Option<Instant>,
}

/// What `api::Client` sends requests through.
pub trait Transport: Send + Sync {
    fn send(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn target_is_not_url_encoded() {
        let r = Request::get(
            "/api/v2/device-info/hardware-status",
            vec![
                ("local_id".into(), "E4B392AB509C48098959C1D9B3AC0187".into()),
                ("operation_code".into(), "1".into()),
            ],
        );
        assert_eq!(
            r.target(),
            "/api/v2/device-info/hardware-status?local_id=E4B392AB509C48098959C1D9B3AC0187&operation_code=1"
        );
    }

    #[test]
    fn rejects_request_line_injection() {
        let bad = [
            Request::get("/x\r\nEvil: 1", vec![]),
            Request::get("/x HTTP/1.1\r\n\r\nGET /y", vec![]),
            Request::get("x", vec![]),
            Request::get("/x?y=1", vec![]),
            Request::get(
                "/x",
                vec![("k".into(), "v\r\nPOST /api/v2/session/".into())],
            ),
            Request::get("/x", vec![("k".into(), "a b".into())]),
            Request::get("/x", vec![("k".into(), "a&b=c".into())]),
            Request::get("/x", vec![("k=1".into(), "v".into())]),
            Request::get("/x", vec![("".into(), "v".into())]),
            Request::get("/x", vec![("k".into(), "é".into())]),
            Request::get("/x", vec![]).with_bearer(&Token::new("a\r\nX: 1")),
            Request::get("/x", vec![]).with_bearer(&Token::new("")),
            Request {
                body: Body::Form {
                    json: json!({}),
                    content_type: "a\r\nX-Evil: 1".into(),
                    bytes: vec![],
                },
                ..Request::post("/x", Value::Null)
            },
        ];
        for r in &bad {
            assert!(r.validate().is_err(), "{r:?}");
        }
        let ok = Request::get(
            "/api/v2/scan-control/images/info",
            vec![
                ("local_id".into(), "E4B392AB509C48098959C1D9B3AC0187".into()),
                ("mode".into(), "simplex".into()),
                ("detail".into(), "".into()),
            ],
        )
        .with_bearer(&Token::new("DRY-RUN-SESSION"));
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn dump_hides_secrets() {
        let r = Request::post(
            "/api/v2/session/",
            json!({"mode": "create", "parameters": {
                "connector_id": {"local_id": "E4B392AB509C48098959C1D9B3AC0187"},
                "password": "s3cret-key", "timeout_minute": 1,
                "list": [1, 2, 3]}}),
        )
        .with_bearer(&Token::new("TOKEN-123"));
        let text = r.dump();
        assert!(!text.contains("s3cret-key"), "{text}");
        assert!(!text.contains("TOKEN-123"), "{text}");
        assert!(text.starts_with("POST /api/v2/session/\nAuthorization: Bearer <redacted>\n{"));
        assert!(text.contains("\"password\": \"<redacted>\""), "{text}");
        assert!(text.contains("\"list\": [1,2,3]"), "{text}");
        assert!(text.contains("E4B392AB509C48098959C1D9B3AC0187"));
        assert_eq!(format!("{r:?}"), text);
        let json_part = &text[text.find('{').unwrap()..];
        let v: Value = serde_json::from_str(json_part).unwrap();
        assert_eq!(v["parameters"]["timeout_minute"], 1);

        // The approval's challenge response, in the poll's query and the
        // cancel's body.
        let poll = Request::get(
            "/api/v2/session/auth-info",
            vec![
                ("local_id".into(), "AB".into()),
                ("target".into(), "1".into()),
                ("response".into(), "feedface".into()),
            ],
        );
        assert_eq!(
            poll.dump(),
            "GET /api/v2/session/auth-info?local_id=AB&target=1&response=<redacted>"
        );
        let cancel = Request::post(
            "/api/v2/session/auth-info/",
            json!({"mode": "cancel", "parameters": {"response": "feedface", "target": 1}}),
        );
        assert!(!cancel.dump().contains("feedface"));

        let g = Request::get(
            "/api/v2/device-info",
            vec![("system".into(), "parsed".into())],
        );
        assert_eq!(g.dump(), "GET /api/v2/device-info?system=parsed");
    }

    #[test]
    fn form_dump_shows_the_json_part_and_the_size() {
        let r = Request {
            body: Body::Form {
                json: json!({"mode": "apply"}),
                content_type: "multipart/form-data; boundary=boundary".into(),
                bytes: vec![0; 12],
            },
            ..Request::post("/api/v2/profiles/", Value::Null)
        };
        assert_eq!(
            r.dump(),
            "POST /api/v2/profiles/\n{\n  \"mode\": \"apply\"\n}\n<12 bytes of multipart/form-data; boundary=boundary>"
        );
    }
}
