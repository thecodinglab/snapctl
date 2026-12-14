//! A typed client for the scanner's JSON API under `https://<ip>/api/v2/`
//! (protocol §4).
//!
//! - [`Client`] owns everything a flow needs: the transport, our `local_id`,
//!   the [`Cancel`] token and the [`Env`]. It sends the requests that need no
//!   session: the reads of protocol §5 and the panel approval (protocol §6.2).
//! - [`Session`] is borrowed from a `Client` and sends every request that
//!   carries the session's bearer token; a session-bound request without a
//!   session can't be written. Dropping a `Session` deletes it on the scanner.
//!
//! Request conventions (protocol §4.1): reads are `GET`s without a trailing
//! slash, writes are `POST`s to a path with a trailing slash and the body
//! `{"mode": "<verb>", "parameters": {...}}`. GETs are *foreground*
//! requests: the `Cancel` token stops them. POSTs change the scanner's state
//! and are never cancelled.
//!
//! Replies other than 2xx become `Error::Api` (protocol §4.2); what an
//! `error_code` means is decided at the endpoint.

pub mod auth;
pub mod connector;
pub mod device;
pub mod lock;
pub mod profiles;
pub mod scan;
pub mod session;

use std::fmt;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::cancel::Cancel;
use crate::env::Env;
use crate::error::{ApiError, Error, Problem, Result};
use crate::redact;
use crate::transport::{Request, Response, SendOptions, Transport};
use crate::types::LocalId;

pub use session::Session;

/// The API's path prefix.
pub const API_PREFIX: &str = "/api/v2/";

/// `{"mode": mode, "parameters": parameters}`; `parameters` is left out when
/// `Null`.
pub(crate) fn body(mode: &str, parameters: Value) -> Value {
    if parameters.is_null() {
        json!({ "mode": mode })
    } else {
        json!({ "mode": mode, "parameters": parameters })
    }
}

/// `{"local_id": "<32 upper-case hex>"}` (protocol §6.1; no `account_id`).
pub(crate) fn connector_id(local_id: &LocalId) -> Value {
    json!({ "local_id": local_id.to_hex() })
}

/// `Ok(resp)` for 2xx; anything else is `Error::Api` with the parsed problem
/// (if any) and a redacted excerpt of the body. A refused credential exchange
/// (`/api/v2/session…`) keeps only allowlisted problem fields and the body's
/// size: any text in it could echo the key or the challenge response.
pub(crate) fn check(req: &Request, resp: Response) -> Result<Response> {
    if resp.is_success() {
        return Ok(resp);
    }
    let sensitive = req.path.starts_with("/api/v2/session");
    let excerpt = redact::excerpt(&resp.body, 512, sensitive);
    let mut problem = Problem::parse(&resp.body);
    if sensitive {
        problem = problem.map(Problem::credential_safe);
    }
    tracing::debug!("<- HTTP {} for {}: {excerpt}", resp.status, req.path);
    Err(Error::Api(Box::new(ApiError {
        status: resp.status,
        path: req.path.clone(),
        problem,
        excerpt,
    })))
}

/// The client: transport, identity, cancellation and environment. Cheap to
/// clone (the keep-alive thread holds a clone).
#[derive(Clone)]
pub struct Client {
    transport: Arc<dyn Transport>,
    local_id: LocalId,
    cancel: Cancel,
    env: Env,
}

impl Client {
    /// A client with its own [`Cancel`] token and [`Env::system`].
    pub fn new(transport: Arc<dyn Transport>, local_id: LocalId) -> Client {
        Client {
            transport,
            local_id,
            cancel: Cancel::new(),
            env: Env::system(),
        }
    }

    /// Uses `cancel` (e.g. the token of the binary's Ctrl-C handler).
    pub fn with_cancel(mut self, cancel: Cancel) -> Client {
        self.cancel = cancel;
        self
    }

    pub fn with_env(mut self, env: Env) -> Client {
        self.env = env;
        self
    }

    pub fn local_id(&self) -> &LocalId {
        &self.local_id
    }

    pub fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    /// Sends `req` as described by `opts` and checks the reply.
    pub(crate) fn exchange(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response> {
        check(req, self.transport.send(req, opts)?)
    }

    /// A foreground request: refused or abandoned once the token is set.
    pub(crate) fn fetch(&self, req: &Request) -> Result<Response> {
        self.exchange(
            req,
            &SendOptions {
                cancel: Some(&self.cancel),
                deadline: None,
            },
        )
    }

    /// A state-changing request: never cancelled.
    pub(crate) fn write(&self, req: &Request) -> Result<Response> {
        self.exchange(req, &SendOptions::default())
    }

    /// [`Client::fetch`] without [`check`], for endpoints whose error replies
    /// carry an answer (`GET profiles`, protocol §7.2).
    pub(crate) fn fetch_unchecked(&self, req: &Request) -> Result<Response> {
        self.transport.send(
            req,
            &SendOptions {
                cancel: Some(&self.cancel),
                deadline: None,
            },
        )
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("local_id", &self.local_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Delivery;

    fn resp(status: u16, body: &str) -> Response {
        Response {
            status,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    fn req(path: &str) -> Request {
        Request::get(path, vec![])
    }

    #[test]
    fn body_shape() {
        assert_eq!(body("delete", Value::Null), json!({"mode": "delete"}));
        assert_eq!(
            body("create", json!({"target": 1})),
            json!({"mode": "create", "parameters": {"target": 1}})
        );
    }

    #[test]
    fn success_passes() {
        assert!(check(&req("/x"), resp(200, "{}")).is_ok());
        assert!(check(&req("/x"), resp(204, "")).is_ok());
    }

    #[test]
    fn problem_bodies_keep_status_and_code() {
        for (status, title) in [
            (400, "invalid_parameter"),
            (401, "no_session"),
            (404, "not_found"),
            (405, "method_not_allowed"),
        ] {
            let body = format!(
                "{{\n\"error_code\": 0,\n\"instance\": \"/api/v2/x\",\n\"status\": {status},\n\
                 \"title\": \"{title}\",\n\"type\": \"about:blank\"\n}}"
            );
            let err = check(&req("/api/v2/x"), resp(status, &body)).unwrap_err();
            let api = err.api().unwrap();
            assert_eq!(api.status, status);
            assert_eq!(api.title(), Some(title));
            assert_eq!(api.code().map(|c| c.0), Some(0));
            assert_eq!(err.delivery(), Delivery::Refused);
        }
        let err = check(&req("/x"), resp(500, r#"{"error_code": "1"}"#)).unwrap_err();
        assert!(
            err.api()
                .unwrap()
                .is_device_code(crate::protocol::sense::ErrorCode::RETRY)
        );
    }

    #[test]
    fn other_bodies_keep_an_excerpt() {
        let err = check(&req("/x"), resp(403, "<html>Forbidden</html>")).unwrap_err();
        let api = err.api().unwrap();
        assert!(api.problem.is_none());
        assert_eq!(api.excerpt, "<html>Forbidden</html>");
        assert_eq!(err.to_string(), "HTTP 403 from /x: <html>Forbidden</html>");
    }

    /// No secret of a refused exchange reaches the error's text or `Debug`.
    #[test]
    fn secrets_in_error_replies_are_redacted() {
        for (path, raw) in [
            (
                "/x",
                r#"{"error": "bad", "parameters": {"password": "s3cret-key"}}"#,
            ),
            (
                "/x",
                r#"{"auth_info": {"status": 0, "data": "s3cret-key"}}"#,
            ),
            ("/x", r#"{"session_id": "s3cret-key"}"#),
            (
                "/x",
                r#"[{"challenge": "s3cret-key", "response": "s3cret-key"}]"#,
            ),
            ("/api/v2/session/", "password=s3cret-key"),
            (
                "/api/v2/session/auth-info",
                "<html>response=s3cret-key</html>",
            ),
        ] {
            let err = check(&req(path), resp(403, raw)).unwrap_err();
            let text = format!("{err} {err:?}");
            assert!(!text.contains("s3cret-key"), "{text}");
        }
        let err = check(&req("/x"), resp(409, r#"{"auth_info": {"status": 4097}}"#)).unwrap_err();
        assert!(err.to_string().contains("4097"), "{err}");
    }

    /// A refused credential exchange keeps only allowlisted fields: a secret
    /// echoed in any string (`title`, `instance`, `type`, `mode`, unknown
    /// fields) reaches neither the error nor its `Debug`.
    #[test]
    fn credential_errors_keep_only_allowlisted_fields() {
        for path in ["/api/v2/session/", "/api/v2/session/auth-info"] {
            for body in [
                r#"{"error_code": 0, "status": 400, "title": "s3cret-key"}"#,
                r#"{"status": 401, "title": "no_session", "instance": "/api/v2/session?k=s3cret-key"}"#,
                r#"{"status": 400, "type": "s3cret-key", "mode": "s3cret-key", "x": "s3cret-key"}"#,
                r#"{"status": 500, "extension": {"echo": "s3cret-key"}}"#,
            ] {
                let err = check(&req(path), resp(400, body)).unwrap_err();
                let text = format!("{err} {err:?}");
                assert!(!text.contains("s3cret-key"), "{text}");
            }
        }
        // The documented values stay, so a refused key is still recognised.
        let body = r#"{"error_code": 0, "instance": "/api/v2/session/", "mode": "create",
                      "status": 400, "title": "invalid_parameter", "type": "about:blank"}"#;
        let err = check(&req("/api/v2/session/"), resp(400, body)).unwrap_err();
        let api = err.api().unwrap();
        assert_eq!(api.title(), Some("invalid_parameter"));
        assert_eq!(api.code().map(|c| c.0), Some(0));
        let p = api.problem.as_ref().unwrap();
        assert_eq!(
            (p.kind.as_str(), p.mode.as_deref()),
            ("about:blank", Some("create"))
        );
        assert_eq!(
            err.to_string(),
            "HTTP 400 invalid_parameter from /api/v2/session/"
        );
    }
}
