//! Sessions (protocol §6.3) and the session keep-alive (protocol §6.5).
//!
//! - create: `POST session/` without a bearer token; `{"connector_id",
//!   "timeout_minute": 1, "access_mode": 0, "scan_method": 1, "password"?}` →
//!   `{"session_id"}`. In RED mode the scanner refuses a session without the
//!   panel-approved key (`password`).
//! - delete: `POST session/` with the token, mode `delete`, no parameters.
//! - keep-alive: `GET hardware-status` with the token every 10 s.

use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};

use super::{Client, body, connector_id};
use crate::cancel::Cancel;
use crate::error::{Error, Result};
use crate::transport::{Request, Response, SendOptions};
use crate::types::{AuthKey, LocalId, Token};

pub const PATH: &str = "/api/v2/session/";
/// The keep-alive period of the scanner's own client.
pub const KEEPALIVE_PERIOD: Duration = Duration::from_secs(10);

/// The `parameters` of `session create`: the scanner's client values
/// (`timeout_minute` 1, `access_mode` 0, `scan_method` 1) and the key, if
/// there is one.
fn create_parameters(local_id: &LocalId, key: Option<&AuthKey>) -> Value {
    let mut p = json!({
        "connector_id": connector_id(local_id),
        "timeout_minute": 1,
        "access_mode": 0,
        "scan_method": 1,
    });
    if let Some(key) = key.filter(|k| !k.expose().is_empty()) {
        p["password"] = json!(key.expose());
    }
    p
}

impl Client {
    /// `session create`, with the panel-approved key if there is one.
    ///
    /// A refusal for the key (HTTP 401, or 400 `invalid_parameter` with
    /// `error_code` 0) is `Error::AuthKeyRequired`.
    pub fn open_session(&self, key: Option<&AuthKey>) -> Result<Session<'_>> {
        let req = Request::post(
            PATH,
            body("create", create_parameters(self.local_id(), key)),
        );
        let resp = self.write(&req).map_err(|e| {
            let refused_for_key = e.api().is_some_and(|api| {
                api.status == 401
                    || (api.status == 400
                        && api.title() == Some("invalid_parameter")
                        && api.code().map(|c| c.0) == Some(0))
            });
            if refused_for_key {
                Error::AuthKeyRequired {
                    had_key: key.is_some(),
                }
            } else {
                e
            }
        })?;
        let v: Value = resp.parse_json()?;
        match v.get("session_id").and_then(Value::as_str) {
            Some(id) if !id.is_empty() => Ok(Session {
                client: self,
                token: Some(Token::new(id)),
                keepalive: None,
            }),
            _ => Err(Error::Unexpected(
                "session create: the reply has no session_id".into(),
            )),
        }
    }
}

/// An open session. Every bearer-token request is a method on it. Dropping it
/// stops the keep-alive and deletes the session (best effort, errors logged);
/// [`Session::close`] does the same and reports the error.
pub struct Session<'c> {
    client: &'c Client,
    /// `None` once deleted.
    token: Option<Token>,
    keepalive: Option<KeepAlive>,
}

impl<'c> Session<'c> {
    pub fn client(&self) -> &'c Client {
        self.client
    }

    fn token(&self) -> &Token {
        self.token.as_ref().expect("the token lives until close")
    }

    /// A GET with the token: a foreground request.
    pub(crate) fn get(&self, path: &str, query: Vec<(String, String)>) -> Result<Response> {
        self.client
            .fetch(&Request::get(path, query).with_bearer(self.token()))
    }

    /// [`Session::get`] without the status check.
    pub(crate) fn get_unchecked(
        &self,
        path: &str,
        query: Vec<(String, String)>,
    ) -> Result<Response> {
        self.client
            .fetch_unchecked(&Request::get(path, query).with_bearer(self.token()))
    }

    /// A POST with the token and `{"mode", "parameters"}`: never cancelled.
    pub(crate) fn post(&self, path: &str, mode: &str, parameters: Value) -> Result<Response> {
        self.send_post(Request::post(path, body(mode, parameters)))
    }

    /// A prepared POST with the token added.
    pub(crate) fn send_post(&self, req: Request) -> Result<Response> {
        self.client.write(&req.with_bearer(self.token()))
    }

    /// Starts (or restarts) the keep-alive thread: `GET hardware-status` with
    /// the token every `period` (protocol §6.5).
    pub fn start_keepalive(&mut self, period: Duration) {
        if let Some(k) = self.keepalive.take() {
            k.stop();
        }
        self.keepalive = Some(KeepAlive::start(
            self.client.clone(),
            self.token().clone(),
            period,
        ));
    }

    /// Stops the keep-alive (waiting for a request in flight to be abandoned)
    /// and deletes the session.
    pub fn close(mut self) -> Result<()> {
        self.shut_down()
    }

    fn shut_down(&mut self) -> Result<()> {
        if let Some(k) = self.keepalive.take() {
            k.stop();
        }
        match self.token.take() {
            Some(token) => {
                let req = Request::post(PATH, body("delete", Value::Null)).with_bearer(&token);
                self.client.write(&req).map(drop)
            }
            None => Ok(()),
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.shut_down() {
            tracing::warn!("could not delete the session: {e}");
        }
    }
}

impl std::fmt::Debug for Session<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session(<redacted>)")
    }
}

/// The keep-alive thread. It has its own stop token: stopping abandons a
/// request in flight at once, independently of the user's cancel.
struct KeepAlive {
    stop: Cancel,
    handle: Option<JoinHandle<()>>,
}

impl KeepAlive {
    fn start(client: Client, token: Token, period: Duration) -> KeepAlive {
        let stop = Cancel::new();
        let handle = {
            let stop = stop.clone();
            std::thread::Builder::new()
                .name("snapctl-keepalive".into())
                .spawn(move || {
                    let req = super::device::hardware_status_request(client.local_id())
                        .with_bearer(&token);
                    let opts = SendOptions {
                        cancel: Some(&stop),
                        deadline: None,
                    };
                    while stop.sleep(period) {
                        match client.exchange(&req, &opts) {
                            Ok(_) => {}
                            Err(_) if stop.is_cancelled() => break,
                            Err(e) => tracing::warn!("keep-alive: {e}"),
                        }
                    }
                })
                .expect("spawning the keep-alive thread")
        };
        KeepAlive {
            stop,
            handle: Some(handle),
        }
    }

    /// Signals the thread and joins it.
    fn stop(mut self) {
        self.stop.cancel();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::sim::Script;
    use crate::transport::{Body, Method};
    use std::sync::Arc;
    use std::time::Instant;

    const US: LocalId = LocalId([0x11; 16]);

    fn setup() -> (Arc<Script>, Client) {
        let script = Arc::new(Script::new());
        let client = Client::new(script.clone(), US);
        (script, client)
    }

    fn json_body(r: &Request) -> &Value {
        match &r.body {
            Body::Json(v) => v,
            other => panic!("{:?}", matches!(other, Body::None)),
        }
    }

    #[test]
    fn create_parameters_without_and_with_key() {
        assert_eq!(
            create_parameters(&US, None),
            json!({"connector_id": {"local_id": "11111111111111111111111111111111"},
                   "timeout_minute": 1, "access_mode": 0, "scan_method": 1})
        );
        assert_eq!(
            create_parameters(&US, Some(&AuthKey::new("KEY")))["password"],
            "KEY"
        );
        assert!(
            create_parameters(&US, Some(&AuthKey::new("")))
                .get("password")
                .is_none()
        );
    }

    #[test]
    fn create_and_close() {
        let (script, client) = setup();
        script.push_json(200, json!({"session_id": "S1"}));
        script.push_json(200, json!({}));
        let s = client.open_session(None).unwrap();
        assert_eq!(format!("{s:?}"), "Session(<redacted>)");
        s.close().unwrap();
        let sent = script.sent();
        let reqs: Vec<&Request> = sent.iter().map(|s| &s.request).collect();
        assert_eq!(reqs[0].method, Method::Post);
        assert_eq!(reqs[0].path, PATH);
        assert!(reqs[0].bearer.is_none(), "create carries no token");
        assert_eq!(json_body(reqs[0])["mode"], "create");
        assert_eq!(json_body(reqs[1]), &json!({"mode": "delete"}));
        assert_eq!(reqs[1].bearer, Some(Token::new("S1")));
        // Neither is cancellable.
        assert!(sent.iter().all(|s| !s.cancellable));
    }

    #[test]
    fn refusals_for_the_key() {
        for (status, code, had_key) in [(401, 0, true), (400, 0, false)] {
            let (script, client) = setup();
            script.push_json(
                status,
                json!({"error_code": code, "instance": PATH, "status": status,
                       "title": if status == 401 { "no_session" } else { "invalid_parameter" },
                       "type": "about:blank"}),
            );
            let key = AuthKey::new("K");
            let err = client.open_session(had_key.then_some(&key)).unwrap_err();
            assert!(
                matches!(err, Error::AuthKeyRequired { had_key: h } if h == had_key),
                "{err}"
            );
        }
        // A malformed body (error_code -1) stays an API error.
        let (script, client) = setup();
        script.push_json(
            400,
            json!({"error_code": -1, "status": 400, "title": "invalid_parameter"}),
        );
        assert!(matches!(client.open_session(None), Err(Error::Api(_))));
    }

    #[test]
    fn missing_session_id_is_unexpected() {
        let (script, client) = setup();
        script.push_json(200, json!({}));
        assert!(matches!(
            client.open_session(None),
            Err(Error::Unexpected(_))
        ));
    }

    #[test]
    fn drop_deletes_and_close_reports_errors() {
        let (script, client) = setup();
        script.push_json(200, json!({"session_id": "S1"}));
        script.push_json(200, json!({}));
        drop(client.open_session(None).unwrap());
        assert_eq!(script.requests().len(), 2);

        let (script, client) = setup();
        script.push_json(200, json!({"session_id": "S1"}));
        script.push_err(Error::Timeout("test".into()));
        let s = client.open_session(None).unwrap();
        assert!(matches!(s.close(), Err(Error::Timeout(_))));
        assert_eq!(script.requests().len(), 2);
    }

    /// A user cancel doesn't stop the session delete.
    #[test]
    fn delete_runs_after_a_cancel() {
        let (script, client) = setup();
        script.push_json(200, json!({"session_id": "S1"}));
        script.push_json(200, json!({}));
        let s = client.open_session(None).unwrap();
        client.cancel().cancel();
        s.close().unwrap();
        assert_eq!(script.requests().len(), 2);
    }

    #[test]
    fn keepalive_polls_hardware_status_with_the_token() {
        let (script, client) = setup();
        script.push_json(200, json!({"session_id": "S1"}));
        let status = json!({"hardware_status": {"data_type00": vec![0u8; 48]}});
        for _ in 0..3 {
            script.push_json(200, status.clone());
        }
        script.push_json(200, json!({})); // delete
        let mut s = client.open_session(None).unwrap();
        s.start_keepalive(Duration::from_millis(20));
        let start = Instant::now();
        while script.requests().len() < 3 && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        s.close().unwrap();
        let sent = script.sent();
        let gets: Vec<_> = sent
            .iter()
            .filter(|s| s.request.method == Method::Get)
            .collect();
        assert!(gets.len() >= 2, "{sent:?}");
        for g in &gets {
            assert_eq!(g.request.path, "/api/v2/device-info/hardware-status");
            assert_eq!(g.request.bearer, Some(Token::new("S1")));
            assert!(g.cancellable);
        }
        assert_eq!(
            json_body(&sent.last().unwrap().request),
            &json!({"mode": "delete"})
        );
    }

    /// A keep-alive request that never gets an answer doesn't hold up the
    /// session delete: stopping abandons it.
    #[test]
    fn a_stalled_keepalive_is_abandoned_on_close() {
        let (script, client) = setup();
        script.push_json(200, json!({"session_id": "S1"}));
        script.push_stall();
        script.push_json(200, json!({})); // delete
        let mut s = client.open_session(None).unwrap();
        s.start_keepalive(Duration::from_millis(10));
        let start = Instant::now();
        while script.requests().len() < 2 && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let closing = Instant::now();
        s.close().unwrap();
        assert!(closing.elapsed() < Duration::from_secs(2));
        let reqs = script.requests();
        assert_eq!(reqs.len(), 3);
        assert_eq!(json_body(&reqs[2]), &json!({"mode": "delete"}));
    }
}
