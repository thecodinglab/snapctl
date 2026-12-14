//! Panel approval in RED mode (protocol §6.2): `session/auth-info` create,
//! poll and cancel, and the challenge response.
//!
//! All three requests go without a session: in RED mode the scanner grants
//! none before the approval. `create` answers a challenge; the host polls with
//! `response = lower_hex(SHA-256(local_id bytes ‖ challenge bytes))` until
//! `auth_info.status` is final: 4097 waiting, 0 approved (`data` is the key),
//! 1 denied, 2 expired on the panel. `cancel` withdraws a pending prompt.
//!
//! The polling loop is `ops::pair::request_approval`.

use std::time::Instant;

use serde_json::{Value, json};

use super::{Client, body, connector_id};
use crate::error::{Error, Result, lenient_i64};
use crate::transport::{Request, SendOptions};
use crate::types::{AuthKey, LocalId, Sha256};

pub const POST_PATH: &str = "/api/v2/session/auth-info/";
pub const GET_PATH: &str = "/api/v2/session/auth-info";
/// The approval target (the panel).
const TARGET: u8 = 1;
/// `auth_info.status` while the panel waits for the user.
const STATUS_WAITING: i64 = 4097;

/// The challenge response: hex-decode both, concatenate, SHA-256, lower-case
/// hex.
pub fn challenge_response(local_id: &LocalId, challenge_hex: &str) -> Result<String> {
    let challenge = challenge_hex.trim();
    if challenge.is_empty() {
        return Err(Error::malformed("auth challenge", "empty"));
    }
    let challenge =
        hex::decode(challenge).map_err(|e| Error::malformed("auth challenge", e.to_string()))?;
    let mut input = local_id.as_bytes().to_vec();
    input.extend_from_slice(&challenge);
    Ok(Sha256::digest(&input).to_hex())
}

/// `auth_info.status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthStatus {
    /// 4097
    Waiting,
    /// 0, with the key
    Approved(AuthKey),
    /// 1
    Denied,
    /// 2
    Expired,
    Other(i64),
}

/// Parses `{"auth_info": {"status": n, "data": "..."}}`.
pub fn parse_poll(body: &[u8]) -> Result<AuthStatus> {
    let v: Value = serde_json::from_slice(body)?;
    let info = v
        .get("auth_info")
        .ok_or_else(|| Error::malformed("auth-info reply", "no `auth_info` object"))?;
    let status = info
        .get("status")
        .and_then(lenient_i64)
        .ok_or_else(|| Error::malformed("auth-info reply", "no numeric `auth_info.status`"))?;
    Ok(match status {
        0 => match info.get("data").and_then(Value::as_str) {
            Some(key) if !key.is_empty() => AuthStatus::Approved(AuthKey::new(key)),
            _ => {
                return Err(Error::Unexpected(
                    "auth-info: approved, but the reply carries no key".into(),
                ));
            }
        },
        1 => AuthStatus::Denied,
        2 => AuthStatus::Expired,
        STATUS_WAITING => AuthStatus::Waiting,
        n => AuthStatus::Other(n),
    })
}

fn parameters(local_id: &LocalId) -> Value {
    json!({
        "connector_id": connector_id(local_id),
        "target": TARGET,
    })
}

impl Client {
    /// `auth-info create` → the challenge (hex).
    pub fn auth_create(&self) -> Result<String> {
        let req = Request::post(POST_PATH, body("create", parameters(self.local_id())));
        let v: Value = self.write(&req)?.parse_json()?;
        match v.get("challenge").and_then(Value::as_str) {
            Some(c) if !c.is_empty() => Ok(c.to_string()),
            _ => Err(Error::Unexpected(
                "auth-info create: the reply has no challenge".into(),
            )),
        }
    }

    /// One poll, `GET auth-info?local_id&target&response`, a foreground
    /// request that ends at `deadline` at the latest.
    pub fn auth_poll(&self, response: &str, deadline: Option<Instant>) -> Result<AuthStatus> {
        let req = Request::get(
            GET_PATH,
            vec![
                ("local_id".into(), self.local_id().to_hex()),
                ("target".into(), TARGET.to_string()),
                ("response".into(), response.to_string()),
            ],
        );
        let resp = self.exchange(
            &req,
            &SendOptions {
                cancel: Some(self.cancel()),
                deadline,
            },
        )?;
        parse_poll(&resp.body)
    }

    /// `auth-info cancel` with `target` and `response`: withdraws the pending
    /// prompt.
    pub fn auth_cancel(&self, response: &str) -> Result<()> {
        let mut params = parameters(self.local_id());
        params["response"] = json!(response);
        self.write(&Request::post(POST_PATH, body("cancel", params)))
            .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Body;
    use crate::transport::sim::Script;
    use std::sync::Arc;

    const US: LocalId = LocalId([0x11; 16]);

    #[test]
    fn challenge_response_vector() {
        // SHA-256(0x11 × 16 ‖ 00 01 … 0f), computed with sha256sum.
        let r = challenge_response(&US, "000102030405060708090a0b0c0d0e0f").unwrap();
        assert_eq!(
            r,
            "100f35773aa1284722d40312bc8de27edaf2da80097e108a2c38f64252120324"
        );
        assert_eq!(
            challenge_response(&US, "000102030405060708090A0B0C0D0E0F").unwrap(),
            r
        );
        assert_eq!(
            challenge_response(&US, "ab").unwrap(),
            "ee561ad2d3ba1517679a07500784b320d147ed469b960077375a33fe318f6bf4"
        );
        assert!(challenge_response(&US, "xyz").is_err());
        assert!(challenge_response(&US, "abc").is_err());
        assert!(challenge_response(&US, "").is_err());
    }

    #[test]
    fn poll_parsing() {
        let p = |s: &str| parse_poll(s.as_bytes());
        assert_eq!(
            p(r#"{"auth_info": {"status": 4097}}"#).unwrap(),
            AuthStatus::Waiting
        );
        assert_eq!(
            p(r#"{"auth_info": {"status": 0, "data": "KEY"}}"#).unwrap(),
            AuthStatus::Approved(AuthKey::new("KEY"))
        );
        assert_eq!(
            p(r#"{"auth_info": {"status": "1"}}"#).unwrap(),
            AuthStatus::Denied
        );
        assert_eq!(
            p(r#"{"auth_info": {"status": 2}}"#).unwrap(),
            AuthStatus::Expired
        );
        assert_eq!(
            p(r#"{"auth_info": {"status": 7}}"#).unwrap(),
            AuthStatus::Other(7)
        );
        assert!(p(r#"{"auth_info": {"status": 0}}"#).is_err());
        assert!(p(r#"{"other": 1}"#).is_err());
    }

    #[test]
    fn requests_go_without_a_session() {
        let script = Arc::new(Script::new());
        script
            .push_json(200, json!({"challenge": "ab"}))
            .push_json(200, json!({"auth_info": {"status": 4097}}))
            .push_json(200, json!({}));
        let client = Client::new(script.clone(), US);
        let challenge = client.auth_create().unwrap();
        let response = challenge_response(&US, &challenge).unwrap();
        assert_eq!(
            client.auth_poll(&response, None).unwrap(),
            AuthStatus::Waiting
        );
        client.auth_cancel(&response).unwrap();
        let sent = script.sent();
        assert!(sent.iter().all(|s| s.request.bearer.is_none()));
        assert_eq!(
            sent.iter().map(|s| s.cancellable).collect::<Vec<_>>(),
            [false, true, false]
        );
        assert_eq!(
            sent[1].request.target(),
            format!(
                "{GET_PATH}?local_id={}&target=1&response={response}",
                US.to_hex()
            )
        );
        let Body::Json(cancel) = &sent[2].request.body else {
            panic!("no JSON body")
        };
        assert_eq!(
            cancel,
            &json!({"mode": "cancel", "parameters": {
                "connector_id": {"local_id": US.to_hex()}, "target": 1, "response": response}})
        );
    }
}
