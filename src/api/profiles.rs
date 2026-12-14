//! `GET profiles` and `POST profiles/` `apply` (protocol §7.2, §7.3). The
//! formats are in `protocol::profile`; the install and remove flows in
//! `ops::profile`.
//!
//! - `GET profiles?local_id=<id>`: a ZIP of the ID's profiles, or HTTP 500
//!   `error_code` 1 if it owns none, with the counts in `extension`
//!   (`total_number` counts every host's profiles).
//! - `apply`: the multipart form; replaces the profiles of the uploading
//!   connector. The scanner refuses it (0x0999) unless the connector
//!   registered in the same session (protocol §7.5).

use super::Session;
use crate::error::{Error, Result};
use crate::protocol::profile::{self, ProfilesRead};
use crate::protocol::sense::ErrorCode;
use crate::transport::{Body, Request};
use crate::types::LocalId;

pub const GET_PATH: &str = "/api/v2/profiles";
pub const APPLY_PATH: &str = "/api/v2/profiles/";

/// A `GET profiles` answer and its raw body (kept for backups).
#[derive(Clone, Debug, PartialEq)]
pub struct ProfilesReply {
    pub read: ProfilesRead,
    pub raw: Vec<u8>,
}

impl Session<'_> {
    /// `GET profiles?local_id=<id>`.
    pub fn profiles_of(&self, id: &LocalId) -> Result<ProfilesReply> {
        let query = vec![("local_id".to_string(), id.to_hex())];
        let req = Request::get(GET_PATH, query.clone());
        let resp = self.get_unchecked(GET_PATH, query)?;
        let read = if resp.is_success() {
            ProfilesRead::parse_zip(&resp.body)?
        } else {
            let err = super::check(&req, resp.clone()).expect_err("not a 2xx reply");
            match err.api() {
                Some(api) if api.is_device_code(ErrorCode::NO_PROFILES) => {
                    ProfilesRead::none_owned(
                        api.problem.as_ref().and_then(|p| p.extension.as_ref()),
                    )
                }
                _ => return Err(err),
            }
        };
        Ok(ProfilesReply {
            read,
            raw: resp.body,
        })
    }

    /// The number of profiles on the scanner, all hosts together: the
    /// `total_number` of `GET profiles` for a random ID, which owns none.
    pub fn total_profiles(&self) -> Result<u64> {
        let id = self.client().env().random_id();
        match self.profiles_of(&id)?.read {
            ProfilesRead::NoneOwned {
                total_number: Some(n),
                ..
            } => Ok(n),
            other => Err(Error::Unexpected(format!(
                "GET profiles for a random ID: expected the no-profiles answer with \
                 total_number, got {other:?}"
            ))),
        }
    }

    /// `apply` with `zip` as the `binary_data` part.
    pub fn apply_profiles(&self, zip: &[u8]) -> Result<()> {
        let json = profile::apply_json(self.client().local_id());
        let req = Request {
            body: Body::Form {
                bytes: profile::multipart_body(&json, zip),
                json,
                content_type: profile::content_type(),
            },
            ..Request::post(APPLY_PATH, serde_json::Value::Null)
        };
        self.send_post(req).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Client;
    use crate::transport::Response;
    use crate::transport::sim::Script;
    use serde_json::json;
    use std::sync::Arc;

    const US: LocalId = LocalId([0xAB; 16]);

    fn session_script() -> Arc<Script> {
        let s = Arc::new(Script::new());
        s.push_json(200, json!({"session_id": "S1"}));
        s
    }

    #[test]
    fn reads_the_no_profiles_answer_and_refusals() {
        let s = session_script();
        s.push_json(
            500,
            json!({"error_code": 1, "extension": {"specific_number": 0,
                   "specific_version": 10, "total_number": 3},
                   "instance": "/api/v2/profiles", "status": 500,
                   "title": "internal_error", "type": "about:blank"}),
        )
        .push_json(
            400,
            json!({"error_code": -1, "instance": "/api/v2/profiles", "status": 400,
                   "title": "invalid_parameter", "type": "about:blank"}),
        )
        .push(Response {
            status: 500,
            headers: vec![],
            body: b"{\"error_code\": 1}".to_vec(),
        })
        .push_json(200, json!({}));
        let client = Client::new(s.clone(), US);
        let session = client.open_session(None).unwrap();
        let reply = session.profiles_of(&US).unwrap();
        assert_eq!(reply.read.none_owned_total(), Some(3));
        assert!(reply.raw.starts_with(b"{"));
        let err = session.profiles_of(&US).unwrap_err();
        assert_eq!(err.api().unwrap().status, 400);
        // Without `extension` the count is unknown, not zero.
        let reply = session.profiles_of(&US).unwrap();
        assert_eq!(reply.read.own_count(), 0);
        assert_eq!(reply.read.none_owned_total(), None);
    }
}
