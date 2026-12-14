//! Scan-control endpoints (protocol §9): `scan-control/task/` register,
//! `scan-control/` begin, cancel, notify and end, `scan-control/images/info`,
//! `scan-control/images`, `scan-control/images/` delete, and
//! `profiles/scan-profile`. The job that strings them together is
//! `ops::scan`.

use std::time::Duration;

use serde_json::{Value, json};

use super::{Session, connector_id};
use crate::error::{Error, Result};
use crate::protocol::page::PageInfo;
use crate::protocol::sense::{Detected, ErrorCode};
use crate::redact;
use crate::types::ScanMode;

pub const TASK_PATH: &str = "/api/v2/scan-control/task/";
pub const CONTROL_PATH: &str = "/api/v2/scan-control/";
pub const IMAGES_INFO_PATH: &str = "/api/v2/scan-control/images/info";
pub const IMAGES_PATH: &str = "/api/v2/scan-control/images";
pub const IMAGES_DELETE_PATH: &str = "/api/v2/scan-control/images/";
pub const SCAN_PROFILE_PATH: &str = "/api/v2/profiles/scan-profile";
/// The last image block; the end of a job frees blocks 1 to this one.
pub const LAST_IMAGE_BLOCK: u32 = 2000;
/// How often `images/info` is retried on HTTP 500 `error_code` 1.
pub const IMAGES_INFO_RETRIES: u32 = 3;
/// The wait before such a retry.
pub const IMAGES_INFO_RETRY_DELAY: Duration = Duration::from_millis(500);
/// `begin` `control_function.scan_mode`.
const BEGIN_SCAN_MODE: u8 = 3;
/// `begin` `control_function.application_type`: a local scan (not to the
/// cloud).
const BEGIN_APPLICATION_TYPE: u8 = 1;

/// The `begin` parameters. `other_info` (`prof_id`, `manual_combine`) is sent
/// only with a non-empty profile ID.
fn begin_parameters(
    local_id: &crate::types::LocalId,
    prof_id: Option<&str>,
    manual_combine: bool,
) -> Value {
    let mut p = json!({
        "connector_id": connector_id(local_id),
        "control_function": {
            "scan_mode": BEGIN_SCAN_MODE,
            "application_type": BEGIN_APPLICATION_TYPE,
        },
    });
    if let Some(id) = prof_id.filter(|s| !s.is_empty()) {
        p["other_info"] = json!({ "prof_id": id, "manual_combine": manual_combine });
    }
    p
}

impl Session<'_> {
    /// `task register` with `connector_id` and `task` (protocol §10).
    pub fn register_task(&self, task: &Value) -> Result<()> {
        let params = json!({
            "connector_id": connector_id(self.client().local_id()),
            "task": task,
        });
        self.post(TASK_PATH, "register", params).map(drop)
    }

    /// `begin` → the reply's `detected`. A reply without `detected` (or with
    /// an empty one) is success.
    pub fn begin(&self, prof_id: Option<&str>, manual_combine: bool) -> Result<Detected> {
        let us = self.client().local_id();
        let resp = self.post(
            CONTROL_PATH,
            "begin",
            begin_parameters(us, prof_id, manual_combine),
        )?;
        tracing::trace!("begin reply: {}", redact::reply_for_log(&resp.body, us));
        let v: Value = if resp.body.is_empty() {
            Value::Null
        } else {
            resp.parse_json()?
        };
        match v.get("detected").and_then(Value::as_str) {
            Some(d) => Detected::parse(d),
            None => Ok(Detected::Success),
        }
    }

    /// `cancel` with `notification_only` `"false"` (a string): stops the job
    /// on the host's request (protocol §9.5).
    pub fn cancel_scan(&self) -> Result<()> {
        let params = json!({
            "connector_id": connector_id(self.client().local_id()),
            "control_function": { "notification_only": "false" },
        });
        self.post(CONTROL_PATH, "cancel", params).map(drop)
    }

    /// `notify` with `notify_data` {`error_code`, `scan_counter`} (protocol
    /// §9.4, §9.5).
    pub fn notify(&self, code: ErrorCode, scan_counter: u32) -> Result<()> {
        let params = json!({
            "connector_id": connector_id(self.client().local_id()),
            "notify_data": { "error_code": code.0, "scan_counter": scan_counter },
        });
        self.post(CONTROL_PATH, "notify", params).map(drop)
    }

    pub fn end(&self) -> Result<()> {
        let params = json!({ "connector_id": connector_id(self.client().local_id()) });
        self.post(CONTROL_PATH, "end", params).map(drop)
    }

    /// `images/info` for one block, retried up to [`IMAGES_INFO_RETRIES`]
    /// times on HTTP 500 `error_code` 1 ("ask again"), [`IMAGES_INFO_RETRY_DELAY`]
    /// apart. A cancel during the wait ends it with `Error::Cancelled`.
    pub fn images_info(&self, mode: ScanMode, block: u32) -> Result<PageInfo> {
        self.images_info_retrying(mode, block, IMAGES_INFO_RETRY_DELAY)
    }

    pub(crate) fn images_info_retrying(
        &self,
        mode: ScanMode,
        block: u32,
        delay: Duration,
    ) -> Result<PageInfo> {
        let us = self.client().local_id();
        let query = vec![
            ("local_id".to_string(), us.to_hex()),
            ("mode".to_string(), mode.as_str().to_string()),
            ("image_block_num".to_string(), block.to_string()),
        ];
        let mut attempt = 0;
        loop {
            match self.get(IMAGES_INFO_PATH, query.clone()) {
                Ok(resp) => {
                    tracing::trace!(
                        "images/info block {block}: {}",
                        redact::reply_for_log(&resp.body, us)
                    );
                    return PageInfo::parse(&resp.body);
                }
                Err(e)
                    if attempt < IMAGES_INFO_RETRIES
                        && e.api().is_some_and(|a| a.is_device_code(ErrorCode::RETRY)) =>
                {
                    attempt += 1;
                    tracing::debug!("images/info block {block}: retry {attempt} ({e})");
                    if !self.client().cancel().sleep(delay) {
                        return Err(Error::Cancelled);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `images?local_id&image_block_num`: the page image (JPEG).
    pub fn image(&self, block: u32) -> Result<Vec<u8>> {
        let query = vec![
            ("local_id".to_string(), self.client().local_id().to_hex()),
            ("image_block_num".to_string(), block.to_string()),
        ];
        Ok(self.get(IMAGES_PATH, query)?.body)
    }

    /// `images delete` of blocks `first..=last`.
    pub fn delete_images(&self, first: u32, last: u32) -> Result<()> {
        if first < 1 || last < first {
            return Err(Error::InvalidArgument(format!(
                "images delete: bad block range {first}..={last}"
            )));
        }
        let params = json!({
            "connector_id": connector_id(self.client().local_id()),
            "image_block_num": first,
            "last_image_block_num": last,
        });
        self.post(IMAGES_DELETE_PATH, "delete", params).map(drop)
    }

    /// `profiles/scan-profile?local_id`: the profile chosen on the panel.
    pub fn scan_profile(&self) -> Result<Value> {
        let query = vec![("local_id".to_string(), self.client().local_id().to_hex())];
        self.get(SCAN_PROFILE_PATH, query)?.parse_json()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Client;
    use crate::transport::sim::Script;
    use crate::transport::{Body, Response};
    use crate::types::LocalId;
    use std::sync::Arc;
    use std::time::Instant;

    const US: LocalId = LocalId([0x11; 16]);

    fn script() -> Arc<Script> {
        let s = Arc::new(Script::new());
        s.push_json(200, json!({"session_id": "S1"}));
        s
    }

    fn retry() -> Response {
        Response::json(
            500,
            &json!({"error_code": 1, "status": 500, "title": "internal_error"}),
        )
    }

    #[test]
    fn begin_parameters_with_and_without_a_profile() {
        assert_eq!(
            begin_parameters(&US, None, true),
            json!({"connector_id": {"local_id": US.to_hex()},
                   "control_function": {"scan_mode": 3, "application_type": 1}})
        );
        assert!(
            begin_parameters(&US, Some(""), true)
                .get("other_info")
                .is_none()
        );
        assert_eq!(
            begin_parameters(&US, Some("7"), false)["other_info"],
            json!({"prof_id": "7", "manual_combine": false})
        );
    }

    #[test]
    fn begin_reads_detected() {
        let s = script();
        s.push_json(200, json!({"detected": "038003"}))
            .push_json(200, json!({}))
            .push(Response {
                status: 200,
                headers: vec![],
                body: vec![],
            })
            .push_json(200, json!({"detected": ""}))
            .push_json(200, json!({}));
        let client = Client::new(s.clone(), US);
        let session = client.open_session(None).unwrap();
        assert!(matches!(
            session.begin(None, false).unwrap(),
            Detected::Sense(_)
        ));
        for _ in 0..3 {
            assert_eq!(session.begin(None, false).unwrap(), Detected::Success);
        }
    }

    #[test]
    fn images_info_retries_error_code_1() {
        let s = script();
        for _ in 0..3 {
            s.push(retry());
        }
        s.push_json(
            200,
            json!({"metadata": [{"address": {"source": "front"},
                                              "other_info": {"end_of_scan": "true"}}]}),
        );
        for _ in 0..4 {
            s.push(retry());
        }
        s.push_json(200, json!({}));
        let client = Client::new(s.clone(), US);
        let session = client.open_session(None).unwrap();
        let info = session
            .images_info_retrying(ScanMode::Simplex, 1, Duration::ZERO)
            .unwrap();
        assert!(info.end_of_scan());
        assert_eq!(s.requests().len(), 5);
        // A fourth "ask again" is returned.
        let err = session
            .images_info_retrying(ScanMode::Simplex, 1, Duration::ZERO)
            .unwrap_err();
        assert!(err.api().unwrap().is_device_code(ErrorCode::RETRY));
        assert_eq!(s.requests().len(), 9);
        assert!(s.sent()[1..].iter().all(|r| r.cancellable));
    }

    /// A cancel during the retry wait ends it at once.
    #[test]
    fn a_cancel_interrupts_the_retry_wait() {
        let s = script();
        s.push(retry()).push_json(200, json!({}));
        let client = Client::new(s.clone(), US);
        let session = client.open_session(None).unwrap();
        let cancel = client.cancel().clone();
        let setter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            cancel.cancel();
        });
        let start = Instant::now();
        let err = session
            .images_info_retrying(ScanMode::Simplex, 1, Duration::from_secs(30))
            .unwrap_err();
        assert!(matches!(err, Error::Cancelled), "{err}");
        assert!(start.elapsed() < Duration::from_secs(2));
        setter.join().unwrap();
        // Only the first attempt went out; the session delete still does.
        drop(session);
        assert_eq!(s.requests().len(), 3);
    }

    #[test]
    fn a_bad_delete_range_sends_nothing() {
        let s = script();
        s.push_json(200, json!({}));
        let client = Client::new(s.clone(), US);
        let session = client.open_session(None).unwrap();
        assert!(matches!(
            session.delete_images(0, 5),
            Err(Error::InvalidArgument(_))
        ));
        drop(session);
        let reqs = s.requests();
        assert_eq!(reqs.len(), 2);
        let Body::Json(v) = &reqs[1].body else {
            panic!("no JSON body")
        };
        assert_eq!(v["mode"], "delete");
    }
}
