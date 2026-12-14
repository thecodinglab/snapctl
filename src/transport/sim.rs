//! Transports without a scanner: [`Simulator`], [`Recorder`] and [`Script`].
//!
//! - `--dry-run` is `Recorder::printing(Simulator::new(), stdout)`: every
//!   request is printed (its dump, secrets redacted) and answered by the
//!   simulator; nothing leaves the process.
//! - Tests use `Recorder::new(Simulator::new())` for happy paths and
//!   [`Script`] for scripted replies, errors and stalls.
//!
//! Like the real transport, all three refuse a cancellable request once its
//! token is set, before "sending" it.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::protocol::hw_status::HW_STATUS_LEN;
use crate::protocol::profile::{self, ProfilesRead};
use crate::transport::{Body, Method, Request, Response, SendOptions, Transport};

/// The session token the simulator hands out.
pub const SESSION_TOKEN: &str = "DRY-RUN-SESSION";
/// The auth key the simulator approves.
pub const AUTH_KEY: &str = "DRY-RUN-AUTH-KEY";
/// The simulator's approval challenge (16 bytes of hex).
pub const CHALLENGE: &str = "00112233445566778899AABBCCDDEEFF";
/// The simulator's page: SOI, APP0/JFIF (300 dpi), SOF0 1×1 grey, EOI. Enough
/// to embed, never decoded.
pub const JPEG: &[u8] = &[
    0xFF, 0xD8, // SOI
    0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x01, 0x01, 0x2C, 0x01, 0x2C,
    0x00, 0x00, // APP0, 300 dpi
    0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, // SOF0
    0xFF, 0xD9, // EOI
];

fn refuse_if_cancelled(opts: &SendOptions<'_>) -> Result<()> {
    match opts.cancel {
        Some(c) => c.check(),
        None => Ok(()),
    }
}

/// The profiles uploaded to a [`Simulator`].
#[derive(Debug)]
struct Uploaded {
    /// The uploader's `local_id`, upper-case hex.
    owner: String,
    zip: Vec<u8>,
    count: u64,
}

/// A deterministic in-process scanner that answers every endpoint the flows
/// use:
///
/// - session create → [`SESSION_TOKEN`]; auth-info create → [`CHALLENGE`]; the
///   approval poll → approved with [`AUTH_KEY`];
/// - connector-info → not registered (`result_code` 0); `begin` → `detected`
///   `success`; hardware-status → all zero (idle, unlocked, nobody selected);
///   device-info → empty; scan-profile → `{}`;
/// - `images/info` → one entry per side of the requested mode, the last one
///   `end_of_scan`, so a scan delivers one sheet; `images` → [`JPEG`];
/// - profiles: before any `apply`, `GET profiles` answers "owns none" with
///   `total_number` 0 for every ID. An `apply` stores the uploaded archive;
///   afterwards the uploader's ID gets it back (if it holds profiles) and any
///   other ID the "owns none" answer with the uploaded count as total.
/// - every other request → 200 `{}`.
#[derive(Debug, Default)]
pub struct Simulator {
    uploaded: Mutex<Option<Uploaded>>,
}

impl Simulator {
    pub fn new() -> Self {
        Self::default()
    }

    fn mode(req: &Request) -> &str {
        match &req.body {
            Body::Json(v) | Body::Form { json: v, .. } => {
                v.get("mode").and_then(Value::as_str).unwrap_or("")
            }
            Body::None => "",
        }
    }

    fn query<'r>(req: &'r Request, key: &str) -> Option<&'r str> {
        req.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn images_info(req: &Request) -> Value {
        let block: u32 = Self::query(req, "image_block_num")
            .and_then(|b| b.parse().ok())
            .unwrap_or(1);
        let sides: &[&str] = if Self::query(req, "mode") == Some("duplex") {
            &["front", "back"]
        } else {
            &["front"]
        };
        let metadata: Vec<Value> = sides
            .iter()
            .enumerate()
            .map(|(i, side)| {
                json!({
                    "address": { "source": side, "uri": format!("dry-run/{}", block + i as u32) },
                    "image": {},
                    "other_info": {
                        "data_size": JPEG.len().to_string(),
                        "multifeed": "0",
                        "end_of_scan": if i + 1 == sides.len() { "true" } else { "false" },
                        "detected": "success",
                    },
                    "edge_image_process": {
                        "image_info": { "type": "jpeg", "color": "gray", "width": 1, "height": 1,
                                        "dpi_x": 300, "dpi_y": 300, "is_front": *side == "front" }
                    },
                })
            })
            .collect();
        json!({ "metadata": metadata })
    }

    fn no_profiles(total: u64) -> Response {
        Response::json(
            500,
            &json!({
                "error_code": 1,
                "extension": { "specific_number": 0, "specific_version": 10, "total_number": total },
                "instance": "/api/v2/profiles",
                "status": 500,
                "title": "internal_error",
                "type": "about:blank",
            }),
        )
    }

    fn get_profiles(&self, req: &Request) -> Response {
        let id = Self::query(req, "local_id").unwrap_or("");
        let uploaded = self.uploaded.lock().expect("simulator lock");
        match uploaded.as_ref() {
            Some(u) if u.owner == id && u.count > 0 => Response {
                status: 200,
                headers: vec![("Content-Type".into(), "application/octet-stream".into())],
                body: u.zip.clone(),
            },
            Some(u) => Self::no_profiles(u.count),
            None => Self::no_profiles(0),
        }
    }

    fn apply(&self, req: &Request) -> Response {
        let Body::Form { json, bytes, .. } = &req.body else {
            return Self::invalid(req);
        };
        let owner = json["parameters"]["connector_id"]["local_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let Some(zip) = profile::multipart_zip(bytes) else {
            return Self::invalid(req);
        };
        let count = match ProfilesRead::parse_zip(zip) {
            Ok(read) => read.own_count() as u64,
            Err(_) => return Self::invalid(req),
        };
        *self.uploaded.lock().expect("simulator lock") = Some(Uploaded {
            owner,
            zip: zip.to_vec(),
            count,
        });
        Response::json(200, &Value::Null)
    }

    fn invalid(req: &Request) -> Response {
        Response::json(
            400,
            &json!({"error_code": -1, "instance": req.path, "status": 400,
                    "title": "invalid_parameter", "type": "about:blank"}),
        )
    }

    /// The reply to `req`.
    pub fn respond(&self, req: &Request) -> Response {
        let mode = Self::mode(req);
        let body = match (req.method, req.path.as_str()) {
            (Method::Post, "/api/v2/session/") if mode == "create" => {
                json!({ "session_id": SESSION_TOKEN })
            }
            (Method::Post, "/api/v2/session/auth-info/") if mode == "create" => {
                json!({ "challenge": CHALLENGE })
            }
            (Method::Get, "/api/v2/session/auth-info") => {
                json!({ "auth_info": { "status": 0, "data": AUTH_KEY } })
            }
            (Method::Get, "/api/v2/init-function/connector-info") => json!({ "result_code": 0 }),
            (Method::Post, "/api/v2/scan-control/") if mode == "begin" => {
                json!({ "detected": "success" })
            }
            (Method::Get, "/api/v2/device-info/hardware-status") => {
                json!({ "hardware_status": { "data_type00": vec![0u8; HW_STATUS_LEN] } })
            }
            (Method::Get, "/api/v2/device-info") => json!({ "parsed": {}, "raw": {} }),
            (Method::Get, "/api/v2/scan-control/images/info") => Self::images_info(req),
            (Method::Get, "/api/v2/scan-control/images") => {
                return Response {
                    status: 200,
                    headers: vec![("Content-Type".into(), "image/jpeg".into())],
                    body: JPEG.to_vec(),
                };
            }
            (Method::Get, "/api/v2/profiles/scan-profile") => json!({ "profiles": {} }),
            (Method::Get, "/api/v2/profiles") => return self.get_profiles(req),
            (Method::Post, "/api/v2/profiles/") if mode == "apply" => return self.apply(req),
            _ => json!({}),
        };
        Response::json(200, &body)
    }
}

impl Transport for Simulator {
    fn send(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response> {
        refuse_if_cancelled(opts)?;
        Ok(self.respond(req))
    }
}

/// Records (tests) or prints (`--dry-run`) every request on its way to
/// `inner`.
pub struct Recorder<T> {
    inner: T,
    log: Option<Mutex<Vec<Request>>>,
    sink: Option<Mutex<Box<dyn Write + Send>>>,
}

impl<T: Transport> Recorder<T> {
    /// Keeps every request (with its secrets) for inspection. For tests.
    pub fn new(inner: T) -> Self {
        Recorder {
            inner,
            log: Some(Mutex::new(Vec::new())),
            sink: None,
        }
    }

    /// Writes each request's dump (secrets redacted) to `sink` and keeps
    /// nothing.
    pub fn printing(inner: T, sink: Box<dyn Write + Send>) -> Self {
        Recorder {
            inner,
            log: None,
            sink: Some(Mutex::new(sink)),
        }
    }

    /// The requests so far.
    pub fn requests(&self) -> Vec<Request> {
        self.log
            .as_ref()
            .map(|l| l.lock().expect("recorder lock").clone())
            .unwrap_or_default()
    }

    /// The requests so far, forgetting them.
    pub fn take(&self) -> Vec<Request> {
        self.log
            .as_ref()
            .map(|l| std::mem::take(&mut *l.lock().expect("recorder lock")))
            .unwrap_or_default()
    }

    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: Transport> Transport for Recorder<T> {
    fn send(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response> {
        refuse_if_cancelled(opts)?;
        if let Some(log) = &self.log {
            log.lock().expect("recorder lock").push(req.clone());
        }
        if let Some(sink) = &self.sink {
            writeln!(sink.lock().expect("recorder lock"), "{}", req.dump())?;
        }
        self.inner.send(req, opts)
    }
}

/// One scripted step.
enum Step {
    Reply(Result<Response>),
    /// Wait until the request's own cancel token is set, then fail with
    /// `Error::Cancelled` (a peer that never answers). Without a token, give up
    /// after a few seconds with `Error::Timeout`.
    Stall,
}

/// A request as a [`Script`] saw it.
#[derive(Clone, Debug)]
pub struct Sent {
    pub request: Request,
    /// It was sent with a cancel token (a foreground or keep-alive request).
    pub cancellable: bool,
}

/// Answers requests from a queue, in order, and records them. Running out of
/// replies is `Error::Unexpected`.
#[derive(Default)]
pub struct Script {
    steps: Mutex<VecDeque<Step>>,
    sent: Mutex<Vec<Sent>>,
}

/// How long a [`Step::Stall`] without a cancel token waits.
const STALL_LIMIT: Duration = Duration::from_secs(5);

impl Script {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, resp: Response) -> &Self {
        self.queue(Step::Reply(Ok(resp)))
    }

    pub fn push_json(&self, status: u16, body: Value) -> &Self {
        self.push(Response::json(status, &body))
    }

    pub fn push_err(&self, err: Error) -> &Self {
        self.queue(Step::Reply(Err(err)))
    }

    /// The next request never gets an answer: it waits until its own cancel
    /// token is set, then fails with `Error::Cancelled` (without a token it
    /// gives up after a few seconds with `Error::Timeout`).
    pub fn push_stall(&self) -> &Self {
        self.queue(Step::Stall)
    }

    fn queue(&self, step: Step) -> &Self {
        self.steps.lock().expect("script lock").push_back(step);
        self
    }

    /// The requests so far.
    pub fn requests(&self) -> Vec<Request> {
        self.sent().into_iter().map(|s| s.request).collect()
    }

    pub fn sent(&self) -> Vec<Sent> {
        self.sent.lock().expect("script lock").clone()
    }

    /// Replies not used yet.
    pub fn remaining(&self) -> usize {
        self.steps.lock().expect("script lock").len()
    }
}

impl Transport for Script {
    fn send(&self, req: &Request, opts: &SendOptions<'_>) -> Result<Response> {
        refuse_if_cancelled(opts)?;
        self.sent.lock().expect("script lock").push(Sent {
            request: req.clone(),
            cancellable: opts.cancel.is_some(),
        });
        let step = self.steps.lock().expect("script lock").pop_front();
        match step {
            Some(Step::Reply(r)) => r,
            Some(Step::Stall) => {
                let start = Instant::now();
                loop {
                    if opts.cancel.is_some_and(|c| c.is_cancelled()) {
                        return Err(Error::Cancelled);
                    }
                    if start.elapsed() > STALL_LIMIT {
                        return Err(Error::Timeout(format!("script: {} stalled", req.path)));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            None => Err(Error::Unexpected(format!(
                "script: no reply for {} {}",
                req.method.as_str(),
                req.target()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::Cancel;
    use crate::protocol::page::PageInfo;

    fn send(t: &dyn Transport, req: &Request) -> Result<Response> {
        t.send(req, &SendOptions::default())
    }

    #[test]
    fn simulator_answers_the_flows() {
        let sim = Simulator::new();
        let create = Request::post("/api/v2/session/", json!({"mode": "create"}));
        let v: Value = send(&sim, &create).unwrap().parse_json().unwrap();
        assert_eq!(v["session_id"], SESSION_TOKEN);

        let info = Request::get(
            "/api/v2/scan-control/images/info",
            vec![
                ("local_id".into(), "X".into()),
                ("mode".into(), "duplex".into()),
                ("image_block_num".into(), "3".into()),
            ],
        );
        let parsed = PageInfo::parse(&send(&sim, &info).unwrap().body).unwrap();
        assert_eq!(parsed.metadata.len(), 2);
        assert!(parsed.end_of_scan());
        assert!(!parsed.metadata[0].is_end_of_scan());

        let img = Request::get("/api/v2/scan-control/images", vec![]);
        assert_eq!(send(&sim, &img).unwrap().body, JPEG);
        let other = Request::post("/api/v2/init-function/device/", json!({"mode": "lock"}));
        assert_eq!(send(&sim, &other).unwrap().body, b"{}");
    }

    #[test]
    fn simulator_keeps_uploaded_profiles() {
        let sim = Simulator::new();
        let us = crate::types::LocalId([0xAB; 16]);
        let get = |id: &str| {
            Request::get(
                "/api/v2/profiles",
                vec![("local_id".into(), id.to_string())],
            )
        };
        let before = send(&sim, &get(&us.to_hex())).unwrap();
        assert_eq!(before.status, 500);
        let spec = profile::ProfileSpec::new("host", [1; 16]).unwrap();
        let zip = profile::archive(
            &us,
            &[spec],
            crate::protocol::zip::DosTime { time: 0, date: 33 },
        )
        .unwrap();
        let json = profile::apply_json(&us);
        let apply = Request {
            body: Body::Form {
                bytes: profile::multipart_body(&json, &zip),
                json,
                content_type: profile::content_type(),
            },
            ..Request::post("/api/v2/profiles/", Value::Null)
        };
        assert_eq!(send(&sim, &apply).unwrap().status, 200);
        let own = send(&sim, &get(&us.to_hex())).unwrap();
        assert_eq!(own.status, 200);
        assert_eq!(own.body, zip);
        let other: Value = send(&sim, &get("00112233445566778899AABBCCDDEEFF"))
            .unwrap()
            .parse_json()
            .unwrap();
        assert_eq!(other["extension"]["total_number"], 1);
    }

    #[test]
    fn recorder_records_or_prints() {
        let rec = Recorder::new(Simulator::new());
        send(&rec, &Request::get("/x", vec![])).unwrap();
        assert_eq!(rec.requests().len(), 1);
        assert_eq!(rec.take().len(), 1);
        assert!(rec.requests().is_empty());

        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let printing = Recorder::printing(Simulator::new(), Box::new(buf.clone()));
        let req = Request::post(
            "/api/v2/session/",
            json!({"mode": "create", "password": "k"}),
        );
        send(&printing, &req).unwrap();
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(out, format!("{}\n", req.dump()));
        assert!(printing.requests().is_empty());
    }

    #[test]
    fn cancelled_requests_are_not_sent() {
        let cancel = Cancel::new();
        cancel.cancel();
        let opts = SendOptions {
            cancel: Some(&cancel),
            deadline: None,
        };
        let rec = Recorder::new(Simulator::new());
        assert!(matches!(
            rec.send(&Request::get("/x", vec![]), &opts),
            Err(Error::Cancelled)
        ));
        assert!(rec.requests().is_empty());
        let script = Script::new();
        script.push_json(200, json!({}));
        assert!(script.send(&Request::get("/x", vec![]), &opts).is_err());
        assert!(script.requests().is_empty());
        assert_eq!(script.remaining(), 1);
    }

    #[test]
    fn script_replays_and_stalls() {
        let s = Script::new();
        s.push_json(200, json!({"ok": 1}))
            .push_err(Error::Timeout("t".into()))
            .push_stall();
        assert!(send(&s, &Request::get("/a", vec![])).unwrap().is_success());
        assert!(matches!(
            send(&s, &Request::get("/b", vec![])),
            Err(Error::Timeout(_))
        ));
        let cancel = Cancel::new();
        let setter = {
            let c = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                c.cancel();
            })
        };
        let opts = SendOptions {
            cancel: Some(&cancel),
            deadline: None,
        };
        assert!(matches!(
            s.send(&Request::get("/c", vec![]), &opts),
            Err(Error::Cancelled)
        ));
        setter.join().unwrap();
        assert!(matches!(
            send(&s, &Request::get("/d", vec![])),
            Err(Error::Unexpected(_))
        ));
        let sent = s.sent();
        assert_eq!(sent.len(), 4);
        assert!(sent[2].cancellable && !sent[3].cancellable);
    }
}
