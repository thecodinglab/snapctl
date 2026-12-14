//! Helpers shared by the flow tests. Every identifier is synthetic.

#![allow(dead_code)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use serde_json::{Value, json};

use snapctl::api::Client;
use snapctl::env::Env;
use snapctl::ops::HostInfo;
use snapctl::transport::sim::Script;
use snapctl::transport::{Body, Request, Response};
use snapctl::types::{LocalId, MacAddr};

pub const US: LocalId = LocalId([
    0xE4, 0xB3, 0x92, 0xAB, 0x50, 0x9C, 0x48, 0x09, 0x89, 0x59, 0xC1, 0xD9, 0xB3, 0xAC, 0x01, 0x87,
]);
pub const OTHER: LocalId = LocalId([0xB1; 16]);
pub const KEY: &str = "TEST-AUTH-KEY";

pub fn now() -> jiff::ZonedDateTime {
    "2026-12-14T12:00:00+01:00[Europe/Berlin]".parse().unwrap()
}

/// A client with a fixed clock and fixed random IDs.
pub fn client(transport: Arc<dyn snapctl::transport::Transport>) -> Client {
    Client::new(transport, US).with_env(Env::fixed(now()))
}

/// The host as `--dry-run` describes it (no route or MAC lookup).
pub fn host() -> HostInfo {
    HostInfo {
        connector_name: "snapctl@host".into(),
        device_name: "host".into(),
        ipv4: Ipv4Addr::UNSPECIFIED,
        mac: MacAddr::default(),
        notification_port: 55265,
    }
}

/// The dumps of `reqs`, one after the other, as in the flow goldens: the
/// random ID of a scanner-wide profile count is `<RANDOM-ID>`, the size of a
/// form `<N bytes of …>`.
pub fn dump(reqs: &[Request]) -> String {
    let mut out = String::new();
    for r in reqs {
        let mut text = r.dump();
        if r.path == "/api/v2/profiles" && r.query[0].1 != US.to_hex() {
            text = text.replace(&r.query[0].1, "<RANDOM-ID>");
        }
        if let Body::Form { bytes, .. } = &r.body {
            text = text.replace(&format!("<{} bytes of", bytes.len()), "<N bytes of");
        }
        out.push_str(&text);
        out.push('\n');
    }
    out
}

/// `tests/golden/flows/<name>.txt`.
pub fn golden_flow(name: &str) -> String {
    let path = format!(
        "{}/tests/golden/flows/{name}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// With `SNAPCTL_FLOW_DUMP_DIR` set, writes `text` to `<dir>/<name>.txt`, so
/// the sequences can be copied into `tests/golden/flows` or diffed by hand.
pub fn save_flow(name: &str, text: &str) {
    if let Ok(dir) = std::env::var("SNAPCTL_FLOW_DUMP_DIR") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(format!("{dir}/{name}.txt"), text).unwrap();
    }
}

/// `"METHOD path mode"` per request, for sequence assertions.
pub fn steps(reqs: &[Request]) -> Vec<String> {
    reqs.iter()
        .map(|r| {
            let mode = match &r.body {
                Body::Json(v) | Body::Form { json: v, .. } => v
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(|m| format!(" {m}"))
                    .unwrap_or_default(),
                Body::None => String::new(),
            };
            format!("{} {}{mode}", r.method.as_str(), r.path)
        })
        .collect()
}

pub fn json_body(r: &Request) -> &Value {
    match &r.body {
        Body::Json(v) => v,
        Body::Form { json, .. } => json,
        Body::None => panic!("{} has no body", r.path),
    }
}

/// A hardware-status reply.
pub fn hw(locked: bool, selected: Option<LocalId>) -> Value {
    hw_bytes(locked, selected, |_| {})
}

/// A hardware-status reply with extra bytes set by `f`.
pub fn hw_bytes(locked: bool, selected: Option<LocalId>, f: impl FnOnce(&mut [u8])) -> Value {
    let mut b = vec![0u8; 48];
    if locked {
        b[19] = 0x80;
    }
    if let Some(id) = selected {
        b[24..40].copy_from_slice(&id.0);
    }
    f(&mut b);
    json!({"hardware_status": {"data_type00": b}})
}

/// A problem+json reply.
pub fn problem(status: u16, code: i64, path: &str) -> Response {
    Response::json(
        status,
        &json!({"error_code": code, "instance": path, "status": status,
                "title": if status == 500 { "internal_error" } else { "invalid_parameter" },
                "type": "about:blank"}),
    )
}

/// The "owns no profiles" answer of `GET profiles` with a total.
pub fn no_profiles(total: u64) -> Response {
    Response::json(
        500,
        &json!({"error_code": 1, "extension": {"specific_number": 0,
                "specific_version": 10, "total_number": total},
                "instance": "/api/v2/profiles", "status": 500,
                "title": "internal_error", "type": "about:blank"}),
    )
}

pub fn ok(script: &Script, n: usize) {
    for _ in 0..n {
        script.push_json(200, json!({}));
    }
}

pub fn session_reply(script: &Script) {
    script.push_json(200, json!({"session_id": "S1"}));
}
