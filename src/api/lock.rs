//! The device lock (protocol §8): `init-function/device/` `lock` and
//! `keep_alive`, `term-function/device/` `unlock`.
//!
//! - lock: `{"system_time", "occupier_info": {"local_id", "function_type",
//!   "application_type": 2}}`; `system_time` is the local time with its offset
//!   (`2026-12-14T12:00:00+01:00`, `Z` for UTC).
//! - unlock: `{"occupier_info": {"local_id", "function_type"}}`.
//! - function type 1 locks for a scan job, 2 for a settings change (a profile
//!   upload). Only the connector selected on the panel gets a scan lock; any
//!   registered connector gets a settings lock (protocol §8.2).
//!
//! `lock_or_release` is the one way the flows take a lock: when the lock's
//! reply is lost, the scanner may hold it, so an `unlock` follows.
//! [`SettingsLock`] holds a settings lock and releases it on every path.

use serde_json::{Value, json};

use super::{Session, connector_id};
use crate::error::{Delivery, Error, Result};
use crate::types::LocalId;

pub const LOCK_PATH: &str = "/api/v2/init-function/device/";
pub const UNLOCK_PATH: &str = "/api/v2/term-function/device/";
/// `occupier_info.application_type` of a lock.
const OCCUPIER_APPLICATION_TYPE: u8 = 2;

/// `occupier_info.function_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionType {
    /// 1: a scan job.
    Scan,
    /// 2: a settings change.
    Settings,
}

impl FunctionType {
    pub fn wire(self) -> u8 {
        match self {
            FunctionType::Scan => 1,
            FunctionType::Settings => 2,
        }
    }
}

/// `system_time`: the local date and time with the offset in hours and
/// minutes, `Z` for a zero offset.
pub fn system_time(now: &jiff::ZonedDateTime) -> String {
    let local = now.strftime("%Y-%m-%dT%H:%M:%S").to_string();
    let secs = now.offset().seconds();
    if secs == 0 {
        return format!("{local}Z");
    }
    let sign = if secs < 0 { '-' } else { '+' };
    let abs = secs.unsigned_abs();
    format!("{local}{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
}

fn occupier_info(local_id: &LocalId, function: FunctionType) -> Value {
    json!({
        "local_id": local_id.to_hex(),
        "function_type": function.wire(),
    })
}

impl Session<'_> {
    /// `lock` with the current time.
    pub fn lock(&self, function: FunctionType) -> Result<()> {
        let client = self.client();
        let mut occupier = occupier_info(client.local_id(), function);
        occupier["application_type"] = json!(OCCUPIER_APPLICATION_TYPE);
        let params = json!({
            "system_time": system_time(&client.env().now()),
            "occupier_info": occupier,
        });
        self.post(LOCK_PATH, "lock", params).map(drop)
    }

    pub fn unlock(&self, function: FunctionType) -> Result<()> {
        let params = json!({ "occupier_info": occupier_info(self.client().local_id(), function) });
        self.post(UNLOCK_PATH, "unlock", params).map(drop)
    }

    /// `keep_alive` with `target` `device_resource`.
    pub fn keep_alive(&self) -> Result<()> {
        let params = json!({
            "connector_id": connector_id(self.client().local_id()),
            "target": "device_resource",
        });
        self.post(LOCK_PATH, "keep_alive", params).map(drop)
    }
}

/// Sends `lock`. If it fails without a readable answer (the request went out
/// and the reply was lost), the scanner may hold the lock: `unlock` is sent
/// before the error is returned. A refusal or a request that never went out
/// needs no unlock.
pub(crate) fn lock_or_release(session: &Session<'_>, function: FunctionType) -> Result<()> {
    let Err(e) = session.lock(function) else {
        return Ok(());
    };
    if e.delivery() == Delivery::Unknown {
        tracing::warn!("lock: {e}; sending unlock in case it was applied");
        if let Err(u) = session.unlock(function) {
            tracing::warn!("unlock after the failed lock: {u}");
        }
    }
    Err(e)
}

/// A held settings lock (function type 2). Released by
/// [`SettingsLock::release`], or on drop (an early return, a panic).
pub struct SettingsLock<'s, 'c> {
    session: &'s Session<'c>,
    held: bool,
}

impl<'s, 'c> SettingsLock<'s, 'c> {
    /// `GET hardware-status`, then `lock` 2. A scanner that is locked already
    /// (by anyone) is `Error::Busy`, and nothing more is sent.
    pub fn acquire(session: &'s Session<'c>) -> Result<Self> {
        if session.hardware_status()?.locked() {
            return Err(Error::Busy);
        }
        lock_or_release(session, FunctionType::Settings)?;
        Ok(SettingsLock {
            session,
            held: true,
        })
    }

    /// `unlock` 2, reporting the error.
    pub fn release(mut self) -> Result<()> {
        self.held = false;
        self.session.unlock(FunctionType::Settings)
    }
}

impl Drop for SettingsLock<'_, '_> {
    fn drop(&mut self) {
        if self.held
            && let Err(e) = self.session.unlock(FunctionType::Settings)
        {
            tracing::warn!("could not release the settings lock: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Client;
    use crate::env::Env;
    use crate::transport::sim::Script;
    use crate::transport::{Body, Request};
    use std::sync::Arc;

    const US: LocalId = LocalId([0x11; 16]);

    fn now() -> jiff::ZonedDateTime {
        "2026-12-14T12:00:00+01:00[Europe/Berlin]".parse().unwrap()
    }

    fn client(script: &Arc<Script>) -> Client {
        Client::new(script.clone(), US).with_env(Env::fixed(now()))
    }

    fn hw(locked: bool, selected: Option<LocalId>) -> Value {
        let mut b = vec![0u8; 48];
        if locked {
            b[19] = 0x80;
        }
        if let Some(id) = selected {
            b[24..40].copy_from_slice(&id.0);
        }
        json!({"hardware_status": {"data_type00": b}})
    }

    fn modes(reqs: &[Request]) -> Vec<String> {
        reqs.iter()
            .map(|r| match &r.body {
                Body::Json(v) => format!("{} {}", r.path, v["mode"].as_str().unwrap_or("")),
                _ => format!("{} -", r.path),
            })
            .collect()
    }

    #[test]
    fn system_time_format() {
        assert_eq!(system_time(&now()), "2026-12-14T12:00:00+01:00");
        let utc: jiff::ZonedDateTime = "2026-12-14T11:00:00+00:00[UTC]".parse().unwrap();
        assert_eq!(system_time(&utc), "2026-12-14T11:00:00Z");
        let ny: jiff::ZonedDateTime = "2026-12-14T06:00:00-05:00[America/New_York]"
            .parse()
            .unwrap();
        assert_eq!(system_time(&ny), "2026-12-14T06:00:00-05:00");
        let india: jiff::ZonedDateTime = "2026-12-14T16:30:00+05:30[Asia/Kolkata]".parse().unwrap();
        assert_eq!(system_time(&india), "2026-12-14T16:30:00+05:30");
    }

    fn session_script() -> Arc<Script> {
        let script = Arc::new(Script::new());
        script.push_json(200, json!({"session_id": "S1"}));
        script
    }

    /// A lost lock reply: the scanner may hold the lock, so unlock follows.
    #[test]
    fn a_lost_lock_reply_is_followed_by_unlock() {
        let script = session_script();
        script
            .push(crate::transport::Response::json(200, &hw(false, None)))
            .push_err(Error::Timeout("lock reply".into()))
            .push_json(200, json!({}))
            .push_json(200, json!({})); // session delete
        let client = client(&script);
        let session = client.open_session(None).unwrap();
        assert!(matches!(
            SettingsLock::acquire(&session),
            Err(Error::Timeout(_))
        ));
        drop(session);
        assert_eq!(
            modes(&script.requests())[1..],
            [
                "/api/v2/device-info/hardware-status -",
                "/api/v2/init-function/device/ lock",
                "/api/v2/term-function/device/ unlock",
                "/api/v2/session/ delete",
            ]
        );
    }

    /// A refused lock (an answer) or one never sent needs no unlock.
    #[test]
    fn a_refused_lock_needs_no_unlock() {
        for failure in [
            Error::Api(Box::new(crate::error::ApiError {
                status: 500,
                path: LOCK_PATH.into(),
                problem: None,
                excerpt: String::new(),
            })),
            Error::Connect {
                scanner: "192.0.2.1".into(),
                detail: "refused".into(),
            },
        ] {
            let script = session_script();
            script.push_err(failure).push_json(200, json!({}));
            let client = client(&script);
            let session = client.open_session(None).unwrap();
            assert!(lock_or_release(&session, FunctionType::Scan).is_err());
            drop(session);
            assert_eq!(
                modes(&script.requests())[1..],
                [
                    "/api/v2/init-function/device/ lock",
                    "/api/v2/session/ delete"
                ]
            );
        }
    }

    /// Bytes 24..39 are the selection, not the lock holder: a locked scanner is
    /// busy even when this host is the one selected.
    #[test]
    fn a_settings_lock_is_refused_whenever_the_scanner_is_locked() {
        let script = session_script();
        script
            .push_json(200, hw(true, Some(US)))
            .push_json(200, json!({}));
        let client = client(&script);
        let session = client.open_session(None).unwrap();
        assert!(matches!(SettingsLock::acquire(&session), Err(Error::Busy)));
        drop(session);
        assert_eq!(script.requests().len(), 3);
    }

    #[test]
    fn the_settings_lock_is_released_on_drop() {
        let script = session_script();
        script
            .push_json(200, hw(false, None))
            .push_json(200, json!({}))
            .push_json(200, json!({}))
            .push_json(200, json!({}));
        let client = client(&script);
        let session = client.open_session(None).unwrap();
        {
            let _lock = SettingsLock::acquire(&session).unwrap();
        }
        drop(session);
        let reqs = script.requests();
        assert_eq!(
            modes(&reqs)[2..],
            [
                "/api/v2/init-function/device/ lock",
                "/api/v2/term-function/device/ unlock",
                "/api/v2/session/ delete",
            ]
        );
        let Body::Json(lock) = &reqs[2].body else {
            panic!("no JSON body")
        };
        assert_eq!(
            lock["parameters"],
            json!({"system_time": "2026-12-14T12:00:00+01:00", "occupier_info": {
                "local_id": US.to_hex(), "function_type": 2, "application_type": 2}})
        );
    }
}
