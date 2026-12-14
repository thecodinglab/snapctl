//! Pairing and unpairing (protocol §6, §7.5).
//!
//! `pair`:
//!
//! 1. In RED mode without a key (or when asked to re-approve): the panel
//!    approval, [`request_approval`]. The new key goes to
//!    [`PairEvents::approved`] at once, so a later failure doesn't cost
//!    another approval.
//! 2. A session with the key.
//! 3. `GET connector-info` (does the scanner know us?) and `register` with
//!    `selected: 0`.
//! 4. In the same session, this host's profile: installed unless it owns one
//!    already, so the host appears in the panel's list (protocol §7.5).
//! 5. Session delete.
//!
//! `unpair`: a session, connector `delete`, session delete (protocol §6.6).
//! Profiles are left alone.

use std::time::{Duration, Instant};

use crate::api::Client;
use crate::api::auth::{AuthStatus, challenge_response};
use crate::api::connector::HostInfo;
use crate::error::{Error, Result};
use crate::ops::profile::{ProfileChange, ensure_profile};
use crate::protocol::profile::ProfileSpec;
use crate::types::AuthKey;

/// The approval poll period.
pub const APPROVAL_POLL: Duration = Duration::from_secs(1);
/// How long `pair` waits for the approval by default.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest approval wait `pair` accepts.
pub const MAX_APPROVAL_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug)]
pub struct PairOptions {
    pub host: HostInfo,
    /// The profile's name on the panel (1 to 30 characters).
    pub profile_name: String,
    /// The stored key, if any.
    pub auth_key: Option<AuthKey>,
    /// From discovery: the scanner requires an approved key (protocol §1).
    pub red_mode: bool,
    /// Ask for a new approval even with a stored key.
    pub reapprove: bool,
    pub approval_timeout: Duration,
    pub approval_poll: Duration,
}

impl PairOptions {
    /// RED mode, no stored key, the default approval timing.
    pub fn new(host: HostInfo, profile_name: impl Into<String>) -> Self {
        PairOptions {
            host,
            profile_name: profile_name.into(),
            auth_key: None,
            red_mode: true,
            reapprove: false,
            approval_timeout: APPROVAL_TIMEOUT,
            approval_poll: APPROVAL_POLL,
        }
    }
}

/// What the caller sees during `pair`.
pub trait PairEvents {
    /// The approval prompt is on the panel; the user has `timeout` to confirm.
    fn approval_pending(&mut self, timeout: Duration);
    /// A new key: store it now. An error aborts the pairing.
    fn approved(&mut self, key: &AuthKey) -> Result<()>;
    /// The profiles before a change, for a backup. An error aborts before the
    /// change.
    fn before_profile_change(&mut self, before: &[u8]) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct PairOutcome {
    /// A key approved in this run (already handed to `approved`).
    pub new_auth_key: Option<AuthKey>,
    /// The scanner had no record of this host before.
    pub newly_registered: bool,
    pub profile: ProfileChange,
}

pub fn pair(
    client: &Client,
    opts: &PairOptions,
    events: &mut dyn PairEvents,
) -> Result<PairOutcome> {
    let spec = ProfileSpec::new(&opts.profile_name, client.env().random_bytes())?;
    let mut key = opts.auth_key.clone();
    let mut new_auth_key = None;
    if opts.red_mode && (key.is_none() || opts.reapprove) {
        events.approval_pending(opts.approval_timeout);
        let approved = request_approval(client, opts.approval_timeout, opts.approval_poll)?;
        events.approved(&approved)?;
        key = Some(approved.clone());
        new_auth_key = Some(approved);
    }
    let session = client.open_session(key.as_ref())?;
    client.cancel().check()?;
    let newly_registered = !session.connector_info()?.exists();
    session.register_connector(&opts.host)?;
    let profile = ensure_profile(&session, spec, &mut |before| {
        events.before_profile_change(before)
    })?;
    session.close()?;
    Ok(PairOutcome {
        new_auth_key,
        newly_registered,
        profile,
    })
}

pub fn unpair(client: &Client, auth_key: Option<&AuthKey>) -> Result<()> {
    let session = client.open_session(auth_key)?;
    session.delete_connector()?;
    session.close()
}

/// The panel approval (protocol §6.2): `auth-info create`, then a poll every
/// `poll` until a final status, at most `timeout`.
///
/// Each poll ends by the deadline. A pending prompt is withdrawn (`auth-info
/// cancel`) when our time runs out, on a cancel, after a failed poll and on an
/// unknown status; a denial or expiry on the panel ends the prompt by itself.
///
/// `timeout` and `poll` may be at most [`MAX_APPROVAL_TIMEOUT`]; they are
/// checked before the prompt is created.
pub fn request_approval(client: &Client, timeout: Duration, poll: Duration) -> Result<AuthKey> {
    if timeout.max(poll) > MAX_APPROVAL_TIMEOUT {
        return Err(Error::InvalidArgument(format!(
            "the approval timeout and poll period may be at most {} s",
            MAX_APPROVAL_TIMEOUT.as_secs()
        )));
    }
    let challenge = client.auth_create()?;
    let response = challenge_response(client.local_id(), &challenge)?;
    let deadline = Instant::now() + timeout;
    let withdraw = |why: &str| {
        if let Err(e) = client.auth_cancel(&response) {
            tracing::warn!("auth-info cancel after {why}: {e}");
        }
    };
    let timed_out = || Error::ApprovalTimeout {
        secs: timeout.as_secs(),
    };
    loop {
        if client.cancel().is_cancelled() {
            withdraw("a cancel");
            return Err(Error::Cancelled);
        }
        if Instant::now() >= deadline {
            withdraw("the timeout");
            return Err(timed_out());
        }
        let status = match client.auth_poll(&response, Some(deadline)) {
            Ok(s) => s,
            Err(Error::Cancelled) => {
                withdraw("a cancel");
                return Err(Error::Cancelled);
            }
            Err(Error::Timeout(_)) if Instant::now() >= deadline => {
                withdraw("the timeout");
                return Err(timed_out());
            }
            Err(e) => {
                withdraw("a failed poll");
                return Err(e);
            }
        };
        match status {
            AuthStatus::Approved(key) => return Ok(key),
            AuthStatus::Denied => return Err(Error::ApprovalDenied),
            AuthStatus::Expired => return Err(Error::ApprovalExpired),
            AuthStatus::Other(n) => {
                withdraw("an unknown status");
                return Err(Error::Unexpected(format!(
                    "auth-info: unknown approval status {n}"
                )));
            }
            AuthStatus::Waiting => {
                if Instant::now() + poll > deadline {
                    withdraw("the timeout");
                    return Err(timed_out());
                }
                // Returns early on a cancel; the loop's first check handles it.
                client.cancel().sleep(poll);
            }
        }
    }
}
