//! This host's scan profile (protocol §7): install, show, remove.
//!
//! A profile owned by this host is what lists it in the touch panel's host
//! list (protocol §7.1). Install and remove replace this host's profiles in
//! one way (protocol §7.5):
//!
//! 1. `GET hardware-status`, `GET connector-info`, connector `register`:
//!    `apply` is refused unless the connector registered in this session;
//! 2. `GET profiles` for our ID, and the scanner-wide count (from that reply,
//!    or from a random ID's reply);
//! 3. the backup hook gets the raw pre-image, before anything changes;
//! 4. settings lock (`GET hardware-status`, `lock` 2), `apply`, `unlock` 2
//!    (also after a failed `apply`);
//! 5. read back our profiles and the count: we must own exactly the uploaded
//!    number, and the total must be `before − ours before + uploaded`. That
//!    detects unexpected count changes; it can't prove the other hosts'
//!    profiles are unchanged.

use serde::Serialize;

use crate::api::Session;
use crate::api::connector::HostInfo;
use crate::api::lock::SettingsLock;
use crate::api::profiles::ProfilesReply;
use crate::error::{Error, Result};
use crate::protocol::profile::{self, MAX_TOTAL, ProfileSpec, ProfileSummary};
use crate::protocol::zip::DosTime;
use crate::redact;

/// Receives the raw `GET profiles` reply from before a change (a ZIP, or the
/// no-profiles answer), before the change is made.
pub type Backup<'a> = &'a mut dyn FnMut(&[u8]) -> Result<()>;

/// What an install or remove did.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProfileChange {
    /// False if nothing needed changing.
    pub applied: bool,
    /// This host's profiles before and after.
    pub own_before: usize,
    pub own_after: usize,
    /// All hosts' profiles before and after.
    pub total_before: u64,
    pub total_after: u64,
    /// This host's profiles, as read back.
    pub profiles: Vec<ProfileSummary>,
}

/// What `show` read.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProfileListing {
    /// This host's profiles.
    pub own: Vec<ProfileSummary>,
    /// All hosts' profiles.
    pub total: u64,
    /// The raw `GET profiles` reply for our ID.
    #[serde(skip)]
    pub raw: Vec<u8>,
}

/// The scanner-wide count: from the no-profiles answer if it has one, else
/// from a random ID's.
fn total_of(session: &Session<'_>, reply: &ProfilesReply) -> Result<u64> {
    match reply.read.none_owned_total() {
        Some(n) => Ok(n),
        None => session.total_profiles(),
    }
}

/// `GET hardware-status`, `GET connector-info`, `register` (`selected: 0`):
/// the connect that `apply` needs in the same session.
fn register(session: &Session<'_>, host: &HostInfo) -> Result<()> {
    session.hardware_status()?;
    session.connector_info()?;
    session.register_connector(host)
}

/// Installs one profile named `name` for this host, unless it owns one.
pub fn install(
    session: &Session<'_>,
    host: &HostInfo,
    name: &str,
    backup: Backup<'_>,
) -> Result<ProfileChange> {
    let spec = ProfileSpec::new(name, session.client().env().random_bytes())?;
    register(session, host)?;
    ensure_profile(session, spec, backup)
}

/// The profile part of an install, in a session where the connector just
/// registered: a no-op if this host owns a profile already.
pub(crate) fn ensure_profile(
    session: &Session<'_>,
    spec: ProfileSpec,
    backup: Backup<'_>,
) -> Result<ProfileChange> {
    let before = session.profiles_of(session.client().local_id())?;
    let total_before = total_of(session, &before)?;
    if before.read.own_count() > 0 {
        return Ok(unchanged(&before, total_before));
    }
    replace_own(session, &[spec], &before, total_before, backup)
}

/// Lists this host's profiles and the scanner-wide count.
pub fn show(session: &Session<'_>) -> Result<ProfileListing> {
    let reply = session.profiles_of(session.client().local_id())?;
    let total = total_of(session, &reply)?;
    Ok(ProfileListing {
        own: reply.read.profiles().to_vec(),
        total,
        raw: reply.raw,
    })
}

/// Removes this host's profiles (uploads an empty list), if it owns any.
pub fn remove(session: &Session<'_>, host: &HostInfo, backup: Backup<'_>) -> Result<ProfileChange> {
    let before = session.profiles_of(session.client().local_id())?;
    let total_before = total_of(session, &before)?;
    if before.read.own_count() == 0 {
        return Ok(unchanged(&before, total_before));
    }
    register(session, host)?;
    replace_own(session, &[], &before, total_before, backup)
}

fn unchanged(before: &ProfilesReply, total: u64) -> ProfileChange {
    let own = before.read.own_count();
    ProfileChange {
        applied: false,
        own_before: own,
        own_after: own,
        total_before: total,
        total_after: total,
        profiles: before.read.profiles().to_vec(),
    }
}

/// Replaces this host's profiles with `specs` (steps 3 to 5 of the module
/// docs).
fn replace_own(
    session: &Session<'_>,
    specs: &[ProfileSpec],
    before: &ProfilesReply,
    total_before: u64,
    backup: Backup<'_>,
) -> Result<ProfileChange> {
    let client = session.client();
    let us = client.local_id();
    let own_before = before.read.own_count();
    let expected_total = total_before.checked_sub(own_before as u64).ok_or_else(|| {
        Error::Unexpected(format!(
            "the scanner reports {total_before} profiles in total, but this PC owns \
                 {own_before}"
        ))
    })? + specs.len() as u64;
    if expected_total > MAX_TOTAL {
        return Err(Error::InvalidArgument(format!(
            "the scanner would hold {expected_total} profiles, more than {MAX_TOTAL}"
        )));
    }
    tracing::trace!(
        "profile.json: {}",
        redact::hide_id(&profile::profiles_json(us, specs), us)
    );
    let zip = profile::archive(
        us,
        specs,
        DosTime::from_civil(client.env().now().datetime()),
    )?;
    backup(&before.raw)?;
    client.cancel().check()?;

    let lock = SettingsLock::acquire(session)?;
    if let Err(e) = client.cancel().check() {
        if let Err(u) = lock.release() {
            tracing::warn!("could not release the settings lock: {u}");
        }
        return Err(e);
    }
    let applied = session.apply_profiles(&zip);
    let released = lock.release();
    applied?;
    released?;

    let after = session.profiles_of(us)?;
    let total_after = session.total_profiles()?;
    let own_after = after.read.own_count();
    if own_after != specs.len() || total_after != expected_total {
        return Err(Error::ProfileCheck {
            total_before,
            own_before,
            expected_total,
            expected_own: specs.len(),
            total: total_after,
            own: own_after,
        });
    }
    Ok(ProfileChange {
        applied: true,
        own_before,
        own_after,
        total_before,
        total_after,
        profiles: after.read.profiles().to_vec(),
    })
}
