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
use crate::protocol::netfolder::FolderSpec;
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

/// This host's profiles with their JSON texts as received.
fn own_raw(reply: &ProfilesReply) -> Result<Vec<(ProfileSummary, String)>> {
    match reply.read.own_count() {
        0 => Ok(Vec::new()),
        _ => profile::raw_profiles(&reply.raw),
    }
}

/// Installs one profile named `name` for this host, unless it owns one.
/// Network folder profiles don't count: they don't list the host on the panel.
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
/// registered: a no-op if this host owns a profile that lists it already. Its
/// network folder profiles are kept.
pub(crate) fn ensure_profile(
    session: &Session<'_>,
    spec: ProfileSpec,
    backup: Backup<'_>,
) -> Result<ProfileChange> {
    let before = session.profiles_of(session.client().local_id())?;
    let total_before = total_of(session, &before)?;
    if before.read.profiles().iter().any(|p| !p.is_folder()) {
        return Ok(unchanged(&before, total_before));
    }
    let mut profiles: Vec<String> = own_raw(&before)?.into_iter().map(|(_, j)| j).collect();
    let json = profile::profile_json(session.client().local_id(), &spec);
    profiles.push(json);
    replace_own(session, &profiles, &before, total_before, backup)
}

/// Installs a network folder profile (protocol §7.6) for this host. Its other
/// profiles are uploaded again unchanged; a network folder profile with the
/// same name is replaced, any other profile with that name is an error.
pub fn install_folder(
    session: &Session<'_>,
    host: &HostInfo,
    spec: &FolderSpec,
    backup: Backup<'_>,
) -> Result<ProfileChange> {
    spec.validate()?;
    let client = session.client();
    let new = spec.to_json(client.local_id(), client.env().random_bytes());
    register(session, host)?;
    let before = session.profiles_of(client.local_id())?;
    let total_before = total_of(session, &before)?;
    let mut profiles = Vec::new();
    for (summary, json) in own_raw(&before)? {
        if summary.prof_name != spec.name {
            profiles.push(json);
        } else if !summary.is_folder() {
            return Err(Error::InvalidArgument(format!(
                "this PC's scan profile is named {:?} already; choose another name",
                spec.name
            )));
        }
    }
    profiles.push(new);
    replace_own(session, &profiles, &before, total_before, backup)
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

/// Replaces this host's profiles with `profiles`, their JSON texts (steps 3 to 5 of the module
/// docs).
fn replace_own(
    session: &Session<'_>,
    profiles: &[String],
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
    })? + profiles.len() as u64;
    if expected_total > MAX_TOTAL {
        return Err(Error::InvalidArgument(format!(
            "the scanner would hold {expected_total} profiles, more than {MAX_TOTAL}"
        )));
    }
    tracing::trace!(
        "profile.json: {}",
        redact::hide_id(
            &redact::json(
                &serde_json::from_str(&profile::document(profiles))?,
                redact::PROFILE_SECRET_KEYS
            )
            .to_string(),
            us
        )
    );
    let zip = profile::archive_of(profiles, DosTime::from_civil(client.env().now().datetime()))?;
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
    if own_after != profiles.len() || total_after != expected_total {
        return Err(Error::ProfileCheck {
            total_before,
            own_before,
            expected_total,
            expected_own: profiles.len(),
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
