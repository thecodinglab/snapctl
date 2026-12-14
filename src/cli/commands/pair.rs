//! `snapctl pair` and `snapctl unpair` (protocol §6, §7.5).

use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;

use snapctl::ops::pair::{self, APPROVAL_TIMEOUT, MAX_APPROVAL_TIMEOUT, PairEvents, PairOptions};
use snapctl::ops::profile::ProfileChange;
use snapctl::protocol::profile::{MAX_NAME_CHARS, validate_name};
use snapctl::state::State;
use snapctl::types::AuthKey;

use super::cert;
use crate::cli::context::Ctx;

#[derive(clap::Args, Debug)]
pub struct PairArgs {
    /// The connector name, `<app>@<host>`; the part after `@` names this PC
    /// on the panel [default: config `connector_name`, else
    /// snapctl@<hostname>].
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Seconds to wait for the approval on the touch panel.
    #[arg(long, value_name = "SECONDS", default_value_t = APPROVAL_TIMEOUT.as_secs(),
          value_parser = clap::value_parser!(u64).range(1..=MAX_APPROVAL_TIMEOUT.as_secs()))]
    pub timeout: u64,
    /// Ask for a new approval even though a key is stored.
    #[arg(long)]
    pub reapprove: bool,
}

#[derive(Serialize)]
struct Paired<'a> {
    connector_name: &'a str,
    /// The panel shows this PC under this name.
    profile_name: &'a str,
    /// A key was approved on the panel in this run.
    approved: bool,
    /// The scanner had no record of this PC before.
    newly_registered: bool,
    profile: &'a ProfileChange,
}

pub fn run(ctx: &Ctx, args: &PairArgs) -> Result<()> {
    let mut state = ctx.state_or_new()?;
    let serial = if ctx.dry_run {
        ctx.known(&state).map(|(serial, _)| serial.to_string())
    } else {
        Some(known_or_pin(ctx, &mut state)?)
    };
    let host = ctx.host_info(&state, args.name.as_deref())?;
    let profile_name = profile_name(&host.device_name)?;
    let opts = PairOptions {
        auth_key: ctx.auth_key(&state),
        red_mode: ctx.red_mode(),
        reapprove: args.reapprove,
        approval_timeout: Duration::from_secs(args.timeout),
        ..PairOptions::new(host, profile_name)
    };
    let client = ctx.client(&state)?;
    let outcome = {
        let _critical = ctx.interrupt.critical();
        let mut events = Events {
            ctx,
            state: &mut state,
            serial: serial.as_deref(),
        };
        pair::pair(&client, &opts, &mut events)?
    };
    if let Some(serial) = &serial {
        let entry = state.scanner_mut(serial);
        if let Some(key) = &outcome.new_auth_key {
            entry.auth_key = Some(key.clone());
        }
        entry.connector_name = Some(opts.host.connector_name.clone());
        entry.notification_port = Some(opts.host.notification_port);
        entry.registered = true;
        ctx.save_state(&state)?;
    }
    let paired = Paired {
        connector_name: &opts.host.connector_name,
        profile_name: &opts.profile_name,
        approved: outcome.new_auth_key.is_some(),
        newly_registered: outcome.newly_registered,
        profile: &outcome.profile,
    };
    ctx.out.result(&paired, |p| {
        let mut s = format!("paired as {}", p.connector_name);
        if p.profile.applied {
            s.push_str(&format!("\nprofile \"{}\" installed", p.profile_name));
        }
        s
    })?;
    if !ctx.dry_run && (outcome.newly_registered || outcome.profile.applied) {
        ctx.out.note(format_args!(
            "Select \"{}\" on the scanner's touch panel to scan from this PC.",
            opts.profile_name
        ));
    }
    Ok(())
}

pub fn unpair(ctx: &Ctx) -> Result<()> {
    let mut state = ctx.state()?;
    let client = ctx.client(&state)?;
    {
        let _critical = ctx.interrupt.critical();
        pair::unpair(&client, ctx.auth_key(&state).as_ref())?;
    }
    let serial = ctx.known(&state).map(|(serial, _)| serial.to_string());
    if let Some(serial) = &serial {
        state.scanner_mut(serial).registered = false;
        ctx.save_state(&state)?;
    }
    ctx.out
        .result(&serde_json::json!({ "unpaired": true }), |_| {
            "unpaired; this PC's profile stays on the scanner until `snapctl profile remove`".into()
        })
}

/// The serial of the scanner at our address. Without a pin for the address
/// the scanner's key is pinned now (trust on first use, protocol §3.1); a
/// known serial whose key differs is refused, never replaced.
fn known_or_pin(ctx: &Ctx, state: &mut State) -> Result<String> {
    if let Some((serial, s)) = ctx.known(state)
        && s.spki_sha256.is_some()
    {
        return Ok(serial.to_string());
    }
    let ip = ctx.ip()?;
    let pinned =
        cert::pin(ctx, state, ip, false).context("pinning the scanner's certificate key")?;
    ctx.out.note(format_args!(
        "Pinned the key of scanner {} at {ip}: SPKI SHA-256 {}",
        pinned.serial, pinned.cert.spki_sha256
    ));
    Ok(pinned.serial)
}

/// The profile's name on the panel: the device name, cut to the panel's
/// limit.
pub fn profile_name(device_name: &str) -> Result<String> {
    let name: String = device_name.trim().chars().take(MAX_NAME_CHARS).collect();
    Ok(validate_name(&name)?)
}

/// `pair`'s side of the flow: the prompt, storing a new key at once, the
/// profile backup.
struct Events<'a, 'c> {
    ctx: &'a Ctx<'c>,
    state: &'a mut State,
    serial: Option<&'a str>,
}

impl PairEvents for Events<'_, '_> {
    fn approval_pending(&mut self, timeout: Duration) {
        self.ctx.out.note(format_args!(
            "Approve this PC on the scanner's touch panel (waiting up to {} s; Ctrl-C to stop).",
            timeout.as_secs()
        ));
    }

    fn approved(&mut self, key: &AuthKey) -> snapctl::Result<()> {
        self.ctx.out.note("Approved.");
        let Some(serial) = self.serial else {
            return Ok(());
        };
        self.state.scanner_mut(serial).auth_key = Some(key.clone());
        if self.ctx.dry_run {
            return Ok(());
        }
        self.state.save(&self.ctx.paths.state_file)
    }

    fn before_profile_change(&mut self, before: &[u8]) -> snapctl::Result<()> {
        self.ctx.profile_backup("own-before-install")(before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_name_is_the_device_name_cut_to_30_characters() {
        assert_eq!(profile_name("desk").unwrap(), "desk");
        let long = "a-very-long-host-name-of-more-than-thirty-chars";
        assert_eq!(profile_name(long).unwrap().chars().count(), MAX_NAME_CHARS);
        assert!(profile_name("  ").is_err());
    }

    #[test]
    fn the_timeout_is_bounded() {
        use crate::cli::Cli;
        use clap::Parser;
        let parse = |t: &str| Cli::try_parse_from(["snapctl", "pair", "--timeout", t]);
        assert!(parse("1").is_ok());
        assert!(parse("3600").is_ok());
        for bad in ["0", "3601", "18446744073709551615"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
