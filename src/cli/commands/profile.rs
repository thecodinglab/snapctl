//! `snapctl profile`: this PC's scan profile, which lists it in the touch
//! panel's host list (protocol §7).

use std::path::PathBuf;

use anyhow::Result;

use snapctl::ops::profile::{self, ProfileChange};

use super::pair::profile_name;
use crate::cli::context::{Ctx, in_session, write_private};
use crate::cli::render::profile_lines;

#[derive(clap::Subcommand, Debug)]
pub enum ProfileCommand {
    /// Upload a profile for this PC, unless it has one.
    Install {
        /// The name shown on the panel, up to 30 characters [default: this
        /// PC's device name].
        #[arg(long)]
        name: Option<String>,
    },
    /// Show this PC's profiles and the scanner's total.
    Show {
        /// Also write the raw reply (a ZIP, or the scanner's JSON answer when
        /// this PC owns none) to this new file, mode 0600.
        #[arg(long, value_name = "FILE")]
        save: Option<PathBuf>,
    },
    /// Remove this PC's profiles; the panel stops listing it.
    Remove,
}

pub fn run(ctx: &Ctx, cmd: &ProfileCommand) -> Result<()> {
    let state = ctx.state()?;
    let client = ctx.client(&state)?;
    let key = ctx.auth_key(&state);
    match cmd {
        ProfileCommand::Install { name } => {
            let host = ctx.host_info(&state, None)?;
            let name = match name {
                Some(n) => snapctl::protocol::profile::validate_name(n)?,
                None => profile_name(&host.device_name)?,
            };
            let change = {
                let _critical = ctx.interrupt.critical();
                in_session(&client, key.as_ref(), |s| {
                    profile::install(
                        s,
                        &host,
                        &name,
                        &mut ctx.profile_backup("own-before-install"),
                    )
                })?
            };
            print_change(ctx, &change, "installed")?;
            if change.applied && !ctx.dry_run {
                ctx.out.note(format_args!(
                    "Select \"{name}\" on the scanner's touch panel to scan from this PC."
                ));
            }
            Ok(())
        }
        ProfileCommand::Remove => {
            let host = ctx.host_info(&state, None)?;
            let change = {
                let _critical = ctx.interrupt.critical();
                in_session(&client, key.as_ref(), |s| {
                    profile::remove(s, &host, &mut ctx.profile_backup("own-before-remove"))
                })?
            };
            print_change(ctx, &change, "removed")
        }
        ProfileCommand::Show { save } => {
            let listing = {
                let _critical = ctx.interrupt.critical();
                in_session(&client, key.as_ref(), profile::show)?
            };
            if let Some(path) = save
                && !ctx.dry_run
            {
                write_private(path, &listing.raw)?;
            }
            ctx.out.result(&listing, |l| {
                format!(
                    "the scanner holds {} profile(s), {} of them this PC's{}",
                    l.total,
                    l.own.len(),
                    profile_lines(&l.own)
                )
            })
        }
    }
}

fn print_change(ctx: &Ctx, change: &ProfileChange, verb: &str) -> Result<()> {
    ctx.out.result(change, |c| {
        let head = if c.applied {
            format!(
                "profile {verb}: this PC now owns {} profile(s); the scanner holds {} (was {})",
                c.own_after, c.total_after, c.total_before
            )
        } else {
            format!(
                "nothing to do: this PC owns {} profile(s); the scanner holds {}",
                c.own_before, c.total_before
            )
        };
        format!("{head}{}", profile_lines(&c.profiles))
    })
}
