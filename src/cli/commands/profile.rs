//! `snapctl profile`: this PC's scan profile, which lists it in the touch
//! panel's host list, and network folder profiles (protocol §7).

use std::io::{BufRead, IsTerminal};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;

use snapctl::ops::profile::{self, ProfileChange};
use snapctl::protocol::netfolder::{FolderColor, FolderResolution, FolderSpec, Login, Share};

use super::pair::profile_name;
use super::scan::ColorArg;
use crate::cli::Interrupted;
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
    /// Upload a profile with which the scanner saves PDFs to a network folder
    /// (SMB) by itself: this PC needn't be on. Replaces this PC's profile of
    /// the same name and keeps its others.
    InstallFolder(FolderArgs),
    /// Show this PC's profiles and the scanner's total.
    Show {
        /// Also write the raw reply (a ZIP, or the scanner's JSON answer when
        /// this PC owns none) to this new file, mode 0600. It holds the logins
        /// of network folder profiles; don't share it.
        #[arg(long, value_name = "FILE")]
        save: Option<PathBuf>,
    },
    /// Remove this PC's profiles; the panel stops listing it.
    Remove,
}

#[derive(clap::Args, Debug)]
pub struct FolderArgs {
    /// The shared folder: //HOST/SHARE[/FOLDER].
    pub share: String,
    /// The user for the share.
    #[arg(long)]
    pub user: String,
    /// The user's domain [default: none].
    #[arg(long, default_value = "", hide_default_value = true)]
    pub domain: String,
    /// Read the password from the first line of stdin instead of asking.
    #[arg(long)]
    pub password_stdin: bool,
    /// The name shown on the panel, up to 30 characters.
    #[arg(long, default_value = "Network folder")]
    pub name: String,
    #[arg(long, value_enum, default_value = "auto")]
    pub color: ColorArg,
    /// Resolution of colour and grey pages.
    #[arg(long, value_enum, default_value = "300")]
    pub dpi: FolderDpiArg,
    /// Scan the front sides only.
    #[arg(long)]
    pub simplex: bool,
    /// Keep blank pages.
    #[arg(long)]
    pub keep_blank_pages: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderDpiArg {
    Auto,
    #[value(name = "150")]
    D150,
    #[value(name = "200")]
    D200,
    #[value(name = "300")]
    D300,
}

impl FolderArgs {
    /// Under `--dry-run` nothing is asked or looked up.
    fn spec(&self, dry_run: bool) -> Result<FolderSpec> {
        let share = Share::parse(&self.share)?;
        let mut spec = FolderSpec {
            name: snapctl::protocol::profile::validate_name(&self.name)?,
            address: Ipv4Addr::UNSPECIFIED,
            share,
            login: Login {
                user: self.user.clone(),
                password: "dry-run".into(),
                domain: self.domain.clone(),
            },
            color: match self.color {
                ColorArg::Auto => FolderColor::Auto,
                ColorArg::Color => FolderColor::Color,
                ColorArg::Gray => FolderColor::Gray,
                ColorArg::Bw => FolderColor::Monochrome,
            },
            resolution: match self.dpi {
                FolderDpiArg::Auto => FolderResolution::Auto,
                FolderDpiArg::D150 => FolderResolution::Dpi150,
                FolderDpiArg::D200 => FolderResolution::Dpi200,
                FolderDpiArg::D300 => FolderResolution::Dpi300,
            },
            duplex: !self.simplex,
            skip_blank_pages: !self.keep_blank_pages,
        };
        if !dry_run {
            spec.address = ipv4_of(&spec.share.host)?;
            spec.login.password = self.read_password()?;
        }
        spec.validate()?;
        Ok(spec)
    }

    fn read_password(&self) -> Result<String> {
        if self.password_stdin {
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .context("reading the password from stdin")?;
            return Ok(line.trim_end_matches(['\r', '\n']).to_string());
        }
        if !std::io::stdin().is_terminal() {
            bail!("no terminal to ask for the password: use --password-stdin");
        }
        rpassword::prompt_password(format!("Password of {} on {}: ", self.user, self.share))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::Interrupted => Interrupted.into(),
                _ => anyhow::Error::new(e).context("reading the password"),
            })
    }
}

/// The IPv4 address of `host`; the profile holds it next to the name.
fn ipv4_of(host: &str) -> Result<Ipv4Addr> {
    let ip = (host, 445)
        .to_socket_addrs()
        .with_context(|| format!("looking up {host}"))?
        .find_map(|a| match a.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| anyhow!("{host} has no IPv4 address"))?;
    if ip.is_loopback() || ip.is_unspecified() {
        bail!("{host} is {ip} on this PC, which the scanner can't reach: use its LAN address");
    }
    Ok(ip)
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
        ProfileCommand::InstallFolder(args) => {
            let host = ctx.host_info(&state, None)?;
            let spec = args.spec(ctx.dry_run)?;
            let change = {
                let _critical = ctx.interrupt.critical();
                in_session(&client, key.as_ref(), |s| {
                    profile::install_folder(
                        s,
                        &host,
                        &spec,
                        &mut ctx.profile_backup("own-before-install-folder"),
                    )
                })?
            };
            print_change(ctx, &change, "installed")?;
            if !ctx.dry_run {
                ctx.out.note(format_args!(
                    "Select \"{}\" on the scanner's touch panel to scan to {}.",
                    spec.name, args.share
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_the_scanner_cannot_reach_are_refused() {
        assert_eq!(ipv4_of("192.0.2.7").unwrap(), Ipv4Addr::new(192, 0, 2, 7));
        for host in ["127.0.0.1", "127.0.1.1", "0.0.0.0"] {
            let err = ipv4_of(host).unwrap_err().to_string();
            assert!(err.contains("LAN address"), "{err}");
        }
    }
}
