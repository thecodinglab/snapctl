//! The `snapctl` command line (architecture §12).
//!
//! `run` dispatches a parsed [`Cli`] to its command; `main` adds logging, the
//! Ctrl-C handler and the exit code: 0 on success, 1 on an error, 2 for a
//! usage error, 130 when interrupted.

mod commands;
mod context;
mod interrupt;
mod pages;
mod render;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, CommandFactory, Parser, Subcommand};

use self::commands::{
    cert::CertArgs, listen::ListenArgs, net::NetArgs, pair::PairArgs, profile::ProfileCommand,
    scan::ScanArgs, status::StatusArgs,
};
use self::context::Ctx;
use self::interrupt::{EXIT_INTERRUPTED, Interrupt};
use self::render::Output;

/// Drive a Ricoh/PFU ScanSnap iX2500 over Wi-Fi.
///
/// First-time setup: `snapctl --ip <scanner> pair`, approve this PC on the
/// scanner's touch panel, then select it there. After that, `snapctl scan`.
#[derive(Parser, Debug)]
#[command(name = "snapctl", version, about, long_about)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

const GLOBAL: &str = "Global options";

#[derive(Args, Debug)]
pub struct Global {
    /// The scanner's IPv4 address [default: config `ip`].
    #[arg(long, global = true, value_name = "IPV4", help_heading = GLOBAL)]
    pub ip: Option<Ipv4Addr>,
    /// Keep config.toml, state.json and backups in this directory instead of
    /// the XDG config and state directories.
    #[arg(long, global = true, value_name = "DIR", help_heading = GLOBAL)]
    pub state_dir: Option<PathBuf>,
    /// Log more to stderr: -v requests and decisions, -vv every request in
    /// full (secrets redacted). SNAPCTL_LOG overrides.
    #[arg(short, long, global = true, action = clap::ArgAction::Count, help_heading = GLOBAL)]
    pub verbose: u8,
    /// Print results as JSON.
    #[arg(long, global = true, help_heading = GLOBAL)]
    pub json: bool,
    /// Print the requests a command would send instead of sending them; the
    /// replies come from a built-in simulator. No network access, no files
    /// written.
    #[arg(long, global = true, help_heading = GLOBAL)]
    pub dry_run: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Find scanners on the network (UDP; unicast to the scanner's address if
    /// known, else broadcast).
    Discover,
    /// Show the scanner's TLS certificate, and pin its key.
    Cert(CertArgs),
    /// Show the scanner's model, firmware, serial number and page counter.
    Info,
    /// Show the scanner's sensors, lock and selected host.
    Status(StatusArgs),
    /// Show the scanner's network configuration.
    Net(NetArgs),
    /// Pair this PC with the scanner: approval on the touch panel, connector
    /// registration and the profile that lists this PC on the panel.
    Pair(PairArgs),
    /// Remove this PC's connector from the scanner.
    Unpair,
    /// Manage this PC's scan profile on the scanner.
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Scan the documents in the feeder.
    Scan(ScanArgs),
    /// Wait for the scanner's scan button and scan each time it is pressed.
    Listen(ListenArgs),
}

/// Marks an error as an interruption by the user (exit code 130).
#[derive(Debug, thiserror::Error)]
#[error("interrupted")]
pub struct Interrupted;

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.global.verbose);
    let interrupt = Interrupt::install();
    match run(cli, &interrupt) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if let Some(usage) = e.downcast_ref::<clap::Error>() {
                usage.exit();
            }
            eprintln!("snapctl: {e:#}");
            if let Some(hint) = hint(&e) {
                eprintln!("hint: {hint}");
            }
            if was_interrupted(&e) {
                ExitCode::from(EXIT_INTERRUPTED)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

pub fn run(cli: Cli, interrupt: &Interrupt) -> Result<()> {
    let g = cli.global;
    if g.dry_run && matches!(cli.command, Command::Discover | Command::Cert(_)) {
        return Err(Cli::command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                "--dry-run applies to the HTTPS API; `discover` and `cert` have nothing to simulate",
            )
            .into());
    }
    let ctx = Ctx::new(
        Output::new(g.json, g.dry_run),
        g.dry_run,
        g.ip,
        g.state_dir.as_deref(),
        interrupt,
    )?;
    match cli.command {
        Command::Discover => commands::discover::run(&ctx),
        Command::Cert(args) => commands::cert::run(&ctx, &args),
        Command::Info => commands::info::run(&ctx),
        Command::Status(args) => commands::status::run(&ctx, &args),
        Command::Net(args) => commands::net::run(&ctx, &args),
        Command::Pair(args) => commands::pair::run(&ctx, &args),
        Command::Unpair => commands::pair::unpair(&ctx),
        Command::Profile(cmd) => commands::profile::run(&ctx, &cmd),
        Command::Scan(args) => commands::scan::run(&ctx, &args),
        Command::Listen(args) => commands::listen::run(&ctx, &args),
    }
}

fn init_tracing(verbose: u8) {
    let default = match verbose {
        0 => "warn",
        1 => "snapctl=debug",
        _ => "snapctl=trace",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_env("SNAPCTL_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
}

fn library_error(e: &anyhow::Error) -> Option<&snapctl::Error> {
    e.chain().find_map(|c| c.downcast_ref::<snapctl::Error>())
}

pub(crate) fn was_interrupted(e: &anyhow::Error) -> bool {
    // `downcast_ref` also finds an `Interrupted` added with `.context()`.
    e.downcast_ref::<Interrupted>().is_some()
        || e.chain().any(|c| c.is::<Interrupted>())
        || matches!(library_error(e), Some(snapctl::Error::Cancelled))
}

/// A next step for errors whose text doesn't say it already.
fn hint(e: &anyhow::Error) -> Option<&'static str> {
    match library_error(e)? {
        snapctl::Error::Connect { .. } | snapctl::Error::Timeout(_) => Some(
            "check that the scanner is switched on and on the network; `snapctl discover` \
             shows whether it answers",
        ),
        snapctl::Error::Sense(_) => {
            Some("clear the paper path and check the scanner's touch panel, then scan again")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> std::result::Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("snapctl").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_command_parses() {
        for args in [
            &["discover"][..],
            &["cert"],
            &["cert", "--pin"],
            &["cert", "--repin"],
            &["info"],
            &["status"],
            &["status", "--watch", "--interval", "5"],
            &["net", "--security"],
            &["pair"],
            &[
                "pair",
                "--name",
                "me@desk",
                "--timeout",
                "60",
                "--reapprove",
            ],
            &["unpair"],
            &["profile", "install", "--name", "Desk"],
            &["profile", "show", "--save", "/tmp/p.zip"],
            &["profile", "remove"],
            &[
                "scan", "-o", "x.pdf", "--duplex", "--color", "gray", "--dpi", "200",
            ],
            &[
                "scan",
                "--format",
                "jpeg",
                "--rotate",
                "270",
                "--auto-rotate",
            ],
            &["listen", "--udp", "--exec", "notify-send", "--duplex"],
            &["--ip", "192.0.2.1", "--json", "-vv", "--dry-run", "info"],
            &["info", "--ip", "192.0.2.1", "--state-dir", "/tmp/s"],
        ] {
            parse(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
    }

    #[test]
    fn bad_arguments_are_usage_errors() {
        for args in [
            &["approve"][..],
            &["probe-session"],
            &["pair", "--select"],
            &["cert", "--pin", "--repin"],
            &["scan", "--rotate", "45"],
            &["scan", "--dpi", "600"],
            &["scan", "--color", "sepia"],
            &["status", "--interval", "0"],
            &["profile"],
            &["--ip", "scanner.local", "info"],
        ] {
            let e = parse(args).expect_err(&format!("{args:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn dry_run_is_refused_for_discover_and_cert() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().to_str().unwrap();
        for cmd in ["discover", "cert"] {
            let cli = parse(&["--dry-run", "--state-dir", state_dir, cmd]).unwrap();
            let e = run(cli, &Interrupt::default()).unwrap_err();
            let usage = e.downcast_ref::<clap::Error>().expect("a usage error");
            assert_eq!(usage.exit_code(), 2);
        }
    }

    #[test]
    fn interruptions_are_recognised_through_context() {
        let e = anyhow::Error::from(snapctl::Error::Cancelled).context("pairing");
        assert!(was_interrupted(&e));
        let e = anyhow::Error::from(Interrupted).context("saved 2 page(s)");
        assert!(was_interrupted(&e));
        let e = anyhow::Error::from(snapctl::Error::Busy);
        assert!(!was_interrupted(&e));
    }

    /// Every command that uses the HTTPS API runs under `--dry-run` against
    /// the simulator, without a state file and without creating one. The
    /// address is a documentation address: a real connection attempt would
    /// fail the test with a timeout.
    #[test]
    fn dry_runs_create_no_files() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().to_str().unwrap();
        for args in [
            &["info"][..],
            &["status"],
            &["net", "--security"],
            &["pair"],
            &["pair", "--reapprove"],
            &["unpair"],
            &["profile", "install"],
            &["profile", "show", "--save", "never-written.zip"],
            &["profile", "remove"],
            &["scan", "--color", "color", "--dpi", "300"],
            &[
                "scan",
                "--duplex",
                "--format",
                "jpeg",
                "-o",
                "never-written",
            ],
            &["listen"],
            &["listen", "--udp"],
        ] {
            let mut argv = vec!["--dry-run", "--state-dir", state_dir, "--ip", "192.0.2.1"];
            argv.extend_from_slice(args);
            let cli = parse(&argv).unwrap();
            run(cli, &Interrupt::default()).unwrap_or_else(|e| panic!("{args:?}: {e:#}"));
            let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
            assert!(entries.is_empty(), "{args:?} created {entries:?}");
            assert!(!std::path::Path::new("never-written.zip").exists());
            assert!(!std::path::Path::new("never-written-001.jpg").exists());
        }
    }
}
