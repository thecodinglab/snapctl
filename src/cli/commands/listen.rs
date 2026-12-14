//! `snapctl listen`: scan each time the scanner's scan button is pressed.
//!
//! By default the button is read from `GET hardware-status` once a second
//! (protocol §13.2): a rising scan-button bit is a press, and the first
//! reading only sets the baseline. With `--udp` the scanner's notification
//! datagrams are used instead (protocol §13.1); they reach this PC only if
//! the notification port is open to the scanner, and not across networks
//! that don't forward them.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;

use snapctl::net::listen::{self, HwPoller, Listener};
use snapctl::protocol::discovery::KEY_SSNR;
use snapctl::protocol::hw_status::HwFlags;
use snapctl::protocol::notification::{Command as Notified, NOTIFICATION_PORT};

use super::scan::{ScanArgs, scan_once};
use crate::cli::context::Ctx;
use crate::cli::was_interrupted;

/// How long to wait before reading the status again after a failed read.
const RETRY_AFTER: Duration = Duration::from_secs(5);

#[derive(clap::Args, Debug)]
pub struct ListenArgs {
    /// Wait for the scanner's UDP notifications instead of polling its
    /// status. Needs UDP traffic from the scanner to the notification port
    /// (default 55265) let through.
    #[arg(long)]
    pub udp: bool,
    /// Run this program after each scan, with the first output file as its
    /// only argument (no shell).
    #[arg(long, value_name = "PROGRAM")]
    pub exec: Option<String>,
    #[command(flatten)]
    pub scan: ScanArgs,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event<'a> {
    Listening {
        how: String,
    },
    Notified {
        command: Notified,
    },
    Scanned {
        files: &'a [std::path::PathBuf],
        pages: u32,
    },
    ScanFailed {
        error: String,
    },
}

pub fn run(ctx: &Ctx, args: &ListenArgs) -> Result<()> {
    if ctx.dry_run {
        // One simulated button press.
        scan_once(ctx, &args.scan)?;
        return Ok(());
    }
    let state = ctx.state()?;
    if args.udp {
        let port = ctx.config.notification_port.unwrap_or(NOTIFICATION_PORT);
        let mut listener = Listener::bind(
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
            KEY_SSNR,
            state.local_id,
        )?;
        listener.only_from(Some(IpAddr::V4(ctx.ip()?)));
        announce(
            ctx,
            format!("UDP notifications on {}", listener.local_addr()?),
        )?;
        loop {
            let Some(event) = listener.recv(None)? else {
                continue;
            };
            notified(ctx, args, event.notification.command)?;
        }
    } else {
        let client = ctx.client(&state)?;
        let mut poller = HwPoller::new(false);
        announce(ctx, "the scanner's status, once a second".to_string())?;
        loop {
            let flags = read_status(ctx, || client.hardware_status().map(|hw| hw.flags()))?;
            for command in poller.observe(&flags) {
                notified(ctx, args, command)?;
            }
            std::thread::sleep(listen::MIN_POLL_INTERVAL);
        }
    }
}

fn notified(ctx: &Ctx, args: &ListenArgs, command: Notified) -> Result<()> {
    ctx.out
        .event(&Event::Notified { command }, |_| match command {
            Notified::Scan => "scan button pressed".to_string(),
            other => format!("scanner notification: {other:?}"),
        })?;
    match command {
        Notified::Scan => on_press(ctx, args),
        Notified::ReleaseEnforced | Notified::ScanTimeout => {
            ctx.out.note("The scanner released this PC.");
            Ok(())
        }
        _ => Ok(()),
    }
}

fn announce(ctx: &Ctx, how: String) -> Result<()> {
    ctx.out.event(&Event::Listening { how: how.clone() }, |_| {
        format!("waiting for the scan button ({how}); Ctrl-C to stop")
    })
}

/// One status reading; failures the next reading may not have (the scanner
/// asleep or out of reach) are retried until one succeeds.
fn read_status(ctx: &Ctx, read: impl Fn() -> snapctl::Result<HwFlags>) -> snapctl::Result<HwFlags> {
    let mut failing = false;
    loop {
        match read() {
            Ok(flags) => {
                if failing {
                    ctx.out.note("The scanner answers again.");
                }
                return Ok(flags);
            }
            Err(
                e @ (snapctl::Error::PinMismatch { .. }
                | snapctl::Error::NotPinned { .. }
                | snapctl::Error::Tls(_)
                | snapctl::Error::State(_)),
            ) => return Err(e),
            Err(e) => {
                if !failing {
                    ctx.out.note(format_args!(
                        "snapctl: reading the scanner's status: {e}; retrying"
                    ));
                    failing = true;
                }
                std::thread::sleep(RETRY_AFTER);
            }
        }
    }
}

/// A scan for one button press, then `--exec`. A failed scan is reported and
/// listening goes on; an interrupted one ends it.
fn on_press(ctx: &Ctx, args: &ListenArgs) -> Result<()> {
    let scanned = match scan_once(ctx, &args.scan) {
        Ok(s) => s,
        Err(e) if was_interrupted(&e) => return Err(e),
        Err(e) => {
            let error = format!("{e:#}");
            let human = format!("snapctl: scan failed: {error}");
            return ctx.out.event(&Event::ScanFailed { error }, |_| human);
        }
    };
    ctx.out.event(
        &Event::Scanned {
            files: &scanned.files,
            pages: scanned.pages,
        },
        |_| {
            scanned
                .files
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("\n")
        },
    )?;
    if let (Some(program), Some(first)) = (&args.exec, scanned.files.first()) {
        match Command::new(program).arg(first).status() {
            Ok(status) if !status.success() => {
                ctx.out
                    .note(format_args!("snapctl: {program} exited with {status}"));
            }
            Ok(_) => {}
            Err(e) => ctx
                .out
                .note(format_args!("snapctl: running {program}: {e}")),
        }
    }
    Ok(())
}
