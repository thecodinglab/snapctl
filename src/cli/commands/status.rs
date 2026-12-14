//! `snapctl status`: `GET hardware-status` (protocol §5.2) and one discovery
//! probe (protocol §2.2).

use std::time::Duration;

use anyhow::Result;
use serde::Serialize;

use snapctl::protocol::hw_status::HwFlags;

use crate::cli::context::Ctx;
use crate::cli::render::{Selection, yes_no};

#[derive(clap::Args, Debug)]
pub struct StatusArgs {
    /// Repeat until interrupted.
    #[arg(long)]
    pub watch: bool,
    /// Seconds between readings with --watch.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..))]
    pub interval: u64,
}

#[derive(Serialize)]
struct Status {
    flags: HwFlags,
    /// The host selected on the panel (bytes 24..39). Who holds the lock is
    /// not reported.
    selected: Selection,
    /// `None` if the discovery probe went unanswered (or under --dry-run).
    discovery: Option<DiscoveryState>,
}

#[derive(Serialize)]
struct DiscoveryState {
    occupied: Option<bool>,
    red_mode: bool,
    red_flags: Option<u8>,
    selected: Selection,
}

pub fn run(ctx: &Ctx, args: &StatusArgs) -> Result<()> {
    let state = ctx.state()?;
    let client = ctx.client(&state)?;
    let us = state.local_id;
    loop {
        let hw = client.hardware_status()?;
        let discovery = ctx
            .probe(2, Duration::from_millis(1500))
            .map(|r| DiscoveryState {
                occupied: r.occupied,
                red_mode: r.red_mode(),
                red_flags: r.red_flags,
                selected: Selection::of(r.selected_id, &us),
            });
        let status = Status {
            flags: hw.flags(),
            selected: hw.selection(&us).into(),
            discovery,
        };
        if args.watch && !ctx.dry_run {
            ctx.out.event(&status, human)?;
            std::thread::sleep(Duration::from_secs(args.interval));
        } else {
            return ctx.out.result(&status, human);
        }
    }
}

fn human(s: &Status) -> String {
    let f = &s.flags;
    let mut out = format!(
        "paper {}  cover {}  locked {}  asleep {}  selected {}",
        if f.hopper_empty { "none" } else { "loaded" },
        if f.adf_cover_open { "open" } else { "closed" },
        yes_no(f.locked),
        yes_no(f.sleep),
        s.selected,
    );
    match &s.discovery {
        Some(d) => out.push_str(&format!(
            "\noccupied {}  approval required {}",
            d.occupied.map_or("?", yes_no),
            yes_no(d.red_mode),
        )),
        None => out.push_str("\n(no discovery reply)"),
    }
    out
}
