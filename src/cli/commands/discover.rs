//! `snapctl discover`: UDP discovery (protocol §2).

use std::net::Ipv4Addr;

use anyhow::Result;
use serde::Serialize;

use snapctl::net::discovery::{self, DiscoverOptions};
use snapctl::state::State;
use snapctl::types::{LocalId, MacAddr};

use crate::cli::context::Ctx;
use crate::cli::render::{Selection, yes_no};

#[derive(Serialize)]
struct Found {
    ip: Ipv4Addr,
    product: String,
    serial: String,
    name: String,
    /// The scanner requires a key approved on its panel (protocol §1).
    red_mode: bool,
    /// Another host holds the scanner.
    occupied: Option<bool>,
    selected: Selection,
}

pub fn run(ctx: &Ctx) -> Result<()> {
    let state = State::load(&ctx.paths.state_file)?;
    // Without a state file this host has no ID yet; the all-zero ID matches
    // no selected host.
    let us = state.map_or(LocalId([0; 16]), |s| s.local_id);
    let opts = DiscoverOptions {
        target: ctx.ip_if_known(),
        // The probe's host ID field; the scanner only echoes it.
        host_id: MacAddr::from_slice(&us.as_bytes()[..6]).unwrap_or_default(),
        ..ctx.discover_options()
    };
    let found: Vec<Found> = discovery::discover(&opts)?
        .into_iter()
        .map(|f| {
            let r = f.reply;
            Found {
                ip: match f.from.ip() {
                    std::net::IpAddr::V4(ip) => ip,
                    std::net::IpAddr::V6(_) => r.ip,
                },
                product: r.product_name.trim().to_string(),
                serial: r.serial.trim().to_string(),
                name: r.device_name.trim().to_string(),
                red_mode: r.red_mode(),
                occupied: r.occupied,
                selected: Selection::of(r.selected_id, &us),
            }
        })
        .collect();
    ctx.out.result(&found, |found| {
        if found.is_empty() {
            return "no scanner answered".into();
        }
        found
            .iter()
            .map(|f| {
                format!(
                    "{}  {}  serial {}  name {}  approval required {}  occupied {}  selected {}",
                    f.ip,
                    f.product,
                    f.serial,
                    f.name,
                    yes_no(f.red_mode),
                    f.occupied.map_or("?", yes_no),
                    f.selected,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    })
}
