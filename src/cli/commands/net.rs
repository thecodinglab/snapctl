//! `snapctl net`: `GET network-config` (protocol §5.3).

use anyhow::Result;

use crate::cli::context::Ctx;
use crate::cli::render::{number, text};

#[derive(clap::Args, Debug)]
pub struct NetArgs {
    /// Include the `security` section (Wi-Fi security settings) in --json.
    #[arg(long)]
    pub security: bool,
}

pub fn run(ctx: &Ctx, args: &NetArgs) -> Result<()> {
    let state = ctx.state()?;
    let client = ctx.client(&state)?;
    let net = client.network_config(args.security)?;
    // --json: the whole reply.
    ctx.out.result(&net, |net| {
        let s = net.summary();
        format!(
            "address:  {}/{}\ngateway:  {}\nssid:     {}\nsignal:   {} dBm\nntp mode: {}",
            text(&s.ipv4_address),
            text(&s.netmask),
            text(&s.gateway),
            text(&s.ssid),
            number(s.signal_dbm),
            number(s.ntp_mode),
        )
    })
}
