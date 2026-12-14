//! `snapctl info`: `GET device-info` (protocol §5.1).

use anyhow::Result;

use snapctl::api::device::DeviceInfoQuery;

use crate::cli::context::Ctx;
use crate::cli::render::{number, text};

pub fn run(ctx: &Ctx) -> Result<()> {
    let state = ctx.state()?;
    let client = ctx.client(&state)?;
    let info = client.device_info(&DeviceInfoQuery::info())?;
    // --json: the whole reply, parsed and raw sections included.
    ctx.out.result(&info, |info| {
        let s = info.summary();
        format!(
            "model:        {} {}\nfirmware:     {}\nname:         {}\nserial:       {}\n\
             pages total:  {}\nnotify port:  {}",
            text(&s.manufacturer),
            text(&s.model),
            text(&s.firmware),
            text(&s.scanner_name),
            text(&s.serial_number),
            number(s.total_count),
            number(s.notification_if_port),
        )
    })
}
