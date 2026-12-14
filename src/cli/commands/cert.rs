//! `snapctl cert`: the scanner's TLS certificate and its pin (protocol §3.1).
//!
//! The scanner's certificate is self-signed and carries no usable name, so it
//! is trusted on first use: the SHA-256 of its public key (SPKI) is stored
//! per scanner serial and every later connection must present that key.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use serde::Serialize;

use snapctl::api::Client;
use snapctl::api::device::DeviceInfoQuery;
use snapctl::state::State;
use snapctl::transport::https::{DEFAULT_TIMEOUT, HttpsTransport};
use snapctl::transport::tls::{self, CertInfo, PinPolicy};

use crate::cli::context::Ctx;

#[derive(clap::Args, Debug)]
pub struct CertArgs {
    /// Store the certificate's key for this scanner, if none is stored yet.
    #[arg(long, conflicts_with = "repin")]
    pub pin: bool,
    /// Replace the stored key, after a legitimate change (firmware update,
    /// factory reset).
    #[arg(long)]
    pub repin: bool,
}

#[derive(Serialize)]
struct CertOut<'a> {
    #[serde(flatten)]
    cert: &'a CertInfo,
    /// Set when the key was stored by this run.
    pinned_for: Option<&'a str>,
}

pub fn run(ctx: &Ctx, args: &CertArgs) -> Result<()> {
    let ip = ctx.ip()?;
    let addr = ctx.https_addr()?;
    let (cert, serial) = if args.pin || args.repin {
        let mut state = ctx.state_or_new()?;
        let pinned = pin(ctx, &mut state, ip, args.repin)?;
        (pinned.cert, Some(pinned.serial))
    } else {
        (tls::fetch_certificate(addr, DEFAULT_TIMEOUT)?, None)
    };
    let out = CertOut {
        cert: &cert,
        pinned_for: serial.as_deref(),
    };
    ctx.out.result(&out, |o| {
        let c = o.cert;
        let mut s = format!(
            "subject:      {}\nissuer:       {}\nvalid:        {} .. {}\nkey:          {}{}\n\
             SPKI SHA-256: {}\ncert SHA-256: {}",
            c.subject,
            c.issuer,
            c.not_before,
            c.not_after,
            c.key_algorithm,
            if c.has_san { "" } else { " (no SAN)" },
            c.spki_sha256,
            c.cert_sha256
        );
        if let Some(serial) = o.pinned_for {
            s.push_str(&format!("\npinned for scanner {serial} at {ip}"));
        }
        s
    })
}

pub struct Pinned {
    pub serial: String,
    pub cert: CertInfo,
}

/// Pins the key of the scanner at `ip` and records the address: a TLS
/// handshake for the key, then `GET device-info` over a connection pinned to
/// that key for the serial number. A different key already stored for the
/// serial is an error unless `replace`. Saves the state.
pub fn pin(ctx: &Ctx, state: &mut State, ip: Ipv4Addr, replace: bool) -> Result<Pinned> {
    let addr = SocketAddr::new(ip.into(), crate::cli::context::HTTPS_PORT);
    let cert = tls::fetch_certificate(addr, DEFAULT_TIMEOUT)?;
    let transport = HttpsTransport::new(addr, PinPolicy::Pinned(cert.spki_sha256));
    let client = Client::new(Arc::new(transport), state.local_id)
        .with_cancel(ctx.interrupt.cancel().clone());
    let serial = client
        .device_info(&DeviceInfoQuery::info())?
        .summary()
        .serial_number
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("the scanner at {ip} reports no serial number"))?;
    let entry = state.scanner_mut(&serial);
    if let Some(old) = entry.spki_sha256
        && old != cert.spki_sha256
        && !replace
    {
        bail!(snapctl::Error::PinMismatch {
            scanner: serial,
            pinned: old,
            presented: cert.spki_sha256,
        });
    }
    entry.spki_sha256 = Some(cert.spki_sha256);
    entry.cert_sha256 = Some(cert.cert_sha256);
    state.set_last_ip(&serial, ip);
    ctx.save_state(state)?;
    Ok(Pinned { serial, cert })
}
