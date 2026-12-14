//! What every command needs: the files, the scanner's address and pin, and
//! the choice of transport (the pinned HTTPS connection, or under `--dry-run`
//! the simulator printing every request).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use snapctl::api::{Client, Session};
use snapctl::config::{self, Config, Paths};
use snapctl::net::discovery::{self, DiscoverOptions};
use snapctl::ops::HostInfo;
use snapctl::protocol::discovery::{DEFAULT_REPLY_PORT, Reply};
use snapctl::protocol::notification::NOTIFICATION_PORT;
use snapctl::state::{self, ScannerState, State};
use snapctl::transport::Transport;
use snapctl::transport::https::HttpsTransport;
use snapctl::transport::sim::{Recorder, Simulator};
use snapctl::transport::tls::PinPolicy;
use snapctl::types::{AuthKey, MacAddr};

use super::interrupt::Interrupt;
use super::render::Output;

/// The HTTPS port of the scanner's API (protocol §1).
pub const HTTPS_PORT: u16 = 443;

pub struct Ctx<'a> {
    pub out: Output,
    pub dry_run: bool,
    pub paths: Paths,
    pub config: Config,
    pub interrupt: &'a Interrupt,
    ip: Option<Ipv4Addr>,
}

impl<'a> Ctx<'a> {
    pub fn new(
        out: Output,
        dry_run: bool,
        ip: Option<Ipv4Addr>,
        state_dir: Option<&std::path::Path>,
        interrupt: &'a Interrupt,
    ) -> Result<Ctx<'a>> {
        let paths = Paths::resolve(state_dir)?;
        let config = Config::load(&paths.config_file)?;
        Ok(Ctx {
            out,
            dry_run,
            paths,
            config,
            interrupt,
            ip,
        })
    }

    /// The scanner's IPv4 address: `--ip`, else config `ip`.
    pub fn ip(&self) -> Result<Ipv4Addr> {
        self.ip_if_known().ok_or_else(|| {
            anyhow!(
                "no scanner address: pass --ip or set `ip` in {}",
                self.paths.config_file.display()
            )
        })
    }

    pub fn ip_if_known(&self) -> Option<Ipv4Addr> {
        self.ip.or(self.config.ip)
    }

    pub fn https_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(self.ip()?.into(), HTTPS_PORT))
    }

    /// The state for a command that may create it (`pair`, `cert --pin`).
    /// Under `--dry-run` nothing is created: a missing file gives a
    /// throw-away state.
    pub fn state_or_new(&self) -> Result<State> {
        if self.dry_run {
            return Ok(State::load(&self.paths.state_file)?.unwrap_or_default());
        }
        Ok(State::load_or_init(&self.paths.state_file)?)
    }

    /// The state for a command that talks to a paired or pinned scanner.
    /// Live, a missing file means the scanner isn't pinned yet.
    pub fn state(&self) -> Result<State> {
        match State::load(&self.paths.state_file)? {
            Some(state) => Ok(state),
            None if self.dry_run => Ok(State::default()),
            None => Err(snapctl::Error::NotPinned {
                scanner: self.ip()?.to_string(),
            }
            .into()),
        }
    }

    /// Writes the state file; nothing under `--dry-run`.
    pub fn save_state(&self, state: &State) -> Result<()> {
        if !self.dry_run {
            state.save(&self.paths.state_file)?;
        }
        Ok(())
    }

    /// The stored record of the scanner at our address: `(serial, record)`.
    pub fn known<'s>(&self, state: &'s State) -> Option<(&'s str, &'s ScannerState)> {
        self.ip_if_known().and_then(|ip| state.scanner_by_ip(ip))
    }

    pub fn auth_key(&self, state: &State) -> Option<AuthKey> {
        self.known(state).and_then(|(_, s)| s.auth_key.clone())
    }

    /// A client for the scanner's HTTPS API. Live: a connection pinned to the
    /// stored key (an unpinned address is `Error::NotPinned`). `--dry-run`:
    /// the simulator, with each request printed to stdout.
    pub fn client(&self, state: &State) -> Result<Client> {
        let transport: Arc<dyn Transport> = if self.dry_run {
            Arc::new(Recorder::printing(
                Simulator::new(),
                Box::new(std::io::stdout()),
            ))
        } else {
            let ip = self.ip()?;
            let pin = self
                .known(state)
                .and_then(|(_, s)| s.spki_sha256)
                .ok_or_else(|| snapctl::Error::NotPinned {
                    scanner: ip.to_string(),
                })?;
            Arc::new(HttpsTransport::new(
                self.https_addr()?,
                PinPolicy::Pinned(pin),
            ))
        };
        Ok(Client::new(transport, state.local_id).with_cancel(self.interrupt.cancel().clone()))
    }

    /// What this host announces in its connector record (protocol §6.4).
    ///
    /// The connector name is `name`, else config `connector_name`, else the
    /// name stored when pairing, else `snapctl@<hostname>`; the device name is
    /// its part after `@`. Live, the address and MAC are those of the
    /// interface that routes to the scanner; under `--dry-run` they are zero
    /// (no network I/O).
    pub fn host_info(&self, state: &State, name: Option<&str>) -> Result<HostInfo> {
        let stored = self.known(state).map(|(_, s)| s);
        let connector_name = name
            .map(str::to_string)
            .or_else(|| self.config.connector_name.clone())
            .or_else(|| stored.and_then(|s| s.connector_name.clone()))
            .unwrap_or_else(config::default_connector_name);
        let device_name = connector_name
            .split_once('@')
            .map_or(connector_name.as_str(), |(_, host)| host)
            .to_string();
        let notification_port = self
            .config
            .notification_port
            .or_else(|| stored.and_then(|s| s.notification_port))
            .unwrap_or(NOTIFICATION_PORT);
        let (ipv4, mac) = if self.dry_run {
            (Ipv4Addr::UNSPECIFIED, MacAddr::default())
        } else {
            let local = discovery::local_ip_for(self.ip()?)?;
            (local, discovery::local_mac_for(local).unwrap_or_default())
        };
        Ok(HostInfo {
            connector_name,
            device_name,
            ipv4,
            mac,
            notification_port,
        })
    }

    pub fn discover_options(&self) -> DiscoverOptions {
        DiscoverOptions {
            reply_port: self.config.discovery_port.unwrap_or(DEFAULT_REPLY_PORT),
            ..DiscoverOptions::default()
        }
    }

    /// A gentle unicast discovery probe of our scanner (protocol §2.3);
    /// `None` if it didn't answer. Never under `--dry-run`.
    pub fn probe(&self, attempts: u32, timeout: Duration) -> Option<Reply> {
        if self.dry_run {
            return None;
        }
        let ip = self.ip_if_known()?;
        let opts = DiscoverOptions {
            target: Some(ip),
            attempts,
            timeout,
            ..self.discover_options()
        };
        match discovery::discover(&opts) {
            Ok(found) => found
                .into_iter()
                .find(|f| f.from.ip() == IpAddr::V4(ip))
                .map(|f| f.reply),
            Err(e) => {
                tracing::warn!("discovery probe: {e}");
                None
            }
        }
    }

    /// Whether the scanner requires an approved key (RED mode, protocol §1),
    /// from a discovery probe. Assumed on when the probe goes unanswered, and
    /// under `--dry-run`.
    pub fn red_mode(&self) -> bool {
        self.probe(3, Duration::from_secs(3))
            .is_none_or(|r| r.red_mode())
    }

    /// The backup hook of a profile change (architecture §8.3): the earlier
    /// `GET profiles` reply goes to `<state dir>/backup/`. Nothing under
    /// `--dry-run`.
    pub fn profile_backup(
        &self,
        what: &'static str,
    ) -> impl FnMut(&[u8]) -> snapctl::Result<()> + '_ {
        move |before| {
            if self.dry_run {
                return Ok(());
            }
            let path = state::write_profile_backup(&self.paths.state_file, what, before)?;
            tracing::info!("saved the earlier profiles to {}", path.display());
            Ok(())
        }
    }

    /// Where scans go when `-o` isn't given.
    pub fn output_dir(&self) -> Option<PathBuf> {
        self.config.output_dir.clone()
    }
}

/// Runs `f` in a session opened with `key` and closes the session afterwards.
/// `f`'s error wins; a failure to close is reported when `f` succeeded.
pub fn in_session<T>(
    client: &Client,
    key: Option<&AuthKey>,
    f: impl FnOnce(&Session<'_>) -> snapctl::Result<T>,
) -> Result<T> {
    let session = client.open_session(key)?;
    let result = f(&session);
    let closed = session.close();
    match (result, closed) {
        (Ok(v), Ok(())) => Ok(v),
        (Ok(_), Err(e)) => Err(anyhow::Error::from(e).context("closing the session")),
        (Err(e), closed) => {
            if let Err(c) = closed {
                tracing::warn!("closing the session: {c}");
            }
            Err(e.into())
        }
    }
}

/// Writes `bytes` to a new file with mode 0600; refuses to overwrite.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}
