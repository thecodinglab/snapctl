//! Waiting for scan triggers (protocol §13).
//!
//! - [`Listener`]: the UDP socket for notifications (protocol §13.1), with
//!   source, key and target filtering and [`Dedup`]. Binding a port sends
//!   nothing to the scanner.
//! - [`HwPoller`] and [`poll_hw_status`]: the polling alternative (protocol
//!   §13.2), which turns successive `hardware-status` readings into the same
//!   [`Command`]s by edge detection, never faster than once a second.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::error::Result;
use crate::protocol::hw_status::HwFlags;
use crate::protocol::notification::{Command, Notification};
use crate::types::LocalId;

/// The window in which a repeated command is dropped (protocol §13.1).
pub const DEDUP_WINDOW: Duration = Duration::from_secs(2);
/// The polling period: 1 s, as between batches (protocol §9.3), and
/// never faster.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Drops a notification with the same command from the same scanner as one
/// accepted at most `window` ago. The window is per command and counts from
/// the last *accepted* notification; the sequence id is not compared, so a
/// retransmission and a second press within the window are both dropped.
#[derive(Debug)]
pub struct Dedup {
    window: Duration,
    last: HashMap<(Command, Ipv4Addr), Instant>,
}

impl Dedup {
    pub fn new(window: Duration) -> Dedup {
        Dedup {
            window,
            last: HashMap::new(),
        }
    }

    /// True if `n` should be handled; records it.
    pub fn accept(&mut self, n: &Notification, now: Instant) -> bool {
        let key = (n.command, n.scanner_ip);
        if let Some(&prev) = self.last.get(&key) {
            // A clock that went backwards counts as "within the window".
            if now.saturating_duration_since(prev) <= self.window {
                return false;
            }
        }
        self.last.insert(key, now);
        true
    }
}

/// What the listener delivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub from: SocketAddr,
    pub notification: Notification,
}

/// A bound UDP socket with filtering and de-duplication.
pub struct Listener {
    socket: UdpSocket,
    key: [u8; 4],
    us: LocalId,
    dedup: Dedup,
    only_from: Option<IpAddr>,
}

impl Listener {
    /// Binds `bind` (usually `0.0.0.0:55265`). Datagrams with another `key`,
    /// for another host, or repeated within [`DEDUP_WINDOW`] are dropped
    /// (logged at debug).
    pub fn bind(bind: SocketAddr, key: [u8; 4], us: LocalId) -> Result<Listener> {
        let socket = UdpSocket::bind(bind)?;
        Ok(Listener {
            socket,
            key,
            us,
            dedup: Dedup::new(DEDUP_WINDOW),
            only_from: None,
        })
    }

    /// Accept datagrams only from this address (the scanner's), or from anyone
    /// (`None`, the default).
    pub fn only_from(&mut self, ip: Option<IpAddr>) {
        self.only_from = ip;
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    /// Waits up to `timeout` (`None` = forever) for the next accepted
    /// notification; `Ok(None)` on timeout. Malformed datagrams are skipped.
    pub fn recv(&mut self, timeout: Option<Duration>) -> Result<Option<Event>> {
        let deadline = timeout.map(|t| Instant::now() + t);
        // Larger than a notification, so oversized datagrams are seen as such.
        let mut buf = [0u8; 2048];
        loop {
            let wait = match deadline {
                None => None,
                Some(d) => match d.checked_duration_since(Instant::now()) {
                    Some(left) if !left.is_zero() => Some(left),
                    _ => return Ok(None),
                },
            };
            self.socket.set_read_timeout(wait)?;
            let (n, from) = match self.socket.recv_from(&mut buf) {
                Ok(r) => r,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if let Some(ip) = self.only_from
                && from.ip() != ip
            {
                tracing::debug!(%from, "notification from an unexpected source, dropped");
                continue;
            }
            let notification = match Notification::parse(&buf[..n]) {
                Ok(t) => t,
                Err(e) => {
                    tracing::debug!(%from, len = n, "malformed notification dropped: {e}");
                    continue;
                }
            };
            if notification.key != self.key {
                tracing::debug!(%from, key = ?notification.key, "notification with another key dropped");
                continue;
            }
            if !notification.is_for(&self.us) {
                tracing::debug!(%from, command = ?notification.command, "notification for another host dropped");
                continue;
            }
            if !self.dedup.accept(&notification, Instant::now()) {
                tracing::debug!(%from, command = ?notification.command, "repeated notification dropped");
                continue;
            }
            tracing::debug!(
                %from,
                command = ?notification.command,
                sequence = notification.sequence,
                mac = %notification.scanner_mac.redacted(),
                "notification accepted"
            );
            return Ok(Some(Event { from, notification }));
        }
    }
}

/// Edge detection over `hardware-status` readings (protocol §13.2):
///
/// - scan button (byte 4 0x01) or long press (0x20) going on → [`Command::Scan`];
/// - with `paper_insert_is_scan`, the hopper-empty bit (byte 3 0x80) clearing
///   (paper inserted) → [`Command::Scan`];
/// - end-scan pressed (byte 14 0x40) going on → [`Command::EndScan`];
/// - cancel pressed (byte 14 0x08) going on → [`Command::Cancel`].
///
/// The first reading only sets the baseline, so a button already held or
/// paper already loaded at start-up doesn't fire.
#[derive(Clone, Debug, Default)]
pub struct HwPoller {
    paper_insert_is_scan: bool,
    last: Option<HwFlags>,
}

impl HwPoller {
    pub fn new(paper_insert_is_scan: bool) -> HwPoller {
        HwPoller {
            paper_insert_is_scan,
            last: None,
        }
    }

    /// Feeds one reading; returns the commands it implies, in the order
    /// cancel, end, scan (at most one of each).
    pub fn observe(&mut self, now: &HwFlags) -> Vec<Command> {
        let Some(prev) = self.last.replace(now.clone()) else {
            return Vec::new();
        };
        let rose = |p: bool, n: bool| !p && n;
        let mut out = Vec::new();
        if rose(prev.cancel_pressed, now.cancel_pressed) {
            out.push(Command::Cancel);
        }
        if rose(prev.end_scan_pressed, now.end_scan_pressed) {
            out.push(Command::EndScan);
        }
        let button = rose(prev.scan_button, now.scan_button)
            || rose(prev.scan_button_long, now.scan_button_long);
        let paper = self.paper_insert_is_scan && prev.hopper_empty && !now.hopper_empty;
        if button || paper {
            out.push(Command::Scan);
        }
        out
    }
}

/// Runs the polling loop: `fetch` a reading, feed it to `poller`, hand each
/// command to `on_trigger`, `sleep` for `interval` (at least
/// [`MIN_POLL_INTERVAL`]), repeat. Stops when `on_trigger` returns
/// `Ok(false)`; errors from `fetch` or `on_trigger` end the loop.
pub fn poll_hw_status(
    poller: &mut HwPoller,
    interval: Duration,
    fetch: &mut dyn FnMut() -> Result<HwFlags>,
    sleep: &mut dyn FnMut(Duration),
    on_trigger: &mut dyn FnMut(Command) -> Result<bool>,
) -> Result<()> {
    let period = interval.max(MIN_POLL_INTERVAL);
    loop {
        let flags = fetch()?;
        for cmd in poller.observe(&flags) {
            if !on_trigger(cmd)? {
                return Ok(());
            }
        }
        sleep(period);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::protocol::discovery::KEY_SSNR;
    use crate::protocol::notification::tests::{OTHER, US, datagram};
    use crate::types::MacAddr;

    const SCANNER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn notification(cmd: Command, seq: u8) -> Notification {
        Notification {
            key: KEY_SSNR,
            command: cmd,
            sensor: 0,
            sequence: seq,
            scanner_ip: SCANNER,
            scanner_mac: MacAddr([2, 0, 0x5E, 0, 0, 1]),
            origin: 0,
            target: None,
        }
    }

    #[test]
    fn dedup_timing() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut d = Dedup::new(DEDUP_WINDOW);
        let scan = notification(Command::Scan, 1);
        assert!(d.accept(&scan, t0));
        assert!(!d.accept(&scan, t0 + ms(10)));
        assert!(!d.accept(&notification(Command::Scan, 2), t0 + ms(1500)));
        // Exactly 2 s is still inside.
        assert!(!d.accept(&scan, t0 + ms(2000)));
        assert!(d.accept(&notification(Command::Cancel, 3), t0 + ms(100)));
        // Drops don't extend the window.
        assert!(d.accept(&scan, t0 + ms(2001)));
        assert!(!d.accept(&scan, t0 + ms(3000)));
        let mut other = notification(Command::Scan, 1);
        other.scanner_ip = Ipv4Addr::new(192, 0, 2, 11);
        assert!(d.accept(&other, t0 + ms(3000)));
        assert!(!d.accept(&scan, t0));
    }

    fn listener() -> (Listener, UdpSocket, SocketAddr) {
        let l = Listener::bind("127.0.0.1:0".parse().unwrap(), KEY_SSNR, US).unwrap();
        let addr = l.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        (l, tx, addr)
    }

    #[test]
    fn listener_filters_and_delivers() {
        let (mut l, tx, addr) = listener();
        tx.send_to(b"hello", addr).unwrap();
        let mut wrong_key = datagram(1, 1, None);
        wrong_key[4..8].copy_from_slice(b"VENS");
        tx.send_to(&wrong_key, addr).unwrap();
        tx.send_to(&datagram(1, 1, Some(&OTHER)), addr).unwrap();
        tx.send_to(&datagram(1, 2, Some(&US)), addr).unwrap();
        tx.send_to(&datagram(1, 2, Some(&US)), addr).unwrap();
        tx.send_to(&datagram(33, 3, None), addr).unwrap();

        let ev = l.recv(Some(Duration::from_secs(5))).unwrap().unwrap();
        assert_eq!(ev.notification.command, Command::Scan);
        assert_eq!(ev.notification.sequence, 2);
        assert_eq!(ev.from, tx.local_addr().unwrap());
        let ev = l.recv(Some(Duration::from_secs(5))).unwrap().unwrap();
        assert_eq!(ev.notification.command, Command::Available);
        assert_eq!(l.recv(Some(Duration::from_millis(50))).unwrap(), None);
    }

    #[test]
    fn listener_times_out() {
        let (mut l, _tx, _) = listener();
        let start = Instant::now();
        assert_eq!(l.recv(Some(Duration::from_millis(100))).unwrap(), None);
        assert!(start.elapsed() >= Duration::from_millis(100));
        assert_eq!(l.recv(Some(Duration::ZERO)).unwrap(), None);
    }

    #[test]
    fn listener_source_filter() {
        let (mut l, tx, addr) = listener();
        l.only_from(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
        tx.send_to(&datagram(1, 1, None), addr).unwrap();
        assert_eq!(l.recv(Some(Duration::from_millis(100))).unwrap(), None);
        l.only_from(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        tx.send_to(&datagram(2, 1, Some(&US)), addr).unwrap();
        let ev = l.recv(Some(Duration::from_secs(5))).unwrap().unwrap();
        assert_eq!(ev.notification.command, Command::EndScan);
    }

    fn flags(f: impl FnOnce(&mut HwFlags)) -> HwFlags {
        let mut h = HwFlags {
            hopper_empty: true,
            ..HwFlags::default()
        };
        f(&mut h);
        h
    }

    #[test]
    fn poller_edges() {
        let mut p = HwPoller::new(false);
        // Baseline: a button already held fires nothing.
        assert!(p.observe(&flags(|h| h.scan_button = true)).is_empty());
        assert!(p.observe(&flags(|h| h.scan_button = true)).is_empty());
        assert!(p.observe(&flags(|_| {})).is_empty());
        assert_eq!(
            p.observe(&flags(|h| h.scan_button = true)),
            vec![Command::Scan]
        );
        assert!(p.observe(&flags(|_| {})).is_empty());
        assert_eq!(
            p.observe(&flags(|h| h.scan_button_long = true)),
            vec![Command::Scan]
        );
        // Paper inserted: ignored unless enabled.
        assert!(p.observe(&flags(|h| h.hopper_empty = false)).is_empty());
        assert_eq!(
            p.observe(&flags(|h| {
                h.cancel_pressed = true;
                h.end_scan_pressed = true;
                h.scan_button = true;
            })),
            vec![Command::Cancel, Command::EndScan, Command::Scan]
        );

        let mut p = HwPoller::new(true);
        assert!(p.observe(&flags(|_| {})).is_empty());
        assert_eq!(
            p.observe(&flags(|h| h.hopper_empty = false)),
            vec![Command::Scan]
        );
        let mut p = HwPoller::new(true);
        p.observe(&flags(|_| {}));
        assert_eq!(
            p.observe(&flags(|h| {
                h.hopper_empty = false;
                h.scan_button = true;
            })),
            vec![Command::Scan]
        );
    }

    #[test]
    fn poll_loop_is_gentle_and_stops() {
        let readings = [
            flags(|_| {}),
            flags(|h| h.scan_button = true),
            flags(|_| {}),
            flags(|h| h.end_scan_pressed = true),
        ];
        let mut i = 0;
        let mut fetch = || {
            let r = readings[i].clone();
            i += 1;
            Ok(r)
        };
        let mut sleeps = Vec::new();
        let mut sleep = |d: Duration| sleeps.push(d);
        let mut seen = Vec::new();
        let mut on = |c: Command| {
            seen.push(c);
            Ok(c != Command::EndScan)
        };
        poll_hw_status(
            &mut HwPoller::new(false),
            Duration::from_millis(10),
            &mut fetch,
            &mut sleep,
            &mut on,
        )
        .unwrap();
        assert_eq!(seen, vec![Command::Scan, Command::EndScan]);
        assert_eq!(sleeps, vec![MIN_POLL_INTERVAL; 3]);
    }

    #[test]
    fn poll_loop_propagates_fetch_errors() {
        let mut fetch = || Err(Error::Timeout("hardware-status".into()));
        let r = poll_hw_status(
            &mut HwPoller::new(false),
            MIN_POLL_INTERVAL,
            &mut fetch,
            &mut |_| {},
            &mut |_| Ok(true),
        );
        assert!(matches!(r, Err(Error::Timeout(_))));
    }
}
