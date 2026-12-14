//! Discovery over UDP and the local address lookups (protocol §2.3).
//!
//! [`discover`] binds the reply port, sends the probe `attempts` times
//! `interval` apart (unicast to a known IP, or broadcast) and collects replies
//! until `timeout`. A unicast run stops as soon as its target answered, and
//! only the target's own reply counts.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::protocol::discovery::{DEFAULT_REPLY_PORT, DISCOVERY_PORT, Probe, Reply};
use crate::types::MacAddr;

/// A reply and where it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Found {
    pub from: SocketAddr,
    pub reply: Reply,
}

#[derive(Clone, Debug)]
pub struct DiscoverOptions {
    /// Unicast target; `None` = 255.255.255.255 broadcast.
    pub target: Option<Ipv4Addr>,
    /// Local port to bind and announce. The probe is sent from it, so the
    /// reply passes a stateful firewall.
    pub reply_port: u16,
    pub host_id: MacAddr,
    pub attempts: u32,
    pub interval: Duration,
    /// Total time to wait for replies after the first probe.
    pub timeout: Duration,
}

impl Default for DiscoverOptions {
    fn default() -> Self {
        DiscoverOptions {
            target: None,
            reply_port: DEFAULT_REPLY_PORT,
            host_id: MacAddr::default(),
            attempts: 3,
            interval: Duration::from_millis(500),
            timeout: Duration::from_secs(3),
        }
    }
}

/// Binds `0.0.0.0:port`; if that port is taken, an ephemeral one (the probe
/// then announces the port actually bound).
fn bind_reply_socket(port: u16) -> Result<UdpSocket> {
    match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == ErrorKind::AddrInUse && port != 0 => {
            tracing::warn!("UDP port {port} is in use; using an ephemeral reply port");
            Ok(UdpSocket::bind(SocketAddrV4::new(
                Ipv4Addr::UNSPECIFIED,
                0,
            ))?)
        }
        Err(e) => Err(Error::Discovery(format!("binding UDP port {port}: {e}"))),
    }
}

/// Sends probes and collects distinct replies (one per source address).
/// Datagrams that don't parse as a reply are ignored.
pub fn discover(opts: &DiscoverOptions) -> Result<Vec<Found>> {
    discover_to_port(opts, DISCOVERY_PORT)
}

/// [`discover`] to another destination port (tests use a local responder).
fn discover_to_port(opts: &DiscoverOptions, port: u16) -> Result<Vec<Found>> {
    let dest_ip = opts.target.unwrap_or(Ipv4Addr::BROADCAST);
    let dest = SocketAddr::new(IpAddr::V4(dest_ip), port);
    let socket = bind_reply_socket(opts.reply_port)?;
    if opts.target.is_none() {
        socket.set_broadcast(true)?;
    }
    let bound_port = socket.local_addr()?.port();
    let host_ip = local_ip_for(dest_ip).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let probe = Probe::search(host_ip, opts.host_id, bound_port).to_bytes();

    let attempts = opts.attempts.max(1);
    let start = Instant::now();
    let deadline = start + opts.timeout;
    let mut sent = 0u32;
    let mut next_send = start;
    let mut found: BTreeMap<SocketAddr, Reply> = BTreeMap::new();
    let mut buf = [0u8; 512];

    loop {
        let now = Instant::now();
        let target_answered = opts
            .target
            .is_some_and(|t| found.keys().any(|a| a.ip() == IpAddr::V4(t)));
        if target_answered {
            break;
        }
        if sent < attempts && now >= next_send {
            tracing::debug!("discovery probe {}/{attempts} to {dest}", sent + 1);
            if let Err(e) = socket.send_to(&probe, dest) {
                // A broadcast can fail on hosts without a default route; only
                // an error if nothing could be sent at all.
                if sent == 0 && found.is_empty() {
                    return Err(Error::Discovery(format!("sending probe to {dest}: {e}")));
                }
                tracing::warn!("sending probe to {dest}: {e}");
            }
            sent += 1;
            next_send = now + opts.interval;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let mut wait = deadline - now;
        if sent < attempts {
            wait = wait.min(next_send.saturating_duration_since(now));
        }
        socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => match Reply::parse(&buf[..n]) {
                Ok(_) if opts.target.is_some_and(|t| from.ip() != IpAddr::V4(t)) => {
                    tracing::debug!("ignoring a discovery reply from {from}, not the target");
                }
                Ok(reply) => {
                    tracing::debug!("discovery reply ({n} bytes) from {from}");
                    found.entry(from).or_insert(reply);
                }
                Err(e) => tracing::debug!("ignoring datagram from {from}: {e}"),
            },
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            // ICMP port unreachable from an earlier probe surfaces here on Linux.
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                tracing::debug!("discovery: {e}");
            }
            Err(e) => return Err(Error::Discovery(format!("receiving: {e}"))),
        }
    }
    Ok(found
        .into_iter()
        .map(|(from, reply)| Found { from, reply })
        .collect())
}

/// The local IPv4 address the kernel would route to `target` from (a UDP
/// connect; sends nothing).
pub fn local_ip_for(target: Ipv4Addr) -> Result<Ipv4Addr> {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    if target.is_broadcast() {
        socket.set_broadcast(true)?;
    }
    socket
        .connect(SocketAddrV4::new(target, DISCOVERY_PORT))
        .map_err(|e| Error::Discovery(format!("no route to {target}: {e}")))?;
    match socket.local_addr()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Ok(ip),
        other => Err(Error::Discovery(format!(
            "no local IPv4 address for {target} (got {other})"
        ))),
    }
}

/// The MAC of the interface that holds `local_ip`, for the connector record's
/// `address_info.mac_address` (protocol §6.4). `None` if unknown.
///
/// The interface is the one whose directly connected route (no gateway) in
/// `/proc/net/route` covers `local_ip`, longest prefix first; its address is
/// read from `/sys/class/net/<iface>/address`.
pub fn local_mac_for(local_ip: Ipv4Addr) -> Option<MacAddr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let iface = route_iface_for(&table, local_ip)?;
    if iface.contains('/') || iface.contains("..") {
        return None;
    }
    let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
    let mac = parse_mac(text.trim())?;
    (mac != MacAddr::default()).then_some(mac)
}

/// The interface of the most specific connected (gateway 0) route in a
/// `/proc/net/route` table that contains `ip`.
fn route_iface_for(table: &str, ip: Ipv4Addr) -> Option<String> {
    let ip = u32::from(ip);
    let mut best: Option<(u32, String)> = None;
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        // Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        // The hex words are the address bytes in memory order (little-endian).
        let parse = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::swap_bytes);
        let (Some(dest), Some(gw), Some(mask)) = (parse(cols[1]), parse(cols[2]), parse(cols[7]))
        else {
            continue;
        };
        if gw != 0 || mask == 0 || ip & mask != dest & mask {
            continue;
        }
        let prefix = mask.count_ones();
        if best.as_ref().is_none_or(|(p, _)| prefix > *p) {
            best = Some((prefix, cols[0].to_string()));
        }
    }
    best.map(|(_, iface)| iface)
}

/// `aa:bb:cc:dd:ee:ff` → bytes.
fn parse_mac(s: &str) -> Option<MacAddr> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (b, p) in m.iter_mut().zip(parts) {
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    Some(MacAddr(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::discovery::tests::sample_reply;
    use crate::protocol::discovery::{PROBE_LEN, be_u32};

    #[test]
    fn route_lookup_picks_connected_route() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            eno1\t00000000\t0130A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eno1\t0030A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
            wg0\t0000A8C0\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        assert_eq!(
            route_iface_for(table, Ipv4Addr::new(192, 168, 48, 10)).as_deref(),
            Some("eno1")
        );
        assert_eq!(
            route_iface_for(table, Ipv4Addr::new(192, 168, 7, 1)).as_deref(),
            Some("wg0")
        );
        assert_eq!(route_iface_for(table, Ipv4Addr::new(10, 0, 0, 1)), None);
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(
            parse_mac("02:11:22:33:44:5f"),
            Some(MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x5f]))
        );
        assert_eq!(parse_mac("02:11:22"), None);
    }

    #[test]
    fn local_ip_for_loopback() {
        assert_eq!(
            local_ip_for(Ipv4Addr::LOCALHOST).unwrap(),
            Ipv4Addr::LOCALHOST
        );
    }

    /// A fake scanner on 127.0.0.1 answers the first probe with garbage, then a
    /// reply: unicast send, parse and early stop.
    #[test]
    fn discover_against_local_responder() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = responder.local_addr().unwrap().port();
        let reply = sample_reply();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            responder
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (n, from) = responder.recv_from(&mut buf).unwrap();
            assert_eq!(n, PROBE_LEN);
            assert_eq!(&buf[0..4], b"ssNR");
            // The announced reply port is the one the probe came from.
            assert_eq!(u32::from(from.port()), be_u32(&buf, 20));
            responder.send_to(b"junk", from).unwrap();
            responder.send_to(&reply, from).unwrap();
            buf[..n].to_vec()
        });
        let found = discover_to_port(
            &DiscoverOptions {
                target: Some(Ipv4Addr::LOCALHOST),
                reply_port: 0,
                attempts: 3,
                interval: Duration::from_millis(200),
                timeout: Duration::from_secs(3),
                ..DiscoverOptions::default()
            },
            port,
        )
        .unwrap();
        let probe = handle.join().unwrap();
        assert_eq!(&probe[8..12], &[127, 0, 0, 1]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].reply.serial, "XXXX000001");
    }

    /// Unicast: a valid reply from another address is ignored.
    #[test]
    fn unicast_ignores_replies_from_other_addresses() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = responder.local_addr().unwrap().port();
        let intruder = UdpSocket::bind("127.0.0.2:0").unwrap();
        let reply = sample_reply();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            responder
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (_, from) = responder.recv_from(&mut buf).unwrap();
            intruder.send_to(&reply, from).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            responder.send_to(&reply, from).unwrap();
        });
        let found = discover_to_port(
            &DiscoverOptions {
                target: Some(Ipv4Addr::LOCALHOST),
                reply_port: 0,
                attempts: 3,
                interval: Duration::from_millis(500),
                timeout: Duration::from_secs(3),
                ..DiscoverOptions::default()
            },
            port,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
}
