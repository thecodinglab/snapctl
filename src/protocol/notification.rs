//! Scanner → host notifications (protocol §13.1): the 68-byte datagram the
//! scanner sends to the `notification_port` of a registered connector. The
//! socket is in `net::listen`.
//!
//! | Off | Size | Field |
//! |---|---|---|
//! | 0 | 4 | length = 68 |
//! | 4 | 4 | key (the discovery key, `ssNR`) |
//! | 8 | 4 | command |
//! | 12 | 4 | sensor bytes |
//! | 16 | 1 | sequence id |
//! | 20 | 4 | scanner IPv4 |
//! | 24 | 8 | scanner MAC (6 used) |
//! | 48 | 1 | profile start / origin (0, 8, 16, 64) |
//! | 52 | 16 | target `local_id` (all zero = every host) |

use std::net::Ipv4Addr;

use serde::Serialize;

use crate::error::{Error, Result};
use crate::protocol::discovery::be_u32;
use crate::types::{LocalId, MacAddr};

/// The notification port announced in the connector record (protocol §6.4).
pub const NOTIFICATION_PORT: u16 = 55265;
pub const NOTIFICATION_LEN: usize = 68;

/// The command word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum Command {
    /// 1: scan button, or scan started on the panel.
    Scan,
    /// 2
    EndScan,
    /// 3
    Cancel,
    /// 16
    ReleaseNormal,
    /// 17: the host is disconnected.
    ReleaseEnforced,
    /// 18
    ReleaseOrder,
    /// 32: the host is disconnected.
    ScanTimeout,
    /// 33: the scanner is powered on and available.
    Available,
    /// 34
    BatterySave,
    /// 35: a host was selected on the panel.
    HostSelected,
    /// 48
    ProfilesChanged,
    Unknown(u32),
}

impl Command {
    pub fn from_wire(v: u32) -> Command {
        match v {
            1 => Command::Scan,
            2 => Command::EndScan,
            3 => Command::Cancel,
            16 => Command::ReleaseNormal,
            17 => Command::ReleaseEnforced,
            18 => Command::ReleaseOrder,
            32 => Command::ScanTimeout,
            33 => Command::Available,
            34 => Command::BatterySave,
            35 => Command::HostSelected,
            48 => Command::ProfilesChanged,
            other => Command::Unknown(other),
        }
    }

    pub fn wire(self) -> u32 {
        match self {
            Command::Scan => 1,
            Command::EndScan => 2,
            Command::Cancel => 3,
            Command::ReleaseNormal => 16,
            Command::ReleaseEnforced => 17,
            Command::ReleaseOrder => 18,
            Command::ScanTimeout => 32,
            Command::Available => 33,
            Command::BatterySave => 34,
            Command::HostSelected => 35,
            Command::ProfilesChanged => 48,
            Command::Unknown(v) => v,
        }
    }
}

/// A parsed notification datagram.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Notification {
    pub key: [u8; 4],
    pub command: Command,
    pub sensor: u32,
    pub sequence: u8,
    pub scanner_ip: Ipv4Addr,
    pub scanner_mac: MacAddr,
    pub origin: u8,
    /// `None` = every host.
    pub target: Option<LocalId>,
}

impl Notification {
    /// Exactly 68 bytes with the length field 68. The key is returned, not
    /// checked.
    pub fn parse(bytes: &[u8]) -> Result<Notification> {
        let err = |detail: String| Error::malformed("notification", detail);
        if bytes.len() != NOTIFICATION_LEN {
            return Err(err(format!(
                "expected {NOTIFICATION_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let len = be_u32(bytes, 0);
        if len != NOTIFICATION_LEN as u32 {
            return Err(err(format!(
                "length field is {len}, expected {NOTIFICATION_LEN}"
            )));
        }
        let mut target = [0u8; 16];
        target.copy_from_slice(&bytes[52..68]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&bytes[24..30]);
        Ok(Notification {
            key: [bytes[4], bytes[5], bytes[6], bytes[7]],
            command: Command::from_wire(be_u32(bytes, 8)),
            sensor: be_u32(bytes, 12),
            sequence: bytes[16],
            scanner_ip: Ipv4Addr::new(bytes[20], bytes[21], bytes[22], bytes[23]),
            scanner_mac: MacAddr(mac),
            origin: bytes[48],
            target: LocalId::non_zero(&target),
        })
    }

    /// The 68 bytes; unused and padding bytes are zero.
    pub fn to_bytes(&self) -> [u8; NOTIFICATION_LEN] {
        let mut b = [0u8; NOTIFICATION_LEN];
        b[0..4].copy_from_slice(&(NOTIFICATION_LEN as u32).to_be_bytes());
        b[4..8].copy_from_slice(&self.key);
        b[8..12].copy_from_slice(&self.command.wire().to_be_bytes());
        b[12..16].copy_from_slice(&self.sensor.to_be_bytes());
        b[16] = self.sequence;
        b[20..24].copy_from_slice(&self.scanner_ip.octets());
        b[24..30].copy_from_slice(&self.scanner_mac.0);
        b[48] = self.origin;
        if let Some(t) = &self.target {
            b[52..68].copy_from_slice(t.as_bytes());
        }
        b
    }

    /// Addressed to every host, or to `us`. (The scanner's app honours
    /// commands 2 and 3 only when addressed to it explicitly; check `target`
    /// for that.)
    pub fn is_for(&self, us: &LocalId) -> bool {
        match &self.target {
            None => true,
            Some(t) => t == us,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const US: LocalId = LocalId([
        0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60, 0x71, 0x82, 0x93, 0xA4, 0xB5, 0xC6, 0xD7, 0xE8,
        0xF9,
    ]);
    pub(crate) const OTHER: LocalId = LocalId([0x11; 16]);

    const ALL_COMMANDS: [(u32, Command); 11] = [
        (1, Command::Scan),
        (2, Command::EndScan),
        (3, Command::Cancel),
        (16, Command::ReleaseNormal),
        (17, Command::ReleaseEnforced),
        (18, Command::ReleaseOrder),
        (32, Command::ScanTimeout),
        (33, Command::Available),
        (34, Command::BatterySave),
        (35, Command::HostSelected),
        (48, Command::ProfilesChanged),
    ];

    /// A datagram built byte by byte, independently of `to_bytes`.
    pub(crate) fn datagram(cmd: u32, seq: u8, target: Option<&LocalId>) -> Vec<u8> {
        let mut b = Vec::with_capacity(68);
        b.extend_from_slice(&68u32.to_be_bytes());
        b.extend_from_slice(b"ssNR");
        b.extend_from_slice(&cmd.to_be_bytes());
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x80]); // sensor
        b.extend_from_slice(&[seq, 0, 0, 0]);
        b.extend_from_slice(&[192, 0, 2, 10]);
        b.extend_from_slice(&[0x02, 0x00, 0x5E, 0x10, 0x20, 0x30, 0, 0]);
        b.extend_from_slice(&[0; 16]);
        b.extend_from_slice(&[8, 0, 0, 0]); // origin
        match target {
            Some(t) => b.extend_from_slice(t.as_bytes()),
            None => b.extend_from_slice(&[0; 16]),
        }
        assert_eq!(b.len(), 68);
        b
    }

    #[test]
    fn command_wire_round_trip() {
        for (v, c) in ALL_COMMANDS {
            assert_eq!(Command::from_wire(v), c);
            assert_eq!(c.wire(), v);
        }
        for v in [0, 4, 19, 36, 49, 0xFFFF_FFFF] {
            assert_eq!(Command::from_wire(v), Command::Unknown(v));
            assert_eq!(Command::Unknown(v).wire(), v);
        }
    }

    #[test]
    fn parses_every_command() {
        for (v, c) in ALL_COMMANDS {
            let t = Notification::parse(&datagram(v, 7, None)).unwrap();
            assert_eq!(t.command, c);
            assert_eq!(t.key, *b"ssNR");
            assert_eq!(t.sensor, 0x180);
            assert_eq!(t.sequence, 7);
            assert_eq!(t.scanner_ip, Ipv4Addr::new(192, 0, 2, 10));
            assert_eq!(t.scanner_mac, MacAddr([0x02, 0x00, 0x5E, 0x10, 0x20, 0x30]));
            assert_eq!(t.origin, 8);
            assert_eq!(t.target, None);
            assert!(t.is_for(&US));
            assert_eq!(&t.to_bytes()[..], &datagram(v, 7, None)[..]);
        }
    }

    #[test]
    fn target_handling() {
        let t = Notification::parse(&datagram(1, 1, Some(&US))).unwrap();
        assert_eq!(t.target, Some(US));
        assert!(t.is_for(&US));
        let t = Notification::parse(&datagram(1, 1, Some(&OTHER))).unwrap();
        assert!(!t.is_for(&US));
        assert_eq!(&t.to_bytes()[..], &datagram(1, 1, Some(&OTHER))[..]);
    }

    #[test]
    fn rejects_wrong_lengths() {
        let d = datagram(1, 0, None);
        assert!(Notification::parse(&d[..67]).is_err());
        let mut long = d.clone();
        long.push(0);
        assert!(Notification::parse(&long).is_err());
        assert!(Notification::parse(&[]).is_err());
        let mut bad = d.clone();
        bad[3] = 64;
        assert!(matches!(
            Notification::parse(&bad),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn another_key_is_parsed_but_kept() {
        let mut d = datagram(1, 0, None);
        d[4..8].copy_from_slice(b"VENS");
        assert_eq!(Notification::parse(&d).unwrap().key, *b"VENS");
    }
}
