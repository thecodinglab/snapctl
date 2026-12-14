//! UDP discovery datagrams (protocol §2): the 32-byte probe and the 164-byte
//! reply. The sockets are in `net::discovery`.
//!
//! All fields are big-endian. A reply's IP field is 0.0.0.0 on the iX2500; the
//! scanner's address is the datagram's source.

use std::net::Ipv4Addr;

use serde::Serialize;

use crate::error::{Error, Result};
use crate::types::{LocalId, MacAddr};

/// The scanner's discovery port.
pub const DISCOVERY_PORT: u16 = 52217;
/// The port the scanner's app announces for replies.
pub const DEFAULT_REPLY_PORT: u16 = 55274;
/// The discovery key; also the key of notifications (protocol §13.1).
pub const KEY_SSNR: [u8; 4] = *b"ssNR";
pub const KEY_VENS: [u8; 4] = *b"VENS";
pub const PROBE_LEN: usize = 32;
pub const REPLY_LEN: usize = 164;
/// Replies without the trailing occupancy, RED and selected-host fields.
pub const SHORT_REPLY_LEN: usize = 144;
/// The interface version the probe announces.
pub const INTERFACE_VERSION: u16 = 0x0100;

/// Status word bit (in its top byte): RED mode, a key approved on the panel is
/// required (protocol §1, §6.2).
const RED_MODE_BIT: u32 = 0x08;
/// RED flags (byte 147): RED fully supported.
const RED_FULLY_SUPPORTED: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    Search = 0,
    KeepAlive = 1,
}

/// The 32-byte probe (protocol §2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub key: [u8; 4],
    pub kind: ProbeKind,
    pub host_ip: Ipv4Addr,
    /// Any stable 6-byte host ID.
    pub host_id: MacAddr,
    /// A u32 on the wire at offset 20.
    pub reply_port: u16,
    pub interface_version: u16,
}

impl Probe {
    /// `ssNR`, search, interface version 0x0100.
    pub fn search(host_ip: Ipv4Addr, host_id: MacAddr, reply_port: u16) -> Probe {
        Probe {
            key: KEY_SSNR,
            kind: ProbeKind::Search,
            host_ip,
            host_id,
            reply_port,
            interface_version: INTERFACE_VERSION,
        }
    }

    /// Key, u32 kind, host IPv4, 6-byte host ID, u16 0, u32 reply port, u16
    /// interface version, 6 zero bytes.
    pub fn to_bytes(&self) -> [u8; PROBE_LEN] {
        let mut b = [0u8; PROBE_LEN];
        b[0..4].copy_from_slice(&self.key);
        b[4..8].copy_from_slice(&(self.kind as u32).to_be_bytes());
        b[8..12].copy_from_slice(&self.host_ip.octets());
        b[12..18].copy_from_slice(&self.host_id.0);
        b[20..24].copy_from_slice(&u32::from(self.reply_port).to_be_bytes());
        b[24..26].copy_from_slice(&self.interface_version.to_be_bytes());
        b
    }
}

/// A parsed reply (protocol §2.2). The fields after offset 144 are `None` in
/// a 144-byte reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Reply {
    pub key: [u8; 4],
    pub notify_code: u16,
    pub interface_version: u16,
    pub host_type: u16,
    pub password_required: bool,
    /// Offset 16; 0.0.0.0 on the iX2500.
    pub ip: Ipv4Addr,
    pub scan_port: u32,
    pub control_port: u32,
    pub mac: MacAddr,
    /// Offset 36.
    pub status_word: u32,
    pub device_name: String,
    pub product_name: String,
    pub serial: String,
    pub occupied: Option<bool>,
    pub profile_state: Option<u8>,
    pub red_flags: Option<u8>,
    /// Offsets 148..163: the host selected on the touch panel.
    pub selected_id: Option<LocalId>,
}

fn be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

pub(crate) fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// A NUL/space padded ASCII field: up to the first NUL, trailing whitespace
/// removed.
fn padded_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim_end().to_string()
}

impl Reply {
    /// Parses 144 bytes or more with a known key.
    pub fn parse(bytes: &[u8]) -> Result<Reply> {
        if bytes.len() < SHORT_REPLY_LEN {
            return Err(Error::malformed(
                "discovery reply",
                format!("{} bytes, expected at least {SHORT_REPLY_LEN}", bytes.len()),
            ));
        }
        let key: [u8; 4] = bytes[0..4].try_into().expect("4 bytes");
        if key != KEY_SSNR && key != KEY_VENS {
            return Err(Error::malformed(
                "discovery reply",
                format!("unknown key {}", hex::encode(key)),
            ));
        }
        let mac = MacAddr::from_slice(&bytes[28..34])?;
        let (occupied, profile_state, red_flags) = if bytes.len() >= 148 {
            (
                Some(be_u16(bytes, 144) != 0),
                Some(bytes[146]),
                Some(bytes[147]),
            )
        } else {
            (None, None, None)
        };
        let selected_id = if bytes.len() >= REPLY_LEN {
            let id: [u8; 16] = bytes[148..164].try_into().expect("16 bytes");
            LocalId::non_zero(&id)
        } else {
            None
        };
        Ok(Reply {
            key,
            notify_code: be_u16(bytes, 4),
            interface_version: be_u16(bytes, 8),
            host_type: be_u16(bytes, 10),
            password_required: be_u32(bytes, 12) != 0,
            ip: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
            scan_port: be_u32(bytes, 20),
            control_port: be_u32(bytes, 24),
            mac,
            status_word: be_u32(bytes, 36),
            device_name: padded_str(&bytes[40..104]),
            product_name: padded_str(&bytes[104..120]),
            serial: padded_str(&bytes[132..144]),
            occupied,
            profile_state,
            red_flags,
            selected_id,
        })
    }

    /// RED mode: `(status_word >> 24) & 0x08`. For interface version 6 and
    /// later the same bit is the action-mode byte at offset 36, i.e. the top
    /// byte of the word, so one formula covers both layouts.
    pub fn red_mode(&self) -> bool {
        (self.status_word >> 24) & RED_MODE_BIT != 0
    }

    /// RED flags 0x10.
    pub fn red_fully_supported(&self) -> bool {
        self.red_flags.is_some_and(|f| f & RED_FULLY_SUPPORTED != 0)
    }

    /// The product name is `ScanSnap iX2500` (any case).
    pub fn is_ix2500(&self) -> bool {
        self.product_name
            .trim()
            .eq_ignore_ascii_case("ScanSnap iX2500")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const SELECTED: [u8; 16] = [
        0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
        0xB0,
    ];

    /// A reply in the shape of protocol §2.2, with synthetic serial, MAC and ID.
    pub(crate) fn sample_reply() -> Vec<u8> {
        let mut b = vec![0u8; REPLY_LEN];
        b[0..4].copy_from_slice(b"ssNR");
        b[20..24].copy_from_slice(&53218u32.to_be_bytes());
        b[24..28].copy_from_slice(&53219u32.to_be_bytes());
        b[28..34].copy_from_slice(&[0x1c, 0xbc, 0xec, 0x00, 0x11, 0x22]);
        b[36..40].copy_from_slice(&0x3800_0000u32.to_be_bytes());
        let name = b"iX2500-XXXX000001";
        b[40..40 + name.len()].copy_from_slice(name);
        b[104..120].copy_from_slice(b"ScanSnap iX2500 ");
        b[132..142].copy_from_slice(b"XXXX000001");
        b[147] = 0x50;
        b[148..164].copy_from_slice(&SELECTED);
        b
    }

    #[test]
    fn probe_golden_vector() {
        let p = Probe::search(
            Ipv4Addr::new(198, 51, 100, 10),
            MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            DEFAULT_REPLY_PORT,
        );
        let expected: [u8; 32] = [
            0x73, 0x73, 0x4E, 0x52, // ssNR
            0x00, 0x00, 0x00, 0x00, // search
            0xC6, 0x33, 0x64, 0x0A, // 198.51.100.10
            0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // host ID
            0x00, 0x00, // pad
            0x00, 0x00, 0xD7, 0xEA, // 55274
            0x01, 0x00, // interface version 0x0100
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(p.to_bytes(), expected);
        let ka = Probe {
            kind: ProbeKind::KeepAlive,
            key: KEY_VENS,
            ..p
        };
        assert_eq!(&ka.to_bytes()[0..8], b"VENS\0\0\0\x01");
    }

    #[test]
    fn parses_164_byte_reply() {
        let r = Reply::parse(&sample_reply()).unwrap();
        assert_eq!(r.key, KEY_SSNR);
        assert_eq!(r.notify_code, 0);
        assert!(!r.password_required);
        assert_eq!(r.ip, Ipv4Addr::UNSPECIFIED);
        assert_eq!(r.scan_port, 53218);
        assert_eq!(r.control_port, 53219);
        assert_eq!(r.mac, MacAddr([0x1c, 0xbc, 0xec, 0x00, 0x11, 0x22]));
        assert_eq!(r.status_word, 0x3800_0000);
        assert_eq!(r.device_name, "iX2500-XXXX000001");
        assert_eq!(r.product_name, "ScanSnap iX2500");
        assert_eq!(r.serial, "XXXX000001");
        assert_eq!(r.occupied, Some(false));
        assert_eq!(r.profile_state, Some(0));
        assert_eq!(r.red_flags, Some(0x50));
        assert_eq!(r.selected_id, Some(LocalId(SELECTED)));
        assert!(r.red_mode());
        assert!(r.red_fully_supported());
        assert!(r.is_ix2500());
    }

    #[test]
    fn parses_occupancy_and_zero_selected_id() {
        let mut b = sample_reply();
        b[144..146].copy_from_slice(&1u16.to_be_bytes());
        b[146] = 0x40;
        b[147] = 0x40;
        b[36..40].copy_from_slice(&0x3000_0000u32.to_be_bytes());
        b[148..164].fill(0);
        let r = Reply::parse(&b).unwrap();
        assert_eq!(r.occupied, Some(true));
        assert_eq!(r.profile_state, Some(0x40));
        assert!(!r.red_fully_supported());
        assert!(!r.red_mode());
        assert_eq!(r.selected_id, None);
    }

    #[test]
    fn parses_144_byte_reply() {
        let b = sample_reply();
        let r = Reply::parse(&b[..SHORT_REPLY_LEN]).unwrap();
        assert_eq!(r.serial, "XXXX000001");
        assert_eq!(r.occupied, None);
        assert_eq!(r.red_flags, None);
        assert_eq!(r.selected_id, None);
        assert!(r.red_mode());
    }

    #[test]
    fn rejects_short_or_foreign_replies() {
        let b = sample_reply();
        assert!(matches!(
            Reply::parse(&b[..143]),
            Err(Error::Malformed { .. })
        ));
        let mut wrong = b.clone();
        wrong[0..4].copy_from_slice(b"SSEN");
        assert!(matches!(Reply::parse(&wrong), Err(Error::Malformed { .. })));
        let mut vens = b;
        vens[0..4].copy_from_slice(b"VENS");
        assert_eq!(Reply::parse(&vens).unwrap().key, KEY_VENS);
    }

    #[test]
    fn product_name_match_is_case_insensitive() {
        let mut b = sample_reply();
        b[104..120].copy_from_slice(b"SCANSNAP IX2500\0");
        assert!(Reply::parse(&b).unwrap().is_ix2500());
        b[104..120].copy_from_slice(b"ScanSnap iX1600 ");
        assert!(!Reply::parse(&b).unwrap().is_ix2500());
    }
}
