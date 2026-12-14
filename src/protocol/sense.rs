//! Device errors: `detected` sense strings and `error_code`s (protocol §12).
//!
//! - A `detected` field (in the `begin` reply and in each `images/info` entry)
//!   is either `"success"` or a SCSI sense string: hex sense key, ASC and ASCQ
//!   (`"038003"`), optionally followed by more hex (`"0380010000003f"`)
//!   (protocol §12.2).
//! - An error reply carries an `error_code` whose meaning depends on the
//!   endpoint (protocol §12.1), so [`ErrorCode`] is a plain number with named
//!   constants, and the endpoint decides what it means.
//!
//! The messages for the senses the scanner's own app handles are specific to
//! the iX2500. Other codes fall back to the sense table of older PFU scanners;
//! those texts end in "(fujitsu)" because they are not known to apply to the
//! iX2500.

use std::fmt;

use crate::error::{Error, Result};

/// A parsed SCSI sense triple plus any trailing hex the scanner appended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sense {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
    /// Extra hex digits after the first six, verbatim (e.g. `"0000003f"`).
    pub extra: String,
}

/// What a sense triple means (protocol §12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenseKind {
    /// `038001`
    Jam,
    /// `038002`
    CoverOpen,
    /// `038003`
    HopperEmpty,
    /// `038004`
    SpecialPaper,
    /// `038007`
    Multifeed,
    /// `038008`
    DirtySensors,
    /// `038009`, `03800A`
    CarrierSheet,
    /// `038020`
    StopPressed,
    /// sense key 4 (`048003`, `048006`, `044400`, …)
    Hardware,
    Unknown,
}

/// The value of a `detected` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Detected {
    Success,
    Sense(Sense),
}

/// The `extra` of a `038001` jam that is a paper-protection stop.
const PAPER_PROTECTION_EXTRA: &str = "0000003f";

impl Sense {
    /// Parses `"038003"` / `"0380010000003f"` (either case). `None` if the
    /// string has fewer than 6 hex digits or isn't hex.
    pub fn parse(s: &str) -> Option<Sense> {
        let s = s.trim();
        if s.len() < 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let byte = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).ok();
        Some(Sense {
            key: byte(0)?,
            asc: byte(2)?,
            ascq: byte(4)?,
            extra: s[6..].to_owned(),
        })
    }

    pub fn kind(&self) -> SenseKind {
        match (self.key, self.asc, self.ascq) {
            (0x03, 0x80, 0x01) => SenseKind::Jam,
            (0x03, 0x80, 0x02) => SenseKind::CoverOpen,
            (0x03, 0x80, 0x03) => SenseKind::HopperEmpty,
            (0x03, 0x80, 0x04) => SenseKind::SpecialPaper,
            (0x03, 0x80, 0x07) => SenseKind::Multifeed,
            (0x03, 0x80, 0x08) => SenseKind::DirtySensors,
            (0x03, 0x80, 0x09) | (0x03, 0x80, 0x0A) => SenseKind::CarrierSheet,
            (0x03, 0x80, 0x20) => SenseKind::StopPressed,
            (0x04, _, _) => SenseKind::Hardware,
            _ => SenseKind::Unknown,
        }
    }

    /// The six-digit upper-case form, `"038003"`.
    pub fn code(&self) -> String {
        format!("{:02X}{:02X}{:02X}", self.key, self.asc, self.ascq)
    }

    /// The full code as received, upper-cased: `"0380010000003F"`.
    pub fn full_code(&self) -> String {
        format!("{}{}", self.code(), self.extra.to_ascii_uppercase())
    }

    /// `0380010000003f`: a jam caused by the paper-protection stop.
    pub fn is_paper_protection(&self) -> bool {
        self.kind() == SenseKind::Jam && self.extra.eq_ignore_ascii_case(PAPER_PROTECTION_EXTRA)
    }

    /// True for conditions the user can fix at the scanner and retry.
    pub fn is_user_fixable(&self) -> bool {
        matches!(
            self.kind(),
            SenseKind::Jam
                | SenseKind::CoverOpen
                | SenseKind::HopperEmpty
                | SenseKind::SpecialPaper
                | SenseKind::Multifeed
                | SenseKind::DirtySensors
                | SenseKind::CarrierSheet
                | SenseKind::StopPressed
        )
    }

    /// The text without the code.
    fn describe(&self) -> String {
        if self.is_paper_protection() {
            return "paper protection stopped the feed (the sheet may be crumpled, \
                    folded or skewed); remove it, straighten it and scan again"
                .to_owned();
        }
        let known = match (self.key, self.asc, self.ascq) {
            // The iX2500's own conditions (protocol §12.2).
            (0x03, 0x80, 0x01) => "paper jam: open the ADF and remove the sheet",
            (0x03, 0x80, 0x02) => "the ADF cover is open: close it",
            (0x03, 0x80, 0x03) => "the document feeder is empty: load paper",
            (0x03, 0x80, 0x04) => "special-purpose paper detected; scanning stopped",
            (0x03, 0x80, 0x07) => "multifeed: more than one sheet was fed at once",
            (0x03, 0x80, 0x08) => "the document sensors are dirty: clean them",
            (0x03, 0x80, 0x09) => "a carrier sheet was detected; scanning stopped",
            (0x03, 0x80, 0x0A) => "carrier sheet assist error",
            (0x03, 0x80, 0x20) => "scanning was stopped with the scanner's stop button",
            (0x04, 0x80, 0x03) => "the scanner detected a device fault",
            (0x04, 0x80, 0x06) => "scanner hardware error",
            (0x04, 0x44, 0x00) => "scanner hardware error",
            // The sense table of older PFU scanners.
            (0x00, 0x00, 0x00) => "no error (fujitsu)",
            (0x02, 0x00, 0x00) => "the scanner is not ready (fujitsu)",
            (0x03, 0x80, 0x13) => "no data available yet (fujitsu)",
            (0x04, 0x80, 0x01) => "flatbed motor fuse error (fujitsu)",
            (0x04, 0x80, 0x02) => "heater fuse error (fujitsu)",
            (0x04, 0x80, 0x04) => "ADF motor fuse error (fujitsu)",
            (0x04, 0x80, 0x05) => "mechanical error (fujitsu)",
            (0x04, 0x80, 0x07) => "fan error (fujitsu)",
            (0x05, 0x1A, 0x00) => {
                "the scanner rejected the request: parameter list length error (fujitsu)"
            }
            (0x05, 0x20, 0x00) => "the scanner rejected the request: invalid command (fujitsu)",
            (0x05, 0x24, 0x00) => {
                "the scanner rejected the request: invalid field in the command (fujitsu)"
            }
            (0x05, 0x25, 0x00) => {
                "the scanner rejected the request: unsupported logical unit (fujitsu)"
            }
            (0x05, 0x26, 0x00) => {
                "the scanner rejected the task: invalid field in a parameter list (fujitsu)"
            }
            (0x05, 0x2C, 0x00) => {
                "the scanner rejected the request: command sequence error (fujitsu)"
            }
            (0x06, 0x00, 0x00) => "unit attention (fujitsu)",
            (0x0B, 0x80, 0x01) => "image transfer error (fujitsu)",
            (0x0B, 0x80, 0x03) => "JPEG overflow (fujitsu)",
            _ => "",
        };
        if !known.is_empty() {
            return known.to_owned();
        }
        let key = match self.key {
            0x02 => "not ready",
            0x03 => "medium error",
            0x04 => "hardware error",
            0x05 => "illegal request",
            0x06 => "unit attention",
            0x07 => "data protect",
            0x0B => "aborted command",
            _ => "unknown sense",
        };
        format!("scanner error ({key})")
    }
}

/// One line for the user, e.g. "the document feeder is empty: load paper
/// (038003)".
impl fmt::Display for Sense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.describe(), self.full_code())
    }
}

impl Detected {
    /// `"success"` (any case) and the empty string are success; a sense string
    /// is a sense; anything else is malformed.
    pub fn parse(s: &str) -> Result<Detected> {
        let t = s.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("success") {
            return Ok(Detected::Success);
        }
        Sense::parse(t).map(Detected::Sense).ok_or_else(|| {
            Error::malformed(
                "detected",
                format!("neither \"success\" nor a hex sense string: {s:?}"),
            )
        })
    }

    /// `Err(Error::Sense(..))` for a sense, `Ok(())` for success.
    pub fn into_result(self) -> Result<()> {
        match self {
            Detected::Success => Ok(()),
            Detected::Sense(sense) => Err(Error::Sense(sense)),
        }
    }
}

/// An `error_code` of an error reply (protocol §12.1). The same number means
/// different things on different endpoints; the constants name the meanings
/// and say where they apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub i64);

impl ErrorCode {
    /// `images/info`: the page isn't ready; ask again (HTTP 500).
    pub const RETRY: Self = Self(1);
    /// `GET profiles`: the queried ID owns no profiles (HTTP 500, protocol §7.2).
    pub const NO_PROFILES: Self = Self(1);
    /// Scan control: multifeed.
    pub const MULTIFEED: Self = Self(85);
    /// Scan control: paper jam or document too long.
    pub const JAM: Self = Self(86);
    /// Scan lock: this connector isn't the one selected on the panel; profile
    /// `apply`: the connector didn't register in this session (protocol §7.5,
    /// §8.2).
    pub const NOT_PERMITTED: Self = Self(0x0999);
    pub const DEVICE_ERROR: Self = Self(0xF001);
    /// Cancel pressed on the scanner; also the `notify` code of a host cancel
    /// (protocol §9.5).
    pub const CANCEL_PRESSED: Self = Self(0xF010);
    pub const FATAL: Self = Self(0xF011);
    /// Also the `notify` code of a job that ended with an error (protocol §9.4).
    pub const FATAL_OTHER: Self = Self(0xFFFF);

    /// The meaning in the scan-control family, for the codes that have one
    /// regardless of the endpoint.
    pub fn scan_message(self) -> Option<&'static str> {
        Some(match self {
            Self::MULTIFEED => "multifeed: more than one sheet was fed at once",
            Self::JAM => "paper jam or document too long",
            Self::DEVICE_ERROR => "scanner device error",
            Self::CANCEL_PRESSED => "scanning was cancelled on the scanner",
            Self::FATAL | Self::FATAL_OTHER => "fatal scanner error; the job can't continue",
            _ => return None,
        })
    }
}

/// Decimal below 0x100 (and when negative), else `0x%04X`, as in the protocol
/// tables.
impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 < 0x100 {
            write!(f, "{}", self.0)
        } else {
            write!(f, "0x{:04X}", self.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sense(s: &str) -> Sense {
        Sense::parse(s).unwrap()
    }

    #[test]
    fn parse_triples_and_extra() {
        assert_eq!(
            sense("038003"),
            Sense {
                key: 3,
                asc: 0x80,
                ascq: 3,
                extra: String::new()
            }
        );
        let s = sense("0380010000003f");
        assert_eq!((s.key, s.asc, s.ascq), (3, 0x80, 1));
        assert_eq!(s.extra, "0000003f");
        assert_eq!(s.code(), "038001");
        assert_eq!(s.full_code(), "0380010000003F");
        assert_eq!(sense("03800a").kind(), SenseKind::CarrierSheet);
        assert_eq!(sense("03800A").code(), "03800A");
        for bad in [
            "",
            "03800",
            "0380zz",
            "success",
            "03 80 03",
            "-38003",
            "０３８００３",
        ] {
            assert_eq!(Sense::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn every_ix2500_sense() {
        let table = [
            ("038001", SenseKind::Jam, true, "paper jam"),
            ("038002", SenseKind::CoverOpen, true, "ADF cover is open"),
            ("038003", SenseKind::HopperEmpty, true, "feeder is empty"),
            (
                "038004",
                SenseKind::SpecialPaper,
                true,
                "special-purpose paper",
            ),
            ("038007", SenseKind::Multifeed, true, "multifeed"),
            ("038008", SenseKind::DirtySensors, true, "sensors are dirty"),
            (
                "038009",
                SenseKind::CarrierSheet,
                true,
                "carrier sheet was detected",
            ),
            (
                "03800A",
                SenseKind::CarrierSheet,
                true,
                "carrier sheet assist",
            ),
            ("038020", SenseKind::StopPressed, true, "stop button"),
            ("048003", SenseKind::Hardware, false, "device fault"),
            ("048006", SenseKind::Hardware, false, "hardware error"),
            ("044400", SenseKind::Hardware, false, "hardware error"),
        ];
        for (code, kind, fixable, text) in table {
            let s = sense(code);
            assert_eq!(s.kind(), kind, "{code}");
            assert_eq!(s.is_user_fixable(), fixable, "{code}");
            let m = s.to_string();
            assert!(m.contains(text), "{code}: {m}");
            assert!(m.ends_with(&format!("({code})")), "{code}: {m}");
            assert!(!m.contains("fujitsu"), "{code}: {m}");
        }
        assert_eq!(
            Error::Sense(sense("038003")).to_string(),
            "scanner: the document feeder is empty: load paper (038003)"
        );
    }

    #[test]
    fn paper_protection_jam() {
        let s = sense("0380010000003f");
        assert_eq!(s.kind(), SenseKind::Jam);
        assert!(s.is_paper_protection());
        assert!(!sense("038001").is_paper_protection());
        let m = s.to_string();
        assert!(m.starts_with("paper protection"), "{m}");
        assert!(m.ends_with("(0380010000003F)"), "{m}");
    }

    #[test]
    fn unknown_and_fujitsu_senses() {
        let s = sense("052600");
        assert_eq!(s.kind(), SenseKind::Unknown);
        assert!(!s.is_user_fixable());
        assert!(s.to_string().contains("(fujitsu)"));
        assert_eq!(
            sense("0B4700").to_string(),
            "scanner error (aborted command) (0B4700)"
        );
        assert_eq!(sense("0480FF").kind(), SenseKind::Hardware);
        assert_eq!(sense("FF0000").kind(), SenseKind::Unknown);
    }

    #[test]
    fn detected_parse() {
        assert_eq!(Detected::parse("success").unwrap(), Detected::Success);
        assert_eq!(Detected::parse("SUCCESS").unwrap(), Detected::Success);
        assert_eq!(Detected::parse("").unwrap(), Detected::Success);
        assert_eq!(
            Detected::parse("0380010000003f").unwrap(),
            Detected::Sense(sense("0380010000003f"))
        );
        for bad in ["succes", "jam", "0380", "03800g", "null"] {
            assert!(
                matches!(
                    Detected::parse(bad),
                    Err(Error::Malformed {
                        what: "detected",
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
        assert!(Detected::Success.into_result().is_ok());
        assert!(matches!(
            Detected::parse("038002").unwrap().into_result(),
            Err(Error::Sense(s)) if s.kind() == SenseKind::CoverOpen
        ));
    }

    #[test]
    fn error_codes() {
        assert_eq!(ErrorCode::RETRY.to_string(), "1");
        assert_eq!(ErrorCode::MULTIFEED.to_string(), "85");
        assert_eq!(ErrorCode::NOT_PERMITTED.to_string(), "0x0999");
        assert_eq!(ErrorCode::CANCEL_PRESSED.to_string(), "0xF010");
        assert_eq!(ErrorCode(-1).to_string(), "-1");
        for (code, text) in [
            (ErrorCode::MULTIFEED, "multifeed"),
            (ErrorCode::JAM, "jam"),
            (ErrorCode::DEVICE_ERROR, "device error"),
            (ErrorCode::CANCEL_PRESSED, "cancelled"),
            (ErrorCode::FATAL, "fatal"),
            (ErrorCode::FATAL_OTHER, "fatal"),
        ] {
            assert!(code.scan_message().unwrap().contains(text), "{code}");
        }
        // 1 means different things per endpoint: no generic text.
        assert_eq!(ErrorCode::RETRY.scan_message(), None);
        assert_eq!(ErrorCode::NOT_PERMITTED.scan_message(), None);
    }
}
