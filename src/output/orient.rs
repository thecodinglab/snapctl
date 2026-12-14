//! Page orientation (protocol §11.3).
//!
//! The scanner delivers pages as they were fed: which way up they are depends
//! on how the paper was loaded, and the task's `rotate` is always 0. So pages
//! are turned on the host, if at all: by a fixed rotation the user picks, or
//! by tesseract's orientation detection per page ([`detect`]), falling back
//! to the fixed rotation. Rotation is lossless: PDF pages get `/Rotate`, JPEG
//! files an EXIF `Orientation` (viewers that ignore EXIF show the page as
//! scanned).

use std::io::Write;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A clockwise display rotation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub enum Rotation {
    #[default]
    R0,
    R90,
    R180,
    R270,
}

impl Rotation {
    /// 0, 90, 180 or 270; anything else is `Error::InvalidArgument`.
    pub fn from_degrees(degrees: u16) -> Result<Rotation> {
        match degrees {
            0 => Ok(Rotation::R0),
            90 => Ok(Rotation::R90),
            180 => Ok(Rotation::R180),
            270 => Ok(Rotation::R270),
            _ => Err(Error::InvalidArgument(format!(
                "rotation must be 0, 90, 180 or 270 degrees, got {degrees}"
            ))),
        }
    }

    pub fn degrees(self) -> u16 {
        match self {
            Rotation::R0 => 0,
            Rotation::R90 => 90,
            Rotation::R180 => 180,
            Rotation::R270 => 270,
        }
    }
}

impl TryFrom<u16> for Rotation {
    type Error = String;
    fn try_from(degrees: u16) -> std::result::Result<Self, String> {
        Rotation::from_degrees(degrees).map_err(|e| e.to_string())
    }
}

impl From<Rotation> for u16 {
    fn from(r: Rotation) -> u16 {
        r.degrees()
    }
}

/// Why orientation detection gave no answer for a page.
#[derive(Debug)]
pub enum DetectError {
    /// `tesseract` isn't on `PATH`.
    NotInstalled,
    /// tesseract ran but gave no orientation (e.g. too little text on the page).
    NoAnswer(String),
}

/// The clockwise rotation that shows `image` (any format tesseract reads, here
/// JPEG) upright, from `tesseract stdin - --psm 0` (orientation and script
/// detection only). Nothing is decoded here; tesseract does all of it.
pub fn detect(image: &[u8]) -> std::result::Result<Rotation, DetectError> {
    let mut child = match Command::new("tesseract")
        .args(["stdin", "-", "--psm", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(DetectError::NotInstalled);
        }
        Err(e) => return Err(DetectError::NoAnswer(format!("running tesseract: {e}"))),
    };
    // Feed stdin from a thread so a full stdout/stderr pipe can't deadlock us.
    let mut stdin = child.stdin.take().expect("piped stdin");
    let image = image.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&image));
    let out = child
        .wait_with_output()
        .map_err(|e| DetectError::NoAnswer(format!("running tesseract: {e}")))?;
    // A write error here means tesseract quit early; its stderr says why.
    let _ = writer.join();
    let stdout = String::from_utf8_lossy(&out.stdout);
    match parse_osd(&stdout) {
        Some(r) if out.status.success() => Ok(r),
        _ => {
            let err = String::from_utf8_lossy(&out.stderr);
            let last = err.lines().rev().find(|l| !l.trim().is_empty());
            Err(DetectError::NoAnswer(format!(
                "tesseract {}: {}",
                out.status,
                last.unwrap_or("no orientation in its output").trim()
            )))
        }
    }
}

/// The `Rotate: N` line of tesseract's OSD output: the clockwise rotation that
/// makes the page upright.
pub fn parse_osd(text: &str) -> Option<Rotation> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("Rotate:"))
        .and_then(|v| v.trim().parse::<u16>().ok())
        .and_then(|d| Rotation::from_degrees(d).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn degrees_round_trip_and_reject_others() {
        for d in [0, 90, 180, 270] {
            assert_eq!(Rotation::from_degrees(d).unwrap().degrees(), d);
        }
        assert!(Rotation::from_degrees(45).is_err());
        assert!(Rotation::from_degrees(360).is_err());
        assert_eq!(Rotation::default(), Rotation::R0);
        let r: Rotation = serde_json::from_str("180").unwrap();
        assert_eq!(r, Rotation::R180);
        assert!(serde_json::from_str::<Rotation>("45").is_err());
        assert_eq!(serde_json::to_string(&Rotation::R270).unwrap(), "270");
    }

    #[test]
    fn osd_output_is_parsed() {
        let out = "Page number: 0\nOrientation in degrees: 180\nRotate: 180\n\
                   Orientation confidence: 7.71\nScript: Latin\nScript confidence: 2.10\n";
        assert_eq!(parse_osd(out), Some(Rotation::R180));
        assert_eq!(parse_osd("Rotate: 90\n"), Some(Rotation::R90));
        assert_eq!(parse_osd("Rotate: 45\n"), None);
        assert_eq!(parse_osd("Too few characters. Skipping this page\n"), None);
    }
}
