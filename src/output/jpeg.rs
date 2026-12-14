//! Minimal JPEG header parsing and the long-page height patch (protocol §11.2).
//! No decoding or re-encoding: the scanner's JPEG bytes are kept.
//!
//! - [`parse_header`]: walks markers from SOI to the first SOFn (baseline 0xC0,
//!   extended 0xC1, progressive 0xC2, ...), reading height, width, components and
//!   precision, plus JFIF APP0 density and the Adobe APP14 marker if present.
//!   Skips APPn/COM/DQT/DHT/DRI segments by length; tolerates fill bytes
//!   (0xFF 0xFF..) and standalone markers (TEM, RSTn).
//! - [`patch_height`]: long-page and manual-feed pages carry a placeholder SOF
//!   height; the real one comes from the page metadata (protocol §11.2).
//!   Only the two height bytes change; nothing else in the file is touched.
//! - [`with_exif_orientation`]: inserts a minimal EXIF APP1 with `Orientation`, so
//!   viewers show a page upright without re-encoding it (`--format jpeg`).

use serde::Serialize;

use crate::error::{Error, Result};

const SOI: u8 = 0xD8;
const EOI: u8 = 0xD9;
const SOS: u8 = 0xDA;
const APP0: u8 = 0xE0;
const APP1: u8 = 0xE1;
const APP14: u8 = 0xEE;

/// JFIF density units.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum DensityUnit {
    /// 0: aspect ratio only
    None,
    /// 1
    PerInch,
    /// 2
    PerCm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Density {
    pub unit: DensityUnit,
    pub x: u16,
    pub y: u16,
}

impl Density {
    /// Dots per inch, if the unit is absolute and both values are non-zero.
    pub fn dpi(&self) -> Option<(f32, f32)> {
        if self.x == 0 || self.y == 0 {
            return None;
        }
        let (x, y) = (f32::from(self.x), f32::from(self.y));
        match self.unit {
            DensityUnit::None => None,
            DensityUnit::PerInch => Some((x, y)),
            DensityUnit::PerCm => Some((x * 2.54, y * 2.54)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct JpegHeader {
    pub width: u16,
    pub height: u16,
    /// 1 = grey, 3 = YCbCr/RGB, 4 = CMYK.
    pub components: u8,
    pub precision: u8,
    /// The SOF marker byte (0xC0..=0xCF minus DHT/JPG/DAC).
    pub sof_marker: u8,
    /// Byte offset of the 2-byte height field inside the file.
    pub height_offset: usize,
    pub density: Option<Density>,
    /// Adobe APP14 present (affects CMYK/YCC interpretation in PDF).
    pub adobe: bool,
    /// An EXIF APP1 segment (`Exif\0\0`) comes before the SOF.
    pub exif: bool,
    /// End offset of a JFIF APP0 segment that directly follows SOI (where an
    /// EXIF APP1 goes in [`with_exif_orientation`]).
    pub jfif_end: Option<usize>,
}

fn parse_err(detail: impl Into<String>) -> Error {
    Error::Malformed {
        what: "JPEG",
        detail: detail.into(),
    }
}

/// SOF0..SOF15 without DHT (0xC4), JPG (0xC8) and DAC (0xCC).
fn is_sof(marker: u8) -> bool {
    matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC)
}

/// Markers without a length field.
fn is_standalone(marker: u8) -> bool {
    matches!(marker, 0x01 | 0xD0..=0xD7)
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Parses up to the first SOF. Not a JPEG / truncated → `Error::Malformed`.
pub fn parse_header(data: &[u8]) -> Result<JpegHeader> {
    if data.len() < 2 || data[0] != 0xFF || data[1] != SOI {
        return Err(parse_err("missing SOI marker (not a JPEG)"));
    }
    let mut pos = 2;
    let mut density = None;
    let mut adobe = false;
    let mut exif = false;
    let mut jfif_end = None;
    loop {
        // Marker: 0xFF, any number of 0xFF fill bytes, then the code.
        if pos >= data.len() {
            return Err(parse_err("truncated before the SOF segment"));
        }
        if data[pos] != 0xFF {
            return Err(parse_err(format!(
                "expected a marker at offset {pos}, found 0x{:02X}",
                data[pos]
            )));
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        let Some(&marker) = data.get(pos) else {
            return Err(parse_err("truncated inside a marker"));
        };
        pos += 1;
        if marker == 0x00 {
            return Err(parse_err(format!(
                "stuffed 0xFF00 outside entropy-coded data at offset {}",
                pos - 2
            )));
        }
        if is_standalone(marker) {
            continue;
        }
        if marker == SOS || marker == EOI || marker == SOI {
            return Err(parse_err(format!(
                "marker 0x{marker:02X} before any SOF segment"
            )));
        }
        if pos + 2 > data.len() {
            return Err(parse_err(format!(
                "truncated length of segment 0x{marker:02X}"
            )));
        }
        let len = usize::from(be16(data, pos));
        if len < 2 {
            return Err(parse_err(format!(
                "segment 0x{marker:02X} has invalid length {len}"
            )));
        }
        let body_start = pos + 2;
        let end = pos + len;
        if end > data.len() {
            return Err(parse_err(format!(
                "segment 0x{marker:02X} at offset {} runs past the end ({len} bytes)",
                pos - 2
            )));
        }
        let body = &data[body_start..end];

        if is_sof(marker) {
            if body.len() < 6 {
                return Err(parse_err("SOF segment too short"));
            }
            let precision = body[0];
            let height = be16(body, 1);
            let width = be16(body, 3);
            let components = body[5];
            if width == 0 {
                return Err(parse_err("SOF width is 0"));
            }
            if components == 0 || components > 4 {
                return Err(parse_err(format!(
                    "SOF has {components} components (expected 1..=4)"
                )));
            }
            if body.len() < 6 + 3 * usize::from(components) {
                return Err(parse_err("SOF component table truncated"));
            }
            return Ok(JpegHeader {
                width,
                height,
                components,
                precision,
                sof_marker: marker,
                height_offset: body_start + 1,
                density,
                adobe,
                exif,
                jfif_end,
            });
        }
        if marker == APP0 && body_start == 6 && body.starts_with(b"JFIF\0") {
            jfif_end = Some(end);
        }
        match marker {
            // JFIF: "JFIF\0", version (2), units, Xdensity, Ydensity, thumbnail size.
            APP0 if density.is_none() && body.len() >= 12 && body.starts_with(b"JFIF\0") => {
                let unit = match body[7] {
                    0 => Some(DensityUnit::None),
                    1 => Some(DensityUnit::PerInch),
                    2 => Some(DensityUnit::PerCm),
                    _ => None, // unknown unit: ignore the density
                };
                density = unit.map(|unit| Density {
                    unit,
                    x: be16(body, 8),
                    y: be16(body, 10),
                });
            }
            APP1 if body.starts_with(b"Exif\0\0") => exif = true,
            APP14 if body.starts_with(b"Adobe") => adobe = true,
            _ => {}
        }
        pos = end;
    }
}

fn check_height(height: u32) -> Result<u16> {
    match u16::try_from(height) {
        Ok(h) if h > 0 => Ok(h),
        _ => Err(Error::InvalidArgument(format!(
            "JPEG height must be 1..=65535 lines, got {height}"
        ))),
    }
}

/// Overwrites the SOF height in place. `height` 0 or > 65535 lines is an error
/// (callers convert from `u32`).
pub fn patch_height(data: &mut [u8], height: u32) -> Result<()> {
    let h = check_height(height)?;
    let header = parse_header(data)?;
    data[header.height_offset..header.height_offset + 2].copy_from_slice(&h.to_be_bytes());
    Ok(())
}

/// Convenience: parse, patch if the SOF height differs from `lines`, return the
/// (possibly updated) header. `lines` 0 or > 65535 is an error even if no patch
/// would be needed.
pub fn fix_height(data: &mut [u8], lines: u32) -> Result<JpegHeader> {
    let h = check_height(lines)?;
    let mut header = parse_header(data)?;
    if header.height != h {
        tracing::debug!(
            from = header.height,
            to = h,
            "patching JPEG SOF height from read80"
        );
        data[header.height_offset..header.height_offset + 2].copy_from_slice(&h.to_be_bytes());
        header.height = h;
    }
    Ok(header)
}

/// The EXIF `Orientation` value that makes a viewer turn the image clockwise by
/// `degrees` (0, 90, 180 or 270): 1, 6, 3, 8.
pub fn exif_orientation(degrees: u16) -> Result<u16> {
    match degrees {
        0 => Ok(1),
        90 => Ok(6),
        180 => Ok(3),
        270 => Ok(8),
        _ => Err(Error::InvalidArgument(format!(
            "rotation must be 0, 90, 180 or 270 degrees, got {degrees}"
        ))),
    }
}

/// The JPEG with a minimal EXIF APP1 segment (IFD0 with only `Orientation`)
/// that tells viewers to turn it clockwise by `degrees`. The image data is not
/// touched (no re-encode). The segment goes right after SOI, or after a JFIF
/// APP0 that directly follows SOI (both orders are common; readers accept
/// either).
///
/// `Ok(None)` if the file already has an EXIF segment: it is left alone rather
/// than given a second, conflicting one. Viewers that ignore EXIF orientation
/// still show the stored (unrotated) image.
pub fn with_exif_orientation(data: &[u8], degrees: u16) -> Result<Option<Vec<u8>>> {
    let orientation = exif_orientation(degrees)?;
    let header = parse_header(data)?;
    if header.exif {
        return Ok(None);
    }
    // "Exif\0\0", then a big-endian TIFF header with IFD0 at offset 8: one entry
    // (0x0112 Orientation, SHORT, count 1, value left-justified), next IFD 0.
    let mut body = b"Exif\0\0MM\0\x2A\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01".to_vec();
    body.extend_from_slice(&orientation.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let at = header.jfif_end.unwrap_or(2);
    let mut out = Vec::with_capacity(data.len() + body.len() + 4);
    out.extend_from_slice(&data[..at]);
    out.extend_from_slice(&[0xFF, APP1]);
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&data[at..]);
    Ok(Some(out))
}

/// Hand-built JPEGs for tests (also used by `pdf.rs` tests).
#[cfg(test)]
pub(crate) mod testdata {
    /// Options for [`tiny`].
    #[derive(Clone, Copy)]
    pub struct Opts {
        pub components: u8,
        pub width: u16,
        pub height: u16,
        /// JFIF APP0 with (unit, x, y).
        pub jfif: Option<(u8, u16, u16)>,
        pub adobe: bool,
        /// Extra 0xFF fill bytes before the SOF marker.
        pub fill: usize,
        /// A COM segment before the SOF.
        pub comment: bool,
    }

    impl Default for Opts {
        fn default() -> Self {
            Opts {
                components: 1,
                width: 8,
                height: 8,
                jfif: Some((1, 300, 300)),
                adobe: false,
                fill: 0,
                comment: false,
            }
        }
    }

    fn segment(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
    }

    /// A minimal, decodable baseline JPEG: one all-ones quantisation table, a
    /// one-symbol DC table (category 0) and a one-symbol AC table (EOB), so every
    /// 8x8 block is flat mid-grey and costs 2 bits per component. `width` and
    /// `height` should be multiples of 8 for the entropy data to be exact.
    pub fn tiny(o: Opts) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8];
        if let Some((unit, x, y)) = o.jfif {
            let mut b = b"JFIF\0".to_vec();
            b.extend_from_slice(&[1, 1, unit]);
            b.extend_from_slice(&x.to_be_bytes());
            b.extend_from_slice(&y.to_be_bytes());
            b.extend_from_slice(&[0, 0]);
            segment(&mut v, 0xE0, &b);
        }
        if o.adobe {
            // "Adobe", version 100, flags0, flags1, transform (0 = none / CMYK).
            segment(&mut v, 0xEE, b"Adobe\x00\x64\x00\x00\x00\x00\x00");
        }
        if o.comment {
            segment(&mut v, 0xFE, b"snapctl test");
        }
        let mut dqt = vec![0x00];
        dqt.extend_from_slice(&[1; 64]);
        segment(&mut v, 0xDB, &dqt);
        // DC table 0: one code of length 1 for symbol 0.
        let mut dht = vec![0x00, 1];
        dht.extend_from_slice(&[0; 15]);
        dht.push(0x00);
        // AC table 0: one code of length 1 for symbol 0x00 (EOB).
        dht.extend_from_slice(&[0x10, 1]);
        dht.extend_from_slice(&[0; 15]);
        dht.push(0x00);
        segment(&mut v, 0xC4, &dht);
        v.extend(std::iter::repeat_n(0xFF, o.fill));
        let mut sof = vec![8];
        sof.extend_from_slice(&o.height.to_be_bytes());
        sof.extend_from_slice(&o.width.to_be_bytes());
        sof.push(o.components);
        for c in 0..o.components {
            sof.extend_from_slice(&[c + 1, 0x11, 0]);
        }
        segment(&mut v, 0xC0, &sof);
        let mut sos = vec![o.components];
        for c in 0..o.components {
            sos.extend_from_slice(&[c + 1, 0x00]);
        }
        sos.extend_from_slice(&[0, 63, 0]);
        segment(&mut v, 0xDA, &sos);
        // Entropy data: "00" per block, padded with 1-bits.
        let blocks = usize::from(o.width.div_ceil(8))
            * usize::from(o.height.div_ceil(8))
            * usize::from(o.components);
        let bits = blocks * 2;
        let mut data = vec![0u8; bits.div_ceil(8)];
        let pad = data.len() * 8 - bits;
        if pad > 0 {
            let last = data.len() - 1;
            data[last] = (1u8 << pad) - 1;
        }
        // No 0xFF can appear here (all-zero bytes plus a final pad < 0xFF).
        v.extend_from_slice(&data);
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::testdata::{Opts, tiny};
    use super::*;

    #[test]
    fn grey_baseline_header() {
        let j = tiny(Opts::default());
        let h = parse_header(&j).unwrap();
        assert_eq!(h.width, 8);
        assert_eq!(h.height, 8);
        assert_eq!(h.components, 1);
        assert_eq!(h.precision, 8);
        assert_eq!(h.sof_marker, 0xC0);
        assert!(!h.adobe);
        assert_eq!(
            h.density,
            Some(Density {
                unit: DensityUnit::PerInch,
                x: 300,
                y: 300
            })
        );
        assert_eq!(&j[h.height_offset..h.height_offset + 2], &[0, 8]);
        assert_eq!(&j[h.height_offset + 2..h.height_offset + 4], &[0, 8]);
    }

    #[test]
    fn three_components_with_fill_bytes_and_comment() {
        let j = tiny(Opts {
            components: 3,
            width: 2480,
            height: 3508,
            jfif: Some((2, 118, 118)),
            fill: 3,
            comment: true,
            ..Opts::default()
        });
        let h = parse_header(&j).unwrap();
        assert_eq!((h.width, h.height, h.components), (2480, 3508, 3));
        let d = h.density.unwrap();
        assert_eq!(d.unit, DensityUnit::PerCm);
        let (x, y) = d.dpi().unwrap();
        assert!((x - 299.72).abs() < 0.01 && (y - 299.72).abs() < 0.01);
        assert_eq!(be16(&j, h.height_offset), 3508);
    }

    #[test]
    fn no_jfif_and_adobe() {
        let j = tiny(Opts {
            components: 4,
            jfif: None,
            adobe: true,
            ..Opts::default()
        });
        let h = parse_header(&j).unwrap();
        assert_eq!(h.components, 4);
        assert!(h.adobe);
        assert_eq!(h.density, None);
    }

    #[test]
    fn aspect_only_density_has_no_dpi() {
        let j = tiny(Opts {
            jfif: Some((0, 1, 1)),
            ..Opts::default()
        });
        let d = parse_header(&j).unwrap().density.unwrap();
        assert_eq!(d.unit, DensityUnit::None);
        assert_eq!(d.dpi(), None);
    }

    #[test]
    fn progressive_and_extended_sof() {
        for m in [0xC1, 0xC2] {
            let mut j = tiny(Opts::default());
            let h = parse_header(&j).unwrap();
            j[h.height_offset - 4] = m; // the marker code byte
            let h2 = parse_header(&j).unwrap();
            assert_eq!(h2.sof_marker, m);
        }
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(parse_header(b"").is_err());
        assert!(parse_header(b"\x89PNG\r\n").is_err());
        let j = tiny(Opts::default());
        let h = parse_header(&j).unwrap();
        // Every truncation before the end of the SOF component table fails.
        for cut in 0..h.height_offset + 8 {
            assert!(parse_header(&j[..cut]).is_err(), "cut at {cut}");
        }
        // Segment length running past the end.
        let mut bad = j.clone();
        bad[4] = 0xFF;
        assert!(parse_header(&bad).is_err());
        // Length < 2.
        let mut bad = j.clone();
        bad[4] = 0;
        bad[5] = 1;
        assert!(parse_header(&bad).is_err());
        // Garbage where a marker should be.
        let mut bad = j.clone();
        bad[2] = 0x12;
        assert!(parse_header(&bad).is_err());
    }

    #[test]
    fn sos_before_sof_is_an_error() {
        let mut v = vec![0xFF, 0xD8];
        v.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02]);
        assert!(parse_header(&v).is_err());
        assert!(parse_header(&[0xFF, 0xD8, 0xFF, 0xD9]).is_err());
    }

    #[test]
    fn zero_width_or_bad_components_rejected() {
        let mut j = tiny(Opts::default());
        let h = parse_header(&j).unwrap();
        j[h.height_offset + 2] = 0;
        j[h.height_offset + 3] = 0;
        assert!(parse_header(&j).is_err());
        let mut j = tiny(Opts::default());
        j[h.height_offset + 4] = 5;
        assert!(parse_header(&j).is_err());
    }

    #[test]
    fn standalone_markers_are_skipped() {
        let j = tiny(Opts::default());
        let mut v = j[..2].to_vec();
        v.extend_from_slice(&[0xFF, 0x01, 0xFF, 0xD0]);
        v.extend_from_slice(&j[2..]);
        let h = parse_header(&v).unwrap();
        assert_eq!(h.height, 8);
        assert_eq!(h.height_offset, parse_header(&j).unwrap().height_offset + 4);
    }

    #[test]
    fn patch_height_changes_only_two_bytes() {
        let orig = tiny(Opts {
            components: 3,
            fill: 2,
            ..Opts::default()
        });
        let mut j = orig.clone();
        patch_height(&mut j, 41415).unwrap();
        let h = parse_header(&j).unwrap();
        assert_eq!(h.height, 41415);
        let diff: Vec<usize> = (0..j.len()).filter(|&i| j[i] != orig[i]).collect();
        assert!(
            diff.iter()
                .all(|&i| i == h.height_offset || i == h.height_offset + 1)
        );
        assert_eq!(j.len(), orig.len());
    }

    #[test]
    fn patch_height_limits() {
        let mut j = tiny(Opts::default());
        let orig = j.clone();
        assert!(matches!(
            patch_height(&mut j, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            patch_height(&mut j, 65536),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(j, orig);
        patch_height(&mut j, 65535).unwrap();
        assert_eq!(parse_header(&j).unwrap().height, 65535);
        assert!(patch_height(&mut b"nope".to_vec(), 10).is_err());
    }

    #[test]
    fn fix_height_patches_placeholder_only_when_needed() {
        // A placeholder height (e.g. the requested window length) is replaced.
        let mut j = tiny(Opts {
            height: 0xFFFF,
            ..Opts::default()
        });
        let h = fix_height(&mut j, 3508).unwrap();
        assert_eq!(h.height, 3508);
        assert_eq!(parse_header(&j).unwrap().height, 3508);

        // Same height: bytes untouched.
        let orig = tiny(Opts::default());
        let mut j = orig.clone();
        let h = fix_height(&mut j, 8).unwrap();
        assert_eq!(h, parse_header(&orig).unwrap());
        assert_eq!(j, orig);

        // DNL-style zero height in the SOF is patched too.
        let mut j = tiny(Opts {
            height: 0,
            ..Opts::default()
        });
        assert_eq!(parse_header(&j).unwrap().height, 0);
        assert_eq!(fix_height(&mut j, 16).unwrap().height, 16);

        assert!(fix_height(&mut j, 0).is_err());
        assert!(fix_height(&mut j, 70_000).is_err());
    }

    #[test]
    fn exif_orientation_is_inserted_without_touching_the_image() {
        let orig = tiny(Opts::default());
        let h0 = parse_header(&orig).unwrap();
        // SOI (2) + APP0 marker and length (4) + JFIF body (14).
        assert_eq!((h0.exif, h0.jfif_end), (false, Some(20)));
        let j = with_exif_orientation(&orig, 180).unwrap().unwrap();
        // After SOI + JFIF APP0: FF E1, length 34, "Exif\0\0", TIFF "MM".
        assert_eq!(&j[20..30], b"\xFF\xE1\x00\x22Exif\0\0");
        assert_eq!(&j[30..32], b"MM");
        // Orientation entry: tag 0x0112, SHORT, count 1, value 3 (180 degrees).
        assert_eq!(&j[40..50], b"\x01\x12\x00\x03\x00\x00\x00\x01\x00\x03");
        assert_eq!(j.len(), orig.len() + 36);
        // Everything else is byte-identical, in order.
        assert_eq!(&j[..20], &orig[..20]);
        assert_eq!(&j[56..], &orig[20..]);
        let h = parse_header(&j).unwrap();
        assert!(h.exif);
        assert_eq!(
            (h.width, h.height, h.density),
            (h0.width, h0.height, h0.density)
        );
        // A file that has EXIF already is left alone.
        assert_eq!(with_exif_orientation(&j, 90).unwrap(), None);

        // Without JFIF the segment goes right after SOI.
        let bare = tiny(Opts {
            jfif: None,
            ..Opts::default()
        });
        assert_eq!(parse_header(&bare).unwrap().jfif_end, None);
        let j = with_exif_orientation(&bare, 270).unwrap().unwrap();
        assert_eq!(&j[2..4], &[0xFF, 0xE1]);
        assert_eq!(&j[30..32], &[0x00, 0x08]);
        assert_eq!(&j[38..], &bare[2..]);

        assert_eq!(
            [0, 90, 180, 270].map(|d| exif_orientation(d).unwrap()),
            [1, 6, 3, 8]
        );
        assert!(exif_orientation(45).is_err());
        assert!(with_exif_orientation(&orig, 360).is_err());
        assert!(with_exif_orientation(b"nope", 180).is_err());
    }
}
