//! A minimal ZIP writer and reader for the profile archive of `POST profiles/`
//! and `GET profiles` (protocol §7.3).
//!
//! The writer produces what `java.util.zip.ZipOutputStream` writes, the format
//! the scanner's own client uploads: every entry deflated (level 6), general
//! purpose flags 0x0808 (data descriptor + UTF-8 names), version 20, the local
//! header with CRC and sizes 0, a signed data descriptor after the data, then
//! the central directory and the end record. No extra fields, no comments, no
//! ZIP64.
//!
//! The reader takes any small single-disk archive with stored or deflated
//! entries, using the central directory (the local headers of a
//! data-descriptor archive carry no sizes).

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::decompress_to_vec_with_limit;

use crate::error::{Error, Result};

const LOC_SIG: u32 = 0x0403_4b50;
const EXT_SIG: u32 = 0x0807_4b50;
const CEN_SIG: u32 = 0x0201_4b50;
const END_SIG: u32 = 0x0605_4b50;
/// `version needed`/`made by` for deflate (2.0), as Java writes it.
const VERSION_DEFLATE: u16 = 20;
/// Bit 3 (sizes in the data descriptor) and bit 11 (UTF-8 names).
const FLAGS: u16 = 0x0808;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
/// `java.util.zip.Deflater.DEFAULT_COMPRESSION` is zlib level 6.
const DEFLATE_LEVEL: u8 = 6;
/// Upper bound for all entries of an archive together, decoded
/// (profile.json of 100 profiles is ~150 KB).
const MAX_DECODED: usize = 16 * 1024 * 1024;

/// One file in an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub data: Vec<u8>,
}

/// MS-DOS date and time (local time, 2 s resolution), as in the headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DosTime {
    pub time: u16,
    pub date: u16,
}

impl DosTime {
    /// From a civil date-time; years before 1980 clamp to 1980-01-01 00:00.
    pub fn from_civil(dt: jiff::civil::DateTime) -> DosTime {
        if dt.year() < 1980 {
            return DosTime {
                time: 0,
                date: (1 << 5) | 1,
            };
        }
        let year = (dt.year() - 1980).min(127) as u16;
        DosTime {
            time: ((dt.hour() as u16) << 11)
                | ((dt.minute() as u16) << 5)
                | (dt.second() as u16 / 2),
            date: (year << 9) | ((dt.month() as u16) << 5) | dt.day() as u16,
        }
    }

    /// The current local time.
    pub fn now() -> DosTime {
        DosTime::from_civil(jiff::ZonedDateTime::now().datetime())
    }
}

/// CRC-32 (IEEE 802.3, reflected, as in ZIP).
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::LazyLock<[u32; 256]> = std::sync::LazyLock::new(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    });
    let mut c = !0u32;
    for &b in data {
        c = TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn too_big(what: &str) -> Error {
    Error::InvalidArgument(format!("zip: {what} too large"))
}

/// Writes `entries` in order, each deflated, the way `ZipOutputStream` does.
pub fn write(entries: &[Entry], when: DosTime) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let count = u16::try_from(entries.len()).map_err(|_| too_big("entry count"))?;
    for e in entries {
        let name = e.name.as_bytes();
        let name_len = u16::try_from(name.len()).map_err(|_| too_big("entry name"))?;
        let offset = u32::try_from(out.len()).map_err(|_| too_big("archive"))?;
        let crc = crc32(&e.data);
        let packed = compress_to_vec(&e.data, DEFLATE_LEVEL);
        let csize = u32::try_from(packed.len()).map_err(|_| too_big("entry"))?;
        let size = u32::try_from(e.data.len()).map_err(|_| too_big("entry"))?;

        put32(&mut out, LOC_SIG);
        put16(&mut out, VERSION_DEFLATE);
        put16(&mut out, FLAGS);
        put16(&mut out, METHOD_DEFLATE);
        put16(&mut out, when.time);
        put16(&mut out, when.date);
        put32(&mut out, 0); // crc, in the data descriptor
        put32(&mut out, 0); // compressed size
        put32(&mut out, 0); // size
        put16(&mut out, name_len);
        put16(&mut out, 0); // extra
        out.extend_from_slice(name);
        out.extend_from_slice(&packed);
        put32(&mut out, EXT_SIG);
        put32(&mut out, crc);
        put32(&mut out, csize);
        put32(&mut out, size);

        put32(&mut central, CEN_SIG);
        put16(&mut central, VERSION_DEFLATE); // made by
        put16(&mut central, VERSION_DEFLATE); // needed
        put16(&mut central, FLAGS);
        put16(&mut central, METHOD_DEFLATE);
        put16(&mut central, when.time);
        put16(&mut central, when.date);
        put32(&mut central, crc);
        put32(&mut central, csize);
        put32(&mut central, size);
        put16(&mut central, name_len);
        put16(&mut central, 0); // extra
        put16(&mut central, 0); // comment
        put16(&mut central, 0); // disk
        put16(&mut central, 0); // internal attributes
        put32(&mut central, 0); // external attributes
        put32(&mut central, offset);
        central.extend_from_slice(name);
    }
    let cen_offset = u32::try_from(out.len()).map_err(|_| too_big("archive"))?;
    let cen_size = u32::try_from(central.len()).map_err(|_| too_big("archive"))?;
    out.extend_from_slice(&central);
    put32(&mut out, END_SIG);
    put16(&mut out, 0); // this disk
    put16(&mut out, 0); // disk with the central directory
    put16(&mut out, count);
    put16(&mut out, count);
    put32(&mut out, cen_size);
    put32(&mut out, cen_offset);
    put16(&mut out, 0); // comment
    Ok(out)
}

fn parse_err(detail: impl Into<String>) -> Error {
    Error::Malformed {
        what: "zip archive",
        detail: detail.into(),
    }
}

fn get16(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| parse_err(format!("truncated at {at}")))
}

fn get32(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| parse_err(format!("truncated at {at}")))
}

/// Reads every file entry (directories skipped) via the central directory.
/// Checks each entry's CRC. All entries together may decode to at most 16 MiB.
pub fn read(zip: &[u8]) -> Result<Vec<Entry>> {
    read_limited(zip, MAX_DECODED)
}

/// [`read`] with at most `limit` decoded bytes in all. Each entry's declared
/// size is checked against what is left before it is decoded, and inflating
/// stops there too.
fn read_limited(zip: &[u8], limit: usize) -> Result<Vec<Entry>> {
    let mut left = limit;
    if zip.len() < 22 {
        return Err(parse_err("shorter than an end record"));
    }
    // The end record is the last 22 bytes plus a comment of at most 64 KiB.
    let lowest = zip.len().saturating_sub(22 + 0xFFFF);
    let end = (lowest..=zip.len() - 22)
        .rev()
        .find(|&i| get32(zip, i).is_ok_and(|s| s == END_SIG))
        .ok_or_else(|| parse_err("no end of central directory"))?;
    let count = get16(zip, end + 10)? as usize;
    let mut at = get32(zip, end + 16)? as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if get32(zip, at)? != CEN_SIG {
            return Err(parse_err(format!("bad central header at {at}")));
        }
        let flags = get16(zip, at + 8)?;
        let method = get16(zip, at + 10)?;
        let crc = get32(zip, at + 16)?;
        let csize = get32(zip, at + 20)? as usize;
        let size = get32(zip, at + 24)? as usize;
        let name_len = get16(zip, at + 28)? as usize;
        let extra_len = get16(zip, at + 30)? as usize;
        let comment_len = get16(zip, at + 32)? as usize;
        let local = get32(zip, at + 42)? as usize;
        let name_bytes = zip
            .get(at + 46..at + 46 + name_len)
            .ok_or_else(|| parse_err("truncated name"))?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        at += 46 + name_len + extra_len + comment_len;
        if flags & 1 != 0 {
            return Err(parse_err(format!("{name}: encrypted")));
        }
        if name.ends_with('/') {
            continue;
        }
        if get32(zip, local)? != LOC_SIG {
            return Err(parse_err(format!("{name}: bad local header")));
        }
        let data_at =
            local + 30 + get16(zip, local + 26)? as usize + get16(zip, local + 28)? as usize;
        let packed = zip
            .get(data_at..data_at + csize)
            .ok_or_else(|| parse_err(format!("{name}: truncated data")))?;
        let too_large = || parse_err(format!("larger than {limit} bytes decoded"));
        if size > left {
            return Err(too_large());
        }
        let data = match method {
            METHOD_STORED => packed.to_vec(),
            METHOD_DEFLATE => decompress_to_vec_with_limit(packed, left)
                .map_err(|e| parse_err(format!("{name}: inflate: {e:?}")))?,
            m => return Err(parse_err(format!("{name}: method {m}"))),
        };
        if data.len() != size || crc32(&data) != crc {
            return Err(parse_err(format!("{name}: size or CRC mismatch")));
        }
        left -= data.len();
        entries.push(Entry { name, data });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn when() -> DosTime {
        DosTime::from_civil(jiff::civil::date(2026, 12, 14).at(15, 30, 42, 0))
    }

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn dos_time_packs_fields() {
        let t = when();
        assert_eq!(t.time, (15 << 11) | (30 << 5) | 21);
        assert_eq!(t.date, (46 << 9) | (12 << 5) | 14);
        let old = DosTime::from_civil(jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0));
        assert_eq!((old.time, old.date), (0, 0x21));
    }

    /// The layout `ZipOutputStream` writes: local header with flags 0x0808,
    /// deflate, zero CRC/sizes, the name, the data, a signed data descriptor;
    /// then the central directory and the end record.
    #[test]
    fn layout_matches_java_zip_output_stream() {
        let a = Entry {
            name: "profile.json".into(),
            data: br#"{"version":10}"#.to_vec(),
        };
        let b = Entry {
            name: "info.json".into(),
            data: br#"{"total_number":0}"#.to_vec(),
        };
        let zip = write(&[a.clone(), b.clone()], when()).unwrap();

        // Entry 1, local header.
        assert_eq!(get32(&zip, 0).unwrap(), LOC_SIG);
        assert_eq!(get16(&zip, 4).unwrap(), 20);
        assert_eq!(get16(&zip, 6).unwrap(), 0x0808);
        assert_eq!(get16(&zip, 8).unwrap(), 8);
        assert_eq!(get16(&zip, 10).unwrap(), when().time);
        assert_eq!(get16(&zip, 12).unwrap(), when().date);
        assert_eq!(&zip[14..26], &[0; 12]);
        assert_eq!(get16(&zip, 26).unwrap(), 12);
        assert_eq!(get16(&zip, 28).unwrap(), 0);
        assert_eq!(&zip[30..42], b"profile.json");
        let packed = compress_to_vec(&a.data, 6);
        let d = 42 + packed.len();
        assert_eq!(&zip[42..d], &packed[..]);
        assert_eq!(get32(&zip, d).unwrap(), EXT_SIG);
        assert_eq!(get32(&zip, d + 4).unwrap(), crc32(&a.data));
        assert_eq!(get32(&zip, d + 8).unwrap() as usize, packed.len());
        assert_eq!(get32(&zip, d + 12).unwrap() as usize, a.data.len());
        // Entry 2 starts right after the descriptor.
        let second = d + 16;
        assert_eq!(get32(&zip, second).unwrap(), LOC_SIG);
        assert_eq!(&zip[second + 30..second + 39], b"info.json");

        // End record: two entries, central directory right before it.
        let end = zip.len() - 22;
        assert_eq!(get32(&zip, end).unwrap(), END_SIG);
        assert_eq!(get16(&zip, end + 8).unwrap(), 2);
        assert_eq!(get16(&zip, end + 10).unwrap(), 2);
        let cen = get32(&zip, end + 16).unwrap() as usize;
        let cen_size = get32(&zip, end + 12).unwrap() as usize;
        assert_eq!(cen + cen_size, end);
        assert_eq!(get32(&zip, cen).unwrap(), CEN_SIG);
        assert_eq!(get16(&zip, cen + 4).unwrap(), 20);
        assert_eq!(get16(&zip, cen + 8).unwrap(), 0x0808);
        assert_eq!(get32(&zip, cen + 16).unwrap(), crc32(&a.data));
        assert_eq!(get32(&zip, cen + 42).unwrap(), 0);
        assert_eq!(&zip[cen + 46..cen + 58], b"profile.json");
        let cen2 = cen + 46 + 12;
        assert_eq!(get32(&zip, cen2 + 42).unwrap() as usize, second);

        assert_eq!(read(&zip).unwrap(), vec![a, b]);
    }

    /// A stored entry with sizes in the local header (what other writers make).
    #[test]
    fn reads_stored_entries() {
        let data = b"{\"total_number\":4}";
        let mut z = Vec::new();
        put32(&mut z, LOC_SIG);
        put16(&mut z, 10);
        put16(&mut z, 0);
        put16(&mut z, 0);
        put32(&mut z, 0);
        put32(&mut z, crc32(data));
        put32(&mut z, data.len() as u32);
        put32(&mut z, data.len() as u32);
        put16(&mut z, 9);
        put16(&mut z, 0);
        z.extend_from_slice(b"info.json");
        z.extend_from_slice(data);
        let cen = z.len() as u32;
        put32(&mut z, CEN_SIG);
        put16(&mut z, 10);
        put16(&mut z, 10);
        put16(&mut z, 0);
        put16(&mut z, 0);
        put32(&mut z, 0);
        put32(&mut z, crc32(data));
        put32(&mut z, data.len() as u32);
        put32(&mut z, data.len() as u32);
        put16(&mut z, 9);
        put16(&mut z, 0);
        put16(&mut z, 0);
        put16(&mut z, 0);
        put16(&mut z, 0);
        put32(&mut z, 0);
        put32(&mut z, 0);
        z.extend_from_slice(b"info.json");
        let cen_size = z.len() as u32 - cen;
        put32(&mut z, END_SIG);
        put16(&mut z, 0);
        put16(&mut z, 0);
        put16(&mut z, 1);
        put16(&mut z, 1);
        put32(&mut z, cen_size);
        put32(&mut z, cen);
        put16(&mut z, 0);
        let entries = read(&z).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "info.json");
        assert_eq!(entries[0].data, data);
    }

    #[test]
    fn rejects_garbage_and_bad_crc() {
        assert!(read(b"not a zip").is_err());
        let mut zip = write(
            &[Entry {
                name: "a".into(),
                data: b"hello".to_vec(),
            }],
            when(),
        )
        .unwrap();
        // Corrupt the CRC in the central directory.
        let end = zip.len() - 22;
        let cen = get32(&zip, end + 16).unwrap() as usize;
        zip[cen + 16] ^= 0xFF;
        assert!(read(&zip).unwrap_err().to_string().contains("CRC"));
    }

    /// The limit is on all entries together: many central records pointing
    /// at one small, highly compressed entry don't add up past it.
    #[test]
    fn the_decoded_size_is_bounded_in_all() {
        let data = vec![0u8; 4096];
        let one = write(
            &[Entry {
                name: "a".into(),
                data: data.clone(),
            }],
            when(),
        )
        .unwrap();
        let end = one.len() - 22;
        let cen = get32(&one, end + 16).unwrap() as usize;
        let record = &one[cen..end];
        let copies = 8u16;
        let mut zip = one[..cen].to_vec();
        for _ in 0..copies {
            zip.extend_from_slice(record);
        }
        put32(&mut zip, END_SIG);
        put16(&mut zip, 0);
        put16(&mut zip, 0);
        put16(&mut zip, copies);
        put16(&mut zip, copies);
        put32(&mut zip, (record.len() * copies as usize) as u32);
        put32(&mut zip, cen as u32);
        put16(&mut zip, 0);

        assert_eq!(read_limited(&zip, 8 * 4096).unwrap().len(), 8);
        let err = read_limited(&zip, 8 * 4096 - 1).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        // A single entry over the limit is refused before it is inflated.
        assert!(read_limited(&one, 4095).is_err());
    }
}
