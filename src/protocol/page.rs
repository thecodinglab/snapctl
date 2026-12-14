//! The `images/info` reply: per-side page metadata (protocol §11.1).
//!
//! The request is `GET scan-control/images/info` (`api::scan`); this module
//! only parses. The shape:
//!
//! ```text
//! {"metadata": [ {
//!    "address": {"source": "front"|"back", "uri": ...},
//!    "image": {"read80": ["0","0",...], ... "read87": [...]},   // decimal byte strings
//!    "other_info": {"data_size", "multifeed" (2 = multifeed), "end_of_scan" ("true"/...),
//!                   "feeder", "image_quality_mode", "imp_counter", "detected"},
//!    "edge_image_process": {"image_info": {"path","type","color","width","height",
//!                           "dpi_x","dpi_y","is_front"}, "document_type", "rotation", ...},
//!    "rtos_image_proc": {...}
//! } ... ]}
//! ```
//!
//! Parsing is lenient: numbers may arrive as strings and vice versa, most
//! fields are optional (the iX2500 sends no `data_size`, for one), and unknown
//! fields are kept.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::protocol::sense::Detected;
use crate::types::Side;

/// The whole reply.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PageInfo {
    #[serde(default)]
    pub metadata: Vec<PageMeta>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One side's metadata, with typed accessors for the fields the scan job and
/// the output use.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PageMeta {
    #[serde(default)]
    pub address: Value,
    #[serde(default)]
    pub image: Value,
    #[serde(default)]
    pub other_info: Value,
    #[serde(default)]
    pub edge_image_process: Value,
    #[serde(default)]
    pub rtos_image_proc: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `edge_image_process.image_info`, numbers normalised.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImageInfo {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub dpi_x: Option<u32>,
    pub dpi_y: Option<u32>,
    pub color: Option<String>,
    pub kind: Option<String>,
    pub is_front: Option<bool>,
}

fn parse_err(detail: impl Into<String>) -> Error {
    Error::Malformed {
        what: "images/info",
        detail: detail.into(),
    }
}

/// A non-negative integer from a JSON number or a decimal string (trimmed).
fn lenient_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            n.as_f64()
                .filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= u64::MAX as f64)
                .map(|f| f as u64)
        }),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn lenient_u32(v: &Value) -> Option<u32> {
    lenient_u64(v).and_then(|n| u32::try_from(n).ok())
}

/// `true`/`false` (any case, as JSON or string), or 1/0.
fn lenient_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => {
            let s = s.trim();
            if s.eq_ignore_ascii_case("true") || s == "1" {
                Some(true)
            } else if s.eq_ignore_ascii_case("false") || s == "0" {
                Some(false)
            } else {
                None
            }
        }
        Value::Number(_) => lenient_u64(v).and_then(|n| match n {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }),
        _ => None,
    }
}

/// A string, or a number/bool rendered as one (`color` and `type` arrive as
/// either).
fn lenient_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// One element of a `readNN` array: a decimal byte (`"0".."255"`), as string or
/// number. Negative values down to -128 are accepted as two's complement, in
/// case the firmware prints signed bytes.
fn lenient_byte(v: &Value) -> Option<u8> {
    let n: i64 = match v {
        Value::Number(n) => n.as_i64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    match n {
        0..=255 => Some(n as u8),
        -128..=-1 => Some(n as i8 as u8),
        _ => None,
    }
}

impl PageInfo {
    /// Lenient parse: `metadata` missing or `null` → no sides; every entry must
    /// be an object; unknown fields are kept in `extra`.
    pub fn parse(body: &[u8]) -> Result<PageInfo> {
        let value: Value =
            serde_json::from_slice(body).map_err(|e| parse_err(format!("not JSON: {e}")))?;
        let Value::Object(mut obj) = value else {
            return Err(parse_err("reply is not a JSON object"));
        };
        let metadata = match obj.remove("metadata") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .into_iter()
                .enumerate()
                .map(|(i, item)| {
                    if !item.is_object() {
                        return Err(parse_err(format!("metadata[{i}] is not an object")));
                    }
                    serde_json::from_value::<PageMeta>(item)
                        .map_err(|e| parse_err(format!("metadata[{i}]: {e}")))
                })
                .collect::<Result<Vec<_>>>()?,
            Some(other) => {
                return Err(parse_err(format!(
                    "metadata is not an array: {}",
                    short(&other)
                )));
            }
        };
        Ok(PageInfo {
            metadata,
            extra: obj,
        })
    }

    /// The entry for `side`, if present.
    pub fn side(&self, side: Side) -> Option<&PageMeta> {
        self.metadata.iter().find(|m| m.source().ok() == Some(side))
    }

    /// True if any side has `end_of_scan == "true"`.
    pub fn end_of_scan(&self) -> bool {
        self.metadata.iter().any(PageMeta::is_end_of_scan)
    }
}

/// A JSON value shortened for error messages.
fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 60 {
        format!("{}...", s.chars().take(60).collect::<String>())
    } else {
        s
    }
}

impl PageMeta {
    fn other(&self, key: &str) -> Option<&Value> {
        self.other_info.get(key).filter(|v| !v.is_null())
    }

    /// `address.source`; unknown or missing → `Error::Malformed`.
    pub fn source(&self) -> Result<Side> {
        match self.address.get("source") {
            Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("front") => Ok(Side::Front),
            Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("back") => Ok(Side::Back),
            Some(v) => Err(parse_err(format!("unknown address.source {}", short(v)))),
            None => Err(parse_err("address.source missing")),
        }
    }

    /// `address.uri`, if present.
    pub fn uri(&self) -> Option<&str> {
        self.address.get("uri").and_then(Value::as_str)
    }

    /// The `image_block_num` query parameter of `address.uri`, if there is one.
    /// Only a cross-check against the block the page loop fetches: the loop
    /// follows the block rule of protocol §9.2, not the URI.
    pub fn uri_block(&self) -> Option<u32> {
        let query = self.uri()?.split_once('?')?.1;
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix("image_block_num="))
            .and_then(|v| v.parse().ok())
    }

    /// `other_info.end_of_scan` is `"true"` (any case) or a JSON `true`;
    /// anything else is "not the end".
    pub fn is_end_of_scan(&self) -> bool {
        match self.other("end_of_scan") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
            _ => false,
        }
    }

    /// `other_info.multifeed == 2`.
    pub fn is_multifeed(&self) -> bool {
        self.other("multifeed").and_then(lenient_u64) == Some(2)
    }

    /// `other_info.detected`; missing → `Ok(None)`. An empty string counts as
    /// missing (like `"success"`); a non-string value is `Error::Malformed`.
    pub fn detected(&self) -> Result<Option<Detected>> {
        match self.other("detected") {
            None => Ok(None),
            Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
            Some(Value::String(s)) => Detected::parse(s.trim()).map(Some),
            Some(v) => Err(parse_err(format!(
                "other_info.detected is not a string: {}",
                short(v)
            ))),
        }
    }

    /// `other_info.data_size` (bytes of the image), if present.
    pub fn data_size(&self) -> Option<u64> {
        self.other("data_size").and_then(lenient_u64)
    }

    /// `other_info.imp_counter` (the device's page counter), if present.
    pub fn imp_counter(&self) -> Option<u64> {
        self.other("imp_counter").and_then(lenient_u64)
    }

    /// `image.readNN` (0x80..=0x87) decoded from decimal strings to bytes.
    /// Missing or `null` → `Ok(None)`; a code outside 0x80..=0x87 is
    /// `Error::InvalidArgument`; a non-array or a non-byte element is
    /// `Error::Malformed`.
    pub fn read_data(&self, code: u8) -> Result<Option<Vec<u8>>> {
        if !(0x80..=0x87).contains(&code) {
            return Err(Error::InvalidArgument(format!(
                "READ data type 0x{code:02X} is not in 0x80..=0x87"
            )));
        }
        let key = format!("read{code:02x}");
        let items = match self.image.get(&key) {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::Array(items)) => items,
            Some(v) => {
                return Err(parse_err(format!(
                    "image.{key} is not an array: {}",
                    short(v)
                )));
            }
        };
        items
            .iter()
            .enumerate()
            .map(|(i, v)| {
                lenient_byte(v).ok_or_else(|| {
                    parse_err(format!("image.{key}[{i}] is not a byte: {}", short(v)))
                })
            })
            .collect::<Result<Vec<u8>>>()
            .map(Some)
    }

    /// The image height in lines: the 4th big-endian u32 of `read80`
    /// , used to patch long-page JPEG heights.
    ///
    /// `Ok(None)` if `read80` is missing, shorter than 16 bytes, or the word is
    /// 0. Only long-page and manual-feed pages need it (protocol §11.2).
    pub fn height_lines(&self) -> Result<Option<u32>> {
        let Some(bytes) = self.read_data(0x80)? else {
            return Ok(None);
        };
        if bytes.len() < 16 {
            return Ok(None);
        }
        let h = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Ok((h > 0).then_some(h))
    }

    /// `rtos_image_proc.image_height`: the other source for the long-page
    /// height, used when `read80` has none (protocol §11.2).
    pub fn rtos_image_height(&self) -> Option<u32> {
        self.rtos_image_proc
            .get("image_height")
            .and_then(lenient_u32)
            .filter(|&h| h > 0)
    }

    /// `edge_image_process.image_info`.
    pub fn image_info(&self) -> Option<ImageInfo> {
        let info = self.edge_image_process.get("image_info")?.as_object()?;
        let num = |k: &str| info.get(k).and_then(lenient_u32);
        let text = |k: &str| info.get(k).and_then(lenient_string);
        Some(ImageInfo {
            width: num("width"),
            height: num("height"),
            dpi_x: num("dpi_x"),
            dpi_y: num("dpi_y"),
            color: text("color"),
            kind: text("type"),
            is_front: info.get("is_front").and_then(lenient_bool),
        })
    }

    /// `edge_image_process.rotation`. Its meaning is open (protocol §15); it is
    /// only logged.
    pub fn rotation(&self) -> Option<u64> {
        self.edge_image_process
            .get("rotation")
            .and_then(lenient_u64)
    }

    /// `edge_image_process.blank_page_detection` (1 = the scanner found the side blank, protocol §9.2).
    pub fn blank_page_detection(&self) -> Option<u64> {
        self.edge_image_process
            .get("blank_page_detection")
            .and_then(lenient_u64)
    }

    /// `image_info.is_front` contradicts `address.source`. `address.source`
    /// decides (protocol §11.1); a conflict is worth a warning, because the
    /// side decides the block a duplex back is fetched from.
    pub fn side_conflict(&self) -> bool {
        match (self.source(), self.image_info().and_then(|i| i.is_front)) {
            (Ok(side), Some(is_front)) => is_front != (side == Side::Front),
            _ => false,
        }
    }

    /// One line with the fields that matter for a page, for `-v` logs. Holds no
    /// identifiers (paths and URIs are left out).
    pub fn summary(&self) -> String {
        let opt = |v: Option<String>| v.unwrap_or_else(|| "-".into());
        let num = |v: Option<u64>| opt(v.map(|n| n.to_string()));
        let source = self
            .address
            .get("source")
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        let info = self.image_info();
        let image = info.as_ref().map(|i| {
            format!(
                "{}x{}@{}x{} color {} type {}",
                num(i.width.map(u64::from)),
                num(i.height.map(u64::from)),
                num(i.dpi_x.map(u64::from)),
                num(i.dpi_y.map(u64::from)),
                opt(i.color.clone()),
                opt(i.kind.clone()),
            )
        });
        format!(
            "source {source}, is_front {}, data_size {}, end_of_scan {}, multifeed {}, \
             detected {}, imp_counter {}, rotation {}, blank_page_detection {}, image {}",
            opt(info.and_then(|i| i.is_front).map(|b| b.to_string())),
            num(self.data_size()),
            self.is_end_of_scan(),
            self.is_multifeed(),
            opt(self.other("detected").map(Value::to_string)),
            num(self.imp_counter()),
            num(self.rotation()),
            num(self.blank_page_detection()),
            opt(image),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::sense::Sense;

    const SIMPLEX: &str = include_str!("../../tests/fixtures/images_info/simplex_front.json");
    const DUPLEX: &str = include_str!("../../tests/fixtures/images_info/duplex_front_back.json");
    const MULTIFEED: &str = include_str!("../../tests/fixtures/images_info/multifeed.json");
    const END: &str = include_str!("../../tests/fixtures/images_info/end_of_scan.json");

    /// The three replies of a simplex scan of three sheets: one front per
    /// block, the last sheet.s own entry ends the scan (protocol §9.2).
    const THREE_SHEETS: &str =
        include_str!("../../tests/fixtures/images_info/simplex_three_sheets.json");

    fn parse(s: &str) -> PageInfo {
        PageInfo::parse(s.as_bytes()).unwrap()
    }

    #[test]
    fn three_sheets_one_front_per_block() {
        let replies: Vec<Value> = serde_json::from_str(THREE_SHEETS).unwrap();
        let infos: Vec<PageInfo> = replies.iter().map(|r| parse(&r.to_string())).collect();
        assert!(infos.iter().all(|i| i.metadata.len() == 1));
        for (i, info) in infos.iter().enumerate() {
            let m = &info.metadata[0];
            assert_eq!(m.source().unwrap(), Side::Front);
            assert_eq!(m.detected().unwrap(), Some(Detected::Success));
            assert_eq!(m.is_end_of_scan(), i == 2);
            assert_eq!(info.end_of_scan(), i == 2);
            assert_eq!(
                (m.data_size(), m.rotation(), m.uri_block()),
                (None, None, None)
            );
            assert!(!m.side_conflict());
        }
        let s = infos[2].metadata[0].summary();
        assert!(
            s.starts_with("source \"front\", is_front -, data_size -, end_of_scan true"),
            "{s}"
        );
        assert!(s.ends_with("image -"), "{s}");
    }

    #[test]
    fn uri_block_is_the_query_parameter() {
        let m = side(serde_json::json!({"address": {"source": "front",
            "uri": "/api/v2/scan-control/images?local_id=AB&image_block_num=7"}}));
        assert_eq!(m.uri_block(), Some(7));
        let m = side(serde_json::json!({"address": {"uri": "/x?image_block_num=x"}}));
        assert_eq!(m.uri_block(), None);
        let m = side(serde_json::json!({"address": {"uri": "/x"}}));
        assert_eq!(m.uri_block(), None);
    }

    #[test]
    fn side_conflict_between_source_and_is_front() {
        let m = side(serde_json::json!({
            "address": {"source": "back"},
            "edge_image_process": {"image_info": {"is_front": "true"}},
        }));
        assert!(m.side_conflict());
        let m = side(serde_json::json!({"address": {"source": "back"}}));
        assert!(!m.side_conflict());
    }

    #[test]
    fn simplex() {
        let info = parse(SIMPLEX);
        assert_eq!(info.metadata.len(), 1);
        assert!(!info.end_of_scan());
        let front = info.side(Side::Front).unwrap();
        assert!(info.side(Side::Back).is_none());
        assert_eq!(front.source().unwrap(), Side::Front);
        assert_eq!(
            front.uri(),
            Some("/api/v2/scan-control/images?image_block_num=1")
        );
        assert!(!front.is_end_of_scan());
        assert!(!front.is_multifeed());
        assert_eq!(front.data_size(), Some(412_345));
        assert_eq!(front.imp_counter(), Some(1201));
        assert_eq!(front.height_lines().unwrap(), Some(3508));
        assert_eq!(front.rtos_image_height(), Some(3508));
        assert_eq!(front.read_data(0x81).unwrap(), Some(vec![]));
        assert_eq!(front.read_data(0x82).unwrap(), Some(vec![1, 2, 255]));
        assert_eq!(front.read_data(0x87).unwrap(), None);
        assert_eq!(
            front.image_info(),
            Some(ImageInfo {
                width: Some(2480),
                height: Some(3508),
                dpi_x: Some(300),
                dpi_y: Some(300),
                color: Some("2".into()),
                kind: Some("1".into()),
                is_front: Some(true),
            })
        );
    }

    #[test]
    fn duplex_numbers_as_strings_and_unknown_fields() {
        let info = parse(DUPLEX);
        assert_eq!(info.metadata.len(), 2);
        assert_eq!(info.extra.get("unknown_top_level"), Some(&Value::from(42)));
        let front = info.side(Side::Front).unwrap();
        let back = info.side(Side::Back).unwrap();
        assert_eq!(back.source().unwrap(), Side::Back);
        assert!(back.extra.contains_key("future_field"));
        // "TRUE" on the back ends the batch.
        assert!(!front.is_end_of_scan());
        assert!(back.is_end_of_scan());
        assert!(info.end_of_scan());
        assert_eq!(front.data_size(), Some(1_048_576));
        assert_eq!(back.data_size(), Some(998_877));
        assert_eq!(front.imp_counter(), Some(1202));
        // read80 as strings and as numbers decode the same.
        assert_eq!(front.height_lines().unwrap(), Some(41415));
        assert_eq!(back.height_lines().unwrap(), Some(41415));
        assert_eq!(front.rtos_image_height(), Some(41415));
        assert_eq!(back.rtos_image_height(), None);
        let fi = front.image_info().unwrap();
        assert_eq!(
            (fi.width, fi.height, fi.dpi_x, fi.dpi_y),
            (Some(1240), Some(20708), Some(150), Some(150))
        );
        assert_eq!(fi.color.as_deref(), Some("4"));
        assert_eq!(fi.is_front, Some(true));
        let bi = back.image_info().unwrap();
        assert_eq!(bi.color.as_deref(), Some("gray"));
        assert_eq!(bi.kind, None);
        assert_eq!(bi.is_front, Some(false));
        // An empty `detected` counts as absent (no call into sense needed).
        assert_eq!(back.detected().unwrap(), None);
        // Round trip keeps everything.
        let again: PageInfo = serde_json::from_value(serde_json::to_value(&info).unwrap()).unwrap();
        assert_eq!(again, info);
    }

    #[test]
    fn multifeed() {
        let info = parse(MULTIFEED);
        let front = info.side(Side::Front).unwrap();
        assert!(front.is_multifeed());
        assert!(!info.end_of_scan());
        assert_eq!(front.data_size(), Some(0));
        assert_eq!(front.height_lines().unwrap(), None);
        assert_eq!(front.image_info(), None);
        assert_eq!(front.uri(), None);
    }

    #[test]
    fn end_of_scan_json_true() {
        let info = parse(END);
        assert!(info.end_of_scan());
        assert!(info.side(Side::Front).unwrap().is_end_of_scan());
    }

    #[test]
    fn detected_sense_strings() {
        let f = parse(SIMPLEX);
        assert_eq!(
            f.side(Side::Front).unwrap().detected().unwrap(),
            Some(Detected::Success)
        );
        let m = parse(MULTIFEED);
        assert_eq!(
            m.side(Side::Front).unwrap().detected().unwrap(),
            Some(Detected::Sense(Sense {
                key: 0x03,
                asc: 0x80,
                ascq: 0x07,
                extra: String::new(),
            }))
        );
        let e = parse(END);
        match e.side(Side::Front).unwrap().detected().unwrap() {
            Some(Detected::Sense(s)) => {
                assert_eq!(s.code(), "038001");
                assert_eq!(s.extra.to_ascii_lowercase(), "0000003f");
            }
            other => panic!("{other:?}"),
        }
    }

    fn side(v: Value) -> PageMeta {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn detected_rejects_non_strings() {
        let m = side(serde_json::json!({"other_info": {"detected": 3}}));
        assert!(matches!(m.detected(), Err(Error::Malformed { .. })));
        let m = side(serde_json::json!({"other_info": {"detected": null}}));
        assert_eq!(m.detected().unwrap(), None);
        let m = side(serde_json::json!({}));
        assert_eq!(m.detected().unwrap(), None);
    }

    #[test]
    fn lenient_flags() {
        for (v, end) in [
            (serde_json::json!("true"), true),
            (serde_json::json!("True"), true),
            (serde_json::json!(true), true),
            (serde_json::json!("false"), false),
            (serde_json::json!(""), false),
            (serde_json::json!(1), false), // only strings (and JSON booleans) count
            (serde_json::json!(null), false),
        ] {
            let m = side(serde_json::json!({"other_info": {"end_of_scan": v}}));
            assert_eq!(m.is_end_of_scan(), end, "{v}");
        }
        for (v, mf) in [
            (serde_json::json!(2), true),
            (serde_json::json!("2"), true),
            (serde_json::json!(" 2 "), true),
            (serde_json::json!(2.0), true),
            (serde_json::json!(1), false),
            (serde_json::json!("x"), false),
        ] {
            let m = side(serde_json::json!({"other_info": {"multifeed": v}}));
            assert_eq!(m.is_multifeed(), mf, "{v}");
        }
        let m = side(serde_json::json!({"other_info": {"data_size": -5}}));
        assert_eq!(m.data_size(), None);
    }

    #[test]
    fn source_errors() {
        assert!(side(serde_json::json!({})).source().is_err());
        assert!(
            side(serde_json::json!({"address": {"source": "middle"}}))
                .source()
                .is_err()
        );
        assert!(
            side(serde_json::json!({"address": {"source": 1}}))
                .source()
                .is_err()
        );
        assert_eq!(
            side(serde_json::json!({"address": {"source": "BACK"}}))
                .source()
                .unwrap(),
            Side::Back
        );
    }

    #[test]
    fn read_data_errors_and_signed_bytes() {
        let m = side(serde_json::json!({"image": {
            "read80": ["0", "x"],
            "read81": "nope",
            "read82": ["-1", -128, "256"],
            "read83": ["-1", -128, " 7 "]
        }}));
        assert!(matches!(m.read_data(0x80), Err(Error::Malformed { .. })));
        assert!(matches!(m.height_lines(), Err(Error::Malformed { .. })));
        assert!(matches!(m.read_data(0x81), Err(Error::Malformed { .. })));
        assert!(m.read_data(0x82).is_err());
        assert_eq!(m.read_data(0x83).unwrap(), Some(vec![0xFF, 0x80, 7]));
        assert!(matches!(m.read_data(0x88), Err(Error::InvalidArgument(_))));
        assert!(matches!(m.read_data(0x7F), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn height_lines_edge_cases() {
        let short = side(serde_json::json!({"image": {"read80": vec!["1"; 15]}}));
        assert_eq!(short.height_lines().unwrap(), None);
        let zero = side(serde_json::json!({"image": {"read80": vec!["0"; 16]}}));
        assert_eq!(zero.height_lines().unwrap(), None);
        let mut exact = vec!["0"; 16];
        exact[12] = "1"; // 0x01000000
        let big = side(serde_json::json!({"image": {"read80": exact}}));
        assert_eq!(big.height_lines().unwrap(), Some(0x0100_0000));
    }

    #[test]
    fn parse_rejects_bad_shapes() {
        assert!(PageInfo::parse(b"").is_err());
        assert!(PageInfo::parse(b"[]").is_err());
        assert!(PageInfo::parse(br#"{"metadata": {}}"#).is_err());
        assert!(PageInfo::parse(br#"{"metadata": [1]}"#).is_err());
        let empty = PageInfo::parse(b"{}").unwrap();
        assert!(empty.metadata.is_empty());
        assert!(!empty.end_of_scan());
        let null = PageInfo::parse(br#"{"metadata": null, "x": 1}"#).unwrap();
        assert!(null.metadata.is_empty());
        assert_eq!(null.extra.get("x"), Some(&Value::from(1)));
    }
}
