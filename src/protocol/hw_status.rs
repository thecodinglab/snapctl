//! The 48-byte hardware status (protocol §5.2), as returned by `GET
//! device-info/hardware-status?local_id=<id>&operation_code=1`:
//! `{"hardware_status": {"data_type00": [48 ints]}}`.
//!
//! Two facts matter for the flows and are easy to confuse:
//!
//! - byte 19 bit 0x80 says the scanner is **locked** (by some host);
//! - bytes 24..39 are the `local_id` of the host **selected on the touch
//!   panel**. They are not the lock holder: while another host holds a lock,
//!   they keep showing the selected host (protocol §5.2).

use serde::Serialize;
use serde_json::Value;

use crate::error::{Error, Result, lenient_i64};
use crate::types::LocalId;

pub const HW_STATUS_LEN: usize = 48;

/// The raw 48 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HwStatus(pub [u8; HW_STATUS_LEN]);

/// Every known bit, decoded. Bytes 12, 13 and 16 have no known meaning
/// (protocol §15) and are kept raw.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HwFlags {
    /// byte 2 0x80
    pub top: bool,
    /// byte 3 0x80
    pub hopper_empty: bool,
    /// byte 3 0x20
    pub adf_cover_open: bool,
    /// byte 3 0x01
    pub exit: bool,
    /// byte 4 0x80
    pub sleep: bool,
    /// byte 4 0x20
    pub scan_button_long: bool,
    /// byte 4 0x01
    pub scan_button: bool,
    /// byte 6 0x01
    pub double_feed: bool,
    /// byte 7 (0 = none)
    pub error_code: u8,
    /// byte 14 0x08
    pub cancel_pressed: bool,
    /// byte 14 0x10
    pub manual_feed: bool,
    /// byte 14 0x20
    pub continuous: bool,
    /// byte 14 0x40
    pub end_scan_pressed: bool,
    /// byte 19 0x80
    pub locked: bool,
    /// byte 21 0x40
    pub profile_save_mode: bool,
    /// byte 21 0x18
    pub profile_display_mode: u8,
    /// byte 21 0x02: "don't detect multifeed when restarting" after a multifeed
    /// stop (protocol §9.3)
    pub multifeed_detection_off: bool,
    /// byte 21 0x01
    pub save_multifeed_image: bool,
    /// byte 40 0x01
    pub double_page_merge: bool,
    /// byte 40 0x02
    pub paper_protection: bool,
    /// bytes 12, 13, 16
    pub unknown_12_13_16: [u8; 3],
}

/// The host selected on the panel, relative to us.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Owner {
    None,
    Us,
    Other(LocalId),
}

impl Owner {
    /// `selected` relative to `us`.
    pub fn of(selected: Option<LocalId>, us: &LocalId) -> Owner {
        match selected {
            None => Owner::None,
            Some(id) if id == *us => Owner::Us,
            Some(id) => Owner::Other(id),
        }
    }
}

fn malformed(detail: impl Into<String>) -> Error {
    Error::malformed("hardware status", detail)
}

impl HwStatus {
    /// Exactly 48 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<HwStatus> {
        let arr: [u8; HW_STATUS_LEN] = bytes.try_into().map_err(|_| {
            malformed(format!(
                "expected {HW_STATUS_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(HwStatus(arr))
    }

    /// Parses the JSON reply: `data_type00`, or another `data_type0N` key, with
    /// integers 0..=255 (numbers or numeric strings).
    pub fn parse_json(body: &[u8]) -> Result<HwStatus> {
        let v: Value = serde_json::from_slice(body)?;
        let hs = v
            .get("hardware_status")
            .and_then(Value::as_object)
            .ok_or_else(|| malformed("no `hardware_status` object"))?;
        let data = ["data_type00", "data_type01", "data_type02"]
            .iter()
            .find_map(|k| hs.get(*k))
            .or_else(|| {
                hs.iter()
                    .find(|(k, _)| k.starts_with("data_type"))
                    .map(|(_, v)| v)
            })
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("no `data_type0N` array"))?;
        let bytes = data
            .iter()
            .map(|b| {
                lenient_i64(b)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| malformed(format!("not a byte: {b}")))
            })
            .collect::<Result<Vec<u8>>>()?;
        HwStatus::from_bytes(&bytes)
    }

    pub fn flags(&self) -> HwFlags {
        let b = &self.0;
        let bit = |i: usize, m: u8| b[i] & m != 0;
        HwFlags {
            top: bit(2, 0x80),
            hopper_empty: bit(3, 0x80),
            adf_cover_open: bit(3, 0x20),
            exit: bit(3, 0x01),
            sleep: bit(4, 0x80),
            scan_button_long: bit(4, 0x20),
            scan_button: bit(4, 0x01),
            double_feed: bit(6, 0x01),
            error_code: b[7],
            cancel_pressed: bit(14, 0x08),
            manual_feed: bit(14, 0x10),
            continuous: bit(14, 0x20),
            end_scan_pressed: bit(14, 0x40),
            locked: bit(19, 0x80),
            profile_save_mode: bit(21, 0x40),
            profile_display_mode: b[21] & 0x18,
            multifeed_detection_off: bit(21, 0x02),
            save_multifeed_image: bit(21, 0x01),
            double_page_merge: bit(40, 0x01),
            paper_protection: bit(40, 0x02),
            unknown_12_13_16: [b[12], b[13], b[16]],
        }
    }

    /// Byte 19 0x80: some host holds a lock.
    pub fn locked(&self) -> bool {
        self.0[19] & 0x80 != 0
    }

    /// Bytes 24..39: the host selected on the touch panel; `None` if nobody
    /// is (all zero).
    pub fn selected(&self) -> Option<LocalId> {
        let id: [u8; 16] = self.0[24..40].try_into().expect("16 bytes");
        LocalId::non_zero(&id)
    }

    /// The selected host relative to `us`.
    pub fn selection(&self, us: &LocalId) -> Owner {
        Owner::of(self.selected(), us)
    }
}

impl std::fmt::Debug for HwStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HwStatus({})", hex::encode(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: [u8; 16] = [
        0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
        0xC0,
    ];
    const US: LocalId = LocalId([0x11; 16]);

    /// The shape of protocol §5.2's sample, with a synthetic connector ID.
    fn sample() -> [u8; 48] {
        let mut b = [0u8; 48];
        b[3] = 0x80;
        b[12] = 0x04;
        b[13] = 0x09;
        b[16] = 0x80;
        b[24..40].copy_from_slice(&OTHER);
        b
    }

    /// The scanner's JSON layout: one integer per line.
    fn as_json(bytes: &[u8]) -> String {
        let items: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
        format!(
            "{{\n\"hardware_status\": {{\n\"data_type00\": [\n{}\n]\n}}\n}}",
            items.join(",\n")
        )
    }

    #[test]
    fn decodes_the_sample() {
        let hw = HwStatus::parse_json(as_json(&sample()).as_bytes()).unwrap();
        assert_eq!(
            hw.flags(),
            HwFlags {
                hopper_empty: true,
                unknown_12_13_16: [0x04, 0x09, 0x80],
                ..HwFlags::default()
            }
        );
        assert!(!hw.locked());
        assert_eq!(hw.selected(), Some(LocalId(OTHER)));
        assert_eq!(hw.selection(&US), Owner::Other(LocalId(OTHER)));
        assert_eq!(hw.selection(&LocalId(OTHER)), Owner::Us);
    }

    #[test]
    fn one_pattern_per_flag() {
        type Check = fn(&HwFlags) -> bool;
        let cases: &[(usize, u8, Check)] = &[
            (2, 0x80, |f| f.top),
            (3, 0x80, |f| f.hopper_empty),
            (3, 0x20, |f| f.adf_cover_open),
            (3, 0x01, |f| f.exit),
            (4, 0x80, |f| f.sleep),
            (4, 0x20, |f| f.scan_button_long),
            (4, 0x01, |f| f.scan_button),
            (6, 0x01, |f| f.double_feed),
            (7, 0x55, |f| f.error_code == 0x55),
            (14, 0x08, |f| f.cancel_pressed),
            (14, 0x10, |f| f.manual_feed),
            (14, 0x20, |f| f.continuous),
            (14, 0x40, |f| f.end_scan_pressed),
            (19, 0x80, |f| f.locked),
            (21, 0x40, |f| f.profile_save_mode),
            (21, 0x18, |f| f.profile_display_mode == 0x18),
            (21, 0x08, |f| f.profile_display_mode == 0x08),
            (21, 0x02, |f| f.multifeed_detection_off),
            (21, 0x01, |f| f.save_multifeed_image),
            (40, 0x01, |f| f.double_page_merge),
            (40, 0x02, |f| f.paper_protection),
        ];
        for (byte, mask, check) in cases {
            let mut b = [0u8; 48];
            b[*byte] = *mask;
            let f = HwStatus(b).flags();
            assert!(check(&f), "byte {byte} mask {mask:#x}");
            let set = serde_json::to_value(&f).unwrap();
            let zero = serde_json::to_value(HwFlags::default()).unwrap();
            let changed = set
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, v)| zero[k.as_str()] != **v)
                .count();
            assert_eq!(changed, 1, "byte {byte} mask {mask:#x}");
        }
    }

    /// A lock and the selection are independent: the selected host can be us
    /// while another host holds the lock.
    #[test]
    fn locked_and_selected_are_separate() {
        let mut b = [0u8; 48];
        b[19] = 0x80;
        let hw = HwStatus(b);
        assert!(hw.locked());
        assert_eq!(hw.selection(&US), Owner::None);
        b[24..40].copy_from_slice(&US.0);
        let hw = HwStatus(b);
        assert!(hw.locked());
        assert_eq!(hw.selection(&US), Owner::Us);
    }

    #[test]
    fn accepts_other_data_type_keys_and_rejects_bad_shapes() {
        let body = as_json(&sample()).replace("data_type00", "data_type01");
        assert!(HwStatus::parse_json(body.as_bytes()).is_ok());
        assert!(HwStatus::parse_json(br#"{"hardware_status": {"data_type00": ["7"]}}"#).is_err());
        let strings: Vec<String> = sample().iter().map(|b| format!("\"{b}\"")).collect();
        let body = format!(
            "{{\"hardware_status\": {{\"data_type00\": [{}]}}}}",
            strings.join(",")
        );
        assert_eq!(HwStatus::parse_json(body.as_bytes()).unwrap().0, sample());
        assert!(HwStatus::parse_json(as_json(&[0u8; 47]).as_bytes()).is_err());
        assert!(HwStatus::parse_json(br#"{"hardware_status": {"data_type00": [256]}}"#).is_err());
        assert!(HwStatus::parse_json(br#"{"other": {}}"#).is_err());
        assert!(HwStatus::from_bytes(&[0; 49]).is_err());
    }
}
