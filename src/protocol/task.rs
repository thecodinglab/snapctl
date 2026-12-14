//! `ScanSettings` → the `task` object of `POST scan-control/task/` (protocol
//! §10). Pure functions, no I/O.
//!
//! The task carries literal SCSI structures as JSON integer arrays:
//!
//! - `streams.set_window`: one 0x60-byte window descriptor per side (window id
//!   0x00 front, 0x80 back). The capture is always 300 dpi, colour (composition
//!   5), 8 bpp, JPEG (0x82, argument 4), width 10368 (1/1200 in); the length
//!   depends on [`PaperLength`]. `transfer_length` = 8 + the descriptors
//!   (protocol §10.1).
//! - `streams.mode_select`: MODE SELECT parameter lists, pages 0x3C, 0x38, 0x35,
//!   0x3A, 0x2B, 0x32, 0x2F (protocol §10.2).
//! - `streams.scanner_control`: SCANNER CONTROL function codes (protocol §10.3).
//! - `streams.send`: one SEND, data type 0x83, a 266-byte tone curve (protocol
//!   §10.4).
//! - `edge_image_process`: the requested colour mode, resolution, duplex,
//!   blank-page removal etc.; the scanner post-processes the 300 dpi capture
//!   (protocol §10.5).
//!
//! Every task is the local (non-cloud) variant. Besides the user's settings,
//! a little per-batch state goes into the task (the mode page 0x2F counter
//! reset, and the multifeed and paper-protection toggles the user can flip on
//! the panel after a stop): [`BatchState`] (protocol §10.6).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::types::{ScanMode, Side};

/// Length of one SET WINDOW descriptor.
pub const WINDOW_DESCRIPTOR_LEN: usize = 0x60;
/// Fixed capture resolution of the window descriptors.
pub const CAPTURE_DPI: u16 = 300;
/// Fixed window width in 1/1200 inch.
pub const WINDOW_WIDTH: u32 = 10368;
/// Length of the SEND (type 0x83) payload: 10-byte header + 256-entry curve.
pub const GAMMA_SEND_LEN: usize = 266;
/// SEND data type code of the tone curve.
pub const GAMMA_SEND_DATA_TYPE: u8 = 0x83;
/// The SET WINDOW header that `transfer_length` counts but the task omits.
pub const WINDOW_HEADER_LEN: usize = 8;

/// The fixed paper size codes of `common_parameter.paper_size` (which sizes
/// they stand for is open, protocol §15).
pub const FIXED_PAPER_SIZES: [u8; 9] = [1, 2, 4, 5, 7, 10, 12, 15, 16];

/// The colour mode delivered to the user (`edge_image_process` `color_mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorMode {
    /// 7
    #[default]
    Auto,
    /// 2
    Color,
    /// 4
    Gray,
    /// 8 ("monochrome")
    Bw,
}

/// The output resolution (`edge_image_process` `resolution`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Resolution {
    /// 0
    #[default]
    Auto,
    /// 150 ("normal")
    Dpi150,
    /// 200 ("fine")
    Dpi200,
    /// 300 ("superfine")
    Dpi300,
    /// 400 ("excellent")
    Dpi400,
}

/// Feed mode (`common_parameter.feed`; SCANNER CONTROL function).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Feed {
    /// feed 0, SCANNER CONTROL 1
    #[default]
    Normal,
    /// feed 1, SCANNER CONTROL 17
    Continuous,
    /// feed 2, SCANNER CONTROL 16 (parameter 0/2 with/without manual combine)
    Manual,
}

/// The window length (descriptor offsets 0x12 and 0x52, protocol §10.1).
/// Scanners without the 500 mm capability use 17828 for normal pages; the
/// iX2500 has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperLength {
    /// 24240: documents up to 500 mm.
    Up500mm,
    /// 83840: long page or manual feed, simplex.
    LongSimplex,
    /// 41415: long page or manual feed, duplex.
    LongDuplex,
}

/// Paper size (`common_parameter.paper_size`): 0 = auto, else one of the fixed
/// codes 1, 2, 4, 5, 7, 10, 12, 15, 16.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PaperSize {
    #[default]
    Auto,
    Fixed(u8),
}

/// Everything the user can choose for one scan. `Default`: auto colour, auto
/// resolution, simplex, normal feed, automatic size, multifeed detection on,
/// compression 3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScanSettings {
    pub duplex: bool,
    pub color: ColorMode,
    pub resolution: Resolution,
    pub feed: Feed,
    pub long_page: bool,
    pub paper_size: PaperSize,
    pub blank_page_removal: bool,
    pub reduce_bleed_through: bool,
    pub multifeed_detection: bool,
    /// Manual feed: combine pages ("manual combine").
    pub manual_combine: bool,
    /// Compression level 1..=5, sent as 7, 5, 4, 2, 1 (protocol §10.5).
    pub compression: u8,
    /// Paper protection: mode page 0x38 byte 5 = 0x0C instead of 0x08
    /// (protocol §10.2). Off by default.
    pub paper_protection: bool,
}

impl Default for ScanSettings {
    fn default() -> Self {
        ScanSettings {
            duplex: false,
            color: ColorMode::Auto,
            resolution: Resolution::Auto,
            feed: Feed::Normal,
            long_page: false,
            paper_size: PaperSize::Auto,
            blank_page_removal: false,
            reduce_bleed_through: false,
            multifeed_detection: true,
            manual_combine: false,
            compression: 3,
            paper_protection: false,
        }
    }
}

impl ScanSettings {
    /// `images/info` `mode` for these settings.
    pub fn scan_mode(&self) -> ScanMode {
        if self.duplex {
            ScanMode::Duplex
        } else {
            ScanMode::Simplex
        }
    }

    /// The sides captured per sheet, front first.
    pub fn sides(&self) -> &'static [Side] {
        if self.duplex {
            &[Side::Front, Side::Back]
        } else {
            &[Side::Front]
        }
    }

    /// Rejects combinations the scanner can't do; `Error::InvalidArgument`.
    pub fn validate(&self) -> Result<()> {
        if !(1..=5).contains(&self.compression) {
            return Err(Error::InvalidArgument(format!(
                "compression must be 1..=5, got {}",
                self.compression
            )));
        }
        if let PaperSize::Fixed(code) = self.paper_size
            && !FIXED_PAPER_SIZES.contains(&code)
        {
            return Err(Error::InvalidArgument(format!(
                "paper size code {code} is not one of {FIXED_PAPER_SIZES:?} (0 = auto)"
            )));
        }
        if self.manual_combine && self.feed != Feed::Manual {
            return Err(Error::InvalidArgument(
                "manual_combine needs feed = manual".to_owned(),
            ));
        }
        Ok(())
    }

    /// Long window and "special" size handling: long page or manual feed.
    fn long_window(&self) -> bool {
        self.long_page || self.feed == Feed::Manual
    }

    /// "Automatic size": decides pages 0x3C, 0x2B, 0x32 and `crop_mode`
    /// (protocol §10.2, §10.5).
    fn auto_size(&self) -> bool {
        !self.long_window() && self.paper_size == PaperSize::Auto
    }
}

impl ColorMode {
    /// Wire value: 7, 2, 4, 8.
    pub fn wire(self) -> u8 {
        match self {
            ColorMode::Auto => 7,
            ColorMode::Color => 2,
            ColorMode::Gray => 4,
            ColorMode::Bw => 8,
        }
    }
}

impl Resolution {
    /// Wire value: 0, 150, 200, 300, 400.
    pub fn wire(self) -> u16 {
        match self {
            Resolution::Auto => 0,
            Resolution::Dpi150 => 150,
            Resolution::Dpi200 => 200,
            Resolution::Dpi300 => 300,
            Resolution::Dpi400 => 400,
        }
    }
}

impl Feed {
    /// `common_parameter.feed`: 0, 1, 2.
    pub fn wire(self) -> u8 {
        match self {
            Feed::Normal => 0,
            Feed::Continuous => 1,
            Feed::Manual => 2,
        }
    }
}

impl PaperSize {
    /// `common_parameter.paper_size`: 0 for auto, else the code.
    pub fn wire(self) -> u8 {
        match self {
            PaperSize::Auto => 0,
            PaperSize::Fixed(code) => code,
        }
    }
}

impl PaperLength {
    /// Long page or manual feed → the long window (duplex halves it), else the
    /// 500 mm window.
    pub fn for_settings(settings: &ScanSettings) -> PaperLength {
        if settings.long_window() {
            if settings.duplex {
                PaperLength::LongDuplex
            } else {
                PaperLength::LongSimplex
            }
        } else {
            PaperLength::Up500mm
        }
    }

    /// Window length in 1/1200 inch: 24240, 83840, 41415.
    pub fn lines(self) -> u32 {
        match self {
            PaperLength::Up500mm => 24240,
            PaperLength::LongSimplex => 83840,
            PaperLength::LongDuplex => 41415,
        }
    }
}

/// One MODE SELECT parameter list (4-byte header + page), as sent in
/// `mode_select[]` (`parameter_list_length` = `bytes.len()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeSelect {
    pub bytes: Vec<u8>,
}

impl ModeSelect {
    /// A zero 4-byte header, then page code, page length and the page bytes.
    fn page(code: u8, data: &[u8]) -> ModeSelect {
        let mut bytes = vec![0, 0, 0, 0, code, data.len() as u8];
        bytes.extend_from_slice(data);
        ModeSelect { bytes }
    }

    /// The page code (byte 4).
    pub fn page_code(&self) -> u8 {
        self.bytes[4]
    }

    fn to_json(&self) -> Value {
        json!({
            "parameter_list_length": self.bytes.len(),
            "mode_page": self.bytes,
        })
    }
}

/// One SCANNER CONTROL entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScannerControl {
    pub function_type: u8,
    pub parameter1: Option<u8>,
}

impl ScannerControl {
    /// `parameter1` is sent only for functions 14 and 16 (protocol §10.3).
    fn to_json(self) -> Value {
        match self.parameter1 {
            Some(p) => json!({"function_type": self.function_type, "parameter1": p}),
            None => json!({"function_type": self.function_type}),
        }
    }
}

/// Per-batch state that goes into the task besides the settings (protocol
/// §10.6). The first batch of a job uses [`BatchState::first`]; a "continue
/// scanning" batch sets `continuation` and carries the panel's choices after a
/// stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchState {
    /// false on the first batch: mode page 0x2F byte 2 = 1 (reset the sheet
    /// counter). true on later batches of the same job: 0.
    pub continuation: bool,
    /// Cleared after a multifeed stop when hardware-status byte 21 has 0x02
    /// ("don't detect multifeed when restarting"). ANDed with the setting.
    pub multifeed_detection: bool,
    /// Cleared after a paper-protection stop when the user chose to continue.
    /// ANDed with the setting.
    pub paper_protection: bool,
    /// Hardware-status byte 21 bit 0x01 ("save the multifeed image"), the
    /// parameter of SCANNER CONTROL 14. Set for every task (protocol §10.3).
    pub save_multifeed_image: bool,
}

impl BatchState {
    /// The first batch of a job.
    pub fn first() -> BatchState {
        BatchState {
            continuation: false,
            multifeed_detection: true,
            paper_protection: true,
            save_multifeed_image: true,
        }
    }

    /// A "continue scanning" batch with the default toggles.
    pub fn continuation() -> BatchState {
        BatchState {
            continuation: true,
            ..BatchState::first()
        }
    }
}

impl Default for BatchState {
    fn default() -> Self {
        BatchState::first()
    }
}

/// Multifeed detection in effect: never with manual feed.
fn multifeed_on(settings: &ScanSettings, state: &BatchState) -> bool {
    settings.multifeed_detection && state.multifeed_detection && settings.feed != Feed::Manual
}

/// The 0x60-byte SET WINDOW descriptor for one side.
pub fn window_descriptor(side: Side, length: PaperLength) -> [u8; WINDOW_DESCRIPTOR_LEN] {
    let mut d = [0u8; WINDOW_DESCRIPTOR_LEN];
    let width = WINDOW_WIDTH.to_be_bytes();
    let len = length.lines().to_be_bytes();
    d[0x00] = side.window_id();
    d[0x02..0x04].copy_from_slice(&CAPTURE_DPI.to_be_bytes()); // X resolution
    d[0x04..0x06].copy_from_slice(&CAPTURE_DPI.to_be_bytes()); // Y resolution
    // 0x06 upper-left X, 0x0A upper-left Y: 0
    d[0x0E..0x12].copy_from_slice(&width);
    d[0x12..0x16].copy_from_slice(&len);
    d[0x19] = 5; // image composition: colour
    d[0x1A] = 8; // bits per pixel
    d[0x20] = 0x82; // compression: JPEG
    d[0x21] = 4; // compression argument
    // 0x22, 0x23: 0x80 0x80 only in the cloud variant
    // vendor unique area
    d[0x40] = 0xC1;
    d[0x41] = 0x80; // 0x04 in the cloud variant
    d[0x42] = 0x01;
    d[0x43] = 0x05;
    d[0x4D] = 0xC0;
    d[0x4E..0x52].copy_from_slice(&width);
    d[0x52..0x56].copy_from_slice(&len);
    d
}

/// `set_window.transfer_length`: 8 + 0x60 per side.
pub fn transfer_length(sides: usize) -> u32 {
    (WINDOW_HEADER_LEN + WINDOW_DESCRIPTOR_LEN * sides) as u32
}

/// The MODE SELECT parameter lists of a batch, in the order the scanner
/// expects them (protocol §10.2).
pub fn mode_selects(settings: &ScanSettings, state: &BatchState) -> Vec<ModeSelect> {
    let auto_size = settings.auto_size();
    // Blank-page detection needs auto size and no long page (manual feed counts).
    let blank = settings.blank_page_removal && auto_size;
    let page_38_2 = if multifeed_on(settings, state) {
        0xD0
    } else {
        0x00
    };
    let page_38_5 = if settings.paper_protection && state.paper_protection {
        0x0C
    } else {
        0x08
    };
    let page_3c: [u8; 6] = if auto_size {
        [0x87, 0x80, 0x80, 0xC0, 0, 0]
    } else {
        [0x04, 0x80, 0x00, 0xC0, 0, 0]
    };
    let (page_2b_head, page_32): ([u8; 3], [u8; 6]) = if blank {
        ([0xC0, 0xC0, 0x80], [0xFA, 0x40, 0, 0, 0, 0])
    } else {
        ([0x80, 0xC0, 0x80], [0; 6])
    };
    let mut page_2b = [0u8; 16];
    page_2b[..3].copy_from_slice(&page_2b_head);
    let counter_reset = u8::from(!state.continuation);

    vec![
        ModeSelect::page(0x3C, &page_3c),
        ModeSelect::page(0x38, &[page_38_2, 0, 0, page_38_5, 0, 0]),
        ModeSelect::page(0x35, &[0x00, 0x81, 0, 0, 0, 0]),
        ModeSelect::page(0x3A, &[0xC0, 0, 0, 0, 0x80, 0]),
        ModeSelect::page(0x2B, &page_2b),
        ModeSelect::page(0x32, &page_32),
        ModeSelect::page(0x2F, &[counter_reset, 0, 0, 0, 0, 0]),
    ]
}

/// The SCANNER CONTROL entries of a batch (protocol §10.3): the feed function, then 14
/// (multifeed, parameter = save the multifeed image) if detection is on.
pub fn scanner_controls(settings: &ScanSettings, state: &BatchState) -> Vec<ScannerControl> {
    let feed = match settings.feed {
        Feed::Normal => ScannerControl {
            function_type: 1,
            parameter1: None,
        },
        Feed::Continuous => ScannerControl {
            function_type: 17,
            parameter1: None,
        },
        Feed::Manual => ScannerControl {
            function_type: 16,
            parameter1: Some(if settings.manual_combine { 0 } else { 2 }),
        },
    };
    let mut out = vec![feed];
    if multifeed_on(settings, state) {
        out.push(ScannerControl {
            function_type: 14,
            parameter1: Some(u8::from(state.save_multifeed_image)),
        });
    }
    out
}

/// Header of the SEND type 0x83 payload.
const GAMMA_HEADER: [u8; 10] = [0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];

/// The 256-entry tone curve. It is exactly `round(255 * (i/255)^(1/1.8))`
/// (a gamma 1.8 curve; checked by a test), kept as a table so the wire bytes
/// never depend on floating-point rounding.
const GAMMA_CURVE: [u8; 256] = [
    0, 12, 17, 22, 25, 29, 32, 35, 37, 40, 42, 44, 47, 49, 51, 53, //
    55, 57, 58, 60, 62, 64, 65, 67, 69, 70, 72, 73, 75, 76, 78, 79, //
    80, 82, 83, 85, 86, 87, 89, 90, 91, 92, 94, 95, 96, 97, 98, 100, //
    101, 102, 103, 104, 105, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, //
    118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, //
    134, 135, 136, 137, 138, 139, 139, 140, 141, 142, 143, 144, 145, 146, 146, 147, //
    148, 149, 150, 151, 152, 152, 153, 154, 155, 156, 157, 157, 158, 159, 160, 161, //
    161, 162, 163, 164, 165, 165, 166, 167, 168, 169, 169, 170, 171, 172, 172, 173, //
    174, 175, 175, 176, 177, 178, 178, 179, 180, 181, 181, 182, 183, 183, 184, 185, //
    186, 186, 187, 188, 188, 189, 190, 191, 191, 192, 193, 193, 194, 195, 195, 196, //
    197, 198, 198, 199, 200, 200, 201, 202, 202, 203, 204, 204, 205, 206, 206, 207, //
    208, 208, 209, 209, 210, 211, 211, 212, 213, 213, 214, 215, 215, 216, 217, 217, //
    218, 218, 219, 220, 220, 221, 222, 222, 223, 223, 224, 225, 225, 226, 226, 227, //
    228, 228, 229, 230, 230, 231, 231, 232, 233, 233, 234, 234, 235, 236, 236, 237, //
    237, 238, 238, 239, 240, 240, 241, 241, 242, 243, 243, 244, 244, 245, 245, 246, //
    247, 247, 248, 248, 249, 249, 250, 251, 251, 252, 252, 253, 253, 254, 254, 255, //
];

/// The 266-byte SEND type 0x83 payload.
pub fn gamma_send() -> [u8; GAMMA_SEND_LEN] {
    let mut out = [0u8; GAMMA_SEND_LEN];
    out[..GAMMA_HEADER.len()].copy_from_slice(&GAMMA_HEADER);
    out[GAMMA_HEADER.len()..].copy_from_slice(&GAMMA_CURVE);
    out
}

/// `compress` for a profile compression level (see [`ScanSettings::compression`]).
fn compress_wire(level: u8) -> u8 {
    match level {
        1 => 7,
        2 => 5,
        3 => 4,
        4 => 2,
        5 => 1,
        _ => 0,
    }
}

/// The `edge_image_process` object.
///
/// Everything but the settings is fixed (protocol §10.5): `document_type` 0, no
/// carrier sheet, no vertical-line reduction, `binary_density` 0, `rotate` 0
/// (pages are turned on the host, if at all), and `color_adjustment` 1/1/1. The
/// four document types get the same parameters.
pub fn edge_image_process(settings: &ScanSettings) -> Value {
    let crop_mode = u8::from(settings.auto_size());
    let doc = json!({
        "color_mode": settings.color.wire(),
        "color_adjustment": {"color": 1, "gray": 1, "monochrome": 1},
        "paper_handling": u8::from(settings.duplex),
        "resolution": settings.resolution.wire(),
        "rotate": 0,
        "blank_page": u8::from(settings.blank_page_removal),
        "reduce_bleed_through": u8::from(settings.reduce_bleed_through),
        "binary_density": 0,
        "compress": compress_wire(settings.compression),
    });
    json!({
        "document_type": 0,
        "common_parameter": {
            "feed": settings.feed.wire(),
            "long_page": u8::from(settings.long_page),
            "paper_size": settings.paper_size.wire(),
            "crop_mode": crop_mode,
            "carrier_sheet": 0,
            "carrier_sheet_unite_size": 0,
            "carrier_sheet_crop_size": 0,
            "reduce_vertical_line": 0,
            "tab_index": 0,
            "multi_feed": 1,
        },
        "individual_parameters": {
            "document": doc.clone(),
            "card": doc.clone(),
            "receipt": doc.clone(),
            "photo": doc,
        },
    })
}

/// The complete `task` object (the value of `parameters.task`) for one batch.
/// Validates the settings first.
pub fn build_task(settings: &ScanSettings, state: &BatchState) -> Result<Value> {
    settings.validate()?;
    let length = PaperLength::for_settings(settings);
    let sides = settings.sides();
    let windows: Vec<Value> = sides
        .iter()
        .map(|&side| json!({"window_descriptor_block": window_descriptor(side, length).to_vec()}))
        .collect();
    let mode_select: Vec<Value> = mode_selects(settings, state)
        .iter()
        .map(ModeSelect::to_json)
        .collect();
    let scanner_control: Vec<Value> = scanner_controls(settings, state)
        .into_iter()
        .map(ScannerControl::to_json)
        .collect();
    Ok(json!({
        "streams": {
            "mode_select": mode_select,
            "set_window": {
                "transfer_length": transfer_length(sides.len()),
                "window_descriptor_block_length": WINDOW_DESCRIPTOR_LEN,
                "data": windows,
            },
            "scanner_control": scanner_control,
            "send": [{
                "transfer_data_type": GAMMA_SEND_DATA_TYPE,
                "transfer_length": GAMMA_SEND_LEN,
                "data": gamma_send().to_vec(),
            }],
        },
        "edge_image_process": edge_image_process(settings),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        hex::decode(s).unwrap()
    }

    #[test]
    fn wire_values() {
        assert_eq!(
            [
                ColorMode::Auto,
                ColorMode::Color,
                ColorMode::Gray,
                ColorMode::Bw
            ]
            .map(ColorMode::wire),
            [7, 2, 4, 8]
        );
        assert_eq!(
            [
                Resolution::Auto,
                Resolution::Dpi150,
                Resolution::Dpi200,
                Resolution::Dpi300,
                Resolution::Dpi400
            ]
            .map(Resolution::wire),
            [0, 150, 200, 300, 400]
        );
        assert_eq!(
            [
                PaperLength::Up500mm,
                PaperLength::LongSimplex,
                PaperLength::LongDuplex
            ]
            .map(PaperLength::lines),
            [24240, 83840, 41415]
        );
        assert_eq!(
            (1..=5).map(compress_wire).collect::<Vec<_>>(),
            [7, 5, 4, 2, 1]
        );
    }

    #[test]
    fn paper_length_choice() {
        let mut s = ScanSettings::default();
        assert_eq!(PaperLength::for_settings(&s), PaperLength::Up500mm);
        s.long_page = true;
        assert_eq!(PaperLength::for_settings(&s), PaperLength::LongSimplex);
        s.duplex = true;
        assert_eq!(PaperLength::for_settings(&s), PaperLength::LongDuplex);
        let manual = ScanSettings {
            feed: Feed::Manual,
            ..ScanSettings::default()
        };
        assert_eq!(PaperLength::for_settings(&manual), PaperLength::LongSimplex);
    }

    /// Byte for byte against the descriptor table of protocol §10.1, written
    /// out independently.
    #[test]
    fn window_descriptors_all_lengths() {
        for (len, be) in [
            (PaperLength::Up500mm, "00005eb0"),
            (PaperLength::LongSimplex, "00014780"),
            (PaperLength::LongDuplex, "0000a1c7"),
        ] {
            for (side, id) in [(Side::Front, "00"), (Side::Back, "80")] {
                let expected = hex(&format!(
                    "{id}00 012c 012c 00000000 00000000 00002880 {be} 000000 05 08 0000000000 82 04 0000
                     {zeros28}
                     c1 80 01 05 000000000000000000 c0 00002880 {be} 00000000000000000000",
                    zeros28 = "00".repeat(28)
                ));
                assert_eq!(expected.len(), WINDOW_DESCRIPTOR_LEN);
                assert_eq!(
                    window_descriptor(side, len).to_vec(),
                    expected,
                    "{side:?} {len:?}"
                );
            }
        }
    }

    #[test]
    fn transfer_lengths() {
        assert_eq!(transfer_length(1), 104);
        assert_eq!(transfer_length(2), 200);
    }

    fn pages(s: &ScanSettings, st: &BatchState) -> Vec<Vec<u8>> {
        mode_selects(s, st).into_iter().map(|m| m.bytes).collect()
    }

    #[test]
    fn mode_pages_default() {
        let p = pages(&ScanSettings::default(), &BatchState::first());
        let expected: Vec<Vec<u8>> = vec![
            hex("00000000 3c06 87 80 80 c0 00 00"),
            hex("00000000 3806 d0 00 00 08 00 00"),
            hex("00000000 3506 00 81 00 00 00 00"),
            hex("00000000 3a06 c0 00 00 00 80 00"),
            hex("00000000 2b10 80 c0 80 00000000000000000000000000"),
            hex("00000000 3206 00 00 00 00 00 00"),
            hex("00000000 2f06 01 00 00 00 00 00"),
        ];
        assert_eq!(p, expected);
        for m in mode_selects(&ScanSettings::default(), &BatchState::first()) {
            assert!(m.bytes.len() == 12 || (m.page_code() == 0x2B && m.bytes.len() == 22));
            assert_eq!(m.bytes[5] as usize, m.bytes.len() - 6);
        }
    }

    #[test]
    fn mode_page_2f_counter_reset_only_on_first_batch() {
        let s = ScanSettings::default();
        assert_eq!(
            pages(&s, &BatchState::first())[6],
            hex("00000000 2f06 01 0000000000")
        );
        assert_eq!(
            pages(&s, &BatchState::continuation())[6],
            hex("00000000 2f06 00 0000000000")
        );
    }

    #[test]
    fn mode_page_3c_and_crop_follow_auto_size() {
        let special = hex("00000000 3c06 04 80 00 c0 00 00");
        for s in [
            ScanSettings {
                long_page: true,
                ..Default::default()
            },
            ScanSettings {
                paper_size: PaperSize::Fixed(4),
                ..Default::default()
            },
            ScanSettings {
                feed: Feed::Manual,
                ..Default::default()
            },
        ] {
            assert_eq!(pages(&s, &BatchState::first())[0], special, "{s:?}");
            assert_eq!(edge_image_process(&s)["common_parameter"]["crop_mode"], 0);
        }
        assert_eq!(
            edge_image_process(&ScanSettings::default())["common_parameter"]["crop_mode"],
            1
        );
    }

    #[test]
    fn mode_page_38_multifeed_and_paper_protection() {
        let first = BatchState::first();
        let off = ScanSettings {
            multifeed_detection: false,
            ..Default::default()
        };
        assert_eq!(pages(&off, &first)[1], hex("00000000 3806 00 0000 08 0000"));
        let manual = ScanSettings {
            feed: Feed::Manual,
            ..Default::default()
        };
        assert_eq!(
            pages(&manual, &first)[1],
            hex("00000000 3806 00 0000 08 0000")
        );
        let pp = ScanSettings {
            paper_protection: true,
            ..Default::default()
        };
        assert_eq!(pages(&pp, &first)[1], hex("00000000 3806 d0 0000 0c 0000"));
        let after_stop = BatchState {
            paper_protection: false,
            multifeed_detection: false,
            ..BatchState::continuation()
        };
        assert_eq!(
            pages(&pp, &after_stop)[1],
            hex("00000000 3806 00 0000 08 0000")
        );
    }

    #[test]
    fn mode_pages_2b_32_blank_page() {
        let blank = ScanSettings {
            blank_page_removal: true,
            ..Default::default()
        };
        let p = pages(&blank, &BatchState::first());
        assert_eq!(
            p[4],
            hex("00000000 2b10 c0 c0 80 00000000000000000000000000")
        );
        assert_eq!(p[5], hex("00000000 3206 fa 40 00 00 00 00"));
        // Blank-page detection is dropped by the scanner pages for long/manual/fixed.
        let blank_long = ScanSettings {
            long_page: true,
            ..blank
        };
        let p = pages(&blank_long, &BatchState::first());
        assert_eq!(
            p[4],
            hex("00000000 2b10 80 c0 80 00000000000000000000000000")
        );
        assert_eq!(p[5], hex("00000000 3206 000000000000"));
        assert_eq!(
            edge_image_process(&blank_long)["individual_parameters"]["document"]["blank_page"],
            1
        );
    }

    #[test]
    fn scanner_control_entries() {
        let sc = |s: &ScanSettings, st: &BatchState| {
            scanner_controls(s, st)
                .into_iter()
                .map(|c| (c.function_type, c.parameter1))
                .collect::<Vec<_>>()
        };
        let first = BatchState::first();
        assert_eq!(
            sc(&ScanSettings::default(), &first),
            [(1, None), (14, Some(1))]
        );
        let cont = ScanSettings {
            feed: Feed::Continuous,
            ..Default::default()
        };
        assert_eq!(sc(&cont, &first), [(17, None), (14, Some(1))]);
        let manual = ScanSettings {
            feed: Feed::Manual,
            ..Default::default()
        };
        assert_eq!(sc(&manual, &first), [(16, Some(2))]);
        let combine = ScanSettings {
            manual_combine: true,
            ..manual
        };
        assert_eq!(sc(&combine, &first), [(16, Some(0))]);
        let off = ScanSettings {
            multifeed_detection: false,
            ..Default::default()
        };
        assert_eq!(sc(&off, &first), [(1, None)]);
        let no_save = BatchState {
            save_multifeed_image: false,
            ..first
        };
        assert_eq!(
            sc(&ScanSettings::default(), &no_save),
            [(1, None), (14, Some(0))]
        );
        // JSON: parameter1 only for 14 and 16.
        assert_eq!(
            ScannerControl {
                function_type: 1,
                parameter1: None
            }
            .to_json(),
            json!({"function_type": 1})
        );
    }

    #[test]
    fn gamma_payload() {
        let g = gamma_send();
        assert_eq!(g.len(), GAMMA_SEND_LEN);
        assert_eq!(&g[..10], &hex("00001000 0100 0100 0000")[..]);
        assert_eq!(&g[10..16], &[0, 12, 17, 22, 25, 29]);
        assert_eq!(g[GAMMA_SEND_LEN - 1], 255);
        assert!(g[10..].windows(2).all(|w| w[0] <= w[1]));
        // The curve is a gamma 1.8 table.
        for (i, &v) in GAMMA_CURVE.iter().enumerate() {
            let f = (255.0 * (i as f64 / 255.0).powf(1.0 / 1.8)).round() as u8;
            assert_eq!(v, f, "entry {i}");
        }
    }

    #[test]
    fn validate_rejects() {
        assert!(ScanSettings::default().validate().is_ok());
        for bad in [
            ScanSettings {
                compression: 0,
                ..Default::default()
            },
            ScanSettings {
                compression: 6,
                ..Default::default()
            },
            ScanSettings {
                paper_size: PaperSize::Fixed(3),
                ..Default::default()
            },
            ScanSettings {
                manual_combine: true,
                ..Default::default()
            },
        ] {
            let err = build_task(&bad, &BatchState::first()).unwrap_err();
            assert!(matches!(err, Error::InvalidArgument(_)), "{bad:?}: {err}");
        }
        for code in FIXED_PAPER_SIZES {
            let s = ScanSettings {
                paper_size: PaperSize::Fixed(code),
                ..Default::default()
            };
            assert!(s.validate().is_ok());
        }
    }

    #[test]
    fn task_shape() {
        let s = ScanSettings {
            duplex: true,
            ..Default::default()
        };
        let t = build_task(&s, &BatchState::first()).unwrap();
        let sw = &t["streams"]["set_window"];
        assert_eq!(sw["transfer_length"], 200);
        assert_eq!(sw["window_descriptor_block_length"], 96);
        let data = sw["data"].as_array().unwrap();
        assert_eq!(data.len(), 2);
        assert_eq!(data[0]["window_descriptor_block"][0], 0x00);
        assert_eq!(data[1]["window_descriptor_block"][0], 0x80);
        assert_eq!(
            t["streams"]["send"][0]["data"].as_array().unwrap().len(),
            266
        );
        assert!(t.get("streams_fb").is_none());
        let doc = &t["edge_image_process"]["individual_parameters"];
        assert_eq!(doc["document"]["paper_handling"], 1);
        assert_eq!(doc["document"], doc["photo"]);
    }
}
