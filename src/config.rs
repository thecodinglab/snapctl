//! `config.toml`: the user's preferences (architecture §8.1).
//!
//! `$XDG_CONFIG_HOME/snapctl/config.toml`, or `<dir>/config.toml` with
//! `--state-dir <dir>`. A missing file means defaults; unknown keys are an
//! error.
//!
//! ```toml
//! ip = "192.0.2.167"              # the scanner (else --ip)
//! connector_name = "snapctl@host" # default snapctl@<hostname>
//! notification_port = 55265       # announced in the connector record
//! discovery_port = 55274          # local port for discovery replies
//! output_dir = "/home/u/scans"
//! rotate = 0                      # 0 | 90 | 180 | 270
//! auto_rotate = false
//!
//! [scan]                          # defaults for scans; flags override
//! duplex = false
//! color = "auto"                  # auto | color | gray | bw
//! resolution = "auto"             # auto | dpi150 | dpi200 | dpi300 | dpi400
//! feed = "normal"                 # normal | continuous | manual
//! long_page = false
//! paper_size = "Auto"             # or { Fixed = <code> } (protocol §10.5)
//! blank_page_removal = false
//! reduce_bleed_through = false
//! multifeed_detection = true
//! manual_combine = false
//! compression = 3                 # 1..=5
//! paper_protection = false
//! ```
//!
//! `up_to_500mm` in `[scan]` is accepted when `true` (the iX2500 always uses
//! the 500 mm window, protocol §10.1); `false` is an error, since the shorter
//! 17828 window is not offered.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::output::orient::Rotation;
use crate::protocol::task::{ColorMode, Feed, PaperSize, Resolution, ScanSettings};

pub const CONFIG_FILE: &str = "config.toml";
pub const STATE_FILE: &str = "state.json";

/// Where config.toml and state.json are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub config_file: PathBuf,
    pub state_file: PathBuf,
}

impl Paths {
    /// Both files in `state_dir` if given; else `$XDG_CONFIG_HOME/snapctl/`
    /// and `$XDG_STATE_HOME/snapctl/` (the local data directory on platforms
    /// without a state directory).
    pub fn resolve(state_dir: Option<&Path>) -> Result<Paths> {
        if let Some(dir) = state_dir {
            return Ok(Paths {
                config_file: dir.join(CONFIG_FILE),
                state_file: dir.join(STATE_FILE),
            });
        }
        let dirs = directories::ProjectDirs::from("", "", "snapctl").ok_or_else(|| {
            Error::State("cannot determine the home directory; pass --state-dir".into())
        })?;
        let state = dirs.state_dir().unwrap_or_else(|| dirs.data_local_dir());
        Ok(Paths {
            config_file: dirs.config_dir().join(CONFIG_FILE),
            state_file: state.join(STATE_FILE),
        })
    }
}

/// `config.toml`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    /// The scanner's IP (unicast discovery and HTTPS).
    pub ip: Option<Ipv4Addr>,
    /// Defaults to `snapctl@<hostname>`.
    pub connector_name: Option<String>,
    /// Announced in the connector record; default 55265.
    pub notification_port: Option<u16>,
    /// The local discovery reply port; default 55274.
    pub discovery_port: Option<u16>,
    /// Where scans go by default.
    pub output_dir: Option<PathBuf>,
    /// Default clockwise page rotation; default 0.
    pub rotate: Option<Rotation>,
    /// Detect each page's orientation with tesseract; default off.
    pub auto_rotate: Option<bool>,
    /// Default scan settings.
    pub scan: Option<ScanSettings>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigFile {
    ip: Option<Ipv4Addr>,
    connector_name: Option<String>,
    notification_port: Option<u16>,
    discovery_port: Option<u16>,
    output_dir: Option<PathBuf>,
    rotate: Option<Rotation>,
    auto_rotate: Option<bool>,
    scan: Option<ScanTable>,
}

/// The `[scan]` table: [`ScanSettings`] field by field.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ScanTable {
    duplex: bool,
    color: ColorMode,
    resolution: Resolution,
    feed: Feed,
    long_page: bool,
    up_to_500mm: Option<bool>,
    paper_size: PaperSize,
    blank_page_removal: bool,
    reduce_bleed_through: bool,
    multifeed_detection: bool,
    manual_combine: bool,
    compression: u8,
    paper_protection: bool,
}

impl Default for ScanTable {
    fn default() -> Self {
        let d = ScanSettings::default();
        ScanTable {
            duplex: d.duplex,
            color: d.color,
            resolution: d.resolution,
            feed: d.feed,
            long_page: d.long_page,
            up_to_500mm: None,
            paper_size: d.paper_size,
            blank_page_removal: d.blank_page_removal,
            reduce_bleed_through: d.reduce_bleed_through,
            multifeed_detection: d.multifeed_detection,
            manual_combine: d.manual_combine,
            compression: d.compression,
            paper_protection: d.paper_protection,
        }
    }
}

impl ScanTable {
    fn settings(self) -> std::result::Result<ScanSettings, String> {
        if self.up_to_500mm == Some(false) {
            return Err(
                "[scan] up_to_500mm = false is no longer supported: the iX2500 always scans \
                 normal pages with the 500 mm window (24240); remove the key"
                    .into(),
            );
        }
        let settings = ScanSettings {
            duplex: self.duplex,
            color: self.color,
            resolution: self.resolution,
            feed: self.feed,
            long_page: self.long_page,
            paper_size: self.paper_size,
            blank_page_removal: self.blank_page_removal,
            reduce_bleed_through: self.reduce_bleed_through,
            multifeed_detection: self.multifeed_detection,
            manual_combine: self.manual_combine,
            compression: self.compression,
            paper_protection: self.paper_protection,
        };
        settings.validate().map_err(|e| format!("[scan]: {e}"))?;
        Ok(settings)
    }
}

impl Config {
    /// Parses config.toml text.
    pub fn parse(text: &str) -> std::result::Result<Config, String> {
        let file: ConfigFile = toml::from_str(text).map_err(|e| e.to_string())?;
        Ok(Config {
            ip: file.ip,
            connector_name: file.connector_name,
            notification_port: file.notification_port,
            discovery_port: file.discovery_port,
            output_dir: file.output_dir,
            rotate: file.rotate,
            auto_rotate: file.auto_rotate,
            scan: file.scan.map(ScanTable::settings).transpose()?,
        })
    }

    /// A missing file is `Config::default()`; anything wrong in it is
    /// `Error::State`.
    pub fn load(path: &Path) -> Result<Config> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(Error::State(format!("reading {}: {e}", path.display()))),
        };
        Config::parse(&text).map_err(|e| Error::State(format!("{}: {e}", path.display())))
    }
}

/// The host name, from the kernel or `$HOSTNAME`; `localhost` if unknown.
fn hostname() -> String {
    let from_file = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    from_file("/proc/sys/kernel/hostname")
        .or_else(|| from_file("/etc/hostname"))
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "localhost".to_string())
}

/// `snapctl@<hostname>`.
pub fn default_connector_name() -> String {
    format!("snapctl@{}", hostname())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_in_state_dir() {
        let p = Paths::resolve(Some(Path::new("/tmp/x"))).unwrap();
        assert_eq!(p.config_file, Path::new("/tmp/x/config.toml"));
        assert_eq!(p.state_file, Path::new("/tmp/x/state.json"));
    }

    #[test]
    fn xdg_paths_end_in_snapctl() {
        if let Ok(p) = Paths::resolve(None) {
            assert!(p.config_file.ends_with("snapctl/config.toml"), "{p:?}");
            assert!(p.state_file.ends_with("snapctl/state.json"), "{p:?}");
        }
    }

    #[test]
    fn missing_config_is_default_and_bad_config_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE);
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        std::fs::write(&path, "ip = \"192.0.2.167\"\nnotification_port = 55265\n").unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.ip, Some(Ipv4Addr::new(192, 0, 2, 167)));
        assert_eq!(c.notification_port, Some(55265));
        std::fs::write(&path, "bogus_key = 1\n").unwrap();
        assert!(matches!(Config::load(&path), Err(Error::State(_))));
        std::fs::write(&path, "ip = [").unwrap();
        assert!(matches!(Config::load(&path), Err(Error::State(_))));
    }

    #[test]
    fn rotation() {
        let c = Config::parse("rotate = 180\nauto_rotate = true\n").unwrap();
        assert_eq!(c.rotate, Some(Rotation::R180));
        assert_eq!(c.auto_rotate, Some(true));
        assert!(Config::parse("rotate = 45\n").is_err());
    }

    /// The `[scan]` table keeps its keys and representations.
    #[test]
    fn scan_table() {
        let c = Config::parse(
            "[scan]\nduplex = true\ncolor = \"gray\"\nresolution = \"dpi300\"\n\
             feed = \"manual\"\nmanual_combine = true\npaper_size = { Fixed = 4 }\n\
             compression = 5\nup_to_500mm = true\n",
        )
        .unwrap();
        assert_eq!(
            c.scan,
            Some(ScanSettings {
                duplex: true,
                color: ColorMode::Gray,
                resolution: Resolution::Dpi300,
                feed: Feed::Manual,
                manual_combine: true,
                paper_size: PaperSize::Fixed(4),
                compression: 5,
                ..ScanSettings::default()
            })
        );
        let c = Config::parse("[scan]\npaper_size = \"Auto\"\n").unwrap();
        assert_eq!(c.scan, Some(ScanSettings::default()));
        let err = Config::parse("[scan]\nup_to_500mm = false\n").unwrap_err();
        assert!(err.contains("24240"), "{err}");
        assert!(Config::parse("[scan]\ndpi = 300\n").is_err());
        assert!(Config::parse("[scan]\ncompression = 9\n").is_err());
    }

    #[test]
    fn connector_name_has_the_host() {
        let n = default_connector_name();
        assert!(n.starts_with("snapctl@") && n.len() > "snapctl@".len());
    }
}
