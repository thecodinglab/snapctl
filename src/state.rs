//! `state.json`: what this host keeps about itself and its scanners
//! (architecture §8.2), and the profile backups (§8.3).
//!
//! `$XDG_STATE_HOME/snapctl/state.json`, or `<dir>/state.json` with
//! `--state-dir <dir>`. Format version 1:
//!
//! ```json
//! {
//!   "version": 1,
//!   "local_id": "<32 upper-case hex>",
//!   "scanners": {
//!     "<serial>": {
//!       "auth_key": "<secret>",
//!       "spki_sha256": "<64 hex>",
//!       "cert_sha256": "<64 hex>",
//!       "last_ip": "192.0.2.167",
//!       "connector_name": "snapctl@host",
//!       "notification_port": 55265,
//!       "registered": true
//!     }
//!   }
//! }
//! ```
//!
//! - `local_id` (protocol §6.1) is generated once and never changed; a corrupt
//!   file or another version is an error, never a reset.
//! - Every field of a scanner may be missing or `null`. Saving writes all of
//!   them, in this order, pretty-printed with a trailing newline.
//! - Writes are atomic: an exclusive temp file (0600, random name), fsync,
//!   rename (the first creation hard-links instead, so a concurrent first run
//!   can't overwrite). The directory is created 0700; a directory others can
//!   write to is refused.
//! - The auth key is a secret: never printed or logged.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::types::{AuthKey, LocalId, Sha256};

pub const STATE_VERSION: u32 = 1;

/// What this host keeps about one scanner, keyed by its serial number.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerState {
    pub auth_key: Option<AuthKey>,
    /// The SPKI pin (protocol §3.1).
    pub spki_sha256: Option<Sha256>,
    /// The whole certificate's fingerprint, for display.
    pub cert_sha256: Option<Sha256>,
    pub last_ip: Option<Ipv4Addr>,
    pub connector_name: Option<String>,
    pub notification_port: Option<u16>,
    /// Whether our connector is registered (set by `pair`, cleared by `unpair`).
    pub registered: bool,
}

/// `state.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    pub local_id: LocalId,
    #[serde(default)]
    pub scanners: BTreeMap<String, ScannerState>,
}

impl Default for State {
    fn default() -> Self {
        State::new()
    }
}

impl State {
    /// A new state with a fresh `local_id`.
    pub fn new() -> State {
        State {
            version: STATE_VERSION,
            local_id: LocalId::generate(),
            scanners: BTreeMap::new(),
        }
    }

    /// Parses the file's contents.
    pub fn parse(bytes: &[u8]) -> std::result::Result<State, String> {
        let state: State = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if state.version != STATE_VERSION {
            return Err(format!(
                "unsupported state version {} (this snapctl understands {STATE_VERSION})",
                state.version
            ));
        }
        Ok(state)
    }

    /// The file's contents: pretty JSON with a trailing newline.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut json = serde_json::to_vec_pretty(self)?;
        json.push(b'\n');
        Ok(json)
    }

    /// Loads `path`; `Ok(None)` if it doesn't exist (`--dry-run` creates no
    /// files). A file other users can read or write, or one in a directory
    /// they can write to, is refused: it holds the auth keys and the pins.
    pub fn load(path: &Path) -> Result<Option<State>> {
        let reading = |e: std::io::Error| Error::State(format!("reading {}: {e}", path.display()));
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(reading(e)),
        };
        check_private_file(path, &file)?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            check_private_dir(dir)?;
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes).map_err(reading)?;
        State::parse(&bytes)
            .map(Some)
            .map_err(|e| Error::State(format!("{}: {e}", path.display())))
    }

    /// Loads `path`, or creates and saves a new state if there is none.
    pub fn load_or_init(path: &Path) -> Result<State> {
        if let Some(state) = State::load(path)? {
            return Ok(state);
        }
        let state = State::new();
        match state.write(path, true) {
            Ok(()) => {
                tracing::info!(
                    "created {} with a new local_id {}",
                    path.display(),
                    state.local_id.redacted()
                );
                Ok(state)
            }
            // Another run created it first: use theirs.
            Err(Error::Io(e)) if e.kind() == ErrorKind::AlreadyExists => State::load(path)?
                .ok_or_else(|| Error::State(format!("{} vanished", path.display()))),
            Err(e) => Err(e),
        }
    }

    /// Atomic write, mode 0600 (directory 0700).
    pub fn save(&self, path: &Path) -> Result<()> {
        self.write(path, false)
    }

    /// Writes a fresh temp file next to `path` (0600, created exclusively, so
    /// a file or symlink already there is refused, never followed), fsyncs it,
    /// then renames it over `path` (or, with `create_new`, hard-links it, so an
    /// existing file is never replaced).
    fn write(&self, path: &Path, create_new: bool) -> Result<()> {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        create_private_dir(&dir)?;
        check_private_dir(&dir)?;
        let json = self.to_bytes()?;
        let file_name = path
            .file_name()
            .ok_or_else(|| Error::State(format!("{} is not a file path", path.display())))?
            .to_string_lossy()
            .into_owned();
        let tmp = dir.join(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let mut f = create_private_file(&tmp)
            .map_err(|e| Error::State(format!("creating {}: {e}", tmp.display())))?;
        let result = (|| -> Result<()> {
            f.write_all(&json)?;
            f.sync_all()?;
            if create_new {
                std::fs::hard_link(&tmp, path)?;
            } else {
                std::fs::rename(&tmp, path)?;
            }
            Ok(())
        })();
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        result?;
        // Make the rename durable.
        if let Ok(d) = std::fs::File::open(&dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    pub fn scanner(&self, serial: &str) -> Option<&ScannerState> {
        self.scanners.get(serial)
    }

    pub fn scanner_mut(&mut self, serial: &str) -> &mut ScannerState {
        self.scanners.entry(serial.to_owned()).or_default()
    }

    /// Records that `serial` is now at `ip`. Another scanner still recorded
    /// there is moved off it (`last_ip` cleared; pin and key stay), so a
    /// replacement scanner at a reused address doesn't make the IP ambiguous.
    pub fn set_last_ip(&mut self, serial: &str, ip: Ipv4Addr) {
        for (other, s) in self.scanners.iter_mut() {
            if other != serial && s.last_ip == Some(ip) {
                tracing::info!("{other} is no longer recorded at {ip}");
                s.last_ip = None;
            }
        }
        self.scanner_mut(serial).last_ip = Some(ip);
    }

    /// The scanner whose `last_ip` is `ip`, if exactly one: `(serial, state)`.
    pub fn scanner_by_ip(&self, ip: Ipv4Addr) -> Option<(&str, &ScannerState)> {
        let mut matches = self.scanners.iter().filter(|(_, s)| s.last_ip == Some(ip));
        let first = matches.next()?;
        if matches.next().is_some() {
            tracing::warn!("several scanners in the state file have the IP {ip}");
            return None;
        }
        Some((first.0.as_str(), first.1))
    }
}

/// Writes the raw `GET profiles` reply from before a profile change to
/// `<state dir>/backup/profiles-<UTC stamp>-<what>.{zip,json}` (directory
/// 0700, file 0600, never overwritten). Returns the file's path.
pub fn write_profile_backup(state_file: &Path, what: &str, body: &[u8]) -> Result<PathBuf> {
    let dir = state_file
        .parent()
        .ok_or_else(|| Error::State("the state file has no directory".into()))?
        .join("backup");
    create_private_dir(&dir)?;
    let ext = if body.starts_with(b"PK") {
        "zip"
    } else {
        "json"
    };
    let stamp = jiff::Timestamp::now().strftime("%Y%m%dT%H%M%SZ");
    let path = dir.join(format!("profiles-{stamp}-{what}.{ext}"));
    let mut f = create_private_file(&path)
        .map_err(|e| Error::State(format!("creating {}: {e}", path.display())))?;
    f.write_all(body)?;
    f.sync_all()?;
    Ok(path)
}

/// Creates `dir` (and parents) with mode 0700 if missing; an existing
/// directory is left as it is.
fn create_private_dir(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| Error::State(format!("creating {}: {e}", dir.display())))
}

/// Refuses a directory that group or others can write to: they could replace
/// state.json (pins, keys) or plant files next to it.
fn check_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(dir)
            .map_err(|e| Error::State(format!("checking {}: {e}", dir.display())))?;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(Error::State(format!(
                "{} is writable by other users (mode {:o}); use a private directory \
                 (chmod 700) for the state file",
                dir.display(),
                mode & 0o7777
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Refuses an open state file that group or others can read or write.
fn check_private_file(path: &Path, file: &std::fs::File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file
            .metadata()
            .map_err(|e| Error::State(format!("checking {}: {e}", path.display())))?;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(Error::State(format!(
                "{} is accessible to other users (mode {:o}) and holds secrets; \
                 make it private with `chmod 600`",
                path.display(),
                mode & 0o7777
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, file);
    Ok(())
}

/// Creates a new file readable only by the owner (0600). Fails if anything
/// (a file or a symlink) is already at `path`.
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = include_str!("../tests/fixtures/state/v1.json");
    const SPARSE: &str = include_str!("../tests/fixtures/state/v1_sparse.json");
    const NULLS: &str = include_str!("../tests/fixtures/state/v1_nulls.json");

    /// A canonical v1 file loads and saves byte for byte.
    #[test]
    fn v1_round_trip_is_byte_identical() {
        let state = State::parse(FULL.as_bytes()).unwrap();
        assert_eq!(state.to_bytes().unwrap(), FULL.as_bytes());
        assert_eq!(state.local_id.to_hex(), "E4B392AB509C48098959C1D9B3AC0187");
        let s = state.scanner("XXXX000001").unwrap();
        assert_eq!(s.auth_key.as_ref().unwrap().expose(), "TEST-AUTH-KEY");
        assert_eq!(s.spki_sha256, Some(Sha256([0x11; 32])));
        assert_eq!(s.cert_sha256, Some(Sha256([0x22; 32])));
        assert_eq!(s.last_ip, Some(Ipv4Addr::new(192, 0, 2, 167)));
        assert_eq!(s.connector_name.as_deref(), Some("snapctl@host"));
        assert_eq!(s.notification_port, Some(55265));
        assert!(s.registered);
        // Several scanners: the second has no pin and no IP.
        let other = state.scanner("XXXX000002").unwrap();
        assert_eq!(other.spki_sha256, None);
        assert_eq!(
            state
                .scanner_by_ip(Ipv4Addr::new(192, 0, 2, 167))
                .unwrap()
                .0,
            "XXXX000001"
        );
    }

    /// Missing fields and `null`s load as absent, and save in canonical form.
    #[test]
    fn sparse_and_null_fields() {
        for text in [SPARSE, NULLS] {
            let state = State::parse(text.as_bytes()).unwrap();
            let s = state.scanner("XXXX000001").unwrap();
            assert_eq!(
                s.auth_key.as_ref().map(AuthKey::expose),
                Some("TEST-AUTH-KEY")
            );
            assert_eq!(s.spki_sha256, Some(Sha256([0x11; 32])));
            assert_eq!(s.cert_sha256, None);
            assert_eq!(s.last_ip, Some(Ipv4Addr::new(192, 0, 2, 167)));
            assert_eq!(s.connector_name, None);
            assert_eq!(s.notification_port, None);
            assert!(!s.registered);
            let again = State::parse(&state.to_bytes().unwrap()).unwrap();
            assert_eq!(again, state);
        }
        let no_scanners =
            State::parse(br#"{"version": 1, "local_id": "E4B392AB509C48098959C1D9B3AC0187"}"#)
                .unwrap();
        assert!(no_scanners.scanners.is_empty());
    }

    #[test]
    fn corrupt_or_future_state_is_an_error_not_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        write_private(&path, "{not json");
        let err = State::load_or_init(&path).unwrap_err();
        assert!(matches!(err, Error::State(_)), "{err}");
        assert!(err.to_string().contains("key must be a string"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not json");
        write_private(
            &path,
            r#"{"version": 99, "local_id": "E4B392AB509C48098959C1D9B3AC0187"}"#,
        );
        let err = State::load(&path).unwrap_err();
        assert!(err.to_string().contains("version 99"), "{err}");
    }

    /// Writes `text` to `path` with mode 0600.
    fn write_private(path: &Path, text: &str) {
        let _ = std::fs::remove_file(path);
        let mut f = create_private_file(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    /// A state file others can read, or one in a directory others can write
    /// to, is refused on load, not only on save.
    #[cfg(unix)]
    #[test]
    fn load_refuses_files_others_can_access() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        State::new().save(&path).unwrap();
        assert!(State::load(&path).unwrap().is_some());
        for mode in [0o644, 0o640, 0o604, 0o620] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = State::load(&path).unwrap_err();
            assert!(err.to_string().contains("chmod 600"), "{mode:o}: {err}");
            assert!(matches!(State::load_or_init(&path), Err(Error::State(_))));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = State::load(&path).unwrap_err();
        assert!(err.to_string().contains("writable by other users"), "{err}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(State::load(&path).unwrap().is_some());
    }

    #[test]
    fn load_without_file_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("state.json");
        assert_eq!(State::load(&path).unwrap(), None);
        assert!(!dir.path().join("sub").exists());
    }

    #[test]
    fn local_id_is_generated_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("state.json");
        let first = State::load_or_init(&path).unwrap();
        let second = State::load_or_init(&path).unwrap();
        assert_eq!(first.local_id, second.local_id);
        assert_eq!(State::load(&path).unwrap().unwrap(), first);
    }

    #[cfg(unix)]
    #[test]
    fn state_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("snapctl");
        let path = sub.join("state.json");
        let mut state = State::new();
        state.scanner_mut("XXXX000001").auth_key = Some(AuthKey::new("secret"));
        state.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        state.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<_> = std::fs::read_dir(&sub)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.json")]);
    }

    #[test]
    fn set_last_ip_moves_the_old_scanner_off_the_address() {
        let ip = Ipv4Addr::new(192, 0, 2, 167);
        let mut state = State::new();
        state.scanner_mut("OLD").spki_sha256 = Some(Sha256([1; 32]));
        state.set_last_ip("OLD", ip);
        state.set_last_ip("NEW", ip);
        assert_eq!(state.scanner_by_ip(ip).unwrap().0, "NEW");
        let old = state.scanner("OLD").unwrap();
        assert_eq!(old.last_ip, None);
        assert_eq!(old.spki_sha256, Some(Sha256([1; 32])));
        state.set_last_ip("NEW", ip);
        assert_eq!(state.scanner_by_ip(ip).unwrap().0, "NEW");
        // Two scanners at one IP: ambiguous.
        state.scanner_mut("OLD").last_ip = Some(ip);
        assert!(state.scanner_by_ip(ip).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_a_shared_writable_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = shared.join("state.json");
        let err = State::new().save(&path).unwrap_err();
        assert!(matches!(err, Error::State(_)), "{err}");
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
    }

    /// The temp file is created exclusively: a file or symlink at that name is
    /// refused, never truncated or followed.
    #[cfg(unix)]
    #[test]
    fn temp_file_never_follows_or_truncates() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep me").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join(".state.json.tmp");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let err = create_private_file(&link).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        let path = dir.path().join("state.json");
        State::new().save(&path).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn profile_backups_are_private_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let zip = write_profile_backup(&state_file, "own-before-install", b"PK\x03\x04").unwrap();
        assert!(zip.to_str().unwrap().ends_with("-own-before-install.zip"));
        let mode = std::fs::metadata(&zip).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let backup_dir = dir.path().join("backup");
        let dmode = std::fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        let json = write_profile_backup(&state_file, "x", b"{}").unwrap();
        assert!(json.to_str().unwrap().ends_with(".json"));
    }
}
