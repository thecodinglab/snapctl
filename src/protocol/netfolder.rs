//! Network folder profiles (protocol §7.6): `prof_type` 3, with which the
//! scanner saves to an SMB share by itself, and the encoding of the login.

use std::fmt;
use std::net::Ipv4Addr;

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeEncrypt, KeyIvInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::profile::{FOLDER_TYPE, object, s, strings, validate_name};
use crate::error::{Error, Result};
use crate::types::LocalId;

/// The official client's constants, the same in every installation. They
/// make the login unreadable at a glance, not secret (protocol §7.6).
const KEY: &[u8; 32] = b"bU6XU0idLaIUascD74CS25i1qZfmJENj";
const IV: &[u8; 16] = b"X3t1j8XTG08KDhW8";

/// `user`, `password` and `domain` as the profile holds them: AES-256-CBC with
/// PKCS#7 padding, in base64; an empty value stays empty.
pub fn encrypt(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let cipher = cbc::Encryptor::<aes::Aes256>::new(KEY.into(), IV.into());
    STANDARD.encode(cipher.encrypt_padded_vec::<Pkcs7>(text.as_bytes()))
}

/// The account for the share.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub password: String,
    /// Empty for none.
    pub domain: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(<redacted>)")
    }
}

/// An SMB share, optionally with a folder in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// Name or IPv4 address.
    pub host: String,
    /// `/share` or `/share/folder`.
    pub path: String,
}

impl Share {
    /// `//host/share[/folder]`, also with backslashes or as `smb://…`.
    pub fn parse(text: &str) -> Result<Share> {
        let bad = |why: &str| {
            Error::InvalidArgument(format!(
                "network folder {text:?}: {why}; expected //HOST/SHARE[/FOLDER]"
            ))
        };
        let plain = text.trim().replace('\\', "/");
        let rest = plain
            .strip_prefix("smb://")
            .or_else(|| plain.strip_prefix("//"))
            .ok_or_else(|| bad("no leading //"))?;
        if plain.starts_with("smb://") && rest.contains('%') {
            return Err(bad("percent-encoded characters; write the plain names"));
        }
        if rest.chars().any(char::is_control) {
            return Err(bad("control character"));
        }
        let (host, path) = rest.split_once('/').ok_or_else(|| bad("no share"))?;
        if host.is_empty() {
            return Err(bad("no host"));
        }
        if host.contains(['@', ':']) {
            return Err(bad("the host must be a plain name or IPv4 address"));
        }
        let path = path.trim_end_matches('/');
        if path.is_empty() {
            return Err(bad("no share"));
        }
        if path
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(bad("empty, `.` or `..` path part"));
        }
        Ok(Share {
            host: host.to_string(),
            path: format!("/{path}"),
        })
    }
}

/// `color_mode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FolderColor {
    #[default]
    Auto,
    Color,
    Gray,
    Monochrome,
}

impl FolderColor {
    fn as_str(self) -> &'static str {
        match self {
            FolderColor::Auto => "auto",
            FolderColor::Color => "color",
            FolderColor::Gray => "gray",
            FolderColor::Monochrome => "monochrome",
        }
    }
}

/// `resolution`: in dpi for colour and grey; black and white doubles it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FolderResolution {
    Auto,
    Dpi150,
    Dpi200,
    #[default]
    Dpi300,
}

impl FolderResolution {
    fn as_str(self) -> &'static str {
        match self {
            FolderResolution::Auto => "auto",
            FolderResolution::Dpi150 => "normal",
            FolderResolution::Dpi200 => "fine",
            FolderResolution::Dpi300 => "superfine",
        }
    }
}

/// A network folder profile to upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderSpec {
    /// Shown on the panel, 1 to 30 characters.
    pub name: String,
    pub share: Share,
    /// The address of `share.host`.
    pub address: Ipv4Addr,
    pub login: Login,
    pub color: FolderColor,
    pub resolution: FolderResolution,
    pub duplex: bool,
    pub skip_blank_pages: bool,
}

impl FolderSpec {
    /// Checks the name and the login; nothing is sent for bad ones.
    pub fn validate(&self) -> Result<()> {
        validate_name(&self.name)?;
        if self.login.user.is_empty() || self.login.password.is_empty() {
            return Err(Error::InvalidArgument(
                "the network folder needs a user and a password".into(),
            ));
        }
        Ok(())
    }

    /// The profile object, in the key order of the official client's.
    pub fn to_json(&self, local_id: &LocalId, prof_id: [u8; 16]) -> String {
        let flag = |b: bool| b.to_string();
        let sides = if self.duplex { "both" } else { "single" };
        let file_name_rule = object(&[
            ("kind", "1".into()),
            ("prefix", s("no_title")),
            ("date_format", "16".into()),
        ]);
        let scan_info = object(&[
            ("color_mode", s(self.color.as_str())),
            (
                "color_mode_select",
                strings(&["auto", "color", "gray", "monochrome"]),
            ),
            ("paper_handling", s(sides)),
            ("paper_handling_select", strings(&["both", "single"])),
            ("resolution", s(self.resolution.as_str())),
            (
                "resolution_select",
                strings(&["auto", "normal", "fine", "superfine"]),
            ),
            ("rotate", "1".into()),
            ("blank_page", flag(self.skip_blank_pages)),
            ("compress", "3".into()),
            ("paper_size", "0".into()),
            ("scan_mode", "1".into()),
            ("reduce_bleed_through", "2".into()),
            ("carrier_sheet", "1".into()),
            ("carrier_sheet_unite_size", "0".into()),
            ("reduce_vertical_line", "1".into()),
            ("file_name_rule", file_name_rule),
            ("file_format", s("pdf")),
            ("file_format_select", strings(&["jpeg", "pdf"])),
            ("pdf_file_split", s("0")),
            ("pdf_file_split_select", strings(&["0"])),
            ("long_page", "false".into()),
            ("feed", s("normal")),
            ("feed_select", strings(&["normal", "continuous", "manual"])),
            ("manual_combine_select", "[false]".into()),
            ("paper_protection", "true".into()),
        ]);
        let network_path_info = object(&[
            ("server_host", s(&self.share.host)),
            ("ip_address", s(&self.address.to_string())),
            ("folder_path", s(&self.share.path)),
            ("user", s(&encrypt(&self.login.user))),
            ("password", s(&encrypt(&self.login.password))),
            ("domain", s(&encrypt(&self.login.domain))),
            ("is_auth_user", "0".into()),
        ]);
        object(&[
            ("user_id", s(&local_id.to_hex())),
            ("prof_id", s(&hex::encode(prof_id))),
            ("prof_name", s(&self.name)),
            ("prof_desc", s(&format!("Scan to {}", self.name))),
            ("destination", s("")),
            ("prof_revision", "0".into()),
            ("color_code", s("#0099CC")),
            ("icon_id", "7".into()),
            ("classification_type", "1".into()),
            ("use_default", "true".into()),
            ("prof_type", FOLDER_TYPE.to_string()),
            ("scan_limit", "0".into()),
            ("temporary_scan_info", scan_info),
            ("network_path_info", network_path_info),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    pub(crate) fn spec() -> FolderSpec {
        FolderSpec {
            name: "Paperless".into(),
            share: Share::parse("//nas/scans/in").unwrap(),
            address: Ipv4Addr::new(192, 0, 2, 7),
            login: Login {
                user: "scan-user".into(),
                password: "sixteen-letters!".into(),
                domain: String::new(),
            },
            color: FolderColor::Auto,
            resolution: FolderResolution::Dpi300,
            duplex: true,
            skip_blank_pages: true,
        }
    }

    /// Made with an independent AES implementation: a short text, one that
    /// fills a block (so a padding block follows), and UTF-8.
    #[test]
    fn encrypts_like_the_official_client() {
        assert_eq!(encrypt("scan-user"), "AwthQ9rvAGToNyHYD28wiA==");
        assert_eq!(
            encrypt("sixteen-letters!"),
            "ej9zFWQHrXpm4neO5XNkBDY9zKrko1ib+nnhtZPIS18="
        );
        assert_eq!(encrypt("pässwörd"), "26NcaNWsOfo4OGK9PI3weg==");
        assert_eq!(encrypt(""), "");
    }

    #[test]
    fn share_forms() {
        let want = Share {
            host: "nas".into(),
            path: "/scans/in".into(),
        };
        for text in [
            "//nas/scans/in",
            "//nas/scans/in/",
            r"\\nas\scans\in",
            "smb://nas/scans/in",
        ] {
            assert_eq!(Share::parse(text).unwrap(), want, "{text}");
        }
        assert_eq!(Share::parse("//nas/My Scans").unwrap().path, "/My Scans");
        assert_eq!(Share::parse("//nas/50%").unwrap().path, "/50%");
        for text in [
            "nas/scans",
            "//nas",
            "//nas/",
            "///scans",
            "//nas/a//b",
            "//nas/../b",
            "//user@nas/scans",
            "//nas:445/scans",
            "smb://nas/My%20Scans",
            "//nas/a\nb",
        ] {
            assert!(Share::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn the_profile() {
        let text = spec().to_json(&LocalId([0xAB; 16]), [0x42; 16]);
        assert!(text.starts_with(
            r#"{"user_id":"ABABABABABABABABABABABABABABABAB","prof_id":"4242424242424242"#
        ));
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["prof_name"], "Paperless");
        assert_eq!(v["prof_type"], 3);
        assert_eq!(v["temporary_scan_info"]["resolution"], "superfine");
        assert_eq!(v["temporary_scan_info"]["paper_handling"], "both");
        let n = &v["network_path_info"];
        assert_eq!(n["server_host"], "nas");
        assert_eq!(n["ip_address"], "192.0.2.7");
        assert_eq!(n["folder_path"], "/scans/in");
        assert_eq!(n["user"], encrypt("scan-user"));
        assert_eq!(n["domain"], "");
        assert!(!text.contains("scan-user") && !text.contains("sixteen-letters!"));
    }

    #[test]
    fn bad_names_and_logins_are_refused_and_debug_hides_the_login() {
        assert!(spec().validate().is_ok());
        let mut long = spec();
        long.name = "x".repeat(31);
        assert!(long.validate().is_err());
        let mut empty = spec();
        empty.login.password.clear();
        assert!(empty.validate().is_err());
        let debug = format!("{:?}", spec());
        assert!(!debug.contains("scan-user") && !debug.contains("sixteen-letters!"));
    }
}
