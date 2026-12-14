//! Small value types shared by the whole crate.
//!
//! - [`LocalId`]: the host's persistent 16-byte connector ID (protocol §6.1).
//! - [`MacAddr`]: a 6-byte hardware address (discovery, notifications).
//! - [`Sha256`]: a SHA-256 digest, used for SPKI pins and certificate
//!   fingerprints (protocol §3.1).
//! - [`AuthKey`] and [`Token`]: the panel-approved auth key (protocol §6.2) and
//!   the session token (protocol §6.3). Both are secrets: `Debug` and `Display`
//!   never show them.
//! - [`Side`]: one side of a sheet (task window IDs, `images/info`
//!   `address.source`; protocol §10.1, §11.1).
//! - [`ScanMode`]: the `mode=simplex|duplex` query value of `images/info`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};

/// The host identity `local_id`: 16 bytes, written as 32 upper-case hex
/// characters (a UUID v4 without dashes). Generated once and kept forever; the
/// scanner rejects lower-case hex (protocol §6.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalId(pub [u8; 16]);

impl LocalId {
    /// A fresh random ID (UUID v4 bytes).
    pub fn generate() -> Self {
        LocalId(*uuid::Uuid::new_v4().as_bytes())
    }

    /// Parses 32 hex characters (either case). Dashes are ignored, so a UUID
    /// string also parses.
    pub fn from_hex(s: &str) -> Result<Self> {
        let cleaned: String = s.chars().filter(|c| *c != '-').collect();
        let bytes = hex::decode(&cleaned).map_err(|e| Error::Malformed {
            what: "local_id",
            detail: e.to_string(),
        })?;
        Self::from_slice(&bytes)
    }

    /// Takes exactly 16 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 16] = bytes.try_into().map_err(|_| Error::Malformed {
            what: "local_id",
            detail: format!("expected 16 bytes, got {}", bytes.len()),
        })?;
        Ok(LocalId(arr))
    }

    /// `None` for the all-zero ID, which the protocol uses for "nobody" (no
    /// host selected) and "every host" (notification target).
    pub fn non_zero(bytes: &[u8; 16]) -> Option<Self> {
        if bytes.iter().all(|b| *b == 0) {
            None
        } else {
            Some(LocalId(*bytes))
        }
    }

    /// 32 upper-case hex characters, the wire form.
    pub fn to_hex(&self) -> String {
        hex::encode_upper(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// A short form for logs and output: the first 4 hex digits and `…`.
    pub fn redacted(&self) -> String {
        format!("{}…", &self.to_hex()[..4])
    }
}

impl fmt::Display for LocalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for LocalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LocalId({})", self.to_hex())
    }
}

impl FromStr for LocalId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::from_hex(s)
    }
}

impl Serialize for LocalId {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for LocalId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        LocalId::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// A 6-byte hardware address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 6] = bytes.try_into().map_err(|_| Error::Malformed {
            what: "MAC address",
            detail: format!("expected 6 bytes, got {}", bytes.len()),
        })?;
        Ok(MacAddr(arr))
    }

    /// For logs and output: the OUI, the rest hidden (`1c:bc:ec:..`).
    pub fn redacted(&self) -> String {
        format!("{:02x}:{:02x}:{:02x}:..", self.0[0], self.0[1], self.0[2])
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// A SHA-256 digest. Displayed as colon-separated upper-case hex (the usual
/// fingerprint form); serialized as plain lower-case hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256(pub [u8; 32]);

impl Sha256 {
    pub fn digest(data: &[u8]) -> Self {
        use sha2::Digest;
        Sha256(sha2::Sha256::digest(data).into())
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let cleaned: String = s.chars().filter(|c| *c != ':').collect();
        let bytes = hex::decode(&cleaned).map_err(|e| Error::Malformed {
            what: "SHA-256 digest",
            detail: e.to_string(),
        })?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::Malformed {
            what: "SHA-256 digest",
            detail: format!("expected 32 bytes, got {}", bytes.len()),
        })?;
        Ok(Sha256(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// `AB:CD:EF:...` form.
    pub fn to_colon_hex(&self) -> String {
        self.0
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_colon_hex())
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({})", self.to_hex())
    }
}

impl Serialize for Sha256 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Sha256::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// The auth key of an approved `auth-info` poll (protocol §6.2). A secret:
/// `Debug` and `Display` are redacted; [`AuthKey::expose`] is only for the wire
/// and the state file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuthKey(String);

impl AuthKey {
    pub fn new(key: impl Into<String>) -> Self {
        AuthKey(key.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthKey(<redacted>)")
    }
}

impl fmt::Display for AuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The session token of `session create` (protocol §6.3), sent as
/// `Authorization: Bearer <token>`. A secret like [`AuthKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    pub fn new(token: impl Into<String>) -> Self {
        Token(token.into())
    }

    /// The raw token, for the `Authorization` header only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// One side of a sheet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Front,
    Back,
}

impl Side {
    /// SET WINDOW window identifier: 0x00 front, 0x80 back (protocol §10.1).
    pub fn window_id(self) -> u8 {
        match self {
            Side::Front => 0x00,
            Side::Back => 0x80,
        }
    }

    /// The `address.source` string in `images/info` (protocol §11.1).
    pub fn as_str(self) -> &'static str {
        match self {
            Side::Front => "front",
            Side::Back => "back",
        }
    }
}

/// The `mode` query value of `GET scan-control/images/info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    Simplex,
    Duplex,
}

impl ScanMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanMode::Simplex => "simplex",
            ScanMode::Duplex => "duplex",
        }
    }

    /// How far `image_block_num` advances per sheet (protocol §9.2): one block
    /// per side.
    pub fn block_step(self) -> u32 {
        match self {
            ScanMode::Simplex => 1,
            ScanMode::Duplex => 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_id_roundtrip() {
        let id = LocalId::from_hex("e4b392ab-509c-4809-8959-c1d9b3ac0187").unwrap();
        assert_eq!(id.to_hex(), "E4B392AB509C48098959C1D9B3AC0187");
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"E4B392AB509C48098959C1D9B3AC0187\"");
        let back: LocalId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
        assert!(LocalId::from_hex("ABCD").is_err());
        assert_eq!(LocalId::non_zero(&[0; 16]), None);
        assert_eq!(id.redacted(), "E4B3…");
    }

    #[test]
    fn generated_ids_differ() {
        assert_ne!(LocalId::generate(), LocalId::generate());
    }

    #[test]
    fn sha256_forms() {
        let d = Sha256::digest(b"abc");
        assert_eq!(
            d.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(d.to_colon_hex().starts_with("BA:78:16:BF"));
        assert_eq!(Sha256::from_hex(&d.to_colon_hex()).unwrap(), d);
    }

    #[test]
    fn secrets_are_redacted() {
        let k = AuthKey::new("s3cret");
        assert!(!format!("{k:?}{k}").contains("s3cret"));
        assert_eq!(k.expose(), "s3cret");
        let t = Token::new("t0ken");
        assert!(!format!("{t:?}{t}").contains("t0ken"));
        assert_eq!(t.expose(), "t0ken");
    }

    #[test]
    fn mac_forms() {
        let m = MacAddr([0x1c, 0xbc, 0xec, 0x00, 0x11, 0x22]);
        assert_eq!(m.to_string(), "1c:bc:ec:00:11:22");
        assert_eq!(m.redacted(), "1c:bc:ec:..");
        assert!(MacAddr::from_slice(&[1, 2]).is_err());
    }
}
