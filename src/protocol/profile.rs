//! Scan profiles: `profile.json`, `info.json`, the upload archive and the
//! multipart body of `POST profiles/` (protocol §7.3, §7.4), and the replies of
//! `GET profiles` (protocol §7.2).
//!
//! The touch panel's host list is made of profiles: each carries the owning
//! host's `local_id` as `user_id` and its display name as `destination`
//! (protocol §7.1). A host without a profile can't be selected on the panel.
//!
//! `profile.json` is written by hand, compact and in the key order of the
//! profile template (protocol §7.4); the scanner's own client writes it that
//! way and `serde_json` would sort the keys.

use serde::Serialize;
use serde_json::{Value, json};

use crate::error::{Error, Result, lenient_i64};
use crate::protocol::zip::{self, DosTime, Entry};
use crate::types::LocalId;

/// `profile.json` `version` (and the `specific_version` the scanner reports).
pub const PROFILE_VERSION: u32 = 10;
/// `prof_type` of a network folder profile (protocol §7.6).
pub const FOLDER_TYPE: i64 = 3;
/// The scanner holds at most 100 profiles, all hosts together.
pub const MAX_TOTAL: u64 = 100;
/// The multipart boundary.
pub const BOUNDARY: &str = "boundary";
/// The file name of the `binary_data` part.
pub const ZIP_NAME: &str = "zipfile.zip";
/// The longest `destination` / `prof_name`, in characters.
pub const MAX_NAME_CHARS: usize = 30;

/// One profile of ours to upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileSpec {
    /// Shown on the panel: `destination` (the host) and `prof_name`.
    pub name: String,
    /// 32 lower-case hex digits.
    pub prof_id: String,
}

impl ProfileSpec {
    /// A profile named `name` (checked with [`validate_name`]) with the ID
    /// `id`, written as lower-case hex.
    pub fn new(name: &str, id: [u8; 16]) -> Result<ProfileSpec> {
        Ok(ProfileSpec {
            name: validate_name(name)?,
            prof_id: hex::encode(id),
        })
    }
}

/// Trims `name` and checks it: 1 to 30 characters, no control characters.
pub fn validate_name(name: &str) -> Result<String> {
    let name = name.trim();
    let chars = name.chars().count();
    if chars == 0 || chars > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(format!(
            "profile name {name:?}: need 1 to {MAX_NAME_CHARS} characters without control \
             characters"
        )));
    }
    Ok(name.to_string())
}

/// `{"k":v,...}` from pre-serialised values, in the given order.
pub(super) fn object(fields: &[(&str, String)]) -> String {
    let body: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("{}:{v}", Value::from(*k)))
        .collect();
    format!("{{{}}}", body.join(","))
}

pub(super) fn s(v: &str) -> String {
    Value::from(v).to_string()
}

pub(super) fn strings(vs: &[&str]) -> String {
    Value::from(vs.to_vec()).to_string()
}

/// One profile: the template of protocol §7.4 (key order, omitted keys, the
/// fixed values) with ours: `user_id` = our `local_id`, `prof_name` and
/// `destination` = the name, colour, `superfine` (300 dpi) and `paper_size` 0
/// (automatic).
pub fn profile_json(local_id: &LocalId, spec: &ProfileSpec) -> String {
    let file_name_rule = object(&[("kind", "1".into()), ("date_format", "1".into())]);
    let scan_info = object(&[
        ("color_mode", s("color")),
        ("binary_density", "0".into()),
        (
            "color_mode_select",
            strings(&["auto", "color", "gray", "monochrome"]),
        ),
        ("paper_handling", s("both")),
        ("paper_handling_select", strings(&["both", "single"])),
        ("resolution", s("superfine")),
        (
            "resolution_select",
            strings(&["auto", "normal", "fine", "superfine", "excellent"]),
        ),
        ("file_format", s("pdf")),
        (
            "file_format_select",
            strings(&["classified", "pdf", "jpeg"]),
        ),
        ("long_page", "false".into()),
        ("long_page_select", "[true,false]".into()),
        ("long_page_enable", "true".into()),
        ("feed", s("normal")),
        ("feed_select", strings(&["normal", "continuous", "manual"])),
        ("rotate", "0".into()),
        ("blank_page", "true".into()),
        ("compress", "3".into()),
        ("paper_size", "0".into()),
        ("scan_mode", "1".into()),
        ("reduce_bleed_through", "2".into()),
        ("carrier_sheet", "0".into()),
        ("carrier_sheet_unite_size", "0".into()),
        ("carrier_sheet_crop_size", "0".into()),
        // Written as 1 whenever the template value is 0 or 1 (protocol §7.4).
        ("reduce_vertical_line", "1".into()),
        ("file_name_rule", file_name_rule),
        ("paper_protection", "false".into()),
    ]);
    object(&[
        ("user_id", s(&local_id.to_hex())),
        ("prof_id", s(&spec.prof_id)),
        ("prof_name", s(&spec.name)),
        ("prof_desc", s(&format!("Scan to {}", spec.name))),
        ("destination", s(&spec.name)),
        ("destination_icon_id", "0".into()),
        ("prof_revision", "1".into()),
        ("color_code", s("#0099CC")),
        ("icon_id", "0".into()),
        ("classification_type", "0".into()),
        ("use_default", "false".into()),
        ("prof_type", "0".into()),
        ("scan_limit", "0".into()),
        ("temporary_scan_info", scan_info),
    ])
}

/// `profile.json`: `{"version":10,"profiles":[...]}`, without `profiles` when
/// the list is empty.
pub fn profiles_json(local_id: &LocalId, specs: &[ProfileSpec]) -> String {
    let list: Vec<String> = specs.iter().map(|p| profile_json(local_id, p)).collect();
    document(&list)
}

/// `profile.json` around profiles that are JSON texts already.
pub fn document(profiles: &[String]) -> String {
    let mut fields = vec![("version", PROFILE_VERSION.to_string())];
    if !profiles.is_empty() {
        fields.push(("profiles", format!("[{}]", profiles.join(","))));
    }
    object(&fields)
}

/// `info.json` of an upload: `{"total_number":n}`, the number of profiles in
/// it.
pub fn info_json(n: usize) -> String {
    object(&[("total_number", n.to_string())])
}

/// The upload archive: `profile.json`, then `info.json`.
pub fn archive(local_id: &LocalId, specs: &[ProfileSpec], when: DosTime) -> Result<Vec<u8>> {
    let list: Vec<String> = specs.iter().map(|p| profile_json(local_id, p)).collect();
    archive_of(&list, when)
}

/// [`archive`] of profiles that are JSON texts already.
pub fn archive_of(profiles: &[String], when: DosTime) -> Result<Vec<u8>> {
    zip::write(
        &[
            Entry {
                name: "profile.json".into(),
                data: document(profiles).into_bytes(),
            },
            Entry {
                name: "info.json".into(),
                data: info_json(profiles.len()).into_bytes(),
            },
        ],
        when,
    )
}

/// The `json_data` part: `{"mode":"apply","parameters":{"connector_id":{...}}}`.
pub fn apply_json(local_id: &LocalId) -> Value {
    json!({
        "mode": "apply",
        "parameters": { "connector_id": { "local_id": local_id.to_hex() } },
    })
}

/// The multipart body, byte for byte as protocol §7.3 gives it: LF line ends,
/// a space after the JSON, no space after `Content-Type:` of the ZIP part, CRLF
/// before the closing boundary.
pub fn multipart_body(json: &Value, zip: &[u8]) -> Vec<u8> {
    let mut out = multipart_head(json).into_bytes();
    out.extend_from_slice(zip);
    out.extend_from_slice(MULTIPART_TAIL.as_bytes());
    out
}

fn multipart_head(json: &Value) -> String {
    format!(
        "\n\n--{BOUNDARY}\nContent-Disposition: form-data; name=\"json_data\"\n\
         Content-Type: application/json; charset=UTF-8\n\n{json} \n\
         --{BOUNDARY}\nContent-Disposition: form-data; name=\"binary_data\";\
         filename=\"{ZIP_NAME}\"\nContent-Type:application/octet-stream\n\n"
    )
}

const MULTIPART_TAIL: &str = "\r\n--boundary--\n";

/// The ZIP inside a body built by [`multipart_body`].
pub fn multipart_zip(body: &[u8]) -> Option<&[u8]> {
    let marker = b"Content-Type:application/octet-stream\n\n";
    let start = body.windows(marker.len()).position(|w| w == marker)? + marker.len();
    body[start..].strip_suffix(MULTIPART_TAIL.as_bytes())
}

/// `multipart/form-data; boundary=boundary`.
pub fn content_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

/// One profile as read back (the fields worth showing).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProfileSummary {
    pub prof_id: String,
    pub prof_name: String,
    pub destination: String,
    pub prof_revision: i64,
    pub user_id: String,
    /// 0 = a scan to a host, 3 = to a network folder.
    pub prof_type: i64,
}

impl ProfileSummary {
    /// A network folder profile (protocol §7.6). It doesn't list its host on
    /// the panel.
    pub fn is_folder(&self) -> bool {
        self.prof_type == FOLDER_TYPE
    }

    fn from_value(v: &Value) -> ProfileSummary {
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        ProfileSummary {
            prof_id: text("prof_id"),
            prof_name: text("prof_name"),
            destination: text("destination"),
            prof_revision: v.get("prof_revision").and_then(lenient_i64).unwrap_or(0),
            user_id: text("user_id"),
            prof_type: v.get("prof_type").and_then(lenient_i64).unwrap_or(0),
        }
    }
}

/// The profiles of a `GET profiles` ZIP, each with its JSON text exactly as
/// received, to upload it again unchanged.
pub fn raw_profiles(body: &[u8]) -> Result<Vec<(ProfileSummary, String)>> {
    #[derive(serde::Deserialize)]
    struct Doc {
        #[serde(default)]
        profiles: Vec<Box<serde_json::value::RawValue>>,
    }
    let entries = zip::read(body)?;
    let entry = entries
        .iter()
        .find(|e| e.name.rsplit('/').next() == Some("profile.json"))
        .ok_or_else(|| Error::malformed("profiles archive", "no profile.json"))?;
    let doc: Doc = serde_json::from_slice(&entry.data)?;
    doc.profiles
        .into_iter()
        .map(|raw| {
            let v: Value = serde_json::from_str(raw.get())?;
            Ok((ProfileSummary::from_value(&v), raw.get().into()))
        })
        .collect()
}

/// The answer of `GET profiles?local_id=<id>` (protocol §7.2).
#[derive(Clone, Debug, PartialEq)]
pub enum ProfilesRead {
    /// HTTP 200: a ZIP of the ID's profiles.
    Own {
        profiles: Vec<ProfileSummary>,
        /// `profile.json` as received.
        profile_json: Value,
        /// `info.json` `total_number`: all hosts' profiles.
        info_total: Option<u64>,
    },
    /// HTTP 500 `error_code` 1: the ID owns no profiles; `extension` has the
    /// counts.
    NoneOwned {
        /// All hosts' profiles.
        total_number: Option<u64>,
        specific_number: Option<u64>,
        specific_version: Option<u64>,
    },
}

impl ProfilesRead {
    /// How many profiles the queried ID owns.
    pub fn own_count(&self) -> usize {
        match self {
            ProfilesRead::Own { profiles, .. } => profiles.len(),
            ProfilesRead::NoneOwned { .. } => 0,
        }
    }

    /// The queried ID's profiles.
    pub fn profiles(&self) -> &[ProfileSummary] {
        match self {
            ProfilesRead::Own { profiles, .. } => profiles,
            ProfilesRead::NoneOwned { .. } => &[],
        }
    }

    /// The scanner-wide count, if the no-profiles answer carries one.
    pub fn none_owned_total(&self) -> Option<u64> {
        match self {
            ProfilesRead::NoneOwned { total_number, .. } => *total_number,
            ProfilesRead::Own { .. } => None,
        }
    }

    /// The no-profiles answer from its `extension` object.
    pub fn none_owned(extension: Option<&Value>) -> ProfilesRead {
        let num = |k: &str| {
            extension
                .and_then(|e| e.get(k))
                .and_then(lenient_i64)
                .and_then(|n| u64::try_from(n).ok())
        };
        ProfilesRead::NoneOwned {
            total_number: num("total_number"),
            specific_number: num("specific_number"),
            specific_version: num("specific_version"),
        }
    }

    /// The 200 reply: a ZIP with `profile.json` and `info.json`.
    pub fn parse_zip(body: &[u8]) -> Result<ProfilesRead> {
        let entries = zip::read(body)?;
        let file = |name: &str| -> Result<Option<Value>> {
            match entries
                .iter()
                .find(|e| e.name.rsplit('/').next() == Some(name))
            {
                Some(e) => Ok(Some(serde_json::from_slice(&e.data)?)),
                None => Ok(None),
            }
        };
        let profile_json = file("profile.json")?
            .ok_or_else(|| Error::malformed("profiles archive", "no profile.json"))?;
        let info_total = file("info.json")?
            .as_ref()
            .and_then(|v| v.get("total_number"))
            .and_then(lenient_i64)
            .and_then(|n| u64::try_from(n).ok());
        // The count decides whether `apply` may replace this host's profiles,
        // so anything but the documented shape is an error, never "none".
        // A missing `profiles` is the empty list (protocol §7.3).
        let Value::Object(fields) = &profile_json else {
            return Err(Error::malformed("profile.json", "not a JSON object"));
        };
        let profiles = match fields.get("profiles") {
            None => Vec::new(),
            Some(Value::Array(items)) if items.iter().all(Value::is_object) => {
                items.iter().map(ProfileSummary::from_value).collect()
            }
            Some(_) => {
                return Err(Error::malformed(
                    "profile.json",
                    "`profiles` is not a list of profiles",
                ));
            }
        };
        Ok(ProfilesRead::Own {
            profiles,
            profile_json,
            info_total,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const US: LocalId = LocalId([0xAB; 16]);
    const US_HEX: &str = "ABABABABABABABABABABABABABABABAB";

    fn spec() -> ProfileSpec {
        ProfileSpec {
            name: "host".into(),
            prof_id: "0123456789abcdef0123456789abcdef".into(),
        }
    }

    fn when() -> DosTime {
        let now: jiff::ZonedDateTime = "2026-12-14T15:30:00+01:00[Europe/Berlin]".parse().unwrap();
        DosTime::from_civil(now.datetime())
    }

    /// Key order, values and omissions of the template (protocol §7.4), compact.
    #[test]
    fn profile_json_matches_the_template() {
        let want = concat!(
            r#"{"version":10,"profiles":[{"user_id":"ABABABABABABABABABABABABABABABAB","#,
            r#""prof_id":"0123456789abcdef0123456789abcdef","prof_name":"host","#,
            r#""prof_desc":"Scan to host","destination":"host","#,
            r##""destination_icon_id":0,"prof_revision":1,"color_code":"#0099CC","icon_id":0,"##,
            r#""classification_type":0,"use_default":false,"prof_type":0,"scan_limit":0,"#,
            r#""temporary_scan_info":{"color_mode":"color","binary_density":0,"#,
            r#""color_mode_select":["auto","color","gray","monochrome"],"#,
            r#""paper_handling":"both","paper_handling_select":["both","single"],"#,
            r#""resolution":"superfine","#,
            r#""resolution_select":["auto","normal","fine","superfine","excellent"],"#,
            r#""file_format":"pdf","file_format_select":["classified","pdf","jpeg"],"#,
            r#""long_page":false,"long_page_select":[true,false],"long_page_enable":true,"#,
            r#""feed":"normal","feed_select":["normal","continuous","manual"],"rotate":0,"#,
            r#""blank_page":true,"compress":3,"paper_size":0,"scan_mode":1,"#,
            r#""reduce_bleed_through":2,"carrier_sheet":0,"carrier_sheet_unite_size":0,"#,
            r#""carrier_sheet_crop_size":0,"reduce_vertical_line":1,"#,
            r#""file_name_rule":{"kind":1,"date_format":1},"paper_protection":false}}]}"#
        );
        let got = profiles_json(&US, &[spec()]);
        assert_eq!(got, want);
        let v: Value = serde_json::from_str(&got).unwrap();
        assert_eq!(v["profiles"][0]["user_id"], US_HEX);
        assert_eq!(profiles_json(&US, &[]), r#"{"version":10}"#);
        assert_eq!(info_json(1), r#"{"total_number":1}"#);
    }

    #[test]
    fn names_are_checked_and_escaped() {
        assert_eq!(validate_name("  host ").unwrap(), "host");
        assert!(validate_name("").is_err());
        assert!(validate_name(&"x".repeat(31)).is_err());
        assert!(validate_name(&"é".repeat(30)).is_ok());
        assert!(validate_name("a\nb").is_err());
        let p = ProfileSpec {
            name: "say \"hi\"".into(),
            ..spec()
        };
        let v: Value = serde_json::from_str(&profile_json(&US, &p)).unwrap();
        assert_eq!(v["prof_name"], "say \"hi\"");
        let fresh = ProfileSpec::new("x", [0xAB; 16]).unwrap();
        assert_eq!(fresh.prof_id, "abababababababababababababababab");
    }

    #[test]
    fn archive_holds_profile_then_info() {
        let zip = archive(&US, &[spec()], when()).unwrap();
        let entries = zip::read(&zip).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["profile.json", "info.json"]);
        assert_eq!(entries[0].data, profiles_json(&US, &[spec()]).into_bytes());
        assert_eq!(entries[1].data, br#"{"total_number":1}"#);
        match ProfilesRead::parse_zip(&zip).unwrap() {
            ProfilesRead::Own {
                profiles,
                info_total,
                ..
            } => {
                assert_eq!(info_total, Some(1));
                assert_eq!(profiles.len(), 1);
                assert_eq!(profiles[0].destination, "host");
                assert_eq!(profiles[0].user_id, US_HEX);
                assert_eq!(profiles[0].prof_revision, 1);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn multipart_body_byte_for_byte() {
        let json = apply_json(&US);
        let body = multipart_body(&json, b"PK\x03\x04zip");
        let want = format!(
            "\n\n--boundary\nContent-Disposition: form-data; name=\"json_data\"\n\
             Content-Type: application/json; charset=UTF-8\n\n\
             {{\"mode\":\"apply\",\"parameters\":{{\"connector_id\":{{\"local_id\":\"{US_HEX}\"}}}}}} \n\
             --boundary\nContent-Disposition: form-data; name=\"binary_data\";filename=\"zipfile.zip\"\n\
             Content-Type:application/octet-stream\n\nPK\x03\x04zip\r\n--boundary--\n"
        );
        assert_eq!(String::from_utf8(body.clone()).unwrap(), want);
        assert_eq!(content_type(), "multipart/form-data; boundary=boundary");
        assert_eq!(multipart_zip(&body), Some(&b"PK\x03\x04zip"[..]));
        assert_eq!(multipart_zip(b"garbage"), None);
    }

    #[test]
    fn the_no_profiles_answer() {
        let ext = json!({"specific_number": 0, "specific_version": 10, "total_number": "3"});
        let read = ProfilesRead::none_owned(Some(&ext));
        assert_eq!(
            read,
            ProfilesRead::NoneOwned {
                total_number: Some(3),
                specific_number: Some(0),
                specific_version: Some(10),
            }
        );
        assert_eq!(read.own_count(), 0);
        assert_eq!(read.none_owned_total(), Some(3));
        assert_eq!(ProfilesRead::none_owned(None).none_owned_total(), None);
        assert!(ProfilesRead::parse_zip(b"not a zip").is_err());
    }

    fn profile_zip(profile_json: &str) -> Vec<u8> {
        let entries = [
            zip::Entry {
                name: "profile.json".into(),
                data: profile_json.as_bytes().to_vec(),
            },
            zip::Entry {
                name: "info.json".into(),
                data: br#"{"total_number":1}"#.to_vec(),
            },
        ];
        zip::write(&entries, when()).unwrap()
    }

    /// A malformed list is an error, never "this host owns no profiles":
    /// that count lets `apply` replace the host's profiles.
    #[test]
    fn a_malformed_profile_list_is_not_zero_profiles() {
        for bad in [
            r#"{"version":10,"profiles":{"user_id":"x"}}"#,
            r#"{"version":10,"profiles":"x"}"#,
            r#"{"version":10,"profiles":null}"#,
            r#"{"version":10,"profiles":[1]}"#,
            r#"[{"user_id":"x"}]"#,
        ] {
            let err = ProfilesRead::parse_zip(&profile_zip(bad)).unwrap_err();
            assert!(matches!(err, Error::Malformed { .. }), "{bad}: {err}");
        }
        // The documented empty list has no `profiles` key.
        let empty = ProfilesRead::parse_zip(&profile_zip(r#"{"version":10}"#)).unwrap();
        assert_eq!(empty.own_count(), 0);
        let one = ProfilesRead::parse_zip(&profile_zip(r#"{"version":10,"profiles":[{}]}"#));
        assert_eq!(one.unwrap().own_count(), 1);
    }
}
