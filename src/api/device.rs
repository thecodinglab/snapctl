//! The reads of protocol §5: `device-info` (§5.1), `device-info/hardware-status`
//! (§5.2) and `network-config` (§5.3).
//!
//! All three work without a session; during a session they are also sent
//! with its token (the scan job reads device-info, the keep-alive reads the
//! hardware status).
//!
//! `device-info` takes keys with the value `raw` or `parsed`; the reply nests
//! them under top-level `raw` / `parsed` objects (`parsed.inquiry.model`,
//! `parsed.firm_version.main_version`, `parsed.system.scanner_name`, …). A
//! query without keys is refused with 400, and `sop`, `sop_default`, `imff`,
//! `state` and `other_info` are left out of the reply without a session.
//!
//! `network-config` holds no secrets (no Wi-Fi key), but MAC addresses: show
//! them redacted.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Client, Session};
use crate::error::{Error, Result, lenient_i64};
use crate::protocol::hw_status::HwStatus;
use crate::transport::Request;
use crate::types::LocalId;

pub const DEVICE_INFO_PATH: &str = "/api/v2/device-info";
pub const HARDWARE_STATUS_PATH: &str = "/api/v2/device-info/hardware-status";
pub const NETWORK_CONFIG_PATH: &str = "/api/v2/network-config";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    Raw,
    Parsed,
}

impl Detail {
    pub fn as_str(self) -> &'static str {
        match self {
            Detail::Raw => "raw",
            Detail::Parsed => "parsed",
        }
    }
}

/// Which `device-info` keys to ask for. They are sent in this order: eep (+
/// eep_index, eep_size), eep_default, inquiry, firm_version, sop, sop_default,
/// imff, system, state, other_info.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceInfoQuery {
    pub eep: Option<Detail>,
    /// `(eep_index, eep_size)`; only with `eep`.
    pub eep_range: Option<(u32, u32)>,
    pub eep_default: Option<Detail>,
    pub inquiry: Option<Detail>,
    pub firm_version: Option<Detail>,
    pub sop: Option<Detail>,
    pub sop_default: Option<Detail>,
    pub imff: Option<Detail>,
    pub system: Option<Detail>,
    pub state: Option<Detail>,
    pub other_info: Option<Detail>,
}

impl DeviceInfoQuery {
    /// The read before a scan job (protocol §9.1).
    pub fn before_scan() -> Self {
        DeviceInfoQuery {
            eep: Some(Detail::Parsed),
            inquiry: Some(Detail::Parsed),
            firm_version: Some(Detail::Parsed),
            sop: Some(Detail::Raw),
            sop_default: Some(Detail::Raw),
            imff: Some(Detail::Raw),
            system: Some(Detail::Parsed),
            state: Some(Detail::Raw),
            other_info: Some(Detail::Raw),
            ..DeviceInfoQuery::default()
        }
    }

    /// What `snapctl info` shows: inquiry, firm_version, eep, system, parsed.
    pub fn info() -> Self {
        DeviceInfoQuery {
            eep: Some(Detail::Parsed),
            inquiry: Some(Detail::Parsed),
            firm_version: Some(Detail::Parsed),
            system: Some(Detail::Parsed),
            ..DeviceInfoQuery::default()
        }
    }

    /// The query pairs. A query the scanner would refuse (no key it answers
    /// without a session, or a range without `eep`) is
    /// `Error::InvalidArgument`.
    pub fn to_query(&self) -> Result<Vec<(String, String)>> {
        if self.eep_range.is_some() && self.eep.is_none() {
            return Err(Error::InvalidArgument(
                "device-info: eep_index/eep_size need the eep key".into(),
            ));
        }
        let answered = [
            self.eep,
            self.eep_default,
            self.inquiry,
            self.firm_version,
            self.system,
            self.sop,
            self.sop_default,
            self.imff,
        ];
        if answered.iter().all(Option::is_none) {
            return Err(Error::InvalidArgument(
                "device-info: ask for at least one of eep, eep_default, inquiry, firm_version, \
                 sop, sop_default, imff or system (the scanner answers 400 otherwise)"
                    .into(),
            ));
        }
        let mut q: Vec<(String, String)> = Vec::new();
        let mut push = |k: &str, d: Option<Detail>| {
            if let Some(d) = d {
                q.push((k.to_string(), d.as_str().to_string()));
            }
        };
        push("eep", self.eep);
        if let (Some(_), Some((index, size))) = (self.eep, self.eep_range) {
            q.push(("eep_index".into(), index.to_string()));
            q.push(("eep_size".into(), size.to_string()));
        }
        let mut push = |k: &str, d: Option<Detail>| {
            if let Some(d) = d {
                q.push((k.to_string(), d.as_str().to_string()));
            }
        };
        push("eep_default", self.eep_default);
        push("inquiry", self.inquiry);
        push("firm_version", self.firm_version);
        push("sop", self.sop);
        push("sop_default", self.sop_default);
        push("imff", self.imff);
        push("system", self.system);
        push("state", self.state);
        push("other_info", self.other_info);
        Ok(q)
    }
}

/// The `device-info` reply. Typed accessors for what `snapctl info` shows;
/// everything else stays in the maps.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceInfo {
    pub parsed: Map<String, Value>,
    pub raw: Map<String, Value>,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

/// The fields `snapctl info` prints, trimmed of padding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DeviceSummary {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub scanner_name: Option<String>,
    pub serial_number: Option<String>,
    pub notification_if_port: Option<u16>,
    /// `parsed.eep.count.total`: pages scanned.
    pub total_count: Option<u64>,
}

/// `map.a.b.c`.
fn lookup<'v>(map: &'v Map<String, Value>, path: &[&str]) -> Option<&'v Value> {
    let (first, rest) = path.split_first()?;
    rest.iter().try_fold(map.get(*first)?, |v, k| v.get(*k))
}

/// A string (or number) field, trimmed; empty → `None`.
fn trimmed(v: Option<&Value>) -> Option<String> {
    let s = match v? {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

impl DeviceInfo {
    pub fn parse(body: &[u8]) -> Result<DeviceInfo> {
        Ok(serde_json::from_slice(body)?)
    }

    /// The displayed fields from `parsed`, falling back to `other_info`
    /// (only present with a session).
    pub fn summary(&self) -> DeviceSummary {
        let p = &self.parsed;
        let other = |k: &str| {
            lookup(p, &["other_info", k]).or_else(|| lookup(&self.raw, &["other_info", k]))
        };
        DeviceSummary {
            manufacturer: trimmed(lookup(p, &["inquiry", "manufacturer"])),
            model: trimmed(lookup(p, &["inquiry", "model"])).or_else(|| trimmed(other("model"))),
            firmware: trimmed(lookup(p, &["firm_version", "main_version"])),
            scanner_name: trimmed(lookup(p, &["system", "scanner_name"])),
            serial_number: trimmed(lookup(p, &["eep", "serial_number"]))
                .or_else(|| trimmed(other("serial_number"))),
            notification_if_port: lookup(p, &["system", "notification_if_port"])
                .and_then(lenient_i64)
                .and_then(|n| u16::try_from(n).ok()),
            total_count: lookup(p, &["eep", "count", "total"])
                .and_then(lenient_i64)
                .and_then(|n| u64::try_from(n).ok()),
        }
    }
}

/// The `network-config` reply: top-level `network`, `server`, `system` (and
/// `security` when asked for).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub network: Map<String, Value>,
    pub server: Map<String, Value>,
    pub system: Map<String, Value>,
    pub security: Option<Value>,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

/// What `snapctl net` prints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NetworkSummary {
    pub ipv4_address: Option<String>,
    pub netmask: Option<String>,
    pub gateway: Option<String>,
    pub ssid: Option<String>,
    pub signal_dbm: Option<i64>,
    pub ntp_mode: Option<i64>,
}

impl NetworkConfig {
    pub fn parse(body: &[u8]) -> Result<NetworkConfig> {
        Ok(serde_json::from_slice(body)?)
    }

    /// The Wi-Fi section (`network.wlan`), or failing that the first section
    /// of `network` with an `interface` object.
    pub fn summary(&self) -> NetworkSummary {
        let link = self.network.get("wlan").or_else(|| {
            self.network
                .values()
                .find(|v| v.get("interface").is_some_and(Value::is_object))
        });
        let field = |section: &str, key: &str| -> Option<&Value> { link?.get(section)?.get(key) };
        let text = |v: Option<&Value>| -> Option<String> {
            v.and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let applied = field("status", "applied_profile_number")
            .and_then(lenient_i64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        let ssid = link
            .and_then(|l| l.get("profile"))
            .and_then(Value::as_array)
            .and_then(|profiles| profiles.get(applied).or_else(|| profiles.first()))
            .and_then(|p| p.get("ssid"));
        NetworkSummary {
            ipv4_address: text(field("interface", "ipv4_addr")),
            netmask: text(field("interface", "ipv4_subnetmask")),
            gateway: text(field("interface", "ipv4_gateway")),
            ssid: text(ssid),
            signal_dbm: field("status", "wireless_signal_strength").and_then(lenient_i64),
            ntp_mode: self
                .server
                .get("ntp")
                .and_then(|n| n.get("mode"))
                .and_then(lenient_i64),
        }
    }
}

/// `GET device-info/hardware-status?local_id=<hex>&operation_code=1`.
pub(crate) fn hardware_status_request(local_id: &LocalId) -> Request {
    Request::get(
        HARDWARE_STATUS_PATH,
        vec![
            ("local_id".into(), local_id.to_hex()),
            ("operation_code".into(), "1".into()),
        ],
    )
}

/// `system=all&network=all&server=all` (and `&security=all`).
fn network_query(include_security: bool) -> Vec<(String, String)> {
    let mut q: Vec<(String, String)> = ["system", "network", "server"]
        .iter()
        .map(|k| (k.to_string(), "all".to_string()))
        .collect();
    if include_security {
        q.push(("security".into(), "all".into()));
    }
    q
}

impl Client {
    pub fn device_info(&self, query: &DeviceInfoQuery) -> Result<DeviceInfo> {
        let resp = self.fetch(&Request::get(DEVICE_INFO_PATH, query.to_query()?))?;
        DeviceInfo::parse(&resp.body)
    }

    pub fn hardware_status(&self) -> Result<HwStatus> {
        let resp = self.fetch(&hardware_status_request(self.local_id()))?;
        HwStatus::parse_json(&resp.body)
    }

    pub fn network_config(&self, include_security: bool) -> Result<NetworkConfig> {
        let resp = self.fetch(&Request::get(
            NETWORK_CONFIG_PATH,
            network_query(include_security),
        ))?;
        NetworkConfig::parse(&resp.body)
    }
}

impl Session<'_> {
    pub fn device_info(&self, query: &DeviceInfoQuery) -> Result<DeviceInfo> {
        let resp = self.get(DEVICE_INFO_PATH, query.to_query()?)?;
        DeviceInfo::parse(&resp.body)
    }

    pub fn hardware_status(&self) -> Result<HwStatus> {
        let req = hardware_status_request(self.client().local_id());
        let resp = self.get(&req.path, req.query)?;
        HwStatus::parse_json(&resp.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Response;
    use crate::transport::sim::Script;
    use std::sync::Arc;

    /// Trimmed and anonymised, in the scanner's pretty-printed layout.
    const DEVICE_REPLY: &str = r#"{
"parsed": {
"eep": {
"auto_poweroff_mode": 0,
"count": {
"after_cleaning": 0,
"brake_roller": 1234,
"pick_roller": 1234,
"total": 1234
},
"drawing_number": "CV4",
"language": 1033,
"serial_number": "XXXX000001"
},
"firm_version": {
"main_version": "0W00",
"system_version": "10"
},
"inquiry": {
"device_model_color": "2",
"manufacturer": "RICOH   ",
"model": "ScanSnap iX2500 ",
"radical_model": "ScanSnap iX2500 "
},
"system": {
"notification_if_port": 53220,
"scanner_name": "iX2500-XXXX000001"
}
}
}"#;

    /// Trimmed and anonymised (`security=all` variant).
    const NETWORK_REPLY: &str = r#"{
"network": {
"wlan": {
"dns": {"ipv4_mode": 2, "ipv4_primary_host": "192.0.2.1"},
"interface": {
"channel": 1,
"ipv4_addr": "192.0.2.167",
"ipv4_gateway": "192.0.2.1",
"ipv4_setting_mode": 1,
"ipv4_subnetmask": "255.255.255.0",
"mac_addr": "02:00:00:00:00:01",
"standard": "IEEE 802.11ax"
},
"profile": [{"auth": "WPA2", "cipher": "AES", "personal": null, "ssid": "example-ssid"}],
"status": {
"ap_connection_status": "connecting",
"applied_profile_number": 0,
"wireless_signal_strength": -49,
"wireless_signal_strength_level": 3
}
}
},
"security": {"certificate": null},
"server": {"ntp": {"mode": 2, "primary_host": "", "timezone": 120}, "proxy": {"http": {"mode": 0}}},
"system": {"base_conf": {"nw_usage_mode": 1}}
}"#;

    fn raw(body: &str) -> Response {
        Response {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn query_orders() {
        let join = |q: Vec<(String, String)>| {
            q.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&")
        };
        assert_eq!(
            join(DeviceInfoQuery::before_scan().to_query().unwrap()),
            "eep=parsed&inquiry=parsed&firm_version=parsed&sop=raw&sop_default=raw&imff=raw&\
             system=parsed&state=raw&other_info=raw"
        );
        assert_eq!(
            join(DeviceInfoQuery::info().to_query().unwrap()),
            "eep=parsed&inquiry=parsed&firm_version=parsed&system=parsed"
        );
        let ranged = DeviceInfoQuery {
            eep: Some(Detail::Raw),
            eep_range: Some((2816, 512)),
            eep_default: Some(Detail::Raw),
            ..DeviceInfoQuery::default()
        };
        assert_eq!(
            join(ranged.to_query().unwrap()),
            "eep=raw&eep_index=2816&eep_size=512&eep_default=raw"
        );
    }

    #[test]
    fn queries_the_scanner_refuses_are_rejected() {
        assert!(matches!(
            DeviceInfoQuery::default().to_query(),
            Err(Error::InvalidArgument(_))
        ));
        let only_state = DeviceInfoQuery {
            state: Some(Detail::Parsed),
            other_info: Some(Detail::Parsed),
            ..DeviceInfoQuery::default()
        };
        assert!(only_state.to_query().is_err());
        let range_without_eep = DeviceInfoQuery {
            inquiry: Some(Detail::Raw),
            eep_range: Some((0, 1)),
            ..DeviceInfoQuery::default()
        };
        assert!(range_without_eep.to_query().is_err());
    }

    #[test]
    fn device_summary() {
        let info = DeviceInfo::parse(DEVICE_REPLY.as_bytes()).unwrap();
        assert!(!info.parsed.contains_key("other_info"));
        assert_eq!(
            info.summary(),
            DeviceSummary {
                manufacturer: Some("RICOH".into()),
                model: Some("ScanSnap iX2500".into()),
                firmware: Some("0W00".into()),
                scanner_name: Some("iX2500-XXXX000001".into()),
                serial_number: Some("XXXX000001".into()),
                notification_if_port: Some(53220),
                total_count: Some(1234),
            }
        );
        let odd = DeviceInfo::parse(br#"{"raw": {"inquiry": {"product_data": [6, 0]}}, "new": 1}"#)
            .unwrap();
        assert_eq!(odd.other.get("new"), Some(&Value::from(1)));
        assert_eq!(odd.summary(), DeviceSummary::default());
    }

    #[test]
    fn network_summary() {
        let net = NetworkConfig::parse(NETWORK_REPLY.as_bytes()).unwrap();
        assert_eq!(net.security, Some(serde_json::json!({"certificate": null})));
        assert_eq!(
            net.summary(),
            NetworkSummary {
                ipv4_address: Some("192.0.2.167".into()),
                netmask: Some("255.255.255.0".into()),
                gateway: Some("192.0.2.1".into()),
                ssid: Some("example-ssid".into()),
                signal_dbm: Some(-49),
                ntp_mode: Some(2),
            }
        );
        assert_eq!(
            NetworkConfig::parse(b"{}").unwrap().summary(),
            NetworkSummary::default()
        );
    }

    #[test]
    fn session_less_reads() {
        let script = Arc::new(Script::new());
        script
            .push(raw(DEVICE_REPLY))
            .push_json(
                200,
                serde_json::json!({"hardware_status": {"data_type00": vec![0u8; 48]}}),
            )
            .push(raw(NETWORK_REPLY));
        let client = Client::new(script.clone(), LocalId([0x11; 16]));
        let info = client.device_info(&DeviceInfoQuery::info()).unwrap();
        assert_eq!(info.summary().firmware.as_deref(), Some("0W00"));
        assert!(!client.hardware_status().unwrap().locked());
        client.network_config(true).unwrap();
        let sent = script.sent();
        let targets: Vec<String> = sent.iter().map(|s| s.request.target()).collect();
        assert_eq!(
            targets,
            [
                "/api/v2/device-info?eep=parsed&inquiry=parsed&firm_version=parsed&system=parsed",
                "/api/v2/device-info/hardware-status?local_id=11111111111111111111111111111111&operation_code=1",
                "/api/v2/network-config?system=all&network=all&server=all&security=all",
            ]
        );
        assert!(
            sent.iter()
                .all(|s| s.request.bearer.is_none() && s.cancellable)
        );
    }

    #[test]
    fn a_refused_query_is_an_api_error() {
        let script = Arc::new(Script::new());
        script.push(Response {
            status: 400,
            headers: vec![],
            body: br#"{"error_code": 0, "instance": "/api/v2/device-info", "status": 400,
                       "title": "invalid_parameter", "type": "about:blank"}"#
                .to_vec(),
        });
        let client = Client::new(script, LocalId([0x11; 16]));
        let q = DeviceInfoQuery {
            system: Some(Detail::Parsed),
            ..DeviceInfoQuery::default()
        };
        let err = client.device_info(&q).unwrap_err();
        assert_eq!(err.api().unwrap().status, 400);
        assert_eq!(err.api().unwrap().title(), Some("invalid_parameter"));
    }
}
