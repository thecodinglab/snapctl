//! The connector record: `init-function/connector-info` get and register,
//! `term-function/connector-info` delete (protocol §6.4, §6.6).
//!
//! The record describes this host to the scanner: names, address and the UDP
//! port for notifications. It is always built from a [`HostInfo`]:
//!
//! ```text
//! {"selected": 0, "connector_info": {"version": 0, "connector_id": {...},
//!  "icon_info": {"local": {"color_code": "#0099CC", "icon_id": 13}},
//!  "interface": 2, "application_type": 2, "application_type_option": "ScanSnap",
//!  "function_type": 1, "function_detail": 0, "connector_name", "device_name",
//!  "address_info": {"mac_address", "ipv4_address", "ipv6_address",
//!                   "notification_port": "55265"}}}
//! ```
//!
//! `notification_port` is a string. snapctl always registers with
//! `selected: 0`: the host selected on the panel stays selected.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{Session, connector_id};
use crate::error::{Result, lenient_i64};
use crate::types::{LocalId, MacAddr};

pub const GET_PATH: &str = "/api/v2/init-function/connector-info";
pub const REGISTER_PATH: &str = "/api/v2/init-function/connector-info/";
pub const DELETE_PATH: &str = "/api/v2/term-function/connector-info/";
pub use crate::protocol::notification::NOTIFICATION_PORT as DEFAULT_NOTIFICATION_PORT;

/// The record's icon: colour `"#0099CC"` (a string) and id 13.
const ICON_COLOR: &str = "#0099CC";
const ICON_ID: i64 = 13;

/// What this host announces about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostInfo {
    pub connector_name: String,
    pub device_name: String,
    pub ipv4: Ipv4Addr,
    pub mac: MacAddr,
    pub notification_port: u16,
}

/// The `connector_info` object for `host`.
pub fn connector_info(local_id: &LocalId, host: &HostInfo) -> Value {
    json!({
        "version": 0,
        "connector_id": connector_id(local_id),
        "icon_info": { "local": { "color_code": ICON_COLOR, "icon_id": ICON_ID } },
        "interface": 2,
        "application_type": 2,
        "application_type_option": "ScanSnap",
        "function_type": 1,
        "function_detail": 0,
        "connector_name": host.connector_name,
        "device_name": host.device_name,
        "address_info": {
            "mac_address": host.mac.to_string(),
            "ipv4_address": host.ipv4.to_string(),
            "ipv6_address": "",
            "notification_port": host.notification_port.to_string(),
        },
    })
}

/// The `GET connector-info` reply: `result_code` 1 = the scanner has our
/// record. With `detail=0` that is all it says.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ConnectorRecord {
    pub result_code: i64,
    pub extra: Map<String, Value>,
}

impl ConnectorRecord {
    pub fn parse(body: &[u8]) -> Result<ConnectorRecord> {
        let mut extra: Map<String, Value> = match serde_json::from_slice::<Value>(body)? {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        let result_code = extra
            .remove("result_code")
            .as_ref()
            .and_then(lenient_i64)
            .unwrap_or(0);
        Ok(ConnectorRecord { result_code, extra })
    }

    pub fn exists(&self) -> bool {
        self.result_code == 1
    }
}

impl Session<'_> {
    /// `GET connector-info?local_id&detail=0`.
    pub fn connector_info(&self) -> Result<ConnectorRecord> {
        let query = vec![
            ("local_id".to_string(), self.client().local_id().to_hex()),
            ("detail".to_string(), "0".to_string()),
        ];
        ConnectorRecord::parse(&self.get(GET_PATH, query)?.body)
    }

    /// `connector-info register` with the record for `host` and `selected: 0`.
    pub fn register_connector(&self, host: &HostInfo) -> Result<()> {
        let params = json!({
            "connector_info": connector_info(self.client().local_id(), host),
            "selected": 0,
        });
        self.post(REGISTER_PATH, "register", params).map(drop)
    }

    /// `connector-info delete` (protocol §6.6).
    pub fn delete_connector(&self) -> Result<()> {
        let params = json!({ "connector_id": connector_id(self.client().local_id()) });
        self.post(DELETE_PATH, "delete", params).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const US: LocalId = LocalId([0x11; 16]);

    #[test]
    fn record_for_a_host() {
        let host = HostInfo {
            connector_name: "snapctl@desk".into(),
            device_name: "desk".into(),
            ipv4: Ipv4Addr::new(192, 0, 2, 10),
            mac: MacAddr([0x02, 0, 0, 0, 0, 0x01]),
            notification_port: DEFAULT_NOTIFICATION_PORT,
        };
        assert_eq!(
            connector_info(&US, &host),
            json!({
                "version": 0,
                "connector_id": {"local_id": "11111111111111111111111111111111"},
                "icon_info": {"local": {"color_code": "#0099CC", "icon_id": 13}},
                "interface": 2, "application_type": 2, "application_type_option": "ScanSnap",
                "function_type": 1, "function_detail": 0,
                "connector_name": "snapctl@desk", "device_name": "desk",
                "address_info": {"mac_address": "02:00:00:00:00:01",
                                 "ipv4_address": "192.0.2.10", "ipv6_address": "",
                                 "notification_port": "55265"}})
        );
    }

    #[test]
    fn record_existence_is_lenient() {
        assert!(
            ConnectorRecord::parse(br#"{"result_code": 1}"#)
                .unwrap()
                .exists()
        );
        let r =
            ConnectorRecord::parse(br#"{"result_code": "1", "connector_info": {"version": 0}}"#)
                .unwrap();
        assert!(r.exists());
        assert!(r.extra.contains_key("connector_info"));
        assert!(
            !ConnectorRecord::parse(br#"{"result_code": 0}"#)
                .unwrap()
                .exists()
        );
        assert!(!ConnectorRecord::parse(b"{}").unwrap().exists());
        assert!(ConnectorRecord::parse(b"<html>").is_err());
    }
}
