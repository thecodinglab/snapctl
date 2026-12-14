//! Every request the library can send, byte for byte (architecture §13.2).
//!
//! `tests/golden/requests/*.http` are the full HTTP/1.1 requests (`Host:
//! 192.0.2.1`), captured with synthetic identifiers. Each one is reproduced
//! here through the public `Client`/`Session` API, recorded on its way to the
//! simulator, and must match exactly; every golden file must be covered.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use snapctl::api::Client;
use snapctl::api::auth::challenge_response;
use snapctl::api::device::DeviceInfoQuery;
use snapctl::api::lock::FunctionType;
use snapctl::env::Env;
use snapctl::ops::HostInfo;
use snapctl::protocol::profile::{self, ProfileSpec};
use snapctl::protocol::sense::ErrorCode;
use snapctl::protocol::task::{BatchState, ColorMode, Resolution, ScanSettings, build_task};
use snapctl::protocol::zip::DosTime;
use snapctl::transport::http1::write_request;
use snapctl::transport::sim::{CHALLENGE, Recorder, Simulator};
use snapctl::types::{AuthKey, LocalId, MacAddr, ScanMode};

const US: LocalId = LocalId([
    0xE4, 0xB3, 0x92, 0xAB, 0x50, 0x9C, 0x48, 0x09, 0x89, 0x59, 0xC1, 0xD9, 0xB3, 0xAC, 0x01, 0x87,
]);
const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/requests");

fn now() -> jiff::ZonedDateTime {
    "2026-12-14T12:00:00+01:00[Europe/Berlin]".parse().unwrap()
}

fn host() -> HostInfo {
    HostInfo {
        connector_name: "snapctl@host".into(),
        device_name: "host".into(),
        ipv4: Ipv4Addr::new(192, 0, 2, 10),
        mac: MacAddr([0x02, 0, 0, 0, 0, 0x01]),
        notification_port: 55265,
    }
}

/// Checks requests as they are produced, one golden file each.
struct Goldens {
    rec: Arc<Recorder<Simulator>>,
    seen: BTreeSet<String>,
}

impl Goldens {
    /// The single request sent since the last check must be `name.http`.
    fn check(&mut self, name: &str) {
        let reqs = self.rec.take();
        assert_eq!(reqs.len(), 1, "{name}: {reqs:?}");
        let mut bytes = Vec::new();
        write_request(&reqs[0], "192.0.2.1", &mut bytes).unwrap();
        let want = std::fs::read(Path::new(GOLDEN).join(format!("{name}.http")))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            bytes == want,
            "{name}:\n--- golden\n{}\n--- sent\n{}",
            String::from_utf8_lossy(&want),
            String::from_utf8_lossy(&bytes)
        );
        self.seen.insert(name.to_string());
    }
}

#[test]
fn every_request_matches_its_golden() {
    let rec = Arc::new(Recorder::new(Simulator::new()));
    let client = Client::new(rec.clone(), US).with_env(Env::fixed(now()));
    let mut g = Goldens {
        rec: rec.clone(),
        seen: BTreeSet::new(),
    };

    // Session-less (protocol §5, §6.2).
    client.device_info(&DeviceInfoQuery::info()).unwrap();
    g.check("device_info");
    client.hardware_status().unwrap();
    g.check("hardware_status");
    client.network_config(false).unwrap();
    g.check("network_config");
    client.network_config(true).unwrap();
    g.check("network_config_security");
    let challenge = client.auth_create().unwrap();
    assert_eq!(challenge, CHALLENGE);
    g.check("auth_create");
    let response = challenge_response(&US, &challenge).unwrap();
    client.auth_poll(&response, None).unwrap();
    g.check("auth_poll");
    client.auth_cancel(&response).unwrap();
    g.check("auth_cancel");

    // Sessions (protocol §6.3).
    drop(client.open_session(None).unwrap());
    let reqs = rec.take();
    assert_eq!(reqs.len(), 2);
    let mut bytes = Vec::new();
    write_request(&reqs[0], "192.0.2.1", &mut bytes).unwrap();
    assert_eq!(
        bytes,
        std::fs::read(Path::new(GOLDEN).join("session_create.http")).unwrap()
    );
    g.seen.insert("session_create".into());
    let session = client
        .open_session(Some(&AuthKey::new("TEST-AUTH-KEY")))
        .unwrap();
    g.check("session_create_with_key");

    // Bearer requests.
    session
        .device_info(&DeviceInfoQuery::before_scan())
        .unwrap();
    g.check("device_info_app_with_session");
    session.hardware_status().unwrap();
    g.check("hardware_status_with_session");
    session.connector_info().unwrap();
    g.check("connector_info");
    session.register_connector(&host()).unwrap();
    g.check("connector_register");
    session.delete_connector().unwrap();
    g.check("connector_delete");

    session.lock(FunctionType::Scan).unwrap();
    g.check("lock_scan");
    session.lock(FunctionType::Settings).unwrap();
    g.check("lock_settings");
    session.unlock(FunctionType::Scan).unwrap();
    g.check("unlock_scan");
    session.unlock(FunctionType::Settings).unwrap();
    g.check("unlock_settings");
    session.keep_alive().unwrap();
    g.check("lock_keep_alive");

    let tasks = [
        ("task_default", ScanSettings::default(), BatchState::first()),
        (
            "task_color_300",
            ScanSettings {
                color: ColorMode::Color,
                resolution: Resolution::Dpi300,
                ..ScanSettings::default()
            },
            BatchState::first(),
        ),
        (
            "task_duplex_continuation",
            ScanSettings {
                duplex: true,
                ..ScanSettings::default()
            },
            BatchState::continuation(),
        ),
        (
            "task_long_page_duplex",
            ScanSettings {
                duplex: true,
                long_page: true,
                ..ScanSettings::default()
            },
            BatchState::first(),
        ),
    ];
    for (name, settings, state) in tasks {
        session
            .register_task(&build_task(&settings, &state).unwrap())
            .unwrap();
        g.check(name);
    }

    let prof_id = "0123456789abcdef0123456789abcdef";
    session.begin(None, false).unwrap();
    g.check("begin");
    session.begin(Some(""), true).unwrap();
    g.check("begin_empty_prof_id");
    session.begin(Some(prof_id), false).unwrap();
    g.check("begin_prof_id");
    session.begin(Some(prof_id), true).unwrap();
    g.check("begin_prof_id_manual_combine");
    session.cancel_scan().unwrap();
    g.check("cancel");
    session.notify(ErrorCode::CANCEL_PRESSED, 2).unwrap();
    g.check("notify_host_cancel");
    session.notify(ErrorCode::FATAL_OTHER, 0).unwrap();
    g.check("notify_other_end");
    session.end().unwrap();
    g.check("end");
    session.images_info(ScanMode::Simplex, 1).unwrap();
    g.check("images_info_simplex");
    session.images_info(ScanMode::Duplex, 3).unwrap();
    g.check("images_info_duplex");
    session.image(2).unwrap();
    g.check("image");
    session.delete_images(1, 2000).unwrap();
    g.check("images_delete");
    session.scan_profile().unwrap();
    g.check("scan_profile");

    session.profiles_of(&US).unwrap();
    g.check("profiles");
    let when = DosTime::from_civil(now().datetime());
    let spec = ProfileSpec {
        name: "host".into(),
        prof_id: prof_id.into(),
    };
    session
        .apply_profiles(&profile::archive(&US, &[spec], when).unwrap())
        .unwrap();
    g.check("profiles_apply");
    session
        .apply_profiles(&profile::archive(&US, &[], when).unwrap())
        .unwrap();
    g.check("profiles_apply_empty");

    session.close().unwrap();
    g.check("session_delete");

    let files: BTreeSet<String> = std::fs::read_dir(GOLDEN)
        .unwrap()
        .map(|e| {
            e.unwrap()
                .path()
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(g.seen, files, "every golden request is reproduced");
}
