//! The pairing and profile flows (architecture §6.1–6.3), and the request
//! sequences of the commands that run on the simulator.
//!
//! `tests/golden/flows/*.txt` hold the request dumps of whole flows (pair,
//! unpair, three scans, profile install and remove), with synthetic
//! identifiers: `local_id` `E4B392AB…0187`, host name `host`, the lock's
//! `system_time` `2026-12-14T12:00:00+01:00`; the random ID of the profile
//! count is `<RANDOM-ID>` and the form size `<N bytes of`. They are the
//! sequences `snapctl --dry-run -vv <command>` prints, so they can be
//! compared by hand with the binary.
//! Set `SNAPCTL_FLOW_DUMP_DIR=<dir>` to write the sequences produced here to
//! files, to copy or diff.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use common::*;
use snapctl::api::Client;
use snapctl::error::Error;
use snapctl::ops::pair::{self, PairEvents, PairOptions};
use snapctl::ops::profile;
use snapctl::ops::scan::{self, ScanOptions};
use snapctl::protocol::netfolder::{FolderColor, FolderResolution, FolderSpec, Login, Share};
use snapctl::protocol::profile::{ProfileSpec, archive, archive_of, multipart_zip};
use snapctl::protocol::task::{ColorMode, Resolution, ScanSettings};
use snapctl::protocol::zip::DosTime;
use snapctl::transport::Response;
use snapctl::transport::sim::{AUTH_KEY, Recorder, Script, Simulator};
use snapctl::types::AuthKey;

fn recorder() -> Arc<Recorder<Simulator>> {
    Arc::new(Recorder::new(Simulator::new()))
}

/// What a pairing told its caller, in order.
#[derive(Default)]
struct Events {
    log: Vec<String>,
    fail_store: bool,
    /// Requests sent when `approved` ran.
    sent_at_approval: Option<usize>,
    probe: Option<Arc<Recorder<Simulator>>>,
}

impl PairEvents for Events {
    fn approval_pending(&mut self, timeout: Duration) {
        self.log.push(format!("pending {}", timeout.as_secs()));
    }
    fn approved(&mut self, key: &AuthKey) -> snapctl::Result<()> {
        self.log.push(format!("approved {}", key.expose()));
        self.sent_at_approval = self.probe.as_ref().map(|r| r.requests().len());
        if self.fail_store {
            return Err(Error::State("disk full".into()));
        }
        Ok(())
    }
    fn before_profile_change(&mut self, before: &[u8]) -> snapctl::Result<()> {
        self.log.push(format!("backup {} bytes", before.len()));
        Ok(())
    }
}

fn pair_opts(key: Option<&str>) -> PairOptions {
    PairOptions {
        auth_key: key.map(AuthKey::new),
        approval_poll: Duration::from_millis(1),
        ..PairOptions::new(host(), "host")
    }
}

fn own_zip() -> Response {
    let spec = ProfileSpec::new("host", [0x42; 16]).unwrap();
    Response {
        status: 200,
        headers: vec![],
        body: archive(&US, &[spec], DosTime::from_civil(now().datetime())).unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Whole flows against tests/golden/flows.

fn check_flow(name: &str, rec: &Recorder<Simulator>) {
    let text = dump(&rec.requests());
    save_flow(name, &text);
    assert!(
        text == golden_flow(name),
        "{name}:\n--- golden\n{}\n--- sent\n{text}",
        golden_flow(name)
    );
}

#[test]
fn pair_matches_the_baseline() {
    let rec = recorder();
    let client = client(rec.clone());
    let mut events = Events::default();
    let out = pair::pair(&client, &pair_opts(Some(KEY)), &mut events).unwrap();
    assert!(out.newly_registered);
    assert!(out.profile.applied);
    assert_eq!(out.new_auth_key, None);
    check_flow("pair", &rec);
}

#[test]
fn unpair_matches_the_baseline() {
    let rec = recorder();
    pair::unpair(&client(rec.clone()), Some(&AuthKey::new(KEY))).unwrap();
    check_flow("unpair", &rec);
}

#[test]
fn profile_install_and_remove_match_the_baselines() {
    let rec = recorder();
    let c = client(rec.clone());
    let session = c.open_session(Some(&AuthKey::new(KEY))).unwrap();
    let out = profile::install(&session, &host(), "host", &mut |_| Ok(())).unwrap();
    session.close().unwrap();
    assert!(out.applied);
    assert_eq!((out.own_before, out.own_after), (0, 1));
    assert_eq!((out.total_before, out.total_after), (0, 1));
    check_flow("profile_install", &rec);

    let rec = recorder();
    let c = client(rec.clone());
    let session = c.open_session(Some(&AuthKey::new(KEY))).unwrap();
    let out = profile::remove(&session, &host(), &mut |_| panic!("no change, no backup")).unwrap();
    session.close().unwrap();
    assert!(!out.applied);
    check_flow("profile_remove_none_owned", &rec);
}

#[test]
fn scans_match_the_baselines() {
    for (name, settings, pages) in [
        (
            "scan_color_300",
            ScanSettings {
                color: ColorMode::Color,
                resolution: Resolution::Dpi300,
                ..ScanSettings::default()
            },
            1,
        ),
        (
            "scan_duplex_gray_200",
            ScanSettings {
                duplex: true,
                color: ColorMode::Gray,
                resolution: Resolution::Dpi200,
                ..ScanSettings::default()
            },
            2,
        ),
        (
            "scan_bw_400_blank",
            ScanSettings {
                color: ColorMode::Bw,
                resolution: Resolution::Dpi400,
                blank_page_removal: true,
                ..ScanSettings::default()
            },
            1,
        ),
    ] {
        let rec = recorder();
        let client = client(rec.clone());
        let session = client.open_session(Some(&AuthKey::new(KEY))).unwrap();
        let opts = ScanOptions {
            poll_interval: Duration::from_millis(1),
            ..ScanOptions::new(settings)
        };
        let summary = scan::scan(&session, &opts, &mut |_| Ok(())).unwrap();
        session.close().unwrap();
        assert_eq!(summary.pages, pages, "{name}");
        check_flow(name, &rec);
    }
}

// ---------------------------------------------------------------------------
// pair

/// RED mode without a key: the approval, the key handed out before the
/// session, then the registration and the profile in one session.
#[test]
fn first_pairing_with_approval() {
    let rec = recorder();
    let client = client(rec.clone());
    let mut events = Events {
        probe: Some(rec.clone()),
        ..Events::default()
    };
    let out = pair::pair(&client, &pair_opts(None), &mut events).unwrap();
    assert_eq!(out.new_auth_key, Some(AuthKey::new(AUTH_KEY)));
    assert_eq!(
        events.log[..2],
        ["pending 120".to_string(), format!("approved {AUTH_KEY}")]
    );
    assert!(events.log[2].starts_with("backup "), "{:?}", events.log);
    // Stored after create and one poll, before the session.
    assert_eq!(events.sent_at_approval, Some(2));
    let reqs = rec.requests();
    assert_eq!(
        steps(&reqs),
        [
            "POST /api/v2/session/auth-info/ create",
            "GET /api/v2/session/auth-info",
            "POST /api/v2/session/ create",
            "GET /api/v2/init-function/connector-info",
            "POST /api/v2/init-function/connector-info/ register",
            "GET /api/v2/profiles",
            "GET /api/v2/device-info/hardware-status",
            "POST /api/v2/init-function/device/ lock",
            "POST /api/v2/profiles/ apply",
            "POST /api/v2/term-function/device/ unlock",
            "GET /api/v2/profiles",
            "GET /api/v2/profiles",
            "POST /api/v2/session/ delete",
        ]
    );
    // The approval goes without a session; the session carries the new key.
    assert!(reqs[0].bearer.is_none() && reqs[1].bearer.is_none());
    assert_eq!(json_body(&reqs[2])["parameters"]["password"], AUTH_KEY);
    assert_eq!(json_body(&reqs[4])["parameters"]["selected"], 0);
}

/// A key that can't be stored aborts before any session.
#[test]
fn a_key_that_cannot_be_stored_aborts_the_pairing() {
    let rec = recorder();
    let mut events = Events {
        fail_store: true,
        ..Events::default()
    };
    let err = pair::pair(&client(rec.clone()), &pair_opts(None), &mut events).unwrap_err();
    assert!(matches!(err, Error::State(_)), "{err}");
    assert_eq!(steps(&rec.requests()).len(), 2);
}

/// A new key is handed out even if the registration then fails.
#[test]
fn the_new_key_survives_a_failed_registration() {
    let script = Arc::new(Script::new());
    script
        .push_json(200, json!({"challenge": "0a0b"}))
        .push_json(200, json!({"auth_info": {"status": 0, "data": "NEW-KEY"}}));
    session_reply(&script);
    script
        .push_json(200, json!({"result_code": 0}))
        .push(problem(400, 0, "/api/v2/init-function/connector-info/"));
    ok(&script, 1);
    let mut events = Events::default();
    let err = pair::pair(&client(script.clone()), &pair_opts(None), &mut events).unwrap_err();
    assert_eq!(err.api().unwrap().status, 400);
    assert_eq!(events.log[1], "approved NEW-KEY");
    assert_eq!(
        steps(&script.requests()).last().unwrap(),
        "POST /api/v2/session/ delete"
    );
}

/// Pairing again: the record exists and the profile too. Compared with a
/// first pairing, this reads the profiles and the scanner-wide count and
/// changes nothing: the profile check runs even when the record exists, so a
/// pairing whose upload failed can be repaired.
#[test]
fn pairing_again_checks_the_profile_and_changes_nothing() {
    let script = Arc::new(Script::new());
    session_reply(&script);
    script
        .push_json(200, json!({"result_code": 1}))
        .push_json(200, json!({}))
        .push(own_zip())
        .push(no_profiles(4));
    ok(&script, 1);
    let mut events = Events::default();
    let out = pair::pair(&client(script.clone()), &pair_opts(Some(KEY)), &mut events).unwrap();
    assert!(!out.newly_registered);
    assert!(!out.profile.applied);
    assert_eq!((out.profile.own_before, out.profile.total_before), (1, 4));
    assert!(events.log.is_empty());
    assert_eq!(
        steps(&script.requests()),
        [
            "POST /api/v2/session/ create",
            "GET /api/v2/init-function/connector-info",
            "POST /api/v2/init-function/connector-info/ register",
            "GET /api/v2/profiles",
            "GET /api/v2/profiles",
            "POST /api/v2/session/ delete",
        ]
    );
}

/// The registration succeeded but the upload failed: a second `pair` finds
/// the record and still installs the missing profile.
#[test]
fn pairing_again_after_a_failed_upload_installs_the_profile() {
    let script = Arc::new(Script::new());
    // First run: the upload is refused.
    session_reply(&script);
    script
        .push_json(200, json!({"result_code": 0}))
        .push_json(200, json!({}))
        .push(no_profiles(3))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push(problem(500, 2, "/api/v2/profiles/"));
    ok(&script, 2); // unlock, session delete
    let c = client(script.clone());
    let err = pair::pair(&c, &pair_opts(Some(KEY)), &mut Events::default()).unwrap_err();
    assert_eq!(err.api().unwrap().status, 500);
    let first = script.requests().len();
    // Second run: the record exists, the profile doesn't.
    session_reply(&script);
    script
        .push_json(200, json!({"result_code": 1}))
        .push_json(200, json!({}))
        .push(no_profiles(3))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!(null))
        .push_json(200, json!({}))
        .push(own_zip())
        .push(no_profiles(4));
    ok(&script, 1);
    let out = pair::pair(&c, &pair_opts(Some(KEY)), &mut Events::default()).unwrap();
    assert!(!out.newly_registered);
    assert!(out.profile.applied);
    assert_eq!((out.profile.total_before, out.profile.total_after), (3, 4));
    let second = steps(&script.requests()[first..]);
    assert!(
        second.contains(&"POST /api/v2/profiles/ apply".to_string()),
        "{second:?}"
    );
}

#[test]
fn reapprove_asks_again_with_a_stored_key() {
    let rec = recorder();
    let opts = PairOptions {
        reapprove: true,
        ..pair_opts(Some(KEY))
    };
    let out = pair::pair(&client(rec.clone()), &opts, &mut Events::default()).unwrap();
    assert_eq!(out.new_auth_key, Some(AuthKey::new(AUTH_KEY)));
    assert_eq!(
        steps(&rec.requests())[0],
        "POST /api/v2/session/auth-info/ create"
    );
}

#[test]
fn a_refused_stored_key_points_to_reapprove() {
    let script = Arc::new(Script::new());
    script.push(problem(400, 0, "/api/v2/session/"));
    let err = pair::pair(
        &client(script),
        &pair_opts(Some(KEY)),
        &mut Events::default(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::AuthKeyRequired { had_key: true }));
    assert!(err.to_string().contains("--reapprove"));
}

/// A cancel after the session opened: nothing is registered, the session is
/// deleted.
#[test]
fn a_cancel_stops_before_the_registration() {
    let script = Arc::new(Script::new());
    session_reply(&script);
    ok(&script, 1);
    let c = client(script.clone());
    c.cancel().cancel();
    let err = pair::pair(&c, &pair_opts(Some(KEY)), &mut Events::default()).unwrap_err();
    assert!(matches!(err, Error::Cancelled));
    assert_eq!(
        steps(&script.requests()),
        [
            "POST /api/v2/session/ create",
            "POST /api/v2/session/ delete"
        ]
    );
}

#[test]
fn an_invalid_profile_name_sends_nothing() {
    let script = Arc::new(Script::new());
    let opts = PairOptions {
        profile_name: "x".repeat(31),
        ..pair_opts(Some(KEY))
    };
    let err = pair::pair(&client(script.clone()), &opts, &mut Events::default()).unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)));
    assert!(script.requests().is_empty());
}

#[test]
fn unpair_sequence() {
    let script = Arc::new(Script::new());
    session_reply(&script);
    ok(&script, 2);
    pair::unpair(&client(script.clone()), Some(&AuthKey::new(KEY))).unwrap();
    let reqs = script.requests();
    assert_eq!(
        steps(&reqs),
        [
            "POST /api/v2/session/ create",
            "POST /api/v2/term-function/connector-info/ delete",
            "POST /api/v2/session/ delete",
        ]
    );
    assert_eq!(
        json_body(&reqs[1]),
        &json!({"mode": "delete", "parameters": {"connector_id": {"local_id": US.to_hex()}}})
    );
}

// ---------------------------------------------------------------------------
// The approval

fn approval(script: &Arc<Script>, timeout: Duration) -> snapctl::Result<AuthKey> {
    pair::request_approval(&client(script.clone()), timeout, Duration::from_millis(1))
}

fn challenge(script: &Script) {
    script.push_json(200, json!({"challenge": "ab"}));
}

fn waiting(script: &Script) {
    script.push_json(200, json!({"auth_info": {"status": 4097}}));
}

#[test]
fn approval_polls_until_approved() {
    let script = Arc::new(Script::new());
    challenge(&script);
    waiting(&script);
    waiting(&script);
    script.push_json(200, json!({"auth_info": {"status": 0, "data": "KEY"}}));
    let key = approval(&script, Duration::from_secs(5)).unwrap();
    assert_eq!(key.expose(), "KEY");
    assert_eq!(script.requests().len(), 4);
    assert!(script.sent()[1..].iter().all(|s| s.cancellable));
}

/// A denial or expiry on the panel ends the prompt there: no cancel.
#[test]
fn panel_denial_and_expiry_send_no_cancel() {
    for (status, denied) in [(1, true), (2, false)] {
        let script = Arc::new(Script::new());
        challenge(&script);
        script.push_json(200, json!({"auth_info": {"status": status}}));
        let err = approval(&script, Duration::from_secs(5)).unwrap_err();
        if denied {
            assert!(matches!(err, Error::ApprovalDenied), "{err}");
        } else {
            assert!(matches!(err, Error::ApprovalExpired), "{err}");
        }
        assert_eq!(script.requests().len(), 2);
    }
}

fn ends_with_cancel(script: &Script) {
    let reqs = script.requests();
    let last = reqs.last().unwrap();
    assert_eq!(json_body(last)["mode"], "cancel");
    assert_eq!(
        json_body(last)["parameters"]["response"],
        snapctl::api::auth::challenge_response(&US, "ab").unwrap()
    );
    assert!(!script.sent().last().unwrap().cancellable);
}

#[test]
fn our_timeout_withdraws_the_prompt() {
    let script = Arc::new(Script::new());
    challenge(&script);
    waiting(&script);
    ok(&script, 1);
    let err = approval(&script, Duration::ZERO).unwrap_err();
    assert!(matches!(err, Error::ApprovalTimeout { secs: 0 }), "{err}");
    ends_with_cancel(&script);
}

/// A timeout too long for a deadline is refused before the prompt exists:
/// nothing is sent, so nothing is left pending on the panel.
#[test]
fn an_impossible_timeout_is_refused_before_the_prompt() {
    let script = Arc::new(Script::new());
    challenge(&script);
    for (timeout, poll) in [
        (Duration::from_secs(u64::MAX), Duration::from_millis(1)),
        (
            pair::MAX_APPROVAL_TIMEOUT + Duration::from_secs(1),
            Duration::from_millis(1),
        ),
        (Duration::from_secs(5), Duration::MAX),
    ] {
        let err = pair::request_approval(&client(script.clone()), timeout, poll).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
    }
    assert!(script.requests().is_empty());
}

#[test]
fn an_unknown_status_or_a_failed_poll_withdraws_the_prompt() {
    let script = Arc::new(Script::new());
    challenge(&script);
    script.push_json(200, json!({"auth_info": {"status": 7}}));
    ok(&script, 1);
    assert!(matches!(
        approval(&script, Duration::from_secs(5)),
        Err(Error::Unexpected(_))
    ));
    ends_with_cancel(&script);

    let script = Arc::new(Script::new());
    challenge(&script);
    script.push(problem(400, -1, "/api/v2/session/auth-info"));
    ok(&script, 1);
    assert!(matches!(
        approval(&script, Duration::from_secs(5)),
        Err(Error::Api(_))
    ));
    ends_with_cancel(&script);
}

/// Ctrl-C while the prompt is up, between polls or during one: the prompt is
/// withdrawn at once.
#[test]
fn a_cancel_withdraws_the_prompt() {
    for stall in [false, true] {
        let script = Arc::new(Script::new());
        challenge(&script);
        if stall {
            script.push_stall();
        } else {
            waiting(&script);
        }
        ok(&script, 1);
        let c = client(script.clone());
        let cancel = c.cancel().clone();
        let setter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            cancel.cancel();
        });
        let start = Instant::now();
        let err = pair::request_approval(&c, Duration::from_secs(60), Duration::from_secs(30))
            .unwrap_err();
        assert!(matches!(err, Error::Cancelled), "{err}");
        assert!(start.elapsed() < Duration::from_secs(2));
        setter.join().unwrap();
        ends_with_cancel(&script);
        assert_eq!(script.requests().len(), 3, "stall {stall}");
    }
}

// ---------------------------------------------------------------------------
// Profiles

/// The backup hook gets the pre-image before the lock.
#[test]
fn install_takes_the_backup_before_the_lock() {
    let rec = recorder();
    let client = client(rec.clone());
    let session = client.open_session(None).unwrap();
    let seen = Mutex::new(None);
    let out = profile::install(&session, &host(), "host", &mut |before| {
        *seen.lock().unwrap() = Some((before.to_vec(), rec.requests().len()));
        Ok(())
    })
    .unwrap();
    session.close().unwrap();
    assert!(out.applied);
    let (before, sent) = seen.into_inner().unwrap().unwrap();
    assert!(before.starts_with(b"{"), "the no-profiles answer");
    // session create, hw, connector-info, register, GET profiles.
    assert_eq!(sent, 5);
    assert_eq!(out.profiles[0].destination, "host");
}

fn install_script() -> Arc<Script> {
    let script = Arc::new(Script::new());
    session_reply(&script);
    script
        .push_json(200, hw(false, None))
        .push_json(200, json!({"result_code": 1}))
        .push_json(200, json!({}));
    script
}

fn run_install(
    script: &Arc<Script>,
) -> (snapctl::Result<profile::ProfileChange>, Vec<String>, usize) {
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let mut backups = 0;
    let out = profile::install(&session, &host(), "host", &mut |_| {
        backups += 1;
        Ok(())
    });
    drop(session);
    (out, steps(&script.requests()), backups)
}

#[test]
fn install_is_a_no_op_when_we_own_a_profile() {
    let script = install_script();
    script.push(own_zip()).push(no_profiles(4));
    ok(&script, 1);
    let (out, steps, backups) = run_install(&script);
    let out = out.unwrap();
    assert!(!out.applied);
    assert_eq!((out.own_before, out.total_before), (1, 4));
    assert_eq!(backups, 0);
    assert!(!steps.iter().any(|s| s.contains("lock")), "{steps:?}");
}

#[test]
fn an_unexpected_count_after_the_upload_is_an_error() {
    let script = install_script();
    script
        .push(no_profiles(3))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!(null))
        .push_json(200, json!({}))
        .push(own_zip())
        .push(no_profiles(1));
    ok(&script, 1);
    let (out, _, _) = run_install(&script);
    match out.unwrap_err() {
        Error::ProfileCheck {
            expected_total,
            total,
            own,
            ..
        } => assert_eq!((expected_total, total, own), (4, 1, 1)),
        other => panic!("{other:?}"),
    }
}

/// A refused or lost `apply`: the settings lock is still released, nothing is
/// read back, the backup was taken.
#[test]
fn a_failed_apply_still_unlocks() {
    for failure in [
        Err(Error::Timeout("apply reply".into())),
        Ok(problem(500, 2, "/api/v2/profiles/")),
    ] {
        let script = install_script();
        script
            .push(no_profiles(3))
            .push_json(200, hw(false, None))
            .push_json(200, json!({}));
        match failure {
            Ok(resp) => script.push(resp),
            Err(e) => script.push_err(e),
        };
        ok(&script, 2);
        let (out, steps, backups) = run_install(&script);
        assert!(out.is_err());
        assert_eq!(backups, 1);
        assert_eq!(
            steps[steps.len() - 3..],
            [
                "POST /api/v2/profiles/ apply",
                "POST /api/v2/term-function/device/ unlock",
                "POST /api/v2/session/ delete",
            ]
        );
    }
}

#[test]
fn a_failed_read_back_is_an_error() {
    let script = install_script();
    script
        .push(no_profiles(3))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!(null))
        .push_json(200, json!({}))
        .push(problem(400, -1, "/api/v2/profiles"));
    ok(&script, 1);
    let (out, steps, _) = run_install(&script);
    assert_eq!(out.unwrap_err().api().unwrap().status, 400);
    assert!(steps.contains(&"POST /api/v2/term-function/device/ unlock".to_string()));
}

/// 99 profiles + ours = 100 is allowed; at 100 the upload is refused before
/// the lock.
#[test]
fn the_100_profile_limit() {
    let script = install_script();
    script
        .push(no_profiles(99))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!(null))
        .push_json(200, json!({}))
        .push(own_zip())
        .push(no_profiles(100));
    ok(&script, 1);
    let (out, _, _) = run_install(&script);
    assert_eq!(out.unwrap().total_after, 100);

    let script = install_script();
    script.push(no_profiles(100));
    ok(&script, 1);
    let (out, steps, backups) = run_install(&script);
    assert!(matches!(out, Err(Error::InvalidArgument(_))));
    assert_eq!(backups, 0);
    assert!(!steps.iter().any(|s| s.contains("lock")), "{steps:?}");
}

/// A locked scanner refuses the settings lock (whoever is selected).
#[test]
fn a_busy_scanner_refuses_the_upload() {
    let script = install_script();
    script
        .push(no_profiles(3))
        .push_json(200, hw(true, Some(US)));
    ok(&script, 1);
    let (out, steps, _) = run_install(&script);
    assert!(matches!(out, Err(Error::Busy)));
    assert!(!steps.iter().any(|s| s.contains("lock")), "{steps:?}");
}

#[test]
fn a_cancel_before_the_lock_sends_no_lock() {
    let script = install_script();
    script.push(no_profiles(3));
    ok(&script, 1);
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let cancel = c.cancel().clone();
    let out = profile::install(&session, &host(), "host", &mut |_| {
        cancel.cancel();
        Ok(())
    });
    drop(session);
    assert!(matches!(out, Err(Error::Cancelled)));
    assert!(
        !steps(&script.requests()).iter().any(|s| s.contains("lock")),
        "{:?}",
        script.requests()
    );
}

fn folder(name: &str) -> FolderSpec {
    FolderSpec {
        name: name.into(),
        share: Share::parse("//nas/scans").unwrap(),
        address: "192.0.2.7".parse().unwrap(),
        login: Login {
            user: "scan-user".into(),
            password: "a-password".into(),
            domain: String::new(),
        },
        color: FolderColor::Auto,
        resolution: FolderResolution::Dpi300,
        duplex: true,
        skip_blank_pages: true,
    }
}

/// A network folder profile replaces ours of the same name; the others go
/// back byte for byte (order, spacing and unknown keys kept).
#[test]
fn install_folder_keeps_our_other_profiles() {
    let kept = r#"{"zz":1, "prof_name":"Other","aa":[1, 2.50]}"#.to_string();
    let old = r#"{"prof_name":"Paperless","prof_type":3,"old":true}"#.to_string();
    let when = DosTime::from_civil(now().datetime());
    let zip = |profiles: &[String]| Response {
        status: 200,
        headers: vec![],
        body: archive_of(profiles, when).unwrap(),
    };
    let new = folder("Paperless").to_json(&US, [0; 16]);
    let script = install_script();
    script
        .push(zip(&[old, kept.clone()]))
        .push(no_profiles(5))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!(null))
        .push_json(200, json!({}))
        .push(zip(&[kept.clone(), new]))
        .push(no_profiles(5));
    ok(&script, 1);
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let mut backup = Vec::new();
    let out = profile::install_folder(&session, &host(), &folder("Paperless"), &mut |b| {
        backup = b.to_vec();
        Ok(())
    })
    .unwrap();
    session.close().unwrap();
    assert_eq!((out.own_before, out.own_after), (2, 2));
    assert_eq!((out.total_before, out.total_after), (5, 5));
    assert!(backup.starts_with(b"PK"));

    let reqs = script.requests();
    let form = reqs
        .iter()
        .find_map(|r| match &r.body {
            snapctl::transport::Body::Form { bytes, .. } => Some(bytes),
            _ => None,
        })
        .expect("an upload");
    let entries = snapctl::protocol::zip::read(multipart_zip(form).unwrap()).unwrap();
    let sent = String::from_utf8(entries[0].data.clone()).unwrap();
    assert!(
        sent.starts_with(&format!(r#"{{"version":10,"profiles":[{kept},{{"user_id""#)),
        "{sent}"
    );
    assert!(!sent.contains(r#""old""#));
    assert!(sent.contains(r#""folder_path":"/scans""#));
    assert!(!sent.contains("a-password"));
    assert_eq!(entries[1].data, br#"{"total_number":2}"#);
}

/// A folder profile never replaces the profile that lists this PC.
#[test]
fn install_folder_refuses_the_name_of_our_scan_profile() {
    let script = install_script();
    script.push(own_zip()).push(no_profiles(4));
    ok(&script, 1);
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let out = profile::install_folder(&session, &host(), &folder("host"), &mut |_| {
        panic!("no change, no backup")
    });
    drop(session);
    assert!(matches!(out, Err(Error::InvalidArgument(_))), "{out:?}");
    assert!(!steps(&script.requests()).iter().any(|s| s.contains("lock")));
}

/// With only folder profiles this PC isn't on the panel's list: install adds
/// its scan profile and keeps them.
#[test]
fn install_after_install_folder_adds_the_scan_profile() {
    let rec = recorder();
    let c = client(rec.clone());
    let session = c.open_session(None).unwrap();
    profile::install_folder(&session, &host(), &folder("Scans"), &mut |_| Ok(())).unwrap();
    let out = profile::install(&session, &host(), "host", &mut |_| Ok(())).unwrap();
    assert!(out.applied);
    let names: Vec<&str> = out.profiles.iter().map(|p| p.prof_name.as_str()).collect();
    assert_eq!(names, ["Scans", "host"]);
    let again = profile::install(&session, &host(), "host", &mut |_| Ok(())).unwrap();
    assert!(!again.applied);
}

#[test]
fn install_folder_without_profiles_and_with_a_bad_spec() {
    let rec = recorder();
    let c = client(rec.clone());
    let session = c.open_session(None).unwrap();
    let out =
        profile::install_folder(&session, &host(), &folder("Scans"), &mut |_| Ok(())).unwrap();
    assert_eq!((out.own_before, out.own_after), (0, 1));
    assert_eq!(out.profiles[0].prof_name, "Scans");

    let sent = rec.requests().len();
    let bad = profile::install_folder(&session, &host(), &folder(""), &mut |_| Ok(()));
    assert!(matches!(bad, Err(Error::InvalidArgument(_))));
    assert_eq!(rec.requests().len(), sent, "nothing is sent for a bad name");
}

/// Removing owned profiles: the total via a random ID, the registration the
/// upload needs, an empty list, and the read-back.
#[test]
fn remove_owned_profiles() {
    let script = Arc::new(Script::new());
    session_reply(&script);
    script
        .push(own_zip())
        .push(no_profiles(4))
        .push_json(200, hw(false, None))
        .push_json(200, json!({"result_code": 1}))
        .push_json(200, json!({}))
        .push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!(null))
        .push_json(200, json!({}))
        .push(no_profiles(3))
        .push(no_profiles(3));
    ok(&script, 1);
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let mut backup = Vec::new();
    let out = profile::remove(&session, &host(), &mut |b| {
        backup = b.to_vec();
        Ok(())
    })
    .unwrap();
    session.close().unwrap();
    assert!(out.applied);
    assert_eq!((out.own_before, out.own_after), (1, 0));
    assert_eq!((out.total_before, out.total_after), (4, 3));
    assert!(backup.starts_with(b"PK"));
    let reqs = script.requests();
    assert_eq!(
        steps(&reqs)[1..],
        [
            "GET /api/v2/profiles",
            "GET /api/v2/profiles",
            "GET /api/v2/device-info/hardware-status",
            "GET /api/v2/init-function/connector-info",
            "POST /api/v2/init-function/connector-info/ register",
            "GET /api/v2/device-info/hardware-status",
            "POST /api/v2/init-function/device/ lock",
            "POST /api/v2/profiles/ apply",
            "POST /api/v2/term-function/device/ unlock",
            "GET /api/v2/profiles",
            "GET /api/v2/profiles",
            "POST /api/v2/session/ delete",
        ]
    );
    let snapctl::transport::Body::Form { bytes, .. } = &reqs[8].body else {
        panic!("apply is a form")
    };
    let zip = snapctl::protocol::profile::multipart_zip(bytes).unwrap();
    let entries = snapctl::protocol::zip::read(zip).unwrap();
    assert_eq!(entries[0].data, br#"{"version":10}"#);
    assert_eq!(entries[1].data, br#"{"total_number":0}"#);
}

#[test]
fn show_reads_ours_and_the_total() {
    let script = Arc::new(Script::new());
    session_reply(&script);
    script.push(own_zip()).push(no_profiles(4));
    ok(&script, 1);
    session_reply(&script);
    script.push(no_profiles(3));
    ok(&script, 1);
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let listing = profile::show(&session).unwrap();
    assert_eq!(listing.own.len(), 1);
    assert_eq!(listing.total, 4);
    assert!(listing.raw.starts_with(b"PK"));
    session.close().unwrap();
    let session = c.open_session(None).unwrap();
    let listing = profile::show(&session).unwrap();
    assert!(listing.own.is_empty());
    assert_eq!(listing.total, 3);
    session.close().unwrap();
    assert_eq!(script.remaining(), 0);
}

/// One owned profile but a total of 0: the counts can't be trusted.
#[test]
fn more_owned_than_total_is_unexpected() {
    let script = Arc::new(Script::new());
    session_reply(&script);
    script
        .push(own_zip())
        .push(no_profiles(0))
        .push_json(200, hw(false, None))
        .push_json(200, json!({"result_code": 1}))
        .push_json(200, json!({}));
    ok(&script, 1);
    let c: Client = client(script.clone());
    let session = c.open_session(None).unwrap();
    let err = profile::remove(&session, &host(), &mut |_| Ok(())).unwrap_err();
    assert!(matches!(err, Error::Unexpected(_)), "{err}");
    drop(session);
    assert!(!steps(&script.requests()).iter().any(|s| s.contains("lock")));
}
