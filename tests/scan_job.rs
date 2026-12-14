//! The scan job (protocol §9): request sequences, the page loop's block rule,
//! batches, cancellation and cleanup, against scripted replies.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use common::*;
use snapctl::error::Error;
use snapctl::ops::scan::{self, JobEnd, JobSummary, MAX_IDLE_REPLIES, Page, ScanOptions};
use snapctl::protocol::task::{BatchState, Feed, ScanSettings, build_task};
use snapctl::transport::Response;
use snapctl::transport::sim::Script;
use snapctl::types::Side;

fn opts(duplex: bool) -> ScanOptions {
    ScanOptions {
        poll_interval: Duration::from_millis(1),
        ..ScanOptions::new(ScanSettings {
            duplex,
            ..ScanSettings::default()
        })
    }
}

fn continuing(duplex: bool) -> ScanOptions {
    ScanOptions {
        continue_batches: true,
        ..opts(duplex)
    }
}

/// One `images/info` entry.
fn side(source: &str, end: bool) -> Value {
    json!({"address": {"source": source},
           "other_info": {"end_of_scan": end.to_string(), "multifeed": "0", "detected": "success"}})
}

fn blank(source: &str, end: bool) -> Value {
    let mut s = side(source, end);
    s["edge_image_process"] = json!({"blank_page_detection": 1});
    s
}

fn info(entries: &[Value]) -> Value {
    json!({ "metadata": entries })
}

fn jpeg() -> Response {
    Response {
        status: 200,
        headers: vec![("Content-Type".into(), "image/jpeg".into())],
        body: vec![0xFF, 0xD8, 0xFF, 0xD9],
    }
}

/// Session create, then status, lock, device-info, task, begin.
fn started() -> Arc<Script> {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(false, None))
        .push_json(200, json!({}))
        .push_json(200, json!({"parsed": {}}))
        .push_json(200, json!({}))
        .push_json(200, json!({"detected": "success"}));
    s
}

/// The replies of images delete, end, unlock and session delete.
fn finished(s: &Script) {
    ok(s, 4);
}

struct Run {
    result: snapctl::Result<JobSummary>,
    pages: Vec<Page>,
    script: Arc<Script>,
}

impl Run {
    /// The job's requests: without session create and delete.
    fn steps(&self) -> Vec<String> {
        let all = steps(&self.script.requests());
        all[1..all.len() - 1].to_vec()
    }

    fn summary(&self) -> &JobSummary {
        self.result.as_ref().unwrap()
    }

    fn blocks(&self) -> Vec<(u32, u32, Side)> {
        self.pages
            .iter()
            .map(|p| (p.batch, p.block, p.side))
            .collect()
    }

    fn tasks(&self) -> Vec<Value> {
        self.script
            .requests()
            .iter()
            .filter(|r| r.path == "/api/v2/scan-control/task/")
            .map(|r| json_body(r)["parameters"]["task"].clone())
            .collect()
    }
}

fn run_with(
    script: Arc<Script>,
    opts: &ScanOptions,
    on_page: &mut dyn FnMut(Page) -> snapctl::Result<()>,
) -> Run {
    let c = client(script.clone());
    let session = c.open_session(None).unwrap();
    let result = scan::scan(&session, opts, on_page);
    drop(session);
    Run {
        result,
        pages: Vec::new(),
        script,
    }
}

fn run(script: Arc<Script>, opts: &ScanOptions) -> Run {
    let mut pages = Vec::new();
    let mut r = run_with(script, opts, &mut |p| {
        pages.push(p);
        Ok(())
    });
    r.pages = pages;
    r
}

const PROLOGUE: [&str; 5] = [
    "GET /api/v2/device-info/hardware-status",
    "POST /api/v2/init-function/device/ lock",
    "GET /api/v2/device-info",
    "POST /api/v2/scan-control/task/ register",
    "POST /api/v2/scan-control/ begin",
];
const INFO: &str = "GET /api/v2/scan-control/images/info";
const IMAGE: &str = "GET /api/v2/scan-control/images";
const EPILOGUE: [&str; 3] = [
    "POST /api/v2/scan-control/images/ delete",
    "POST /api/v2/scan-control/ end",
    "POST /api/v2/term-function/device/ unlock",
];

// ---------------------------------------------------------------------------
// Sequences against tests/golden/flows.

fn check_golden(name: &str, run: &Run) {
    let reqs = run.script.requests();
    let text = dump(&reqs[1..reqs.len() - 1]);
    save_flow(name, &text);
    assert!(
        text == golden_flow(name),
        "{name}:\n--- golden\n{}\n--- sent\n{text}",
        golden_flow(name)
    );
}

#[test]
fn duplex_two_sheets_with_both_sides_in_the_last_reply() {
    let s = started();
    s.push_json(200, info(&[side("front", false), side("back", false)]))
        .push(jpeg())
        .push(jpeg())
        .push_json(200, info(&[side("front", false), side("back", true)]))
        .push(jpeg())
        .push(jpeg());
    finished(&s);
    let r = run(s, &opts(true));
    assert_eq!(r.summary().pages, 4);
    assert_eq!(
        r.blocks(),
        [
            (1, 1, Side::Front),
            (1, 2, Side::Back),
            (1, 3, Side::Front),
            (1, 4, Side::Back)
        ]
    );
    check_golden("scan_duplex_two_sheets", &r);
}

#[test]
fn host_cancel_after_the_first_page() {
    let s = started();
    s.push_json(200, info(&[side("front", false)])).push(jpeg());
    ok(&s, 6);
    let c = client(s.clone());
    let session = c.open_session(None).unwrap();
    let cancel = c.cancel().clone();
    let summary = scan::scan(&session, &opts(false), &mut |_| {
        cancel.cancel();
        Ok(())
    })
    .unwrap();
    drop(session);
    assert_eq!(
        summary,
        JobSummary {
            batches: 1,
            pages: 1,
            end: JobEnd::HostCancel
        }
    );
    let r = Run {
        result: Ok(summary),
        pages: vec![],
        script: s.clone(),
    };
    check_golden("scan_host_cancel_after_page_1", &r);
    let reqs = s.requests();
    assert_eq!(
        json_body(&reqs[8])["parameters"]["control_function"],
        json!({"notification_only": "false"})
    );
    assert_eq!(
        json_body(&reqs[9])["parameters"]["notify_data"],
        json!({"error_code": 0xF010, "scan_counter": 2})
    );
    // The cleanup and the session delete are not cancellable.
    assert!(s.sent()[8..].iter().all(|r| !r.cancellable));
}

/// A sense in the `begin` reply: the job started, so the full cleanup runs.
#[test]
fn a_sense_at_begin_still_ends_and_unlocks() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(false, None));
    ok(&s, 3);
    s.push_json(200, json!({"detected": "038003"}));
    ok(&s, 5);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Sense(_))), "{:?}", r.result);
    check_golden("scan_sense_at_begin", &r);
}

#[test]
fn scan_lock_0999_while_another_host_is_selected() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(false, Some(OTHER))).push(problem(
        500,
        0x0999,
        "/api/v2/init-function/device/",
    ));
    ok(&s, 1);
    let r = run(s, &opts(false));
    match &r.result {
        Err(e @ Error::NotSelected { selected }) => {
            assert_eq!(*selected, Some(OTHER));
            assert!(e.to_string().contains("B1B1…"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    // No unlock: the scanner answered, so it holds no lock.
    check_golden("scan_lock_0999", &r);
}

#[test]
fn a_lost_lock_reply_is_followed_by_unlock() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(false, None))
        .push_err(Error::Timeout("lock reply".into()));
    ok(&s, 2);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Timeout(_))));
    check_golden("scan_lost_lock_reply", &r);
}

// ---------------------------------------------------------------------------
// Pages

/// The three replies of a simplex scan of three sheets: the last sheet's own
/// entry says end of scan, and its image is fetched too.
#[test]
fn simplex_three_sheets() {
    let replies: Vec<Value> = serde_json::from_str(include_str!(
        "fixtures/images_info/simplex_three_sheets.json"
    ))
    .unwrap();
    let s = started();
    for reply in &replies {
        s.push_json(200, reply.clone()).push(jpeg());
    }
    finished(&s);
    let r = run(s.clone(), &opts(false));
    assert_eq!(r.summary().pages, 3);
    assert_eq!(
        r.blocks(),
        [
            (1, 1, Side::Front),
            (1, 2, Side::Front),
            (1, 3, Side::Front)
        ]
    );
    let mut want: Vec<&str> = PROLOGUE.to_vec();
    for _ in 0..3 {
        want.extend([INFO, IMAGE]);
    }
    want.extend(EPILOGUE);
    assert_eq!(r.steps(), want);
    let reqs = s.requests();
    assert_eq!(
        reqs[10].target(),
        format!(
            "/api/v2/scan-control/images/info?local_id={}&mode=simplex&image_block_num=3",
            US.to_hex()
        )
    );
    assert_eq!(
        reqs[11].target(),
        format!(
            "/api/v2/scan-control/images?local_id={}&image_block_num=3",
            US.to_hex()
        )
    );
    // Foreground requests are cancellable, state changes are not.
    for sent in &s.sent() {
        assert_eq!(
            sent.cancellable,
            sent.request.method == snapctl::transport::Method::Get,
            "{}",
            sent.request.path
        );
    }
}

/// End-of-scan entries without an image end the batch quietly: `data_size`
/// 0, a hopper-empty sense, no side, an empty body or a refused fetch.
#[test]
fn an_image_less_end_of_scan_is_not_an_error() {
    let refused = Response::json(
        500,
        &json!({"error_code": 2, "status": 500, "title": "internal_error"}),
    );
    let empty = Response {
        status: 200,
        headers: vec![],
        body: vec![],
    };
    let cases: [(Value, Option<Response>); 5] = [
        (
            json!({"address": {"source": "front"}, "other_info": {"end_of_scan": "true", "data_size": "0"}}),
            None,
        ),
        (
            json!({"address": {"source": "front"},
                   "other_info": {"end_of_scan": "true", "detected": "038003"}}),
            None,
        ),
        (json!({"other_info": {"end_of_scan": "true"}}), None),
        (side("front", true), Some(empty)),
        (side("front", true), Some(refused)),
    ];
    for (entry, fetch) in cases {
        let s = started();
        s.push_json(200, info(&[side("front", false)])).push(jpeg());
        s.push_json(200, info(std::slice::from_ref(&entry)));
        if let Some(resp) = fetch {
            s.push(resp);
        }
        finished(&s);
        let r = run(s, &opts(false));
        assert_eq!(r.summary().pages, 1, "{entry}");
        assert_eq!(r.steps().last().unwrap(), EPILOGUE[2], "{entry}");
    }
}

/// A transport failure fetching the end-of-scan side is an error, not a
/// missing image.
#[test]
fn a_lost_terminal_image_is_an_error() {
    let s = started();
    s.push_json(200, info(&[side("front", true)]))
        .push_err(Error::Timeout("image".into()));
    ok(&s, 5);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Timeout(_))));
    assert!(
        r.steps()
            .contains(&"POST /api/v2/scan-control/ notify".to_string())
    );
}

#[test]
fn a_hopper_empty_sense_before_the_end_is_an_error() {
    let s = started();
    s.push_json(
        200,
        info(&[json!({"address": {"source": "front"},
                      "other_info": {"end_of_scan": "false", "detected": "038003"}})]),
    );
    ok(&s, 5);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Sense(_))), "{:?}", r.result);
}

/// A side flagged blank isn't fetched, but its block is used.
#[test]
fn blank_sides_are_skipped() {
    let s = started();
    s.push_json(200, info(&[blank("front", false)]))
        .push_json(200, info(&[side("front", true)]))
        .push(jpeg());
    finished(&s);
    let r = run(s, &opts(false));
    assert_eq!(r.blocks(), [(1, 2, Side::Front)]);
}

/// An all-blank duplex sheet still consumes two blocks; the next sheet comes
/// from blocks 3 and 4.
#[test]
fn an_all_blank_duplex_sheet_advances_by_two() {
    let s = started();
    s.push_json(200, info(&[blank("front", false), blank("back", false)]))
        .push_json(200, info(&[side("front", false), side("back", true)]))
        .push(jpeg())
        .push(jpeg());
    finished(&s);
    let r = run(s.clone(), &opts(true));
    assert_eq!(r.blocks(), [(1, 3, Side::Front), (1, 4, Side::Back)]);
    let targets: Vec<String> = s.requests().iter().map(|r| r.target()).collect();
    assert!(targets[6].ends_with("mode=duplex&image_block_num=1"));
    assert!(targets[7].ends_with("mode=duplex&image_block_num=3"));
}

/// The back comes from N+1 when the reply has a front, also a skipped one,
/// else from N.
#[test]
fn the_duplex_back_block() {
    let s = started();
    s.push_json(200, info(&[side("back", true)])).push(jpeg());
    finished(&s);
    assert_eq!(run(s, &opts(true)).blocks(), [(1, 1, Side::Back)]);

    let s = started();
    s.push_json(200, info(&[blank("front", false), side("back", true)]))
        .push(jpeg());
    finished(&s);
    assert_eq!(run(s, &opts(true)).blocks(), [(1, 2, Side::Back)]);
}

/// Replies that deliver nothing count as idle, up to a limit.
#[test]
fn idle_replies_time_out() {
    let s = started();
    for _ in 0..=MAX_IDLE_REPLIES {
        s.push_json(
            200,
            info(&[json!({"address": {"source": "front"},
                          "other_info": {"end_of_scan": "false", "data_size": 0}})]),
        );
    }
    ok(&s, 5);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Timeout(_))), "{:?}", r.result);
    let polls = r.steps().iter().filter(|x| *x == INFO).count();
    assert_eq!(polls, MAX_IDLE_REPLIES as usize + 1);
    assert_eq!(r.steps().last().unwrap(), EPILOGUE[2]);
}

/// A scanner that never says end of scan is stopped at the last block the
/// job-end delete covers.
#[test]
fn endless_pages_stop_at_the_last_image_block() {
    let s = started();
    for _ in 0..2000 {
        s.push_json(200, info(&[side("front", false)])).push(jpeg());
    }
    ok(&s, 5);
    let r = run(s, &opts(false));
    assert!(
        matches!(r.result, Err(Error::Unexpected(_))),
        "{:?}",
        r.result.as_ref().err()
    );
    assert_eq!(r.pages.len(), 2000);
    assert_eq!(r.steps().last().unwrap(), EPILOGUE[2]);
}

// ---------------------------------------------------------------------------
// Batches

#[test]
fn the_next_batch_on_the_scan_button_continues_the_numbering() {
    let s = started();
    s.push_json(200, info(&[side("front", true)])).push(jpeg());
    s.push_json(200, hw(true, Some(US))); // waiting
    s.push_json(200, hw_bytes(true, Some(US), |b| b[4] = 0x01)); // scan button
    s.push_json(200, json!({})) // task
        .push_json(200, json!({"detected": "success"})) // begin
        .push_json(200, info(&[side("front", true)]))
        .push(jpeg());
    s.push_json(200, hw_bytes(true, Some(US), |b| b[14] = 0x40)); // end scan
    finished(&s);
    let r = run(s, &continuing(false));
    assert_eq!(
        r.summary(),
        &JobSummary {
            batches: 2,
            pages: 2,
            end: JobEnd::Finished
        }
    );
    assert_eq!(r.blocks(), [(1, 1, Side::Front), (2, 2, Side::Front)]);
    let settings = &continuing(false).settings;
    assert_eq!(
        r.tasks(),
        [
            build_task(settings, &BatchState::first()).unwrap(),
            build_task(settings, &BatchState::continuation()).unwrap(),
        ]
    );
}

#[test]
fn multifeed_off_on_the_panel_applies_to_the_next_batch() {
    let s = started();
    s.push_json(200, info(&[side("front", true)])).push(jpeg());
    s.push_json(
        200,
        hw_bytes(true, Some(US), |b| {
            b[4] = 0x01;
            b[21] = 0x02;
        }),
    );
    s.push_json(200, json!({}))
        .push_json(200, json!({"detected": "success"}))
        .push_json(200, info(&[side("front", true)]))
        .push(jpeg());
    s.push_json(200, hw_bytes(true, Some(US), |b| b[14] = 0x40));
    finished(&s);
    let r = run(s, &continuing(false));
    let expected = BatchState {
        multifeed_detection: false,
        ..BatchState::continuation()
    };
    assert_eq!(
        r.tasks()[1],
        build_task(&continuing(false).settings, &expected).unwrap()
    );
}

/// The panel switches to manual feed between batches: the next task uses it,
/// and its pages say so.
#[test]
fn a_feed_switch_applies_to_the_next_batch() {
    let s = started();
    s.push_json(200, info(&[side("front", true)])).push(jpeg());
    s.push_json(
        200,
        hw_bytes(true, Some(US), |b| {
            b[4] = 0x01;
            b[14] = 0x10;
        }),
    );
    s.push_json(200, json!({}))
        .push_json(200, json!({"detected": "success"}))
        .push_json(200, info(&[side("front", true)]))
        .push(jpeg());
    s.push_json(200, hw_bytes(true, Some(US), |b| b[14] = 0x40));
    finished(&s);
    let r = run(s, &continuing(false));
    assert_eq!(r.pages[0].feed, Feed::Normal);
    assert_eq!(r.pages[1].feed, Feed::Manual);
    let manual = ScanSettings {
        feed: Feed::Manual,
        ..continuing(false).settings
    };
    let second = &r.tasks()[1];
    assert_eq!(
        second,
        &build_task(&manual, &BatchState::continuation()).unwrap()
    );
    assert_eq!(
        second["streams"]["scanner_control"][0]["function_type"],
        json!(16)
    );
}

#[test]
fn a_panel_cancel_between_batches_sends_no_cancel() {
    let s = started();
    s.push_json(200, info(&[side("front", true)])).push(jpeg());
    s.push_json(200, hw_bytes(true, Some(US), |b| b[14] = 0x08));
    finished(&s);
    let r = run(s, &continuing(false));
    assert_eq!(r.summary().end, JobEnd::PanelCancel);
    assert!(r.summary().cancelled());
    assert!(
        !r.steps().iter().any(|x| x.ends_with(" cancel")),
        "{:?}",
        r.steps()
    );
    assert_eq!(r.steps().len(), 11);
}

// ---------------------------------------------------------------------------
// Cancellation

/// Cancelled before anything was sent: not even the status read goes out.
#[test]
fn a_cancel_before_the_job_sends_nothing() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    ok(&s, 1);
    let c = client(s.clone());
    let session = c.open_session(None).unwrap();
    c.cancel().cancel();
    let summary = scan::scan(&session, &opts(false), &mut |_| Ok(())).unwrap();
    drop(session);
    assert_eq!(summary.end, JobEnd::HostCancel);
    assert_eq!(summary.batches, 0);
    assert_eq!(s.requests().len(), 2);
}

/// A cancel while `images/info` waits for its reply abandons it at once; the
/// host-cancel cleanup follows.
#[test]
fn a_cancel_abandons_a_waiting_page_request() {
    let s = started();
    s.push_stall();
    ok(&s, 6);
    let c = client(s.clone());
    let session = c.open_session(None).unwrap();
    let cancel = c.cancel().clone();
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        cancel.cancel();
    });
    let start = Instant::now();
    let summary = scan::scan(&session, &opts(false), &mut |_| Ok(())).unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    setter.join().unwrap();
    drop(session);
    assert_eq!(summary.end, JobEnd::HostCancel);
    let all = steps(&s.requests());
    assert_eq!(
        all[7..],
        [
            "POST /api/v2/scan-control/ cancel",
            "POST /api/v2/scan-control/ notify",
            "POST /api/v2/scan-control/images/ delete",
            "POST /api/v2/scan-control/ end",
            "POST /api/v2/term-function/device/ unlock",
            "POST /api/v2/session/ delete",
        ]
    );
    assert_eq!(
        json_body(&s.requests()[8])["parameters"]["notify_data"]["scan_counter"],
        1
    );
}

// ---------------------------------------------------------------------------
// Start and cleanup

/// A malformed `begin` reply may hide a started job: the full cleanup runs.
#[test]
fn a_malformed_begin_reply_still_ends_the_job() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(false, None));
    ok(&s, 3);
    s.push(Response {
        status: 200,
        headers: vec![],
        body: b"{\"detected\": ".to_vec(),
    });
    ok(&s, 5);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Json(_))), "{:?}", r.result);
    assert_eq!(
        r.steps()[5..],
        [
            "POST /api/v2/scan-control/ notify",
            "POST /api/v2/scan-control/images/ delete",
            "POST /api/v2/scan-control/ end",
            "POST /api/v2/term-function/device/ unlock",
        ]
    );
}

/// A refused `begin` started nothing: only the unlock follows.
#[test]
fn a_refused_begin_only_unlocks() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(false, None));
    ok(&s, 3);
    s.push(problem(500, 0xF001, "/api/v2/scan-control/"));
    ok(&s, 2);
    let r = run(s, &opts(false));
    assert!(matches!(r.result, Err(Error::Api(_))));
    assert_eq!(r.steps()[5..], [EPILOGUE[2]]);
}

/// The callback's error ends the job; it wins over cleanup errors.
#[test]
fn a_page_callback_error_wins_over_cleanup_errors() {
    let s = started();
    s.push_json(200, info(&[side("front", false)])).push(jpeg());
    s.push_json(200, json!({})) // notify
        .push_err(Error::Timeout("delete".into()));
    ok(&s, 3);
    let r = run_with(s, &opts(false), &mut |_| {
        Err(Error::InvalidArgument("disk full".into()))
    });
    assert!(matches!(r.result, Err(Error::InvalidArgument(_))));
    assert_eq!(
        r.steps()[7..],
        [
            "POST /api/v2/scan-control/ notify",
            "POST /api/v2/scan-control/images/ delete",
            "POST /api/v2/scan-control/ end",
            "POST /api/v2/term-function/device/ unlock",
        ]
    );
    let reqs = r.script.requests();
    assert_eq!(
        json_body(&reqs[8])["parameters"]["notify_data"],
        json!({"error_code": 0xFFFF, "scan_counter": 0})
    );
}

/// A panicking callback still cleans up the scanner.
#[test]
fn a_panicking_callback_still_unlocks() {
    let s = started();
    s.push_json(200, info(&[side("front", false)])).push(jpeg());
    ok(&s, 5);
    let c = client(s.clone());
    let session = c.open_session(None).unwrap();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        scan::scan(&session, &opts(false), &mut |_| panic!("callback"))
    }));
    assert!(r.is_err());
    drop(session);
    let all = steps(&s.requests());
    assert_eq!(
        all[8..],
        [
            "POST /api/v2/scan-control/ notify",
            "POST /api/v2/scan-control/images/ delete",
            "POST /api/v2/scan-control/ end",
            "POST /api/v2/term-function/device/ unlock",
            "POST /api/v2/session/ delete",
        ]
    );
}

#[test]
fn a_cleanup_error_after_success_is_reported() {
    let s = started();
    s.push_json(200, info(&[side("front", true)])).push(jpeg());
    ok(&s, 2);
    s.push_err(Error::Timeout("unlock".into()));
    ok(&s, 1);
    let r = run(s, &opts(false));
    assert_eq!(r.pages.len(), 1);
    assert!(matches!(r.result, Err(Error::Timeout(_))));
}

/// Locked while another host (or nobody) is selected: busy, nothing else sent.
#[test]
fn a_scanner_locked_with_another_host_selected_is_busy() {
    for selected in [Some(OTHER), None] {
        let s = Arc::new(Script::new());
        session_reply(&s);
        s.push_json(200, hw(true, selected));
        ok(&s, 1);
        let r = run(s, &opts(false));
        assert!(matches!(r.result, Err(Error::Busy)));
        assert_eq!(r.steps(), [PROLOGUE[0]]);
    }
}

/// Locked with this host selected: the lock request decides; a refusal with
/// 0x0999 stays the scanner's answer, and needs no unlock.
#[test]
fn a_refusal_while_we_are_selected_stays_the_scanners_answer() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    s.push_json(200, hw(true, Some(US))).push(problem(
        500,
        0x0999,
        "/api/v2/init-function/device/",
    ));
    ok(&s, 1);
    let r = run(s, &opts(false));
    let err = r.result.as_ref().unwrap_err();
    assert!(
        err.api()
            .is_some_and(|a| a.code() == Some(snapctl::protocol::sense::ErrorCode::NOT_PERMITTED)),
        "{err}"
    );
    assert_eq!(r.steps(), PROLOGUE[..2]);
}

#[test]
fn invalid_settings_send_nothing() {
    let s = Arc::new(Script::new());
    session_reply(&s);
    ok(&s, 1);
    let bad = ScanOptions::new(ScanSettings {
        compression: 9,
        ..ScanSettings::default()
    });
    let r = run(s, &bad);
    assert!(matches!(r.result, Err(Error::InvalidArgument(_))));
    assert!(r.steps().is_empty());
}
