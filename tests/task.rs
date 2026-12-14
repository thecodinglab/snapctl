//! The task JSON (protocol §10) against an independently written fixture and
//! `insta` snapshots.

use serde_json::Value;
use snapctl::protocol::task::{
    BatchState, ColorMode, Feed, PaperLength, Resolution, ScanSettings, build_task,
    window_descriptor,
};
use snapctl::types::Side;

/// The task for 300 dpi colour simplex (local scan, first batch), written from
/// protocol §10 independently of the builder.
const FIXTURE: &str = include_str!("fixtures/task/default_color_300dpi_simplex.json");

fn color_300_simplex() -> ScanSettings {
    ScanSettings {
        color: ColorMode::Color,
        resolution: Resolution::Dpi300,
        ..ScanSettings::default()
    }
}

fn first(settings: &ScanSettings) -> Value {
    build_task(settings, &BatchState::first()).unwrap()
}

#[test]
fn color_300_simplex_matches_the_fixture() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(first(&color_300_simplex()), fixture);
}

#[test]
fn the_fixture_uses_the_500mm_window() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let wd: Vec<u8> = fixture["streams"]["set_window"]["data"][0]["window_descriptor_block"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(wd, window_descriptor(Side::Front, PaperLength::Up500mm));
}

#[test]
fn snapshot_default() {
    insta::assert_json_snapshot!(first(&ScanSettings::default()));
}

#[test]
fn snapshot_duplex() {
    let s = ScanSettings {
        duplex: true,
        ..ScanSettings::default()
    };
    insta::assert_json_snapshot!(first(&s));
}

#[test]
fn snapshot_gray_150() {
    let s = ScanSettings {
        color: ColorMode::Gray,
        resolution: Resolution::Dpi150,
        blank_page_removal: true,
        ..ScanSettings::default()
    };
    insta::assert_json_snapshot!(first(&s));
}

#[test]
fn snapshot_long_page_duplex() {
    let s = ScanSettings {
        duplex: true,
        long_page: true,
        ..ScanSettings::default()
    };
    insta::assert_json_snapshot!(first(&s));
}

#[test]
fn snapshot_manual_feed_combine() {
    let s = ScanSettings {
        feed: Feed::Manual,
        manual_combine: true,
        color: ColorMode::Bw,
        ..ScanSettings::default()
    };
    insta::assert_json_snapshot!(first(&s));
}

/// A continuation batch differs only in mode page 0x2F (protocol §10.6).
#[test]
fn a_continuation_batch_changes_only_page_2f() {
    let s = color_300_simplex();
    let first = first(&s);
    let mut next = build_task(&s, &BatchState::continuation()).unwrap();
    let last = next["streams"]["mode_select"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    assert_eq!(last["mode_page"][4], 0x2F);
    assert_eq!(last["mode_page"][6], 0);
    last["mode_page"][6] = 1.into();
    assert_eq!(next, first);
}
