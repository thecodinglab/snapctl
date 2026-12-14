//! `snapctl scan`: one scan job (protocol §9) and its output files.
//!
//! Settings come from the flags, else the config's `[scan]` table, else the
//! defaults. The job runs in a session with keep-alive; pages are buffered
//! and written after the job, when the scanner is free again. Pages received
//! are written even when the job or its cleanup failed (the scanner has
//! deleted its copies by then); the error is still reported.

use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use clap::ValueEnum;
use serde::Serialize;

use snapctl::api::session::KEEPALIVE_PERIOD;
use snapctl::config::Config;
use snapctl::ops::scan::{self, JobEnd, JobSummary, Page, ScanOptions};
use snapctl::output::orient::{self, Rotation};
use snapctl::protocol::task::{ColorMode, Resolution, ScanSettings};

use crate::cli::context::Ctx;
use crate::cli::pages::{self, Format, MAX_SCAN_BYTES, Orientation, OutputSpec, PageCollector};
use crate::cli::{Interrupted, was_interrupted};

#[derive(clap::Args, Debug, Clone, Default)]
pub struct ScanArgs {
    /// The PDF file, or the stem of the JPEG files [default:
    /// scan-<date>-<time> in config `output_dir`, else the current directory].
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Scan both sides.
    #[arg(long, overrides_with = "simplex")]
    pub duplex: bool,
    /// Scan the front side only.
    #[arg(long, overrides_with = "duplex")]
    pub simplex: bool,
    /// Colour mode; `auto` lets the scanner decide per page.
    #[arg(long, value_enum)]
    pub color: Option<ColorArg>,
    /// Resolution in dpi; `auto` lets the scanner decide per page.
    #[arg(long, value_enum)]
    pub dpi: Option<DpiArg>,
    /// Output format [default: jpeg if -o ends in .jpg or .jpeg, else pdf].
    #[arg(long, value_enum)]
    pub format: Option<Format>,
    /// Leave out blank pages.
    #[arg(long, overrides_with = "keep_blank_pages")]
    pub blank_page_removal: bool,
    /// Keep blank pages.
    #[arg(long, overrides_with = "blank_page_removal")]
    pub keep_blank_pages: bool,
    /// Turn every page clockwise, losslessly [default: config `rotate`, else 0].
    #[arg(long, value_enum, value_name = "DEGREES")]
    pub rotate: Option<RotateArg>,
    /// Turn each page upright as detected by tesseract (must be on PATH);
    /// pages it can't decide get --rotate.
    #[arg(long, overrides_with = "no_auto_rotate")]
    pub auto_rotate: bool,
    /// Don't detect page orientation.
    #[arg(long, overrides_with = "auto_rotate")]
    pub no_auto_rotate: bool,
    /// Overwrite existing output files. Without it a scan whose files exist
    /// already is refused before it starts.
    #[arg(short, long, alias = "overwrite")]
    pub force: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorArg {
    Auto,
    Color,
    Gray,
    /// Black and white.
    Bw,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpiArg {
    Auto,
    #[value(name = "150")]
    D150,
    #[value(name = "200")]
    D200,
    #[value(name = "300")]
    D300,
    #[value(name = "400")]
    D400,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotateArg {
    #[value(name = "0")]
    R0,
    #[value(name = "90")]
    R90,
    #[value(name = "180")]
    R180,
    #[value(name = "270")]
    R270,
}

/// A pair of opposite flags: `Some(true)`, `Some(false)` or unset.
fn either(yes: bool, no: bool) -> Option<bool> {
    match (yes, no) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    }
}

impl ScanArgs {
    /// The flags over `base` (config `[scan]`, else the defaults).
    pub fn settings(&self, base: Option<&ScanSettings>) -> ScanSettings {
        let mut s = base.cloned().unwrap_or_default();
        if let Some(duplex) = either(self.duplex, self.simplex) {
            s.duplex = duplex;
        }
        if let Some(c) = self.color {
            s.color = match c {
                ColorArg::Auto => ColorMode::Auto,
                ColorArg::Color => ColorMode::Color,
                ColorArg::Gray => ColorMode::Gray,
                ColorArg::Bw => ColorMode::Bw,
            };
        }
        if let Some(d) = self.dpi {
            s.resolution = match d {
                DpiArg::Auto => Resolution::Auto,
                DpiArg::D150 => Resolution::Dpi150,
                DpiArg::D200 => Resolution::Dpi200,
                DpiArg::D300 => Resolution::Dpi300,
                DpiArg::D400 => Resolution::Dpi400,
            };
        }
        if let Some(b) = either(self.blank_page_removal, self.keep_blank_pages) {
            s.blank_page_removal = b;
        }
        s
    }

    /// The flags over config `rotate` / `auto_rotate`, else no rotation.
    pub fn orientation(&self, config: &Config) -> Orientation {
        let fixed = match self.rotate {
            Some(RotateArg::R0) => Rotation::R0,
            Some(RotateArg::R90) => Rotation::R90,
            Some(RotateArg::R180) => Rotation::R180,
            Some(RotateArg::R270) => Rotation::R270,
            None => config.rotate.unwrap_or_default(),
        };
        let auto = either(self.auto_rotate, self.no_auto_rotate)
            .or(config.auto_rotate)
            .unwrap_or(false);
        Orientation { fixed, auto }
    }

    /// `--format`, else from the extension of `-o`, else PDF.
    pub fn format(&self) -> Format {
        self.format.unwrap_or_else(|| {
            let ext = self
                .output
                .as_deref()
                .and_then(Path::extension)
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            match ext.as_deref() {
                Some("jpg" | "jpeg") => Format::Jpeg,
                _ => Format::Pdf,
            }
        })
    }
}

/// What a finished scan produced.
#[derive(Debug, Serialize)]
pub struct Scanned {
    pub files: Vec<PathBuf>,
    pub pages: u32,
    pub batches: u32,
    pub end: JobEnd,
}

pub fn run(ctx: &Ctx, args: &ScanArgs) -> Result<()> {
    let scanned = scan_once(ctx, args)?;
    if ctx.dry_run {
        return Ok(());
    }
    ctx.out.result(&scanned, |s| {
        s.files
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// Runs one job and writes its pages. A job interrupted with Ctrl-C writes
/// the pages it received and then fails with [`Interrupted`].
pub fn scan_once(ctx: &Ctx, args: &ScanArgs) -> Result<Scanned> {
    let settings = args.settings(ctx.config.scan.as_ref());
    let spec = OutputSpec {
        format: args.format(),
        path: args
            .output
            .clone()
            .unwrap_or_else(|| pages::default_stem(ctx.output_dir().as_deref())),
        orientation: args.orientation(&ctx.config),
        long_page: settings.long_page,
        overwrite: args.force,
    };
    if !ctx.dry_run {
        spec.check()?;
    }
    let state = ctx.state()?;
    let client = ctx.client(&state)?;
    let key = ctx.auth_key(&state);
    let critical = ctx.interrupt.critical();
    let mut session = client.open_session(key.as_ref())?;
    session.start_keepalive(KEEPALIVE_PERIOD);
    let opts = ScanOptions::new(settings);
    let mut collector = PageCollector::new(MAX_SCAN_BYTES);
    let job = scan::scan(&session, &opts, &mut |page| collector.push(page));
    let closed = session.close();
    let mut pages = collector.pages;

    if ctx.dry_run {
        let finished = job.and_then(|summary| closed.map(|()| summary));
        let summary = flag_interrupt(finished.map_err(Into::into), ctx.interrupt.is_interrupted())?;
        println!("dry run: {} page(s)", summary.pages);
        return Ok(Scanned {
            files: Vec::new(),
            pages: summary.pages,
            batches: summary.batches,
            end: summary.end,
        });
    }

    let saved = save(job, closed, &mut pages, |pages| {
        pages::write_pages(pages, &spec, &orient::detect)
    });
    let (summary, files) = flag_interrupt(saved, ctx.interrupt.is_interrupted())?;
    if summary.end == JobEnd::HostCancel || ctx.interrupt.is_interrupted() {
        return Err(anyhow::Error::from(Interrupted).context(format!(
            "{} page(s) saved to {}",
            pages.len(),
            list(&files)
        )));
    }
    drop(critical);
    if summary.end == JobEnd::PanelCancel {
        ctx.out.note(
            "The scan was cancelled on the scanner's panel; the pages before that were saved.",
        );
    }
    Ok(Scanned {
        files,
        pages: summary.pages,
        batches: summary.batches,
        end: summary.end,
    })
}

/// A failure of a job stopped with Ctrl-C is still an interruption (`listen`
/// stops on it), whatever failed afterwards (unlock, session delete, saving).
/// The failure itself is kept as the cause.
fn flag_interrupt<T>(result: Result<T>, interrupted: bool) -> Result<T> {
    result.map_err(|e| {
        if interrupted && !was_interrupted(&e) {
            e.context(Interrupted)
        } else {
            e
        }
    })
}

/// Writes the received pages even if the job or its cleanup failed: a failed
/// `end`, `unlock` or session delete must not cost a rescan. The job's error
/// (else the session-close error) is still returned, naming the saved files.
fn save(
    job: snapctl::Result<JobSummary>,
    closed: snapctl::Result<()>,
    pages: &mut [Page],
    write: impl FnOnce(&mut [Page]) -> Result<Vec<PathBuf>>,
) -> Result<(JobSummary, Vec<PathBuf>)> {
    let outcome: Result<JobSummary> = match (job, closed) {
        (Ok(summary), Ok(())) => Ok(summary),
        (Err(e), closed) => {
            if let Err(c) = closed {
                tracing::warn!("closing the session: {c}");
            }
            Err(e.into())
        }
        (Ok(_), Err(c)) => Err(anyhow::Error::from(c).context("closing the session")),
    };
    if pages.is_empty() {
        return Err(match outcome?.end {
            JobEnd::HostCancel => {
                anyhow::Error::from(Interrupted).context("no pages were received")
            }
            JobEnd::PanelCancel => {
                anyhow!("the scan was cancelled on the scanner's panel before any page arrived")
            }
            JobEnd::Finished => anyhow!("the scanner delivered no pages"),
        });
    }
    let n = pages.len();
    match (outcome, write(pages)) {
        (Ok(summary), written) => Ok((summary, written?)),
        (Err(f), Ok(written)) => Err(f.context(format!(
            "the scan did not finish cleanly; the {n} page(s) received were saved to {}",
            list(&written)
        ))),
        (Err(f), Err(w)) => {
            Err(f.context(format!("saving the {n} received page(s) failed too: {w:#}")))
        }
    }
}

fn list(files: &[PathBuf]) -> String {
    files
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Command};
    use clap::Parser;
    use snapctl::protocol::task::Feed;
    use snapctl::types::Side;

    fn args(flags: &[&str]) -> ScanArgs {
        let argv = ["snapctl", "scan"].into_iter().chain(flags.iter().copied());
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Scan(a) => a,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn flags_override_the_config_table() {
        let config = ScanSettings {
            duplex: true,
            color: ColorMode::Gray,
            resolution: Resolution::Dpi200,
            blank_page_removal: true,
            feed: Feed::Continuous,
            ..ScanSettings::default()
        };
        assert_eq!(args(&[]).settings(Some(&config)), config);
        assert_eq!(args(&[]).settings(None), ScanSettings::default());

        let s = args(&[
            "--simplex",
            "--color",
            "auto",
            "--dpi",
            "400",
            "--keep-blank-pages",
        ])
        .settings(Some(&config));
        assert_eq!(
            s,
            ScanSettings {
                duplex: false,
                color: ColorMode::Auto,
                resolution: Resolution::Dpi400,
                blank_page_removal: false,
                ..config.clone()
            }
        );
        let s = args(&["--duplex", "--color", "bw", "--blank-page-removal"]).settings(None);
        assert!(s.duplex && s.blank_page_removal);
        assert_eq!(s.color, ColorMode::Bw);
        // The last of two opposite flags wins.
        assert!(!args(&["--duplex", "--simplex"]).settings(None).duplex);
    }

    #[test]
    fn rotation_comes_from_the_flags_then_the_config() {
        let config = Config {
            rotate: Some(Rotation::R270),
            auto_rotate: Some(true),
            ..Config::default()
        };
        assert_eq!(
            args(&[]).orientation(&Config::default()),
            Orientation::default()
        );
        assert_eq!(
            args(&[]).orientation(&config),
            Orientation {
                fixed: Rotation::R270,
                auto: true
            }
        );
        assert_eq!(
            args(&["--rotate", "0", "--no-auto-rotate"]).orientation(&config),
            Orientation::default()
        );
        assert!(
            args(&["--auto-rotate"])
                .orientation(&Config::default())
                .auto
        );
    }

    #[test]
    fn the_format_follows_the_output_name() {
        assert_eq!(args(&[]).format(), Format::Pdf);
        assert_eq!(args(&["-o", "a.JPG"]).format(), Format::Jpeg);
        assert_eq!(args(&["-o", "a.jpeg"]).format(), Format::Jpeg);
        assert_eq!(args(&["-o", "a.pdf"]).format(), Format::Pdf);
        assert_eq!(
            args(&["-o", "a.jpg", "--format", "pdf"]).format(),
            Format::Pdf
        );
    }

    fn page() -> Page {
        Page {
            batch: 1,
            block: 1,
            side: Side::Front,
            feed: Feed::Normal,
            meta: serde_json::from_value(serde_json::json!({})).unwrap(),
            jpeg: vec![0xAB; 3],
        }
    }

    fn done(pages: u32) -> JobSummary {
        JobSummary {
            batches: 1,
            pages,
            end: JobEnd::Finished,
        }
    }

    #[test]
    fn received_pages_are_saved_even_if_cleanup_fails() {
        let mut pages = vec![page(), page()];
        let mut saved = 0;
        let err = save(
            Ok(done(2)),
            Err(snapctl::Error::Timeout("session delete".into())),
            &mut pages,
            |p| {
                saved = p.len();
                Ok(vec![PathBuf::from("/tmp/x.pdf")])
            },
        )
        .unwrap_err();
        assert_eq!(saved, 2);
        let text = format!("{err:#}");
        assert!(text.contains("saved to /tmp/x.pdf"), "{text}");
        assert!(text.contains("session delete"), "{text}");

        let mut saved = 0;
        let err = save(
            Err(snapctl::Error::Timeout("end".into())),
            Ok(()),
            &mut pages,
            |p| {
                saved = p.len();
                Ok(vec![PathBuf::from("/tmp/x.pdf")])
            },
        )
        .unwrap_err();
        assert_eq!(saved, 2);
        assert!(format!("{err:#}").contains("timed out: end"), "{err:#}");

        let ok = save(Ok(done(2)), Ok(()), &mut pages, |_| {
            Ok(vec![PathBuf::from("a")])
        });
        assert_eq!(ok.unwrap().1, vec![PathBuf::from("a")]);
        let err = save(
            Err(snapctl::Error::Timeout("lock".into())),
            Ok(()),
            &mut [],
            |_| panic!("nothing to write"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("lock"));
    }

    /// Ctrl-C followed by a failed session delete and a failed save is still
    /// an interruption, and keeps both failures.
    #[test]
    fn a_failure_after_ctrl_c_is_an_interruption() {
        let mut pages = vec![page()];
        let saved = save(
            Ok(JobSummary {
                end: JobEnd::HostCancel,
                ..done(1)
            }),
            Err(snapctl::Error::Timeout("session delete".into())),
            &mut pages,
            |_| Err(anyhow!("disk full")),
        );
        let err = flag_interrupt(saved, true).unwrap_err();
        assert!(was_interrupted(&err), "{err:#}");
        let text = format!("{err:#}");
        assert!(text.starts_with("interrupted: "), "{text}");
        assert!(text.contains("session delete"), "{text}");
        assert!(text.contains("disk full"), "{text}");
        // Without Ctrl-C a failure stays a failure.
        let err = flag_interrupt::<()>(Err(anyhow!("unlock")), false).unwrap_err();
        assert!(!was_interrupted(&err));
        // An interruption already is one: not marked twice.
        let err = flag_interrupt::<()>(Err(Interrupted.into()), true).unwrap_err();
        assert_eq!(format!("{err:#}"), "interrupted");
        assert_eq!(flag_interrupt(Ok(1), true).unwrap(), 1);
    }

    #[test]
    fn a_cancelled_job_without_pages_says_so() {
        let cancelled = |end| JobSummary {
            batches: 0,
            pages: 0,
            end,
        };
        let never = |_: &mut [Page]| -> Result<Vec<PathBuf>> { panic!("nothing to write") };
        let err = save(Ok(cancelled(JobEnd::HostCancel)), Ok(()), &mut [], never).unwrap_err();
        assert!(err.chain().any(|c| c.is::<Interrupted>()));
        let err = save(Ok(cancelled(JobEnd::PanelCancel)), Ok(()), &mut [], never).unwrap_err();
        assert!(format!("{err:#}").contains("panel"), "{err:#}");
    }
}
