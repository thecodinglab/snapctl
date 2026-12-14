//! Writing scanned pages: height repair, rotation, PDF or JPEG files
//! (architecture §12, protocol §11).
//!
//! Pages are buffered during the job and written after it, when the scanner
//! is unlocked again. Per page, in this order:
//!
//! 1. Height repair: pages of a long-page scan or of a manual-feed batch carry
//!    a placeholder height in their JPEG header; the real one comes from the
//!    page metadata (protocol §11.2).
//! 2. Rotation: the fixed rotation, or with auto-rotation what the detector
//!    (tesseract) says, falling back to the fixed one. Lossless: PDF pages get
//!    `/Rotate`, JPEG files an EXIF orientation.
//! 3. Output: one PDF, or one JPEG per page. Existing files are never
//!    overwritten, unless `--force`: [`OutputSpec::check`] refuses them before
//!    the scan, and the write itself still refuses a file created meanwhile.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use snapctl::ops::scan::Page;
use snapctl::output::orient::{DetectError, Rotation};
use snapctl::output::{jpeg, pdf};
use snapctl::protocol::task::Feed;
use snapctl::types::Side;

/// Upper bound on the page data one scan buffers in memory.
pub const MAX_SCAN_BYTES: usize = 1 << 30;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// One PDF with every page.
    #[default]
    Pdf,
    /// One JPEG per page.
    Jpeg,
}

/// How pages are turned when they are written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Orientation {
    /// Applied to every page, and to pages auto-rotation can't decide.
    pub fixed: Rotation,
    /// Detect each page's orientation.
    pub auto: bool,
}

/// Where and how a scan is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputSpec {
    pub format: Format,
    /// The PDF file, or the stem of the JPEG files: `-o`, else
    /// [`default_stem`]. Fixed before the scan, so that the files checked are
    /// the files written.
    pub path: PathBuf,
    pub orientation: Orientation,
    /// The scan used long-page mode: every page needs its height repaired.
    pub long_page: bool,
    /// `--force`: replace existing files instead of refusing them.
    pub overwrite: bool,
}

/// `<dir>/scan-<local time>`; `dir` is config `output_dir`, else the current
/// directory.
pub fn default_stem(dir: Option<&Path>) -> PathBuf {
    let name = format!(
        "scan-{}",
        jiff::ZonedDateTime::now().strftime("%Y%m%d-%H%M%S")
    );
    dir.unwrap_or(Path::new(".")).join(name)
}

impl OutputSpec {
    /// The PDF file: the path, with `.pdf` added unless it has it.
    fn pdf_path(&self) -> PathBuf {
        if self
            .path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
        {
            self.path.clone()
        } else {
            self.path.with_extension("pdf")
        }
    }

    /// The stem of the JPEG files: the path without a `.jpg`, `.jpeg` or
    /// `.pdf` extension.
    fn jpeg_stem(&self) -> PathBuf {
        match self.path.extension().and_then(|e| e.to_str()) {
            Some(e) if ["jpg", "jpeg", "pdf"].contains(&e.to_ascii_lowercase().as_str()) => {
                self.path.with_extension("")
            }
            _ => self.path.clone(),
        }
    }

    /// Before the scan: fails if the output directory is missing or, unless
    /// `overwrite`, if a file the scan would write exists already (for JPEG,
    /// any `<stem>-NNN[-back].jpg`, as the page count is not known yet). So a
    /// scan isn't lost to a name clash at the end. [`write_pages`] still
    /// refuses a file created after this check.
    pub fn check(&self) -> Result<()> {
        let target = match self.format {
            Format::Pdf => self.pdf_path(),
            Format::Jpeg => self.jpeg_stem(),
        };
        let dir = match target.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if !dir.is_dir() {
            bail!("the output directory {} does not exist", dir.display());
        }
        if self.overwrite {
            return Ok(());
        }
        let mut taken = match self.format {
            // symlink_metadata: a dangling symlink blocks `create_new` too.
            Format::Pdf => match target.symlink_metadata() {
                Ok(_) => vec![target],
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => bail!("checking {}: {e}", target.display()),
            },
            Format::Jpeg => {
                let stem = target
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mut taken = Vec::new();
                let entries =
                    std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
                for entry in entries {
                    let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| is_page_file(n, &stem))
                    {
                        taken.push(target.with_file_name(entry.file_name()));
                    }
                }
                taken
            }
        };
        taken.sort();
        match taken.as_slice() {
            [] => Ok(()),
            [one] => bail!("{} exists; pass --force to overwrite it", one.display()),
            [first, rest @ ..] => bail!(
                "{} and {} more page file(s) exist; pass --force to overwrite them",
                first.display(),
                rest.len()
            ),
        }
    }
}

/// `name` is a JPEG page file of `stem`: `<stem>-NNN.jpg` or
/// `<stem>-NNN-back.jpg`, NNN at least three digits.
fn is_page_file(name: &str, stem: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(stem)
        .and_then(|r| r.strip_prefix('-'))
        .and_then(|r| r.strip_suffix(".jpg"))
    else {
        return false;
    };
    let number = rest.strip_suffix("-back").unwrap_or(rest);
    number.len() >= 3 && number.bytes().all(|b| b.is_ascii_digit())
}

/// Orientation detection for one JPEG page ([`snapctl::output::orient::detect`]
/// in the binary, a fake in tests).
pub type Detector<'a> = &'a dyn Fn(&[u8]) -> std::result::Result<Rotation, DetectError>;

/// Collects the pages of a job, refusing more than `limit` bytes in total.
/// The refusal ends the job through its normal cleanup.
pub struct PageCollector {
    pub pages: Vec<Page>,
    bytes: usize,
    limit: usize,
}

impl PageCollector {
    pub fn new(limit: usize) -> PageCollector {
        PageCollector {
            pages: Vec::new(),
            bytes: 0,
            limit,
        }
    }

    pub fn push(&mut self, page: Page) -> snapctl::Result<()> {
        let bytes = self.bytes.saturating_add(page.jpeg.len());
        if bytes > self.limit {
            return Err(snapctl::Error::InvalidArgument(format!(
                "the scan exceeds {} MiB of page data after {} page(s); stopping",
                self.limit >> 20,
                self.pages.len()
            )));
        }
        self.bytes = bytes;
        self.pages.push(page);
        Ok(())
    }
}

/// Writes the pages and returns the files, in page order.
pub fn write_pages(
    pages: &mut [Page],
    spec: &OutputSpec,
    detect: Detector<'_>,
) -> Result<Vec<PathBuf>> {
    if pages.is_empty() {
        bail!("the scanner delivered no pages");
    }
    for page in pages.iter_mut() {
        if let Some(lines) = repaired_height(page, spec.long_page)? {
            jpeg::fix_height(&mut page.jpeg, lines)
                .with_context(|| format!("repairing the height of block {}", page.block))?;
        }
    }
    let rotations = rotations(pages, spec.orientation, detect);
    match spec.format {
        Format::Pdf => {
            let path = spec.pdf_path();
            let pdf_pages: Vec<pdf::PdfPage<'_>> = pages
                .iter()
                .zip(&rotations)
                .map(|(p, r)| pdf::PdfPage {
                    jpeg: &p.jpeg,
                    dpi: page_dpi(p),
                    rotate: r.degrees(),
                })
                .collect();
            let bytes = pdf::build_pdf(&pdf_pages, &pdf::PdfMeta::default())?;
            write_file(&path, &bytes, spec.overwrite)?;
            Ok(vec![path])
        }
        Format::Jpeg => {
            let stem = spec.jpeg_stem();
            let mut written = Vec::with_capacity(pages.len());
            for (i, (page, r)) in pages.iter().zip(&rotations).enumerate() {
                let side = match page.side {
                    Side::Front => "",
                    Side::Back => "-back",
                };
                let path = PathBuf::from(format!("{}-{:03}{side}.jpg", stem.display(), i + 1));
                write_file(&path, &rotated_jpeg(page, *r)?, spec.overwrite)?;
                written.push(path);
            }
            Ok(written)
        }
    }
}

/// The real height of a page whose JPEG header carries a placeholder: pages
/// of a long-page scan and of a manual-feed batch (the feed is the page's own
/// batch feed, which the panel can switch between batches). From `read80`,
/// else `rtos_image_proc.image_height` (protocol §11.2).
fn repaired_height(page: &Page, long_page: bool) -> Result<Option<u32>> {
    if !(long_page || page.feed == Feed::Manual) {
        return Ok(None);
    }
    Ok(page
        .meta
        .height_lines()?
        .or_else(|| page.meta.rtos_image_height()))
}

/// The page's resolution from its metadata, if it has one; the PDF writer
/// falls back to the JFIF density, then 300 dpi.
fn page_dpi(page: &Page) -> Option<(f32, f32)> {
    let info = page.meta.image_info()?;
    match (info.dpi_x, info.dpi_y) {
        (Some(x), Some(y)) => Some((x as f32, y as f32)),
        _ => None,
    }
}

/// The rotation of each page.
fn rotations(pages: &[Page], o: Orientation, detect: Detector<'_>) -> Vec<Rotation> {
    let mut out = vec![o.fixed; pages.len()];
    if !o.auto {
        return out;
    }
    for (i, page) in pages.iter().enumerate() {
        match detect(&page.jpeg) {
            Ok(r) => {
                tracing::debug!("page {}: detected rotation {}", i + 1, r.degrees());
                out[i] = r;
            }
            Err(DetectError::NotInstalled) => {
                tracing::warn!(
                    "auto-rotate: tesseract is not on PATH; every page is turned by {} degrees",
                    o.fixed.degrees()
                );
                break;
            }
            Err(DetectError::NoAnswer(why)) => tracing::warn!(
                "page {}: no orientation detected ({why}); turned by {} degrees",
                i + 1,
                o.fixed.degrees()
            ),
        }
    }
    out
}

/// The page's JPEG with an EXIF orientation for `rotation`. A JPEG that has
/// EXIF already is written as received.
fn rotated_jpeg(page: &Page, rotation: Rotation) -> Result<Cow<'_, [u8]>> {
    if rotation == Rotation::R0 {
        return Ok(Cow::Borrowed(&page.jpeg));
    }
    match jpeg::with_exif_orientation(&page.jpeg, rotation.degrees())? {
        Some(data) => Ok(Cow::Owned(data)),
        None => {
            tracing::warn!(
                "block {}: the JPEG has EXIF already; written unrotated",
                page.block
            );
            Ok(Cow::Borrowed(&page.jpeg))
        }
    }
}

/// Writes a file. Without `overwrite` it must be new: one created since
/// [`OutputSpec::check`] is refused too.
fn write_file(path: &Path, bytes: &[u8], overwrite: bool) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn page(meta: serde_json::Value) -> Page {
        Page {
            batch: 1,
            block: 1,
            side: Side::Front,
            feed: Feed::Normal,
            meta: serde_json::from_value(meta).unwrap(),
            jpeg: Vec::new(),
        }
    }

    fn read80(height: u32) -> serde_json::Value {
        let mut b = vec!["0".to_string(); 12];
        b.extend(height.to_be_bytes().iter().map(|x| x.to_string()));
        json!(b)
    }

    /// SOI, a one-component baseline SOF (16 x `height`) and EOI.
    fn jpeg_of_height(height: u16) -> Vec<u8> {
        let [h0, h1] = height.to_be_bytes();
        vec![
            0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, h0, h1, 0, 16, 1, 1, 0x11, 0, 0xFF, 0xD9,
        ]
    }

    fn sof_height(jpeg: &[u8]) -> u16 {
        u16::from_be_bytes([jpeg[7], jpeg[8]])
    }

    fn scanned(side: Side, feed: Feed, height: u32) -> Page {
        Page {
            side,
            feed,
            jpeg: jpeg_of_height(8),
            ..page(json!({"image": {"read80": read80(height)}}))
        }
    }

    fn spec(dir: &Path, name: &str, format: Format) -> OutputSpec {
        OutputSpec {
            format,
            path: dir.join(name),
            orientation: Orientation::default(),
            long_page: false,
            overwrite: false,
        }
    }

    fn no_detector(_: &[u8]) -> std::result::Result<Rotation, DetectError> {
        panic!("detection was not asked for")
    }

    #[test]
    fn height_is_repaired_only_for_long_page_and_manual_feed() {
        let p = page(json!({"image": {"read80": read80(7000)}}));
        assert_eq!(repaired_height(&p, false).unwrap(), None);
        assert_eq!(repaired_height(&p, true).unwrap(), Some(7000));
        let manual = Page {
            feed: Feed::Manual,
            ..p.clone()
        };
        assert_eq!(repaired_height(&manual, false).unwrap(), Some(7000));
        let p = page(json!({
            "image": {"read80": read80(0)},
            "rtos_image_proc": {"image_height": "6500"},
        }));
        assert_eq!(repaired_height(&p, true).unwrap(), Some(6500));
        assert_eq!(repaired_height(&page(json!({})), true).unwrap(), None);
    }

    /// A job whose panel switched to manual feed for the second batch: only
    /// that batch's pages are repaired, before they are written.
    #[test]
    fn mixed_feed_pages_are_repaired_per_page() {
        let dir = tempfile::tempdir().unwrap();
        let mut pages = vec![
            scanned(Side::Front, Feed::Normal, 900),
            scanned(Side::Front, Feed::Manual, 1200),
            scanned(Side::Back, Feed::Manual, 1300),
        ];
        let written = write_pages(
            &mut pages,
            &spec(dir.path(), "mixed", Format::Jpeg),
            &no_detector,
        )
        .unwrap();
        let heights: Vec<u16> = written
            .iter()
            .map(|p| sof_height(&std::fs::read(p).unwrap()))
            .collect();
        assert_eq!(heights, vec![8, 1200, 1300]);
        let names: Vec<_> = written
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            ["mixed-001.jpg", "mixed-002.jpg", "mixed-003-back.jpg"]
        );
    }

    #[test]
    fn pdf_pages_get_the_fixed_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let mut pages = vec![
            scanned(Side::Front, Feed::Normal, 0),
            scanned(Side::Back, Feed::Normal, 0),
        ];
        let mut s = spec(dir.path(), "plain", Format::Pdf);
        let written = write_pages(&mut pages, &s, &no_detector).unwrap();
        assert_eq!(written, vec![dir.path().join("plain.pdf")]);
        let pdf = std::fs::read(&written[0]).unwrap();
        assert_eq!(pdf.windows(7).filter(|w| w == b"/Rotate").count(), 0);

        s.path = dir.path().join("turned.pdf");
        s.orientation.fixed = Rotation::R180;
        let written = write_pages(&mut pages, &s, &no_detector).unwrap();
        assert_eq!(written, vec![dir.path().join("turned.pdf")]);
        let pdf = std::fs::read(&written[0]).unwrap();
        assert_eq!(pdf.windows(11).filter(|w| w == b"/Rotate 180").count(), 2);
    }

    #[test]
    fn jpeg_pages_get_an_exif_orientation() {
        let dir = tempfile::tempdir().unwrap();
        let mut pages = vec![
            scanned(Side::Front, Feed::Normal, 0),
            scanned(Side::Back, Feed::Normal, 0),
        ];
        let mut s = spec(dir.path(), "a.jpg", Format::Jpeg);
        let written = write_pages(&mut pages, &s, &no_detector).unwrap();
        assert_eq!(std::fs::read(&written[0]).unwrap(), pages[0].jpeg);

        s.path = dir.path().join("b");
        s.orientation.fixed = Rotation::R90;
        let written = write_pages(&mut pages, &s, &no_detector).unwrap();
        assert!(written[1].ends_with("b-002-back.jpg"));
        for (path, page) in written.iter().zip(&pages) {
            let j = std::fs::read(path).unwrap();
            assert_eq!(&j[2..4], &[0xFF, 0xE1]);
            assert_eq!(&j[30..32], &[0, 6], "orientation 6 = 90 degrees clockwise");
            assert_eq!(&j[38..], &page.jpeg[2..]);
        }
    }

    #[test]
    fn files_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let mut pages = vec![scanned(Side::Front, Feed::Normal, 0)];
        let s = spec(dir.path(), "once.pdf", Format::Pdf);
        write_pages(&mut pages, &s, &no_detector).unwrap();
        let err = write_pages(&mut pages, &s, &no_detector).unwrap_err();
        assert!(format!("{err:#}").contains("once.pdf"), "{err:#}");
    }

    #[test]
    fn an_existing_pdf_is_refused_before_the_scan_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = spec(dir.path(), "doc", Format::Pdf);
        s.check().unwrap();
        std::fs::write(dir.path().join("doc.pdf"), b"old").unwrap();
        let err = s.check().unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("doc.pdf exists") && text.contains("--force"),
            "{text}"
        );

        s.overwrite = true;
        s.check().unwrap();
        let mut pages = vec![scanned(Side::Front, Feed::Normal, 0)];
        let written = write_pages(&mut pages, &s, &no_detector).unwrap();
        assert!(std::fs::read(&written[0]).unwrap().starts_with(b"%PDF"));
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_blocks_the_pdf() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join("l.pdf")).unwrap();
        assert!(spec(dir.path(), "l.pdf", Format::Pdf).check().is_err());
    }

    #[test]
    fn existing_jpeg_pages_are_refused_before_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let s = spec(dir.path(), "r.jpg", Format::Jpeg);
        for unrelated in [
            "r.jpg",
            "rr-001.jpg",
            "r-01.jpg",
            "r-001.jpg.bak",
            "r-001-front.jpg",
        ] {
            std::fs::write(dir.path().join(unrelated), b"").unwrap();
        }
        s.check().unwrap();
        std::fs::write(dir.path().join("r-002-back.jpg"), b"").unwrap();
        let text = format!("{:#}", s.check().unwrap_err());
        assert!(text.contains("r-002-back.jpg exists"), "{text}");
        std::fs::write(dir.path().join("r-1000.jpg"), b"").unwrap();
        let text = format!("{:#}", s.check().unwrap_err());
        assert!(text.contains("and 1 more"), "{text}");
        OutputSpec {
            overwrite: true,
            ..s
        }
        .check()
        .unwrap();
    }

    #[test]
    fn a_missing_output_directory_is_refused_before_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = spec(&dir.path().join("missing"), "x", Format::Pdf);
        assert!(format!("{:#}", s.check().unwrap_err()).contains("does not exist"));
        s.overwrite = true;
        assert!(s.check().is_err());
        // A bare file name is in the current directory.
        s.path = PathBuf::from("snapctl-no-such-file.pdf");
        s.check().unwrap();
    }

    #[test]
    fn auto_rotation_falls_back_to_the_fixed_rotation() {
        let pages = vec![
            scanned(Side::Front, Feed::Normal, 0),
            Page {
                jpeg: vec![1],
                ..scanned(Side::Front, Feed::Normal, 0)
            },
            scanned(Side::Front, Feed::Normal, 0),
        ];
        let o = Orientation {
            fixed: Rotation::R90,
            auto: true,
        };
        let detect = |jpeg: &[u8]| match jpeg {
            [1] => Err(DetectError::NoAnswer("too little text".into())),
            _ => Ok(Rotation::R180),
        };
        assert_eq!(
            rotations(&pages, o, &detect),
            vec![Rotation::R180, Rotation::R90, Rotation::R180]
        );

        let calls = std::cell::Cell::new(0);
        let missing = |_: &[u8]| {
            calls.set(calls.get() + 1);
            Err(DetectError::NotInstalled)
        };
        assert_eq!(rotations(&pages, o, &missing), vec![Rotation::R90; 3]);
        assert_eq!(calls.get(), 1, "a missing tesseract is asked once");

        let off = Orientation { auto: false, ..o };
        assert_eq!(rotations(&pages, off, &no_detector), vec![Rotation::R90; 3]);
    }

    #[test]
    fn the_collector_bounds_the_buffered_bytes() {
        let sized = |n| Page {
            jpeg: vec![0; n],
            ..page(json!({}))
        };
        let mut c = PageCollector::new(10);
        c.push(sized(6)).unwrap();
        c.push(sized(4)).unwrap();
        assert!(c.push(sized(1)).is_err());
        assert_eq!(c.pages.len(), 2);
    }
}
