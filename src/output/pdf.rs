//! JPEG pages → one PDF, with `pdf-writer`.
//!
//! Each page embeds the device JPEG unchanged as a `DCTDecode` image XObject
//! (`/DeviceGray` for 1 component, `/DeviceRGB` for 3, `/DeviceCMYK` + Adobe
//! `/Decode` inversion for 4) and draws it full-page. The page size in points is
//! `pixels / dpi * 72`, using the page's dpi (from `images/info` `image_info`, else
//! the JFIF density, else 300).
//!
//! Pages beyond the 14400-unit limit of PDF viewers (200 in, reachable with
//! long-page scans) get a `/UserUnit` so that their physical size stays right.
//!
//! A page's `rotate` becomes its `/Rotate` (the user's `--rotate` or the detected
//! orientation, see `output::orient`): viewers turn the page, the JPEG stays untouched.

use std::io::Write;

use pdf_writer::{Content, Filter, Finish, Name, Pdf, Rect, Ref, TextStr};

use super::jpeg::{self, JpegHeader};
use crate::error::{Error, Result};

/// The fallback resolution when neither the caller nor the JPEG gives one.
pub const DEFAULT_DPI: f32 = 300.0;

/// The largest page side most viewers accept, in default user units (points).
const MAX_PAGE_UNITS: f32 = 14_400.0;

/// One page to embed.
#[derive(Clone, Copy, Debug)]
pub struct PdfPage<'a> {
    pub jpeg: &'a [u8],
    /// Horizontal and vertical resolution; `None` → JFIF density or 300.
    pub dpi: Option<(f32, f32)>,
    /// Clockwise display rotation in degrees (0, 90, 180, 270), written as the
    /// page's `/Rotate`. The image and the MediaBox stay as scanned.
    pub rotate: u16,
}

/// Document metadata.
#[derive(Clone, Debug, Default)]
pub struct PdfMeta {
    pub title: Option<String>,
    /// Defaults to "snapctl".
    pub creator: Option<String>,
}

fn valid_dpi((x, y): (f32, f32)) -> bool {
    x.is_finite() && y.is_finite() && x > 0.0 && y > 0.0
}

/// The resolution a page is laid out at: the caller's, else the JFIF density,
/// else [`DEFAULT_DPI`].
pub fn page_dpi(page: &PdfPage<'_>, header: &JpegHeader) -> Result<(f32, f32)> {
    if let Some(dpi) = page.dpi {
        if !valid_dpi(dpi) {
            return Err(Error::InvalidArgument(format!(
                "page resolution must be positive, got {} x {} dpi",
                dpi.0, dpi.1
            )));
        }
        return Ok(dpi);
    }
    Ok(header
        .density
        .and_then(|d| d.dpi())
        .filter(|&d| valid_dpi(d))
        .unwrap_or((DEFAULT_DPI, DEFAULT_DPI)))
}

/// Page size in points (1/72 in) for `header` at `dpi`.
pub fn page_size_pt(header: &JpegHeader, dpi: (f32, f32)) -> (f32, f32) {
    (
        f32::from(header.width) / dpi.0 * 72.0,
        f32::from(header.height) / dpi.1 * 72.0,
    )
}

fn check_embeddable(index: usize, h: &JpegHeader) -> Result<()> {
    let page = index + 1;
    let bad = |detail: String| Error::Malformed {
        what: "JPEG page",
        detail: format!("page {page}: {detail}"),
    };
    if h.precision != 8 {
        return Err(bad(format!(
            "{}-bit samples can't be embedded with DCTDecode (8 only)",
            h.precision
        )));
    }
    if h.height == 0 {
        return Err(bad(
            "SOF height is 0 (defined by a DNL marker); patch it from read80 first".into(),
        ));
    }
    if !matches!(h.components, 1 | 3 | 4) {
        return Err(bad(format!("{} colour components", h.components)));
    }
    Ok(())
}

/// Builds the PDF in memory. Zero pages → `Error::InvalidArgument`.
pub fn build_pdf(pages: &[PdfPage<'_>], meta: &PdfMeta) -> Result<Vec<u8>> {
    if pages.is_empty() {
        return Err(Error::InvalidArgument(
            "a PDF needs at least one page".into(),
        ));
    }
    // Validate everything before writing anything.
    let mut layout = Vec::with_capacity(pages.len());
    for (i, page) in pages.iter().enumerate() {
        let header = jpeg::parse_header(page.jpeg).map_err(|e| match e {
            Error::Malformed { what, detail } => Error::Malformed {
                what,
                detail: format!("page {}: {detail}", i + 1),
            },
            other => other,
        })?;
        check_embeddable(i, &header)?;
        if page.rotate % 90 != 0 || page.rotate >= 360 {
            return Err(Error::InvalidArgument(format!(
                "page {}: rotation must be 0, 90, 180 or 270 degrees, got {}",
                i + 1,
                page.rotate
            )));
        }
        let dpi = page_dpi(page, &header)?;
        layout.push((header, page_size_pt(&header, dpi)));
    }

    let catalog_id = Ref::new(1);
    let tree_id = Ref::new(2);
    let info_id = Ref::new(3);
    // Per page: page, image, content.
    let ids = |i: usize| {
        let base = 4 + 3 * i32::try_from(i).expect("page count fits i32");
        (Ref::new(base), Ref::new(base + 1), Ref::new(base + 2))
    };
    let image_name = Name(b"Im0");

    let mut pdf = Pdf::new();
    pdf.catalog(catalog_id).pages(tree_id);
    pdf.pages(tree_id)
        .kids((0..pages.len()).map(|i| ids(i).0))
        .count(i32::try_from(pages.len()).expect("page count fits i32"));

    {
        let mut info = pdf.document_info(info_id);
        if let Some(title) = &meta.title {
            info.title(TextStr(title));
        }
        info.creator(TextStr(meta.creator.as_deref().unwrap_or("snapctl")));
        info.producer(TextStr(concat!("snapctl ", env!("CARGO_PKG_VERSION"))));
    }

    for (i, (page, (header, (w_pt, h_pt)))) in pages.iter().zip(&layout).enumerate() {
        let (page_id, image_id, content_id) = ids(i);

        // Keep both sides within the viewer limit by scaling the user unit.
        let unit = (w_pt.max(*h_pt) / MAX_PAGE_UNITS).ceil().max(1.0);
        let (w, h) = (w_pt / unit, h_pt / unit);

        let mut p = pdf.page(page_id);
        p.parent(tree_id);
        p.media_box(Rect::new(0.0, 0.0, w, h));
        if unit > 1.0 {
            p.user_unit(unit);
        }
        if page.rotate != 0 {
            p.rotate(i32::from(page.rotate));
        }
        p.contents(content_id);
        p.resources().x_objects().pair(image_name, image_id);
        p.finish();

        let mut image = pdf.image_xobject(image_id, page.jpeg);
        image.filter(Filter::DctDecode);
        image.width(i32::from(header.width));
        image.height(i32::from(header.height));
        image.bits_per_component(8);
        match header.components {
            1 => image.color_space().device_gray(),
            3 => image.color_space().device_rgb(),
            _ => {
                image.color_space().device_cmyk();
                if header.adobe {
                    // Adobe CMYK JPEGs store inverted samples.
                    image.decode([1.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0]);
                }
            }
        }
        image.finish();

        let mut content = Content::new();
        content.save_state();
        content.transform([w, 0.0, 0.0, h, 0.0, 0.0]);
        content.x_object(image_name);
        content.restore_state();
        pdf.stream(content_id, &content.finish());
    }

    Ok(pdf.finish())
}

/// `build_pdf` then write.
pub fn write_pdf(pages: &[PdfPage<'_>], meta: &PdfMeta, out: &mut dyn Write) -> Result<()> {
    let bytes = build_pdf(pages, meta)?;
    out.write_all(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::jpeg::testdata::{Opts, tiny};
    use super::*;

    fn count(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len()).filter(|w| *w == needle).count()
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn text(pdf: &[u8]) -> String {
        String::from_utf8_lossy(pdf).into_owned()
    }

    /// The bytes of the stream that follows the dictionary containing `marker`.
    fn stream_after<'a>(pdf: &'a [u8], marker: &[u8]) -> &'a [u8] {
        let at = find(pdf, marker).expect("marker present");
        let start = at + find(&pdf[at..], b"stream\n").unwrap() + b"stream\n".len();
        let end = start + find(&pdf[start..], b"\nendstream").unwrap();
        &pdf[start..end]
    }

    #[test]
    fn zero_pages_is_an_error() {
        assert!(matches!(
            build_pdf(&[], &PdfMeta::default()),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn single_grey_page_embeds_jpeg_unchanged() {
        let j = tiny(Opts {
            width: 600,
            height: 300,
            jfif: None,
            ..Opts::default()
        });
        let pdf = build_pdf(
            &[PdfPage {
                jpeg: &j,
                dpi: Some((300.0, 300.0)),
                rotate: 0,
            }],
            &PdfMeta::default(),
        )
        .unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(pdf.ends_with(b"%%EOF") || pdf.ends_with(b"%%EOF\n"));
        let s = text(&pdf);
        assert!(s.contains("/Count 1"), "{s}");
        assert_eq!(
            count(&pdf, b"/Type /Page") - count(&pdf, b"/Type /Pages"),
            1
        );
        assert!(s.contains("/MediaBox [0 0 144 72]"), "{s}");
        assert!(s.contains("/Filter /DCTDecode"));
        assert!(s.contains("/ColorSpace /DeviceGray"));
        assert!(s.contains("/Width 600"));
        assert!(s.contains("/Height 300"));
        assert!(s.contains("/BitsPerComponent 8"));
        assert!(s.contains("/Creator (snapctl)"));
        assert!(!s.contains("/UserUnit"));
        assert_eq!(stream_after(&pdf, b"/Subtype /Image"), &j[..]);
        assert!(s.contains("144 0 0 72 0 0 cm"), "{s}");
    }

    /// Pages turned with `/Rotate` per page; the JPEG bytes and the MediaBox
    /// stay as scanned (no re-encode).
    #[test]
    fn rotation_is_a_page_attribute() {
        let j = tiny(Opts {
            width: 600,
            height: 300,
            ..Opts::default()
        });
        let page = |rotate| PdfPage {
            jpeg: &j,
            dpi: Some((300.0, 300.0)),
            rotate,
        };
        let pdf = build_pdf(&[page(180), page(0), page(90)], &PdfMeta::default()).unwrap();
        let s = text(&pdf);
        assert_eq!(count(&pdf, b"/Rotate 180"), 1, "{s}");
        assert_eq!(count(&pdf, b"/Rotate 90"), 1, "{s}");
        assert_eq!(count(&pdf, b"/Rotate"), 2, "{s}");
        assert_eq!(count(&pdf, b"/MediaBox [0 0 144 72]"), 3, "{s}");
        assert_eq!(stream_after(&pdf, b"/Subtype /Image"), &j[..]);
        for bad in [45, 360, 450] {
            let err = build_pdf(&[page(0), page(bad)], &PdfMeta::default()).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidArgument(m) if m.contains("page 2")),
                "{err}"
            );
        }
    }

    #[test]
    fn multiple_pages_and_dpi_sources() {
        // Explicit dpi, JFIF per-inch density, JFIF per-cm density, default 300.
        let a = tiny(Opts {
            components: 3,
            width: 1200,
            height: 1600,
            ..Opts::default()
        });
        let b = tiny(Opts {
            width: 200,
            height: 400,
            jfif: Some((1, 100, 200)),
            ..Opts::default()
        });
        let c = tiny(Opts {
            width: 254,
            height: 254,
            jfif: Some((2, 100, 100)),
            ..Opts::default()
        });
        let d = tiny(Opts {
            width: 600,
            height: 600,
            jfif: Some((0, 1, 1)),
            ..Opts::default()
        });
        let pages = [
            PdfPage {
                jpeg: &a,
                dpi: Some((200.0, 200.0)),
                rotate: 0,
            },
            PdfPage {
                jpeg: &b,
                dpi: None,
                rotate: 0,
            },
            PdfPage {
                jpeg: &c,
                dpi: None,
                rotate: 0,
            },
            PdfPage {
                jpeg: &d,
                dpi: None,
                rotate: 0,
            },
        ];
        let meta = PdfMeta {
            title: Some("Receipts".into()),
            creator: Some("test".into()),
        };
        let pdf = build_pdf(&pages, &meta).unwrap();
        let s = text(&pdf);
        assert!(s.contains("/Count 4"));
        assert_eq!(count(&pdf, b"/Subtype /Image"), 4);
        assert!(s.contains("/MediaBox [0 0 432 576]"), "{s}"); // 1200/200*72, 1600/200*72
        assert!(s.contains("/MediaBox [0 0 144 144]"), "{s}"); // 200/100*72, 400/200*72
        assert!(s.contains("/MediaBox [0 0 72 72]"), "{s}"); // 254 px at 254 dpi
        assert!(s.contains("/MediaBox [0 0 144 144]")); // 600/300*72
        assert!(s.contains("/ColorSpace /DeviceRGB"));
        assert!(s.contains("/Title (Receipts)"));
        assert!(s.contains("/Creator (test)"));
        for j in [&a, &b, &c, &d] {
            assert_eq!(count(&pdf, j), 1, "each JPEG embedded verbatim once");
        }
        // Page order follows the input.
        let pos: Vec<usize> = [&a, &b, &c, &d]
            .iter()
            .map(|j| find(&pdf, j).unwrap())
            .collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn cmyk_adobe_gets_decode_inversion() {
        let j = tiny(Opts {
            components: 4,
            jfif: None,
            adobe: true,
            ..Opts::default()
        });
        let pdf = build_pdf(
            &[PdfPage {
                jpeg: &j,
                dpi: None,
                rotate: 0,
            }],
            &PdfMeta::default(),
        )
        .unwrap();
        let s = text(&pdf);
        assert!(s.contains("/ColorSpace /DeviceCMYK"));
        assert!(s.contains("/Decode [1 0 1 0 1 0 1 0]"), "{s}");
    }

    #[test]
    fn very_long_page_uses_user_unit() {
        // 66000 lines would not fit a SOF; 60000 lines at 200 dpi = 300 in.
        let j = tiny(Opts {
            width: 400,
            height: 60000,
            jfif: None,
            ..Opts::default()
        });
        let pdf = build_pdf(
            &[PdfPage {
                jpeg: &j,
                dpi: Some((200.0, 200.0)),
                rotate: 0,
            }],
            &PdfMeta::default(),
        )
        .unwrap();
        let s = text(&pdf);
        // 21600 pt → unit 2 → 10800 units.
        assert!(s.contains("/UserUnit 2"), "{s}");
        assert!(s.contains("/MediaBox [0 0 72 10800]"), "{s}");
    }

    #[test]
    fn bad_pages_are_rejected() {
        let good = tiny(Opts::default());
        let meta = PdfMeta::default();
        // Not a JPEG, on page 2: error names the page.
        let err = build_pdf(
            &[
                PdfPage {
                    jpeg: &good,
                    dpi: None,
                    rotate: 0,
                },
                PdfPage {
                    jpeg: b"not a jpeg",
                    dpi: None,
                    rotate: 0,
                },
            ],
            &meta,
        )
        .unwrap_err();
        assert!(err.to_string().contains("page 2"), "{err}");
        // Zero or negative dpi.
        for dpi in [(0.0, 300.0), (300.0, -1.0), (f32::NAN, 300.0)] {
            assert!(matches!(
                build_pdf(
                    &[PdfPage {
                        jpeg: &good,
                        dpi: Some(dpi),
                        rotate: 0,
                    }],
                    &meta
                ),
                Err(Error::InvalidArgument(_))
            ));
        }
        // SOF height 0 (DNL) can't be embedded.
        let dnl = tiny(Opts {
            height: 0,
            ..Opts::default()
        });
        assert!(
            build_pdf(
                &[PdfPage {
                    jpeg: &dnl,
                    dpi: None,
                    rotate: 0,
                }],
                &meta
            )
            .is_err()
        );
        // 12-bit precision.
        let mut p12 = tiny(Opts::default());
        let h = jpeg::parse_header(&p12).unwrap();
        p12[h.height_offset - 1] = 12;
        assert!(
            build_pdf(
                &[PdfPage {
                    jpeg: &p12,
                    dpi: None,
                    rotate: 0,
                }],
                &meta
            )
            .is_err()
        );
    }

    #[test]
    fn write_pdf_writes_the_same_bytes() {
        let j = tiny(Opts::default());
        let pages = [PdfPage {
            jpeg: &j,
            dpi: None,
            rotate: 0,
        }];
        let mut out = Vec::new();
        write_pdf(&pages, &PdfMeta::default(), &mut out).unwrap();
        assert_eq!(out, build_pdf(&pages, &PdfMeta::default()).unwrap());
    }
}
