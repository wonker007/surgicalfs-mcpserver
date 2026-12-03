//! Resource bounds of the file parsers, measured with a counting allocator.
//!
//! This is its own test binary so the global allocator below sees only these
//! tests, and every test holds `SERIAL` for its whole run, so a measurement never
//! includes another test's allocations.
//!
//! - `an_image_call_never_allocates_more_than_it_reserved`: for every format and
//!   pipeline path, the peak heap of one call stays within the bytes it reserves
//!   in the shared image-memory gate (so N concurrent calls stay within the gate's
//!   768 MiB plus fixed overhead).
//! - `the_reviewers_small_hostile_images_stay_small`: the iCCP inflate bomb and
//!   the 35-byte GIF.
//! - `worst_case_table` (ignored; run by hand with `--ignored --nocapture`):
//!   peak heap / wall time of the reviewer's full-size inputs, for the report.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

use image::{ExtendedColorType, ImageEncoder};
use surgicalfs_mcp::tools::media::{self, CropArgs, ImageOptions, MediaReply};

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            PEAK.fetch_max(CUR.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            if new >= l.size() {
                let grow = new - l.size();
                PEAK.fetch_max(CUR.fetch_add(grow, Relaxed) + grow, Relaxed);
            } else {
                CUR.fetch_sub(l.size() - new, Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

static SERIAL: Mutex<()> = Mutex::new(());

/// Run `f`; returns its result and the peak heap above the starting point.
fn measure<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let r = f();
    (r, PEAK.load(Relaxed).saturating_sub(base) as u64)
}

const MIB: u64 = 1 << 20;

fn opts(max_dim: Option<u32>, info_only: bool, crop: Option<(u32, u32, u32, u32)>) -> ImageOptions {
    let crop = crop.map_or(CropArgs::default(), |(x, y, w, h)| CropArgs {
        x: Some(x),
        y: Some(y),
        width: Some(w),
        height: Some(h),
    });
    ImageOptions::resolve(max_dim, Some(info_only), crop, &Default::default()).unwrap()
}

fn noise(seed: u32) -> impl FnMut() -> u8 {
    let mut s = seed.max(1);
    move || {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        (s >> 8) as u8
    }
}

/// Raw samples: a gradient with a little noise (compresses, but not to nothing).
fn samples(w: u32, h: u32, channels: usize, bytes_per_sample: usize) -> Vec<u8> {
    let mut n = noise(7);
    let mut v = Vec::with_capacity(w as usize * h as usize * channels * bytes_per_sample);
    for y in 0..h {
        for x in 0..w {
            for c in 0..channels * bytes_per_sample {
                let base = ((x * 255 / w.max(1)) as u8).wrapping_add((y * 255 / h.max(1)) as u8);
                v.push(base.wrapping_add((c as u8).wrapping_mul(40)) ^ (n() & 7));
            }
        }
    }
    v
}

fn encode(enc: impl ImageEncoder, raw: &[u8], w: u32, h: u32, ct: ExtendedColorType) {
    enc.write_image(raw, w, h, ct).unwrap();
}

fn png(w: u32, h: u32, ct: ExtendedColorType, channels: usize, bps: usize) -> Vec<u8> {
    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
    let mut out = Vec::new();
    encode(
        PngEncoder::new_with_quality(&mut out, CompressionType::Fast, FilterType::NoFilter),
        &samples(w, h, channels, bps),
        w,
        h,
        ct,
    );
    out
}

/// Pure noise: nothing compresses, so every encode fallback runs.
fn noise_png(w: u32, h: u32) -> Vec<u8> {
    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
    let mut n = noise(3);
    let raw: Vec<u8> = (0..w as usize * h as usize * 3).map(|_| n()).collect();
    let mut out = Vec::new();
    PngEncoder::new_with_quality(&mut out, CompressionType::Fast, FilterType::NoFilter)
        .write_image(&raw, w, h, ExtendedColorType::Rgb8)
        .unwrap();
    out
}

fn jpeg(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    encode(
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 85),
        &samples(w, h, 3, 1),
        w,
        h,
        ExtendedColorType::Rgb8,
    );
    out
}

/// A JPEG with an EXIF orientation tag right after SOI.
fn jpeg_oriented(w: u32, h: u32, orientation: u16) -> Vec<u8> {
    let base = jpeg(w, h);
    let mut app1: Vec<u8> = b"Exif\0\0II*\0\x08\0\0\0".to_vec();
    app1.extend_from_slice(&1u16.to_le_bytes());
    app1.extend_from_slice(&0x0112u16.to_le_bytes());
    app1.extend_from_slice(&3u16.to_le_bytes());
    app1.extend_from_slice(&1u32.to_le_bytes());
    app1.extend_from_slice(&orientation.to_le_bytes());
    app1.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
    out.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&app1);
    out.extend_from_slice(&base[2..]);
    out
}

fn gif(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = image::codecs::gif::GifEncoder::new(&mut out);
        let frame = image::RgbaImage::from_raw(w, h, samples(w, h, 4, 1)).unwrap();
        enc.encode_frame(image::Frame::new(frame)).unwrap();
    }
    out
}

fn webp(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    encode(
        image::codecs::webp::WebPEncoder::new_lossless(&mut out),
        &samples(w, h, 4, 1),
        w,
        h,
        ExtendedColorType::Rgba8,
    );
    out
}

fn bmp(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    encode(
        image::codecs::bmp::BmpEncoder::new(&mut out),
        &samples(w, h, 3, 1),
        w,
        h,
        ExtendedColorType::Rgb8,
    );
    out
}

fn describe(r: &surgicalfs_mcp::errors::SurgicalResult<MediaReply>) -> String {
    match r {
        Ok(MediaReply::Image { meta, image }) => format!(
            "ok {meta} -> {}",
            image.as_ref().map_or("no picture".to_string(), |i| format!(
                "{} {} bytes",
                i.mime,
                i.data.len()
            ))
        ),
        Ok(MediaReply::Text(t)) => format!("ok text {} bytes", t.len()),
        Err(e) => format!("error {:?}: {}", e.0.code, e.0.message),
    }
}

fn check_reservations(w: u32, h: u32, all_variants: bool) {
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("png rgba16", png(w, h, ExtendedColorType::Rgba16, 4, 2)),
        ("png rgb8", png(w, h, ExtendedColorType::Rgb8, 3, 1)),
        ("png l8", png(w, h, ExtendedColorType::L8, 1, 1)),
        ("png la16", png(w, h, ExtendedColorType::La16, 2, 2)),
        ("jpeg", jpeg(w, h)),
        ("jpeg exif6", jpeg_oriented(w, h, 6)),
        ("jpeg exif3", jpeg_oriented(w, h, 3)),
        ("gif", gif(w / 2, h / 2)),
        ("webp lossless", webp(w, h)),
        ("bmp", bmp(w, h)),
        ("png noise", noise_png(w, h)),
    ];
    // A tight output budget forces the JPEG rescale attempts.
    let mut tight = opts(Some(4096), false, None);
    tight.output_budget = 16_384;
    let mut variants: Vec<(&str, ImageOptions)> = vec![
        ("default", opts(None, false, None)),
        ("max 64", opts(Some(64), false, None)),
        (
            "crop small",
            opts(Some(4096), false, Some((10, 10, 200, 100))),
        ),
        ("tight budget", tight),
    ];
    if all_variants {
        variants.push(("max 4096", opts(Some(4096), false, None)));
        variants.push(("max 300", opts(Some(300), false, None)));
        variants.push(("crop", opts(None, false, Some((100, 50, 900, 700)))));
    }
    let mut worst_ratio = 0f64;
    for (name, bytes) in &inputs {
        for (variant, o) in &variants {
            let reserved = media::planned_reservation(bytes, o).unwrap().unwrap();
            let (r, peak) = measure(|| media::reply_from_bytes(bytes, None, o));
            let fits_error = matches!(&r, Err(e) if e.0.message.contains("output budget"));
            assert!(
                r.is_ok() || (*variant == "tight budget" && fits_error),
                "{name}/{variant}: {}",
                describe(&r)
            );
            drop(r);
            assert!(
                peak <= reserved,
                "{name}/{variant}: peak {peak} > reserved {reserved}"
            );
            worst_ratio = worst_ratio.max(peak as f64 / reserved as f64);
        }
    }
    eprintln!("{w}x{h}: worst peak/reservation ratio {worst_ratio:.2}");
}

#[test]
fn an_image_call_never_allocates_more_than_it_reserved() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    check_reservations(400, 300, false);
}

/// The same at a size where pixel costs dwarf the fixed allowance, with every
/// pipeline path (slow in a debug build).
#[test]
#[ignore = "slow in a debug build; run by hand"]
fn an_image_call_never_allocates_more_than_it_reserved_large() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    check_reservations(1_600, 1_200, true);
}

/// The 35-byte GIF and the iCCP inflate bomb: tiny files that used to allocate
/// hundreds of megabytes.
#[test]
fn the_reviewers_small_hostile_images_stay_small() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    // 1x1 screen, first frame 65 535 x 2 000.
    let mut g = b"GIF89a".to_vec();
    g.extend_from_slice(&[
        1, 0, 1, 0, 0x80, 0, 0, 0, 0, 0, 255, 255, 255, 0x2C, 0, 0, 0, 0,
    ]);
    g.extend_from_slice(&65_535u16.to_le_bytes());
    g.extend_from_slice(&2_000u16.to_le_bytes());
    g.extend_from_slice(&[0, 2, 2, 0x4C, 0x01, 0, 0x3B]);
    assert_eq!(g.len(), 35);
    for info in [false, true] {
        let (r, peak) = measure(|| media::reply_from_bytes(&g, None, &opts(None, info, None)));
        assert!(r.is_err());
        assert!(peak < 32 * MIB, "GIF info_only={info}: {} MiB", peak / MIB);
    }

    // A 1x1 PNG whose iCCP profile inflates to 64 MiB (twice the bound asserted;
    // the reviewer's was 600 MiB, which changes nothing once the chunk is dropped).
    let bomb = iccp_bomb(260_000);
    let (r, peak) = measure(|| media::reply_from_bytes(&bomb, None, &opts(None, false, None)));
    assert!(r.is_ok(), "{}", describe(&r));
    assert!(peak < 32 * MIB, "iCCP bomb: {} MiB", peak / MIB);
    let (r, peak) = measure(|| media::reply_from_bytes(&bomb, None, &opts(None, true, None)));
    assert!(r.is_ok());
    // info_only: the sanitised copy is a few hundred bytes; the measure includes
    // nothing proportional to the profile.
    assert!(peak < 4 * MIB, "iCCP bomb info_only: {} MiB", peak / MIB);
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    c ^ 0xFFFF_FFFF
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut v = (data.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(kind);
    v.extend_from_slice(data);
    let mut c = kind.to_vec();
    c.extend_from_slice(data);
    v.extend_from_slice(&crc32(&c).to_be_bytes());
    v
}

/// zlib stream of `1 + 258 * k` zeros (fixed Huffman, hand-built).
fn zlib_zeros(k: usize) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let (mut acc, mut n) = (0u32, 0u32);
    let mut put = |out: &mut Vec<u8>, code: u32, bits: u32, msb_first: bool| {
        for i in 0..bits {
            let bit = if msb_first {
                (code >> (bits - 1 - i)) & 1
            } else {
                (code >> i) & 1
            };
            acc |= bit << n;
            n += 1;
            if n == 8 {
                out.push(acc as u8);
                acc = 0;
                n = 0;
            }
        }
    };
    put(&mut out, 1, 1, false);
    put(&mut out, 1, 2, false);
    put(&mut out, 0x30, 8, true);
    for _ in 0..k {
        put(&mut out, 0xC5, 8, true);
        put(&mut out, 0, 5, true);
    }
    put(&mut out, 0, 7, true);
    if n > 0 {
        out.push(acc as u8);
    }
    let len = 1 + 258 * k as u64;
    out.extend_from_slice(&((((len % 65_521) as u32) << 16) | 1).to_be_bytes());
    out
}

fn iccp_bomb(k: usize) -> Vec<u8> {
    let base = png(1, 1, ExtendedColorType::Rgb8, 3, 1);
    let mut data = b"icc\0\0".to_vec();
    data.extend_from_slice(&zlib_zeros(k));
    let mut out = base[..33].to_vec();
    out.extend_from_slice(&png_chunk(b"iCCP", &data));
    out.extend_from_slice(&base[33..]);
    out
}

// ─── The report's worst-case table (run by hand) ─────────────────────────────

fn flat_png(w: u32, h: u32, ct: ExtendedColorType, bpp: usize) -> Vec<u8> {
    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
    let mut out = Vec::new();
    PngEncoder::new_with_quality(&mut out, CompressionType::Fast, FilterType::NoFilter)
        .write_image(&vec![0u8; w as usize * h as usize * bpp], w, h, ct)
        .unwrap();
    out
}

/// The table runs in a DEBUG build, many times slower than the service: give the
/// image rows a generous deadline so the whole pipeline is measured. (The deck
/// tools keep their real 30 s deadline.)
fn long() -> surgicalfs_mcp::tools::workguard::Deadline {
    surgicalfs_mcp::tools::workguard::Deadline::after(std::time::Duration::from_secs(3_600))
}

fn row(label: &str, f: impl FnOnce() -> String) {
    let t = std::time::Instant::now();
    let (summary, peak) = measure(f);
    eprintln!(
        "| {label} | {:.1} MiB | {:.2} s | {summary} |",
        peak as f64 / MIB as f64,
        t.elapsed().as_secs_f64()
    );
}

#[test]
#[ignore = "slow: builds the reviewer's full-size inputs; run by hand for the report"]
fn worst_case_table() {
    use surgicalfs_mcp::config::Config;
    use surgicalfs_mcp::pathguard::PathGuard;
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let dir = std::env::temp_dir().join(format!("sfs-bounds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let guard = PathGuard::new(&[dir.to_string_lossy().to_string()], false, 5_242_880).unwrap();
    let cfg = Config::from_directories(vec![dir.to_string_lossy().to_string()]).unwrap();
    let full = Some((0, 0, u32::MAX, u32::MAX));

    eprintln!("| input | peak heap | time (debug build) | result |");
    eprintln!("|---|---|---|---|");
    let rgba16 = flat_png(7071, 7071, ExtendedColorType::Rgba16, 8);
    for (label, o) in [
        ("PNG RGBA16 7071^2, default", opts(None, false, None)),
        (
            "PNG RGBA16 7071^2, max_dimension 4096",
            opts(Some(4096), false, None),
        ),
        (
            "PNG RGBA16 7071^2, max_dimension 4096 + full crop",
            opts(Some(4096), false, full),
        ),
        ("PNG RGBA16 7071^2, info_only", opts(None, true, None)),
    ] {
        let reserved = media::planned_reservation(&rgba16, &o).unwrap();
        row(
            &format!("{label} (reserves {:?} MiB)", reserved.map(|r| r / MIB)),
            || describe(&media::reply_with_deadline(&rgba16, None, &o, long())),
        );
    }
    drop(rgba16);
    let l8 = flat_png(20_000, 2_500, ExtendedColorType::L8, 1);
    row("PNG L8 20000x2500, max_dimension 4096", || {
        describe(&media::reply_with_deadline(
            &l8,
            None,
            &opts(Some(4096), false, None),
            long(),
        ))
    });
    drop(l8);
    let mut n = noise(99);
    let raw: Vec<u8> = (0..6000usize * 6000 * 3).map(|_| n()).collect();
    let mut noisy = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut noisy, 5)
        .write_image(&raw, 6000, 6000, ExtendedColorType::Rgb8)
        .unwrap();
    drop(raw);
    for (label, o) in [
        ("noise JPEG 6000^2 (q5), default", opts(None, false, None)),
        (
            "noise JPEG 6000^2 (q5), max_dimension 4096",
            opts(Some(4096), false, None),
        ),
    ] {
        row(&format!("{label} ({} KB file)", noisy.len() / 1024), || {
            describe(&media::reply_with_deadline(&noisy, None, &o, long()))
        });
    }
    drop(noisy);

    // Archives: the EOCD bomb (50 000 headers, 200 fake end records).
    let mut bomb = Vec::new();
    bomb.extend_from_slice(b"PK\x03\x04");
    bomb.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bomb.extend_from_slice(&[0; 16]);
    let cd_off = bomb.len() as u32;
    for _ in 0..50_000 {
        bomb.extend_from_slice(b"PK\x01\x02");
        bomb.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bomb.extend_from_slice(&[0; 12]);
        bomb.extend_from_slice(&1u16.to_le_bytes());
        bomb.extend_from_slice(&[0; 16]);
        bomb.push(b'a');
    }
    let cd_size = bomb.len() as u32 - cd_off;
    for _ in 0..200 {
        bomb.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        bomb.extend_from_slice(&50_001u16.to_le_bytes());
        bomb.extend_from_slice(&50_001u16.to_le_bytes());
        bomb.extend_from_slice(&cd_size.to_le_bytes());
        bomb.extend_from_slice(&cd_off.to_le_bytes());
        bomb.extend_from_slice(&[0, 0]);
    }
    for ext in ["pptx", "xlsx", "docx"] {
        let p = dir.join(format!("bomb.{ext}"));
        std::fs::write(&p, &bomb).unwrap();
        let ps = p.to_string_lossy().to_string();
        row(
            &format!("EOCD bomb as .{ext} ({} KB)", bomb.len() / 1024),
            || match ext {
                "pptx" => format!(
                    "{:?}",
                    surgicalfs_mcp::tools::pptx::pptx_info(&guard, &cfg, &ps, None, None)
                        .map_err(|e| e.0.message)
                ),
                "xlsx" => format!(
                    "{:?}",
                    surgicalfs_mcp::tools::spreadsheet::xlsx_info(&guard, &ps)
                        .map_err(|e| e.0.message)
                ),
                _ => format!(
                    "{:?}",
                    surgicalfs_mcp::tools::document::docx_extract(&guard, &ps, None, None)
                        .map_err(|e| e.0.message)
                ),
            },
        );
    }

    // Workbooks and documents that pass the 5 MiB default.
    let zip_with = |entries: &[(&str, Vec<u8>)]| {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            w.start_file(*name, o).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    };
    let wb = |cells: &str, extra: Vec<(&str, Vec<u8>)>| {
        let mut e: Vec<(&str, Vec<u8>)> = vec![
            ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>"#.to_vec()),
            ("xl/_rels/workbook.xml.rels", br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#.to_vec()),
            ("xl/worksheets/sheet1.xml", format!(r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{cells}</sheetData></worksheet>"#).into_bytes()),
        ];
        e.extend(extra);
        zip_with(&e)
    };
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "two-cell A1/XFD1048576 workbook",
            "xlsx",
            wb(
                r#"<row r="1"><c r="A1"><v>1</v></c></row><row r="1048576"><c r="XFD1048576"><v>2</v></c></row>"#,
                vec![],
            ),
        ),
        (
            "workbook, sharedStrings inflating to 300 MiB",
            "xlsx",
            wb(
                r#"<row r="1"><c r="A1"><v>1</v></c></row>"#,
                vec![("xl/sharedStrings.xml", vec![b' '; 300 << 20])],
            ),
        ),
        (
            "workbook, 50 000 rows x 20 numbers",
            "xlsx",
            wb(
                &(1..=50_000)
                    .map(|r| {
                        format!(
                            "<row r=\"{r}\">{}</row>",
                            (0..20)
                                .map(|c| format!(
                                    "<c r=\"{}{r}\"><v>{}</v></c>",
                                    (b'A' + c) as char,
                                    r * 7 + c as u32
                                ))
                                .collect::<String>()
                        )
                    })
                    .collect::<String>(),
                vec![],
            ),
        ),
        (
            "docx, document.xml inflating to 300 MiB",
            "docx",
            zip_with(&[("word/document.xml", vec![b' '; 300 << 20])]),
        ),
        (
            "docx, document.xml of 60 MiB of text runs",
            "docx",
            zip_with(&[("word/document.xml", {
                let mut d = b"<w:document><w:body>".to_vec();
                while d.len() < 60 << 20 {
                    d.extend_from_slice(
                        b"<w:p><w:r><w:t>Lorem ipsum dolor sit amet</w:t></w:r></w:p>",
                    );
                }
                d.extend_from_slice(b"</w:body></w:document>");
                d
            })]),
        ),
    ];
    for (label, ext, bytes) in cases {
        let p = dir.join(format!("case.{ext}"));
        std::fs::write(&p, &bytes).unwrap();
        let ps = p.to_string_lossy().to_string();
        row(&format!("{label} ({} KB)", bytes.len() / 1024), || {
            if ext == "xlsx" {
                surgicalfs_mcp::tools::spreadsheet::xlsx_info(&guard, &ps)
                    .map(|v| format!("ok {}", v["sheets"]))
                    .unwrap_or_else(|e| e.0.message)
            } else {
                surgicalfs_mcp::tools::document::docx_extract(&guard, &ps, None, None)
                    .map(|v| format!("ok total_chars {}", v["total_chars"]))
                    .unwrap_or_else(|e| e.0.message)
            }
        });
    }

    // A deck of 4 slides, each 10 MiB of XML with ~470 000 picture references over
    // 5 000 distinct pictures (the reviewer's quadratic-bookkeeping deck, sized to
    // pass the 5 MiB default).
    let deck = blip_deck(5_000, 4, 10 * 1024 * 1024);
    let p = dir.join("blips.pptx");
    std::fs::write(&p, &deck).unwrap();
    let ps = p.to_string_lossy().to_string();
    row(
        &format!("blip deck ({} KB), pptx_info", deck.len() / 1024),
        || {
            let r = surgicalfs_mcp::tools::pptx::pptx_info(&guard, &cfg, &ps, None, None);
            r.map(|s| format!("ok {} bytes", s.len()))
                .unwrap_or_else(|e| e.0.message)
        },
    );
    row("blip deck, pptx_extract", || {
        let r = surgicalfs_mcp::tools::pptx::pptx_extract(&guard, &cfg, &ps, &Default::default());
        r.map(|s| {
            format!(
                "ok {} bytes, valid JSON: {}",
                s.len(),
                serde_json::from_str::<serde_json::Value>(&s).is_ok()
            )
        })
        .unwrap_or_else(|e| e.0.message)
    });
    row("blip deck, pptx_image", || {
        let r = surgicalfs_mcp::tools::pptx::pptx_image(
            &guard,
            &cfg,
            &ps,
            "i1.png",
            None,
            CropArgs::default(),
        );
        describe(&r)
    });
    round2_rows(&dir, &guard);
    let _ = std::fs::remove_dir_all(&dir);
}

fn blip_deck(distinct: usize, slides: usize, target_xml: usize) -> Vec<u8> {
    const P_NS: &str = r#"xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main""#;
    const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let rels = |items: &[(String, String, String)]| {
        let body: String = items
            .iter()
            .map(|(id, ty, t)| {
                format!(r#"<Relationship Id="{id}" Type="{REL}/{ty}" Target="{t}"/>"#)
            })
            .collect();
        format!(
            r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{body}</Relationships>"#
        )
    };
    let ids: String = (0..slides)
        .map(|i| format!(r#"<p:sldId id="{}" r:id="rId{}"/>"#, 256 + i, 100 + i))
        .collect();
    let mut parts: Vec<(String, Vec<u8>)> = vec![
        (
            "ppt/presentation.xml".into(),
            format!(r#"<?xml version="1.0"?><p:presentation {P_NS}><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"#).into_bytes(),
        ),
        (
            "ppt/_rels/presentation.xml.rels".into(),
            rels(&(0..slides)
                .map(|i| (format!("rId{}", 100 + i), "slide".into(), format!("slides/slide{}.xml", i + 1)))
                .collect::<Vec<_>>())
            .into_bytes(),
        ),
    ];
    let slide_rels = rels(
        &(0..distinct)
            .map(|k| {
                (
                    format!("r{k}"),
                    "image".into(),
                    format!("../media/i{k}.png"),
                )
            })
            .collect::<Vec<_>>(),
    );
    let mut xml = format!(r#"<?xml version="1.0"?><p:sld {P_NS}><p:cSld><p:spTree>"#).into_bytes();
    let tail = b"</p:spTree></p:cSld></p:sld>";
    let mut k = 0usize;
    loop {
        let b = format!(r#"<a:blip r:embed="r{}"/>"#, k % distinct);
        if xml.len() + b.len() + tail.len() > target_xml {
            break;
        }
        xml.extend_from_slice(b.as_bytes());
        k += 1;
    }
    xml.extend_from_slice(tail);
    for i in 0..slides {
        parts.push((format!("ppt/slides/slide{}.xml", i + 1), xml.clone()));
        parts.push((
            format!("ppt/slides/_rels/slide{}.xml.rels", i + 1),
            slide_rels.clone().into_bytes(),
        ));
    }
    for k in 0..distinct {
        parts.push((format!("ppt/media/i{k}.png"), vec![0u8]));
    }
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in &parts {
        w.start_file(name.as_str(), o).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

// ─── Spreadsheets and Word documents (round 2) ───────────────────────────────

const SML: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const RELNS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn zip_entries(parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (n, d) in parts {
        w.start_file(*n, o).unwrap();
        w.write_all(d).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// A workbook: one sheet part `rows` named by `sheet_entries` sheet entries,
/// plus extra parts.
fn wb(rows: &str, sheet_entries: usize, extra: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let list: String = (0..sheet_entries.max(1))
        .map(|i| format!(r#"<sheet name="S{i}" sheetId="{}" r:id="rId1"/>"#, i + 1))
        .collect();
    let mut parts: Vec<(&str, Vec<u8>)> = vec![
        (
            "xl/workbook.xml",
            format!(r#"<?xml version="1.0"?><workbook xmlns="{SML}" xmlns:r="{RELNS}"><sheets>{list}</sheets></workbook>"#).into_bytes(),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            format!(r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{RELNS}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{RELNS}/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#).into_bytes(),
        ),
        (
            "xl/worksheets/sheet1.xml",
            format!(r#"<?xml version="1.0"?><worksheet xmlns="{SML}"><sheetData>{rows}</sheetData></worksheet>"#).into_bytes(),
        ),
    ];
    parts.extend(extra);
    zip_entries(&parts)
}

fn sst(body: &str, repeat: usize) -> Vec<u8> {
    let mut s = format!(r#"<?xml version="1.0"?><sst xmlns="{SML}">"#);
    s.push_str(&body.repeat(repeat));
    s.push_str("</sst>");
    s.into_bytes()
}

/// Shapes that maximise memory per byte of the parts loaded at open, each with
/// about `kib` KiB of open-time XML.
fn open_part_shapes(kib: usize) -> Vec<(String, Vec<u8>)> {
    let n = |unit: usize| (kib << 10) / unit;
    let cell = r#"<row r="1"><c r="A1"><v>1</v></c></row>"#;
    vec![
        (
            "sst: tiny strings".into(),
            wb(cell, 1, vec![("xl/sharedStrings.xml", sst("<si><t>a</t></si>", n(17)))]),
        ),
        (
            "sst: empty strings".into(),
            wb(cell, 1, vec![("xl/sharedStrings.xml", sst("<si></si>", n(9)))]),
        ),
        (
            "sst: rich runs".into(),
            wb(
                cell,
                1,
                vec![(
                    "xl/sharedStrings.xml",
                    sst("<si><r><t>a</t></r><r><t>b</t></r></si>", n(40)),
                )],
            ),
        ),
        (
            "sst: 3 MiB strings".into(),
            wb(
                cell,
                1,
                vec![(
                    "xl/sharedStrings.xml",
                    sst(
                        &format!("<si><t>{}</t></si>", "w".repeat(3 << 20)),
                        (kib / 3072).max(1),
                    ),
                )],
            ),
        ),
        (
            "styles: many formats".into(),
            wb(
                cell,
                1,
                vec![(
                    "xl/styles.xml",
                    format!(
                        r#"<?xml version="1.0"?><styleSheet xmlns="{SML}"><numFmts>{}</numFmts><cellXfs>{}</cellXfs></styleSheet>"#,
                        r#"<numFmt numFmtId="200" formatCode="0.00"/>"#.repeat(n(80)),
                        r#"<xf numFmtId="200"/>"#.repeat(n(40))
                    )
                    .into_bytes(),
                )],
            ),
        ),
        (
            "workbook: many sheet entries".into(),
            wb(cell, n(48), vec![("xl/sharedStrings.xml", sst("<si><t>x</t></si>", 1))]),
        ),
    ]
}

fn put(dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().to_string()
}

fn sheet_dir(tag: &str) -> (std::path::PathBuf, surgicalfs_mcp::pathguard::PathGuard) {
    let dir = std::env::temp_dir().join(format!("sfs-bounds-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let g = surgicalfs_mcp::pathguard::PathGuard::new(
        &[dir.to_string_lossy().to_string()],
        false,
        5_242_880,
    )
    .unwrap();
    (dir, g)
}

type Call<'a> = Box<dyn Fn() -> Result<usize, String> + 'a>;

/// Every spreadsheet call's peak stays within the work memory it reserved.
fn check_sheet_reservations(kib: usize, print: bool) {
    use surgicalfs_mcp::tools::spreadsheet as ss;
    let (dir, g) = sheet_dir(&format!("open{kib}"));
    let grid: String = (1..=300)
        .map(|r| {
            let cells: String = (0..20u8)
                .map(|c| {
                    format!(
                        r#"<c r="{}{r}" t="s"><v>{}</v></c>"#,
                        (b'A' + c) as char,
                        r % 50
                    )
                })
                .collect();
            format!(r#"<row r="{r}">{cells}</row>"#)
        })
        .collect();
    let strings: String = (0..50)
        .map(|i| format!("<si><t>label {i} {}</t></si>", "z".repeat(200)))
        .collect();
    let mut cases = open_part_shapes(kib);
    cases.push((
        "ordinary 300 x 20, shared strings".into(),
        wb(&grid, 3, vec![("xl/sharedStrings.xml", sst(&strings, 1))]),
    ));
    // One event just under the 4 MiB value cap: a comment and a CDATA section
    // (with a '<' every 64 KiB) in the sheet data; a cell value and an inline
    // string the library joins from many pieces.
    let under = format!("{}<", "a".repeat((64 << 10) - 1)).repeat(63);
    let cell = r#"<row r="1"><c r="A1"><v>1</v></c></row>"#;
    let pieces = format!("{}<!---->", "b".repeat((64 << 10) - 7)).repeat(63);
    let runs = format!("<r><t>{}</t></r>", "c".repeat((64 << 10) - 20)).repeat(63);
    for (label, rows) in [
        (
            "comment just under the value cap",
            format!("<!--{under}-->{cell}"),
        ),
        (
            "CDATA just under the value cap",
            format!("<![CDATA[{under}]]>{cell}"),
        ),
        (
            "cell value in pieces just under the cap",
            format!(r#"<row r="1"><c r="A1" t="str"><v>{pieces}</v></c></row>"#),
        ),
        (
            "inline string in runs just under the cap",
            format!(r#"<row r="1"><c r="A1" t="inlineStr"><is>{runs}</is></c></row>"#),
        ),
    ] {
        cases.push((label.into(), wb(&rows, 1, vec![])));
    }
    for (label, bytes) in cases {
        let path = put(&dir, "case.xlsx", &bytes);
        let reserved = ss::planned_reservation(std::path::Path::new(&path))
            .unwrap()
            .unwrap();
        let calls: [(&str, Call<'_>); 3] = [
            (
                "info",
                Box::new(|| {
                    ss::xlsx_info(&g, &path)
                        .map(|v| v.to_string().len())
                        .map_err(|e| e.0.message)
                }),
            ),
            (
                "read",
                Box::new(|| {
                    ss::xlsx_read(&g, &path, Some("S0".into()), Some("A1:T300".into()))
                        .map(|v| v.to_string().len())
                        .map_err(|e| e.0.message)
                }),
            ),
            (
                "query",
                Box::new(|| {
                    ss::xlsx_query(&g, &path, Some("S0".into()), "a", None, Some(1000))
                        .map(|v| v.to_string().len())
                        .map_err(|e| e.0.message)
                }),
            ),
        ];
        for (tool, f) in calls {
            let (r, peak) = measure(f);
            assert!(r.is_ok(), "{label}/{tool}: {r:?}");
            if print {
                eprintln!(
                    "| {label} / {tool} | {} KB file | peak {:.1} MiB | reserved {:.1} MiB |",
                    bytes.len() / 1024,
                    peak as f64 / MIB as f64,
                    reserved as f64 / MIB as f64
                );
            }
            assert!(
                peak <= reserved,
                "{label}/{tool}: peak {peak} > reserved {reserved}"
            );
        }
    }
    // The reviewer's value-measure shapes (S4), at 5 MiB: refused by the
    // preflight, which stops reading at the cap, so a call holds little more
    // than the file's bytes.
    let over = format!("{}<", "a".repeat((1 << 20) - 1)).repeat(5);
    for (label, rows) in [
        ("comment over the cap", format!("<!--{over}-->{cell}")),
        ("CDATA over the cap", format!("<![CDATA[{over}]]>{cell}")),
        ("PI over the cap", format!("<?x {over}?>{cell}")),
        ("DOCTYPE over the cap", format!("{cell}<!DOCTYPE{over}>")),
    ] {
        let bytes = wb(&rows, 1, vec![]);
        let path = put(&dir, "over.xlsx", &bytes);
        let t = std::time::Instant::now();
        let (r, peak) = measure(|| ss::xlsx_info(&g, &path));
        let msg = r.expect_err(label).0.message;
        assert!(
            msg.contains("single value larger than 4 MiB"),
            "{label}: {msg}"
        );
        let bound = bytes.len() as u64 + 2 * MIB;
        assert!(peak <= bound, "{label}: peak {peak} > {bound}");
        if print {
            eprintln!(
                "| {label} / info | {} KB file | peak {:.1} MiB | refused in {:?} |",
                bytes.len() / 1024,
                peak as f64 / MIB as f64,
                t.elapsed()
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_spreadsheet_call_never_allocates_more_than_it_reserved() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    check_sheet_reservations(256, false);
}

#[test]
#[ignore = "slow in a debug build; run by hand (prints the open-time measurements)"]
fn spreadsheet_open_multiplier() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    check_sheet_reservations(16 << 10, true);
}

/// The reviewer's shared-string amplifier (the 9.5 KB variant: one 8 MiB string
/// used by 40 cells) is refused, cheaply.
#[test]
fn the_reviewers_shared_string_workbook_is_refused_cheaply() {
    use surgicalfs_mcp::tools::spreadsheet as ss;
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, g) = sheet_dir("sst");
    let row: String = (0..40u8)
        .map(|i| format!(r#"<c r="{}1" t="s"><v>0</v></c>"#, (b'A' + i % 26) as char))
        .collect();
    let bytes = wb(
        &format!(r#"<row r="1">{row}</row>"#),
        1,
        vec![(
            "xl/sharedStrings.xml",
            sst(&format!("<si><t>{}</t></si>", "a".repeat(8 << 20)), 1),
        )],
    );
    let path = put(&dir, "sst.xlsx", &bytes);
    let (r, peak) = measure(|| ss::xlsx_info(&g, &path));
    assert!(r.is_err());
    assert!(peak < 64 * MIB, "{} MiB", peak / MIB);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_docx_call_stays_within_its_reservation() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, g) = sheet_dir("docx");
    // Many paragraphs, and one long text run (the shape that used to copy the
    // run into the XML reader's event buffer).
    let mut paras = b"<w:document><w:body>".to_vec();
    while paras.len() < 4 << 20 {
        paras.extend_from_slice(b"<w:p><w:r><w:t>Lorem ipsum dolor sit amet</w:t></w:r></w:p>");
    }
    paras.extend_from_slice(b"</w:body></w:document>");
    let mut run = b"<w:document><w:body><w:p><w:r><w:t>".to_vec();
    run.resize(run.len() + (4 << 20), b'a');
    run.extend_from_slice(b"</w:t></w:r></w:p></w:body></w:document>");
    for (label, x) in [("paragraphs", paras), ("one run", run)] {
        let reserved = 2 * x.len() as u64 + 4 * MIB;
        let path = put(&dir, "d.docx", &zip_entries(&[("word/document.xml", x)]));
        let (r, peak) = measure(|| {
            surgicalfs_mcp::tools::document::docx_extract(&g, &path, Some(u32::MAX), None)
                .map(|v| v.to_string().len())
        });
        assert!(r.is_ok());
        assert!(
            peak <= reserved,
            "{label}: peak {} KiB > reserved {} KiB",
            peak >> 10,
            reserved >> 10
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Round-2 rows of the worst-case table: spreadsheets, Word documents, legacy.
fn round2_rows(dir: &std::path::Path, guard: &surgicalfs_mcp::pathguard::PathGuard) {
    use surgicalfs_mcp::tools::{document, spreadsheet as ss};
    let js = |r: surgicalfs_mcp::errors::SurgicalResult<serde_json::Value>| match r {
        Ok(v) => {
            let s = v.to_string();
            format!("ok {} bytes", s.len())
        }
        Err(e) => format!(
            "{:?}: {}",
            e.0.code,
            e.0.message.chars().take(110).collect::<String>()
        ),
    };
    // The reviewer's shared-string file: one 100 MiB string, 100 cells (103 KB).
    let first_row: String = (0..100u32)
        .map(|i| {
            format!(
                r#"<c r="{}{}1" t="s"><v>0</v></c>"#,
                (b'A' + (i / 26) as u8) as char,
                (b'A' + (i % 26) as u8) as char
            )
        })
        .collect();
    let bytes = wb(
        &format!(r#"<row r="1">{first_row}</row>"#),
        1,
        vec![(
            "xl/sharedStrings.xml",
            sst(&format!("<si><t>{}</t></si>", "a".repeat(100 << 20)), 1),
        )],
    );
    let p = put(dir, "sst100.xlsx", &bytes);
    row(
        &format!(
            "xlsx 100 MiB shared string x 100 cells ({} KB), xlsx_info",
            bytes.len() / 1024
        ),
        || js(ss::xlsx_info(guard, &p)),
    );
    drop(bytes);
    // 20 sheet entries -> one 1000 x 1000 part.
    let side = 1000;
    let cells: String = std::iter::repeat_n("<c><v>1</v></c>", side).collect();
    let rows: String = (0..side).map(|_| format!("<row>{cells}</row>")).collect();
    let bytes = wb(&rows, 20, vec![]);
    let p = put(dir, "many.xlsx", &bytes);
    row(
        &format!(
            "xlsx 20 entries -> one 1000^2 part ({} KB), xlsx_info",
            bytes.len() / 1024
        ),
        || js(ss::xlsx_info(guard, &p)),
    );
    // 5M numeric cells (2236^2).
    let side = 2236;
    let cells: String = std::iter::repeat_n("<c><v>1</v></c>", side).collect();
    let rows: String = (0..side).map(|_| format!("<row>{cells}</row>")).collect();
    let bytes = wb(&rows, 1, vec![]);
    drop(rows);
    let p = put(dir, "cells5m.xlsx", &bytes);
    let reserved = ss::planned_reservation(std::path::Path::new(&p))
        .unwrap()
        .unwrap_or(0);
    row(
        &format!(
            "xlsx 5M cells ({} KB, reserves {} MiB), xlsx_info",
            bytes.len() / 1024,
            reserved / MIB
        ),
        || js(ss::xlsx_info(guard, &p)),
    );
    row("xlsx 5M cells, xlsx_read default window", || {
        js(ss::xlsx_read(guard, &p, None, None))
    });
    row("xlsx 5M cells, xlsx_read A1:XFD1048576", || {
        js(ss::xlsx_read(guard, &p, None, Some("A1:XFD1048576".into())))
    });
    row("xlsx 5M cells, xlsx_query (no match)", || {
        js(ss::xlsx_query(guard, &p, None, "zzz", None, None))
    });
    row("xlsx 5M cells, xlsx_query \"1\" max 1000", || {
        js(ss::xlsx_query(guard, &p, None, "1", None, Some(1000)))
    });
    // The reviewer's ordinary 50 000-row workbook: new code vs the library's
    // dense grid (what the original tool did).
    let mut strings = String::new();
    for k in 0..1000 {
        strings.push_str(&format!("<si><t>label {k}</t></si>"));
    }
    let rows: String = (1..=50_000)
        .map(|r| {
            let mut s = format!(r#"<row r="{r}"><c r="A{r}" t="s"><v>{}</v></c>"#, r % 1000);
            for c in 1..8u8 {
                s.push_str(&format!(
                    r#"<c r="{}{r}"><v>{}.5</v></c>"#,
                    (b'A' + c) as char,
                    r * u32::from(c)
                ));
            }
            s.push_str("</row>");
            s
        })
        .collect();
    let bytes = wb(&rows, 1, vec![("xl/sharedStrings.xml", sst(&strings, 1))]);
    let p = put(dir, "wb50k.xlsx", &bytes);
    row(
        &format!(
            "xlsx 50 000 x 8 ordinary ({} KB), xlsx_info (new)",
            bytes.len() / 1024
        ),
        || js(ss::xlsx_info(guard, &p)),
    );
    row(
        "xlsx 50 000 x 8 ordinary, original (open + dense grid)",
        || {
            use calamine::Reader;
            let mut w = calamine::open_workbook_auto(&p).unwrap();
            let names = w.sheet_names().to_vec();
            let r = w.worksheet_range(&names[0]).unwrap();
            format!("{:?}", r.get_size())
        },
    );
    row("xlsx 50 000 x 8 ordinary, xlsx_read default", || {
        js(ss::xlsx_read(guard, &p, None, None))
    });
    // Word: 64 MiB in one text run, and 64 MiB of tiny paragraphs.
    let mut x = String::from(r#"<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>"#);
    x.push_str(&"a".repeat((64 << 20) - 400));
    x.push_str("</w:t></w:r></w:p></w:body></w:document>");
    let bytes = zip_entries(&[("word/document.xml", x.into_bytes())]);
    let p = put(dir, "big.docx", &bytes);
    row(
        &format!(
            "docx 64 MiB single run ({} KB), default",
            bytes.len() / 1024
        ),
        || js(document::docx_extract(guard, &p, None, None)),
    );
    row("docx 64 MiB single run, max_chars=u32::MAX", || {
        js(document::docx_extract(guard, &p, Some(u32::MAX), None))
    });
    let mut x = String::from(r#"<w:document xmlns:w="w"><w:body>"#);
    while x.len() < (64 << 20) - 100 {
        x.push_str("<w:p><w:t>a</w:t></w:p>");
    }
    x.push_str("</w:body></w:document>");
    let bytes = zip_entries(&[("word/document.xml", x.into_bytes())]);
    let p = put(dir, "paras.docx", &bytes);
    row(
        &format!(
            "docx 64 MiB tiny paragraphs ({} KB), max_chars=u32::MAX",
            bytes.len() / 1024
        ),
        || js(document::docx_extract(guard, &p, Some(u32::MAX), None)),
    );
    // Legacy content with the key off.
    let mut xls = vec![0u8; 512];
    xls[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let p = put(dir, "evil.xls", &xls);
    row("xls (OLE2 header, 512 B), legacy off", || {
        js(ss::xlsx_info(guard, &p))
    });
    let ods = zip_entries(&[
        ("mimetype", b"application/vnd.oasis.opendocument.spreadsheet".to_vec()),
        ("content.xml", br#"<office:document-content><table:table-cell table:number-columns-repeated="1000000000"/></office:document-content>"#.to_vec()),
    ]);
    let p = put(dir, "evil.dat", &ods);
    row("ods bomb under .dat, legacy off", || {
        js(ss::xlsx_read(guard, &p, None, None))
    });
}

/// The incident input: `A1:XFD1048576` on a workbook whose data is B2:C3 costs no
/// more heap than reading exactly B2:C3 (the window is never allocated).
#[test]
fn a_whole_grid_window_allocates_nothing_in_proportion_to_it() {
    use surgicalfs_mcp::tools::spreadsheet as ss;
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, g) = sheet_dir("wholegrid");
    let cells = r#"<row r="2"><c r="B2"><v>1</v></c><c r="C2"><v>2</v></c></row><row r="3"><c r="B3"><v>3</v></c><c r="C3"><v>4</v></c></row>"#;
    let path = put(&dir, "tiny.xlsx", &wb(cells, 1, vec![]));
    let (small, base) = measure(|| ss::xlsx_read(&g, &path, None, Some("B2:C3".into())));
    let t = std::time::Instant::now();
    let (whole, peak) = measure(|| ss::xlsx_read(&g, &path, None, Some("A1:XFD1048576".into())));
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(whole.unwrap(), small.unwrap(), "clamped to the used range");
    assert!(
        peak < base + MIB,
        "peak {peak} vs {base} for the exact range: under 1 MiB more"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Part 9: an `.xlsb` sheet part whose record claims 40 MiB but holds 3 bytes
/// is let through the preflight with the claim reserved; the library allocates
/// the claim, fails, and the call's peak stays within its reservation.
#[test]
fn a_record_claim_past_its_part_stays_within_the_reservation() {
    use std::io::Read;
    use surgicalfs_mcp::tools::spreadsheet as ss;
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, g) = sheet_dir("overlong");
    let base = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/spreadsheets/tiny.xlsb"),
    )
    .unwrap();
    let len: u32 = 40 << 20;
    let part = vec![
        0x83,
        0x01,
        (len & 0x7F) as u8 | 0x80,
        ((len >> 7) & 0x7F) as u8 | 0x80,
        ((len >> 14) & 0x7F) as u8 | 0x80,
        ((len >> 21) & 0x7F) as u8,
        1,
        2,
        3,
    ];
    let mut src = zip::ZipArchive::new(Cursor::new(base)).unwrap();
    let mut parts = Vec::new();
    for i in 0..src.len() {
        let mut f = src.by_index(i).unwrap();
        let name = f.name().to_string();
        let mut data = Vec::new();
        f.read_to_end(&mut data).unwrap();
        if name == "xl/worksheets/sheet1.bin" {
            data = part.clone();
        }
        parts.push((name, data));
    }
    let refs: Vec<(&str, Vec<u8>)> = parts.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
    let path = put(&dir, "claim.xlsb", &zip_entries(&refs));
    let reserved = ss::planned_reservation(std::path::Path::new(&path))
        .unwrap()
        .unwrap();
    assert!(reserved >= 40 * MIB, "reserved {reserved}");
    let (r, peak) = measure(|| ss::xlsx_read(&g, &path, Some("Data".into()), None));
    let err = r.unwrap_err();
    assert!(
        err.0.message.contains("Cannot read sheet"),
        "{}",
        err.0.message
    );
    assert!(
        peak >= 40 * MIB,
        "the library did allocate the claim ({peak})"
    );
    assert!(peak <= reserved, "peak {peak} > reserved {reserved}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// S1, the reviewer's 1 275-byte workbook (cells A1 and ZZZZZZ1, column
/// 321 272 405): refused by all three tools in milliseconds, under 1 MiB of heap.
#[test]
fn a_cell_off_the_grid_is_refused_before_anything_is_sized_by_it() {
    use surgicalfs_mcp::tools::spreadsheet as ss;
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, g) = sheet_dir("offgrid");
    let bytes = wb(
        r#"<row r="1"><c r="A1" t="s"><v>0</v></c><c r="ZZZZZZ1"><v>1</v></c></row>"#,
        1,
        vec![("xl/sharedStrings.xml", sst("<si><t>x</t></si>", 1))],
    );
    let path = put(&dir, "wide.xlsx", &bytes);
    let calls: [(&str, Call<'_>); 3] = [
        (
            "info",
            Box::new(|| ss::xlsx_info(&g, &path).map(|_| 0).map_err(|e| e.0.message)),
        ),
        (
            "read",
            Box::new(|| {
                ss::xlsx_read(&g, &path, None, None)
                    .map(|_| 0)
                    .map_err(|e| e.0.message)
            }),
        ),
        (
            "query",
            Box::new(|| {
                ss::xlsx_query(&g, &path, None, "x", None, None)
                    .map(|_| 0)
                    .map_err(|e| e.0.message)
            }),
        ),
    ];
    for (tool, f) in calls {
        let t = std::time::Instant::now();
        let (r, peak) = measure(f);
        let elapsed = t.elapsed();
        let msg = r.expect_err(tool);
        assert!(
            msg.contains("outside the spreadsheet grid"),
            "{tool}: {msg}"
        );
        assert!(peak < MIB, "{tool}: peak {peak} bytes");
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "{tool}: {elapsed:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "builds 64 MiB documents and a 5M-cell sheet; run by hand: cargo test --test resource_bounds worst_case_table_round2 -- --ignored --nocapture --test-threads=1"]
fn worst_case_table_round2() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, g) = sheet_dir("table2");
    eprintln!("| input | peak heap | time | result |");
    eprintln!("|---|---|---|---|");
    round2_rows(&dir, &g);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Round-3 rows: the reviewer's part-5 inputs at full size, with the
/// reservation each call makes (file bytes + the library's estimate).
fn round3_rows(dir: &std::path::Path, guard: &surgicalfs_mcp::pathguard::PathGuard) {
    use surgicalfs_mcp::tools::spreadsheet as ss;
    let js = |r: surgicalfs_mcp::errors::SurgicalResult<serde_json::Value>| match r {
        Ok(v) => format!("ok {} bytes", v.to_string().len()),
        Err(e) => format!(
            "{:?}: {}",
            e.0.code,
            e.0.message.chars().take(90).collect::<String>()
        ),
    };
    let reserves = |p: &str| match ss::planned_reservation(std::path::Path::new(p)) {
        Ok(Some(n)) => format!("reserves {:.1} MiB", n as f64 / MIB as f64),
        Ok(None) => "legacy".into(),
        Err(_) => "refused by the preflight".into(),
    };
    // S1: A1 + ZZZZZZ1.
    let bytes = wb(
        r#"<row r="1"><c r="A1" t="s"><v>0</v></c><c r="ZZZZZZ1"><v>1</v></c></row>"#,
        1,
        vec![("xl/sharedStrings.xml", sst("<si><t>x</t></si>", 1))],
    );
    let p = put(dir, "wide.xlsx", &bytes);
    let r = reserves(&p);
    row(
        &format!("S1 A1+ZZZZZZ1 ({} B, {r}), info", bytes.len()),
        || js(ss::xlsx_info(guard, &p)),
    );
    row("S1 A1+ZZZZZZ1, read default", || {
        js(ss::xlsx_read(guard, &p, None, None))
    });
    row("S1 A1+ZZZZZZ1, query \"x\"", || {
        js(ss::xlsx_query(guard, &p, None, "x", None, None))
    });
    // S3 and the round-2 shared-string shape: one 4 MiB string, 4 cells a row.
    let big = format!("<si><t>{}</t></si>", "a".repeat((4 << 20) - 64));
    let row4 = r#"<row><c t="s"><v>0</v></c><c t="s"><v>0</v></c><c t="s"><v>0</v></c><c t="s"><v>0</v></c></row>"#;
    for rows in [500usize, 1500] {
        let bytes = wb(
            &row4.repeat(rows),
            1,
            vec![("xl/sharedStrings.xml", sst(&big, 1))],
        );
        let p = put(dir, "sst4.xlsx", &bytes);
        let r = reserves(&p);
        let n = rows * 4;
        row(
            &format!(
                "4 MiB string x {n} cells ({} KB, {r}), info",
                bytes.len() / 1024
            ),
            || js(ss::xlsx_info(guard, &p)),
        );
        if rows == 500 {
            row(&format!("4 MiB string x {n} cells, read default"), || {
                js(ss::xlsx_read(guard, &p, None, None))
            });
            row(&format!("4 MiB string x {n} cells, read A1:D2"), || {
                js(ss::xlsx_read(guard, &p, None, Some("A1:D2".into())))
            });
        }
        row(&format!("4 MiB string x {n} cells, query \"ab\""), || {
            js(ss::xlsx_query(guard, &p, None, "ab", None, None))
        });
        row(
            &format!("4 MiB string x {n} cells, query regex max 1"),
            || {
                js(ss::xlsx_query(
                    guard,
                    &p,
                    None,
                    r"\p{L}{20}[0-9]",
                    Some(true),
                    Some(1),
                ))
            },
        );
    }
    drop(big);
    // S4: 120 MiB comment / CDATA / PI in the sheet data, a '<' every 1 MiB.
    let chunk = format!("{}<", "a".repeat((1 << 20) - 1));
    for (label, open, close) in [
        ("comment", "<!--", "-->"),
        ("CDATA", "<![CDATA[", "]]>"),
        ("PI", "<?x ", "?>"),
    ] {
        let mut body = String::with_capacity(121 << 20);
        body.push_str(open);
        for _ in 0..120 {
            body.push_str(&chunk);
        }
        body.push_str(close);
        body.push_str(r#"<row r="1"><c r="A1"><v>1</v></c></row>"#);
        let bytes = wb(
            &body,
            1,
            vec![("xl/sharedStrings.xml", sst("<si><t>x</t></si>", 1))],
        );
        drop(body);
        let p = put(dir, "measure.xlsx", &bytes);
        let r = reserves(&p);
        row(
            &format!("S4 120 MiB {label} ({} KB, {r}), info", bytes.len() / 1024),
            || js(ss::xlsx_info(guard, &p)),
        );
        row(&format!("S4 120 MiB {label}, read"), || {
            js(ss::xlsx_read(guard, &p, None, None))
        });
        row(&format!("S4 120 MiB {label}, query"), || {
            js(ss::xlsx_query(guard, &p, None, "1", None, None))
        });
    }
}

#[test]
#[ignore = "builds 120 MiB sheets and runs to the 30 s deadline; run by hand: cargo test --test resource_bounds worst_case_table_round3 -- --ignored --nocapture --test-threads=1"]
fn worst_case_table_round3() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let (dir, _) = sheet_dir("table3");
    // The size limit raised so the 120 MiB-inflating inputs reach the parser.
    let g = surgicalfs_mcp::pathguard::PathGuard::new(
        &[dir.to_string_lossy().to_string()],
        false,
        64 << 20,
    )
    .unwrap();
    eprintln!("| input | peak heap | time | result |");
    eprintln!("|---|---|---|---|");
    round3_rows(&dir, &g);
    let _ = std::fs::remove_dir_all(&dir);
}

/// N7, the reviewer's input: a 6000^2 noise JPEG (quality 5, ~4 MB) at
/// max_dimension 4096 comes back using at least half of the 600 KB budget, or at
/// the fitted size.
#[test]
#[ignore = "decodes a 36 MP JPEG (~150 MiB); run by hand: cargo test --test resource_bounds n7_reviewer_jpeg -- --ignored --nocapture --test-threads=1"]
fn n7_reviewer_jpeg() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let mut n = noise(99);
    let raw: Vec<u8> = (0..6000usize * 6000 * 3).map(|_| n()).collect();
    let mut jpg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpg, 5)
        .write_image(&raw, 6000, 6000, ExtendedColorType::Rgb8)
        .unwrap();
    drop(raw);
    let o = opts(Some(4096), false, None);
    let (r, peak) = measure(|| media::reply_with_deadline(&jpg, None, &o, long()));
    eprintln!(
        "| noise JPEG 6000^2 @4096 | peak {} MiB | {} |",
        peak / MIB,
        describe(&r)
    );
    let Ok(MediaReply::Image {
        meta,
        image: Some(img),
    }) = r
    else {
        panic!("{}", describe(&r))
    };
    let fitted = meta.contains("\"returned\":[4096,4096]");
    assert!(
        img.data.len() * 2 >= o.output_budget || fitted,
        "{meta}: {} bytes",
        img.data.len()
    );
}
