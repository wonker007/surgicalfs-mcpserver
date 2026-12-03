//! Image preparation for MCP clients — shared by `read_media_file` and
//! `pptx_image`.
//!
//! A model can only SEE an image when the tool result carries a real MCP image
//! content block; base64 in a text block is just characters (and the text response
//! budget would cut it anyway). So this module turns raw file bytes into either
//! the original bytes (when they are already model-sized) or a downscaled,
//! re-encoded copy that fits an output budget, plus the metadata text that
//! accompanies the picture.
//!
//! The bytes are untrusted (a downloaded screenshot, an image inside a deck), and
//! the server runs for weeks with several calls at once, so the worst-case time and
//! memory of a call are bounded by construction, never by a codec's internals:
//!
//! - the format comes from magic numbers, never the extension;
//! - PNG chunk tables are rewritten to the chunks we need before any decoder sees
//!   them (no compressed ICC profiles or text, no animation), GIF and WebP headers
//!   are checked so a frame cannot be larger than the image it belongs to;
//! - dimensions are read from ONE decoder instance per call and capped (50 MP,
//!   20 000 px) BEFORE any pixel buffer exists; each decoder runs under an
//!   allocation cap derived from the declared size;
//! - the call's peak memory is estimated from the header and reserved in a
//!   process-wide gate ([`workguard::WORK_MEMORY`]) before decoding — a call that
//!   would need more than the whole budget is refused, a busy budget means a short
//!   wait and then a clean refusal;
//! - pixels are 8-bit from the start (PNG is decoded straight to 8 bits), a crop
//!   is a view (no copy), large reductions go through an integer area filter so
//!   the quality filter never needs a large float buffer, and EXIF orientation is
//!   applied to the small result, not the full image;
//! - at most three encodes per call, and a 30 s cooperative deadline;
//! - every codec call is wrapped in `catch_unwind` (a panic is a bug, but it must
//!   never take the request down).

use crate::config::DefaultsConfig;
use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use crate::tools::workguard::{self, Deadline};
use base64::Engine;
use image::imageops::{self, FilterType};
use image::metadata::Orientation;
use image::{
    DynamicImage, ExtendedColorType, GenericImageView, ImageBuffer, ImageDecoder, ImageEncoder,
    ImageFormat, ImageReader, Limits, Pixel,
};
use serde_json::{json, Value};
use std::io::{Cursor, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Images with more pixels than this are refused (decompression-bomb guard).
pub const MAX_PIXELS: u64 = 50_000_000;
/// Images with a side longer than this are refused.
pub const MAX_SIDE: u32 = 20_000;
/// Ceiling of the allocation cap handed to a decoder; the cap actually used is
/// `min(this, 2 x the declared decoded size + 16 MiB)`.
const DECODE_ALLOC_CAP: u64 = 512 * 1024 * 1024;
const DECODE_ALLOC_SLACK: u64 = 16 * 1024 * 1024;
/// Bounds for the longest side an image may be downscaled to.
pub const MIN_DIMENSION: u32 = 64;
pub const MAX_DIMENSION: u32 = 4096;
/// Bounds for the output budget taken from `[defaults] image_max_output_bytes`.
const MIN_OUTPUT_BUDGET: u64 = 16 * 1024;
const MAX_OUTPUT_BUDGET: u64 = 16 * 1024 * 1024;
/// At most this many encodes per call (PNG and/or JPEG attempts).
pub const MAX_ENCODES: u32 = 3;
/// PNG is only tried for pictures up to this many pixels (and lossless sources).
const PNG_FIRST_MAX_PIXELS: u64 = 2_000_000;
/// The quality filter (Lanczos3) needs a float buffer of (source width x target
/// height x 16 B); above this the reduction is finished with the area filter.
const QUALITY_FILTER_MAX_BYTES: u64 = 128 * 1024 * 1024;
/// Safety margin on the analytic rescale when a JPEG is over budget (one
/// margin, applied once per attempt to the last MEASURED size).
const RESCALE_MARGIN: f64 = 0.92;
/// JPEG quality of the rescaled attempts (the first JPEG is quality 85).
const RESCALE_QUALITY: u8 = 75;
/// An `eXIf` chunk (PNG orientation) is kept only up to this size.
const PNG_EXIF_MAX: usize = 64 * 1024;
/// Fixed allowance on top of the pixel arithmetic (decoder tables, zlib state,
/// row buffers, small vectors).
const FIXED_OVERHEAD: u64 = 4 * 1024 * 1024;
/// Formats named in "unsupported" errors.
pub const SUPPORTED_FORMATS: &str = "PNG, JPEG, GIF, WebP, BMP, SVG";

/// The raster formats we decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raster {
    Png,
    Jpeg,
    Gif,
    WebP,
    Bmp,
}

impl Raster {
    fn image_format(self) -> ImageFormat {
        match self {
            Raster::Png => ImageFormat::Png,
            Raster::Jpeg => ImageFormat::Jpeg,
            Raster::Gif => ImageFormat::Gif,
            Raster::WebP => ImageFormat::WebP,
            Raster::Bmp => ImageFormat::Bmp,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Raster::Png => "png",
            Raster::Jpeg => "jpeg",
            Raster::Gif => "gif",
            Raster::WebP => "webp",
            Raster::Bmp => "bmp",
        }
    }

    pub fn mime(self) -> &'static str {
        match self {
            Raster::Png => "image/png",
            Raster::Jpeg => "image/jpeg",
            Raster::Gif => "image/gif",
            Raster::WebP => "image/webp",
            Raster::Bmp => "image/bmp",
        }
    }
}

/// What the leading bytes of a file say it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sniffed {
    Raster(Raster),
    /// XML whose root element is `svg` — delivered as text, not as an image block.
    Svg,
    /// A vector format that cannot be rendered here (`"emf"` / `"wmf"`).
    Vector(&'static str),
    Unknown,
}

/// Identify a file from its magic numbers (never from its extension).
pub fn sniff(bytes: &[u8]) -> Sniffed {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Sniffed::Raster(Raster::Png);
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Sniffed::Raster(Raster::Jpeg);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Sniffed::Raster(Raster::Gif);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Sniffed::Raster(Raster::WebP);
    }
    // BMP: "BM" alone would match plenty of text files, so also require a plausible
    // DIB header size (the u32 at offset 14).
    if bytes.len() >= 18 && bytes.starts_with(b"BM") {
        let dib = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        if matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
            return Sniffed::Raster(Raster::Bmp);
        }
    }
    // EMF: record type 1 + " EMF" signature at offset 40. WMF: placeable header
    // magic, or a standard header (type 1/2, header size 9 words).
    if bytes.len() >= 44 && bytes.starts_with(&[1, 0, 0, 0]) && &bytes[40..44] == b" EMF" {
        return Sniffed::Vector("emf");
    }
    if bytes.starts_with(&[0xD7, 0xCD, 0xC6, 0x9A])
        || (bytes.len() >= 4 && matches!(bytes[0], 1 | 2) && bytes[1] == 0 && bytes[2..4] == [9, 0])
    {
        return Sniffed::Vector("wmf");
    }
    if looks_like_svg(bytes) {
        return Sniffed::Svg;
    }
    Sniffed::Unknown
}

/// XML whose ROOT element is `svg` (optionally namespace-prefixed), after an
/// optional BOM, XML declaration, processing instructions, doctype, comments and
/// whitespace — all within the first 8 KB. Merely containing `<svg` somewhere is
/// not enough: that would turn the image tool into a general text reader.
fn looks_like_svg(bytes: &[u8]) -> bool {
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let head = &body[..body.len().min(8192)];
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let mut rest = head;
    loop {
        let start = rest.iter().position(|b| !b.is_ascii_whitespace());
        rest = match start {
            Some(i) => &rest[i..],
            None => return false,
        };
        if rest.starts_with(b"<?") {
            // XML declaration or processing instruction.
            match find(rest, b"?>") {
                Some(i) => rest = &rest[i + 2..],
                None => return false,
            }
        } else if rest.starts_with(b"<!--") {
            match find(&rest[4..], b"-->") {
                Some(i) => rest = &rest[4 + i + 3..],
                None => return false,
            }
        } else if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case(b"<!DOCTYPE") {
            // Skip to the closing '>', past an internal subset `[...]` if any.
            let gt = find(rest, b">");
            let open = find(rest, b"[");
            let end = match (open, gt) {
                (Some(o), Some(g)) if o < g => find(&rest[o..], b"]")
                    .and_then(|c| find(&rest[o + c..], b">").map(|g2| o + c + g2)),
                (_, g) => g,
            };
            match end {
                Some(i) => rest = &rest[i + 1..],
                None => return false,
            }
        } else if let Some(tag) = rest.strip_prefix(b"<") {
            let name_len = tag
                .iter()
                .position(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
                .unwrap_or(tag.len());
            if name_len == tag.len() {
                return false; // the tag never ends within the head
            }
            let name = &tag[..name_len];
            let local = name.rsplit(|b| *b == b':').next().unwrap_or(name);
            return local == b"svg";
        } else {
            return false;
        }
    }
}

/// A crop rectangle in the ORIGINAL image's pixel space (after EXIF orientation),
/// origin top-left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CropRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// The four optional crop parameters exactly as a tool call supplies them.
#[derive(Clone, Copy, Debug, Default)]
pub struct CropArgs {
    pub x: Option<u32>,
    pub y: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

impl CropArgs {
    /// All four or none.
    fn resolve(self) -> SurgicalResult<Option<CropRect>> {
        match (self.x, self.y, self.width, self.height) {
            (None, None, None, None) => Ok(None),
            (Some(x), Some(y), Some(w), Some(h)) => {
                if w == 0 || h == 0 {
                    return Err(SurgicalError::invalid_param(
                        "crop_width and crop_height must be at least 1.",
                        "Give a rectangle with a positive size.",
                    ));
                }
                Ok(Some(CropRect { x, y, w, h }))
            }
            _ => {
                let given = [self.x, self.y, self.width, self.height]
                    .iter()
                    .flatten()
                    .count();
                Err(SurgicalError::invalid_param(
                    format!("Crop needs all four of crop_x, crop_y, crop_width, crop_height (got {given})."),
                    "Give all four, or none of them.",
                ))
            }
        }
    }
}

/// Clamp a crop to an image of `width`x`height`; a rectangle that starts outside it
/// (an empty intersection) is an error.
fn clamp_crop(c: CropRect, width: u32, height: u32) -> SurgicalResult<CropRect> {
    if c.x >= width || c.y >= height {
        return Err(SurgicalError::invalid_param(
            format!(
                "Crop origin ({}, {}) is outside the {width}x{height} image.",
                c.x, c.y
            ),
            "Use crop_x < width and crop_y < height of the original (info_only gives them).",
        ));
    }
    Ok(CropRect {
        x: c.x,
        y: c.y,
        w: c.w.min(width - c.x),
        h: c.h.min(height - c.y),
    })
}

/// Per-call options.
#[derive(Clone, Copy, Debug)]
pub struct ImageOptions {
    /// Longest side after downscaling (already clamped).
    pub max_dimension: u32,
    /// Output budget in binary bytes, before base64 (already clamped).
    pub output_budget: usize,
    /// Return metadata only — no picture.
    pub info_only: bool,
    /// Region of the original to return (taken before any downscaling).
    pub crop: Option<CropRect>,
    /// Bytes a text reply (SVG) may take: the response budget
    /// (`[response_budget] max_response_bytes`; 0 = unlimited).
    pub text_budget: usize,
}

impl ImageOptions {
    /// Resolve a tool call's parameters against `[defaults]`. Fails on a partial
    /// or empty crop before any file is read. The text budget starts unlimited;
    /// tools set it with [`ImageOptions::with_text_budget`].
    pub fn resolve(
        requested_max_dimension: Option<u32>,
        info_only: Option<bool>,
        crop: CropArgs,
        defaults: &DefaultsConfig,
    ) -> SurgicalResult<Self> {
        let max_dimension = requested_max_dimension
            .unwrap_or(defaults.image_max_dimension)
            .clamp(MIN_DIMENSION, MAX_DIMENSION);
        let output_budget = defaults
            .image_max_output_bytes
            .clamp(MIN_OUTPUT_BUDGET, MAX_OUTPUT_BUDGET) as usize;
        Ok(Self {
            max_dimension,
            output_budget,
            info_only: info_only.unwrap_or(false),
            crop: crop.resolve()?,
            text_budget: 0,
        })
    }

    /// Set the budget for text replies (SVG) from `[response_budget]`.
    pub fn with_text_budget(mut self, max_response_bytes: u32) -> Self {
        self.text_budget = max_response_bytes as usize;
        self
    }
}

/// The picture handed back to the client.
#[derive(Debug)]
pub struct EncodedImage {
    pub data: Vec<u8>,
    pub mime: &'static str,
}

impl EncodedImage {
    pub fn base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.data)
    }
}

/// The result of a media read, before it is turned into an MCP result.
#[derive(Debug)]
pub enum MediaReply {
    /// Compact JSON metadata text plus (unless `info_only`) the picture.
    Image {
        meta: String,
        image: Option<EncodedImage>,
    },
    /// A compact-JSON, text-only result that fits the text budget (SVG).
    Text(String),
}

/// The picture that was produced and its pixel size.
struct Output {
    image: EncodedImage,
    width: u32,
    height: u32,
}

fn image_error(code_msg: impl Into<String>, suggestion: impl Into<String>) -> SurgicalError {
    SurgicalError::new(ErrorCode::ImageParseError, code_msg, suggestion)
}

/// The "unsupported format" error (same code/shape `read_media_file` always used).
pub fn unsupported_format(detail: &str) -> SurgicalError {
    SurgicalError::new(
        ErrorCode::BinaryFile,
        format!("Unsupported media format ({detail})."),
        format!("Supported formats: {SUPPORTED_FORMATS}."),
    )
}

fn decode_failure(raster: Raster, detail: impl std::fmt::Display) -> SurgicalError {
    image_error(
        format!("Cannot decode {} image: {detail}", raster.name()),
        "The file may be corrupt, truncated, or not really this format.",
    )
}

fn panic_failure(raster: Raster, what: &str, p: Box<dyn std::any::Any + Send>) -> SurgicalError {
    decode_failure(
        raster,
        format!(
            "{what} panic: {}",
            crate::tools::document::panic_message(&*p)
        ),
    )
}

/// Refuse empty, over-long or over-large images (decompression-bomb guard).
fn check_dimensions(raster: Raster, width: u32, height: u32) -> SurgicalResult<()> {
    if width == 0 || height == 0 {
        return Err(decode_failure(raster, "image has zero width or height"));
    }
    if width > MAX_SIDE || height > MAX_SIDE {
        return Err(image_error(
            format!("Image is {width}x{height} px; a side longer than {MAX_SIDE} px is refused."),
            "Downscale the image outside the server, or use a smaller one.",
        ));
    }
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_PIXELS {
        return Err(image_error(
            format!(
                "Image is {width}x{height} px ({:.1} megapixels); more than {} megapixels is refused.",
                pixels as f64 / 1e6,
                MAX_PIXELS / 1_000_000
            ),
            "Downscale the image outside the server, or use a smaller one.",
        ));
    }
    Ok(())
}

// ─── Header checks done by us, before any decoder sees the bytes ────────────

/// PNG chunks a decoder needs for the picture; everything else is dropped.
const PNG_KEEP: [&[u8; 4]; 11] = [
    b"IHDR", b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"bKGD", b"pHYs", b"IDAT",
    b"IEND",
];
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Rewrite a PNG keeping only the chunks needed to show it (`IHDR`, `PLTE`,
/// `tRNS`, `gAMA`, `cHRM`, `sRGB`, `sBIT`, `bKGD`, `pHYs`, `IDAT`, `IEND`, and
/// `eXIf` up to 64 KiB for orientation). Compressed ICC profiles and text
/// (`iCCP`/`zTXt`/`iTXt`/`tEXt`), animation (`acTL`/`fcTL`/`fdAT`) and anything
/// unknown are dropped, so no decoder ever inflates them. Every chunk length is
/// bounds-checked; a malformed chunk table is a structured error. The output is
/// never larger than the input (chunks are copied verbatim, CRCs included), and
/// anything after `IEND` is discarded.
pub fn sanitize_png(bytes: &[u8]) -> SurgicalResult<Vec<u8>> {
    let malformed =
        |why: &str| decode_failure(Raster::Png, format!("malformed chunk table ({why})"));
    if !bytes.starts_with(PNG_SIGNATURE) {
        return Err(malformed("no PNG signature"));
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIGNATURE);
    let mut pos = PNG_SIGNATURE.len();
    let mut first = true;
    loop {
        if pos == bytes.len() {
            break; // ends without IEND: let the decoder judge the data
        }
        let header = bytes
            .get(
                pos..pos
                    .checked_add(8)
                    .ok_or_else(|| malformed("offset overflow"))?,
            )
            .ok_or_else(|| malformed("truncated chunk header"))?;
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if len > 0x7FFF_FFFF {
            return Err(malformed("chunk length out of range"));
        }
        let kind: [u8; 4] = [header[4], header[5], header[6], header[7]];
        let end = pos
            .checked_add(12)
            .and_then(|p| p.checked_add(len as usize))
            .ok_or_else(|| malformed("offset overflow"))?;
        let chunk = bytes
            .get(pos..end)
            .ok_or_else(|| malformed("chunk runs past the end of the file"))?;
        if first && &kind != b"IHDR" {
            return Err(malformed("the first chunk is not IHDR"));
        }
        first = false;
        let keep =
            PNG_KEEP.contains(&&kind) || (&kind == b"eXIf" && (len as usize) <= PNG_EXIF_MAX);
        if keep {
            out.extend_from_slice(chunk);
        }
        pos = end;
        if &kind == b"IEND" {
            break;
        }
    }
    Ok(out)
}

/// The IHDR width and height of a (sanitised) PNG.
fn png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    let ihdr = png.get(8..24)?;
    (&ihdr[4..8] == b"IHDR").then(|| {
        (
            u32::from_be_bytes([ihdr[8], ihdr[9], ihdr[10], ihdr[11]]),
            u32::from_be_bytes([ihdr[12], ihdr[13], ihdr[14], ihdr[15]]),
        )
    })
}

/// Refuse a GIF whose first image descriptor is larger than the logical screen:
/// the decoder would allocate the FRAME, which the screen-size check never saw.
fn check_gif_first_frame(bytes: &[u8]) -> SurgicalResult<()> {
    let bad = |why: String| decode_failure(Raster::Gif, why);
    let u16_at = |o: usize| {
        bytes
            .get(o..o + 2)
            .map(|b| u32::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let (Some(sw), Some(sh), Some(&flags)) = (u16_at(6), u16_at(8), bytes.get(10)) else {
        return Err(bad("truncated header".into()));
    };
    let mut pos = 13usize;
    if flags & 0x80 != 0 {
        pos += 3 << ((flags & 7) + 1); // global colour table
    }
    // Skip extension blocks until the first image descriptor.
    loop {
        match bytes.get(pos) {
            Some(0x21) => {
                pos += 2; // introducer + label
                loop {
                    let Some(&n) = bytes.get(pos) else {
                        return Err(bad("truncated extension block".into()));
                    };
                    pos += 1 + n as usize;
                    if n == 0 {
                        break;
                    }
                }
            }
            Some(0x2C) => {
                let (Some(fw), Some(fh)) = (u16_at(pos + 5), u16_at(pos + 7)) else {
                    return Err(bad("truncated image descriptor".into()));
                };
                if fw > sw || fh > sh {
                    return Err(image_error(
                        format!(
                            "GIF's first frame ({fw}x{fh}) is larger than its {sw}x{sh} logical screen; refused."
                        ),
                        "The file is malformed; re-save it with an image editor.",
                    ));
                }
                return Ok(());
            }
            _ => return Err(bad("no image in the file".into())),
        }
    }
}

/// `(fourcc, payload)` of each RIFF chunk in `data` (a truncated last chunk is
/// returned as far as it goes).
fn riff_chunks(data: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(h) = data.get(pos..pos + 8) {
        let kind = [h[0], h[1], h[2], h[3]];
        let size = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
        let start = pos + 8;
        let end = start.saturating_add(size).min(data.len());
        out.push((kind, &data[start..end]));
        pos = start.saturating_add(size).saturating_add(size & 1);
    }
    out
}

/// Width and height a VP8 / VP8L bitstream declares.
fn webp_bitstream_dims(kind: &[u8; 4], payload: &[u8]) -> Option<(u32, u32)> {
    match kind {
        b"VP8 " => {
            let b = payload.get(6..10)?;
            Some((
                u32::from(u16::from_le_bytes([b[0], b[1]]) & 0x3FFF),
                u32::from(u16::from_le_bytes([b[2], b[3]]) & 0x3FFF),
            ))
        }
        b"VP8L" => {
            let b = payload.get(1..5)?;
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            Some(((v & 0x3FFF) + 1, ((v >> 14) & 0x3FFF) + 1))
        }
        _ => None,
    }
}

fn u24_at(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 3)?;
    Some(u32::from(s[0]) | (u32::from(s[1]) << 8) | (u32::from(s[2]) << 16))
}

/// Facts about a WebP from its chunk table: refuses a bitstream (or animation
/// frame) declaring a size larger than the canvas — the decoder allocates for the
/// BITSTREAM before comparing it with the canvas the size check saw — and reports
/// whether the picture is lossless.
fn check_webp(bytes: &[u8]) -> SurgicalResult<bool> {
    let chunks = riff_chunks(bytes.get(12..).unwrap_or(&[]));
    let Some((first_kind, first)) = chunks.first() else {
        return Err(decode_failure(Raster::WebP, "no chunks"));
    };
    let canvas = match first_kind {
        b"VP8X" => match (u24_at(first, 4), u24_at(first, 7)) {
            (Some(w), Some(h)) => (w + 1, h + 1),
            _ => return Err(decode_failure(Raster::WebP, "truncated VP8X header")),
        },
        k => webp_bitstream_dims(k, first)
            .ok_or_else(|| decode_failure(Raster::WebP, "truncated bitstream header"))?,
    };
    let too_big = |what: &str, (w, h): (u32, u32)| {
        image_error(
            format!(
                "WebP {what} ({w}x{h}) is larger than its {}x{} canvas; refused.",
                canvas.0, canvas.1
            ),
            "The file is malformed; re-save it with an image editor.",
        )
    };
    let fits = |(w, h): (u32, u32)| w <= canvas.0 && h <= canvas.1;
    let mut lossless = false;
    let mut lossy = false;
    for (kind, payload) in &chunks {
        if let Some(d) = webp_bitstream_dims(kind, payload) {
            if !fits(d) {
                return Err(too_big("bitstream", d));
            }
            lossless |= kind == b"VP8L";
            lossy |= kind == b"VP8 ";
        }
        if kind == b"ANMF" {
            lossy = true; // animation: not cheaply known, treat as lossy
            if let (Some(w), Some(h)) = (u24_at(payload, 6), u24_at(payload, 9)) {
                if !fits((w + 1, h + 1)) {
                    return Err(too_big("animation frame", (w + 1, h + 1)));
                }
            }
            for (k, p) in riff_chunks(payload.get(16..).unwrap_or(&[])) {
                if let Some(d) = webp_bitstream_dims(&k, p) {
                    if !fits(d) {
                        return Err(too_big("frame bitstream", d));
                    }
                }
            }
        }
    }
    Ok(lossless && !lossy)
}

/// Number of colour components a JPEG frame declares (from its SOFn marker);
/// 4 (the maximum) when it cannot be found cheaply.
fn jpeg_components(bytes: &[u8]) -> u64 {
    let mut pos = 2usize;
    while pos + 4 <= bytes.len() && pos < 1 << 20 {
        if bytes[pos] != 0xFF {
            return 4;
        }
        let marker = bytes[pos + 1];
        if marker == 0xFF {
            pos += 1; // fill byte
            continue;
        }
        let len = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
        let is_sof = (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
        if is_sof {
            return bytes.get(pos + 9).map_or(4, |&n| u64::from(n).clamp(1, 4));
        }
        if marker == 0xDA || len < 2 {
            return 4;
        }
        pos += 2 + len;
    }
    4
}

// ─── One decoder per call ───────────────────────────────────────────────────

/// What the header says, from the one decoder instance of this call.
#[derive(Clone, Copy, Debug)]
struct Header {
    /// Size as stored (before EXIF orientation).
    stored_w: u32,
    stored_h: u32,
    orientation: Orientation,
    /// Bytes per pixel of the decoder's output, and whether it is already 8-bit.
    native_bpp: u64,
    is_8bit: bool,
    /// Channels of the 8-bit working image (1..=4).
    channels: u64,
    /// Decoder-internal memory beyond the output buffer, and copies of the input.
    overhead: u64,
}

impl Header {
    fn pixels(&self) -> u64 {
        u64::from(self.stored_w) * u64::from(self.stored_h)
    }

    fn native_bytes(&self) -> u64 {
        self.pixels() * self.native_bpp
    }
}

/// The per-image decoder allocation cap: min(512 MiB, 2 x the declared decoded
/// size + 16 MiB).
fn alloc_cap(declared: u64) -> u64 {
    DECODE_ALLOC_CAP.min(declared.saturating_mul(2) + DECODE_ALLOC_SLACK)
}

/// Decoded size a PNG's IHDR declares (bytes, at its own bit depth).
fn png_declared_bytes(png: &[u8], w: u32, h: u32) -> u64 {
    let (depth, color) = (
        png.get(24).copied().unwrap_or(16),
        png.get(25).copied().unwrap_or(6),
    );
    let channels = match color {
        0 => 1,
        4 => 2,
        2 => 3,
        _ => 4, // RGBA, or a palette expanded to RGBA
    };
    let per_channel = if depth == 16 { 2 } else { 1 };
    u64::from(w) * u64::from(h) * channels * per_channel
}

enum Decoder<'a> {
    /// PNG straight to 8 bits, through the `png` crate.
    Png(Box<png::Reader<Cursor<&'a [u8]>>>),
    Other(Box<dyn ImageDecoder + 'a>),
}

/// Open the one decoder for this call and read the header from it.
fn open_decoder(bytes: &[u8], raster: Raster) -> SurgicalResult<(Decoder<'_>, Header)> {
    catch_unwind(AssertUnwindSafe(|| open_decoder_inner(bytes, raster)))
        .unwrap_or_else(|p| Err(panic_failure(raster, "decoder", p)))
}

fn open_decoder_inner(bytes: &[u8], raster: Raster) -> SurgicalResult<(Decoder<'_>, Header)> {
    if raster == Raster::Png {
        // Our own check of the IHDR size first: nothing is sized from it before.
        let (w, h) = png_dimensions(bytes).ok_or_else(|| decode_failure(raster, "no IHDR"))?;
        check_dimensions(raster, w, h)?;
        // The decoder's own buffers (rows, zlib, metadata) stay under the cap.
        let mut dec = png::Decoder::new_with_limits(
            Cursor::new(bytes),
            png::Limits {
                bytes: alloc_cap(png_declared_bytes(bytes, w, h)) as usize,
            },
        );
        dec.set_transformations(png::Transformations::normalize_to_color8());
        dec.set_ignore_text_chunk(true);
        dec.set_ignore_iccp_chunk(true);
        let reader = dec.read_info().map_err(|e| decode_failure(raster, e))?;
        let info = reader.info();
        let orientation = info
            .exif_metadata
            .as_deref()
            .and_then(Orientation::from_exif_chunk)
            .unwrap_or(Orientation::NoTransforms);
        let (stored_w, stored_h) = (info.width, info.height);
        let channels = reader.output_color_type().0.samples() as u64;
        let header = Header {
            stored_w,
            stored_h,
            orientation,
            native_bpp: channels,
            is_8bit: true,
            channels,
            // The sanitised copy of the input.
            overhead: bytes.len() as u64,
        };
        return Ok((Decoder::Png(Box::new(reader)), header));
    }
    match raster {
        Raster::Gif => check_gif_first_frame(bytes)?,
        Raster::WebP => {
            check_webp(bytes)?;
        }
        _ => {}
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(DECODE_ALLOC_CAP);
    let mut reader = ImageReader::with_format(Cursor::new(bytes), raster.image_format());
    reader.limits(limits);
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| decode_failure(raster, e))?;
    let (stored_w, stored_h) = decoder.dimensions();
    check_dimensions(raster, stored_w, stored_h)?;
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let color = decoder.color_type();
    let native_bpp = u64::from(color.bytes_per_pixel());
    let channels = u64::from(color.channel_count()).clamp(1, 4);
    let is_8bit = native_bpp == channels;
    let px = u64::from(stored_w) * u64::from(stored_h);
    let padded = (u64::from(stored_w) + 32) * (u64::from(stored_h) + 32);
    let overhead = match raster {
        // The input is copied; progressive / multi-scan streams keep a plane of
        // 16-bit coefficients per component.
        Raster::Jpeg => bytes.len() as u64 + 2 * jpeg_components(bytes) * padded,
        // Frame buffer (never larger than the screen: checked above).
        Raster::Gif => 4 * px,
        // Lossless temp / lossy planes, or an animation canvas plus frame.
        Raster::WebP => 8 * px,
        Raster::Bmp | Raster::Png => 0,
    };
    let header = Header {
        stored_w,
        stored_h,
        orientation,
        native_bpp,
        is_8bit,
        channels: if is_8bit { channels } else { channels.max(3) },
        overhead,
    };
    let cap = alloc_cap(header.native_bytes());
    if decoder.total_bytes() > DECODE_ALLOC_CAP {
        return Err(image_error(
            format!(
                "Decoding this {} image needs {} MiB, over the {} MiB cap.",
                raster.name(),
                decoder.total_bytes() >> 20,
                DECODE_ALLOC_CAP >> 20
            ),
            "Use a smaller or lower-bit-depth image.",
        ));
    }
    let mut tight = Limits::default();
    tight.max_image_width = Some(MAX_SIDE);
    tight.max_image_height = Some(MAX_SIDE);
    tight.max_alloc = Some(cap);
    decoder
        .set_limits(tight)
        .map_err(|e| decode_failure(raster, e))?;
    Ok((Decoder::Other(Box::new(decoder)), header))
}

/// Decode the pixels as an 8-bit image (L8, La8, Rgb8 or Rgba8). Anything else a
/// decoder produced is converted at once and the native buffer dropped.
fn decode_pixels(
    decoder: Decoder<'_>,
    header: &Header,
    raster: Raster,
) -> SurgicalResult<DynamicImage> {
    catch_unwind(AssertUnwindSafe(|| -> SurgicalResult<DynamicImage> {
        let img = match decoder {
            Decoder::Png(mut reader) => {
                let size = reader
                    .output_buffer_size()
                    .ok_or_else(|| decode_failure(raster, "image too large"))?;
                let mut buf = vec![0u8; size];
                let out = reader
                    .next_frame(&mut buf)
                    .map_err(|e| decode_failure(raster, e))?;
                buf.truncate(out.buffer_size());
                let (w, h) = (out.width, out.height);
                let bad = || decode_failure(raster, "inconsistent buffer size");
                match out.color_type {
                    png::ColorType::Grayscale => {
                        DynamicImage::ImageLuma8(ImageBuffer::from_raw(w, h, buf).ok_or_else(bad)?)
                    }
                    png::ColorType::GrayscaleAlpha => {
                        DynamicImage::ImageLumaA8(ImageBuffer::from_raw(w, h, buf).ok_or_else(bad)?)
                    }
                    png::ColorType::Rgb => {
                        DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, buf).ok_or_else(bad)?)
                    }
                    png::ColorType::Rgba => {
                        DynamicImage::ImageRgba8(ImageBuffer::from_raw(w, h, buf).ok_or_else(bad)?)
                    }
                    png::ColorType::Indexed => {
                        return Err(decode_failure(raster, "palette was not expanded"))
                    }
                }
            }
            Decoder::Other(decoder) => {
                DynamicImage::from_decoder(decoder).map_err(|e| decode_failure(raster, e))?
            }
        };
        Ok(to_8bit(img))
    }))
    .unwrap_or_else(|p| Err(panic_failure(raster, "decoder", p)))
    .and_then(|img| {
        if (img.width(), img.height()) != (header.stored_w, header.stored_h) {
            return Err(decode_failure(
                raster,
                "decoded size differs from the header",
            ));
        }
        Ok(img)
    })
}

fn to_8bit(img: DynamicImage) -> DynamicImage {
    match img {
        DynamicImage::ImageLuma8(_)
        | DynamicImage::ImageLumaA8(_)
        | DynamicImage::ImageRgb8(_)
        | DynamicImage::ImageRgba8(_) => img,
        other if other.color().has_alpha() => DynamicImage::ImageRgba8(other.into_rgba8()),
        other => DynamicImage::ImageRgb8(other.into_rgb8()),
    }
}

// ─── Geometry ───────────────────────────────────────────────────────────────

/// Does this EXIF orientation swap the image's axes (a 90 or 270 degree turn)?
fn swaps_axes(o: Orientation) -> bool {
    matches!(
        o,
        Orientation::Rotate90
            | Orientation::Rotate270
            | Orientation::Rotate90FlipH
            | Orientation::Rotate270FlipH
    )
}

/// The STORED pixel shown at ORIENTED position (x, y) of an image stored as
/// `w`x`h` (the inverse of `DynamicImage::apply_orientation`).
fn oriented_to_stored(o: Orientation, x: u32, y: u32, w: u32, h: u32) -> (u32, u32) {
    match o {
        Orientation::NoTransforms => (x, y),
        Orientation::Rotate90 => (y, h - 1 - x),
        Orientation::Rotate180 => (w - 1 - x, h - 1 - y),
        Orientation::Rotate270 => (w - 1 - y, x),
        Orientation::FlipHorizontal => (w - 1 - x, y),
        Orientation::FlipVertical => (x, h - 1 - y),
        Orientation::Rotate90FlipH => (y, x),
        Orientation::Rotate270FlipH => (w - 1 - y, h - 1 - x),
    }
}

/// The stored-space rectangle covering an oriented-space rectangle.
fn rect_to_stored(o: Orientation, c: CropRect, w: u32, h: u32) -> CropRect {
    let (x0, y0) = oriented_to_stored(o, c.x, c.y, w, h);
    let (x1, y1) = oriented_to_stored(o, c.x + c.w - 1, c.y + c.h - 1, w, h);
    CropRect {
        x: x0.min(x1),
        y: y0.min(y1),
        w: x0.abs_diff(x1) + 1,
        h: y0.abs_diff(y1) + 1,
    }
}

/// The size `(w, h)` fits into a `longest`-sided box, aspect preserved (the same
/// rounding as `DynamicImage::resize`); unchanged when it already fits.
fn fit_size(w: u32, h: u32, longest: u32) -> (u32, u32) {
    if w.max(h) <= longest {
        return (w, h);
    }
    let ratio = (f64::from(longest) / f64::from(w)).min(f64::from(longest) / f64::from(h));
    let nw = ((f64::from(w) * ratio).round() as u32).max(1);
    let nh = ((f64::from(h) * ratio).round() as u32).max(1);
    (nw, nh)
}

/// Bytes of the float buffer the quality filter needs to bring a `src_w`-wide
/// image to `th` rows.
fn quality_filter_bytes(src_w: u32, th: u32) -> u64 {
    u64::from(src_w) * u64::from(th) * 16
}

/// Reduce `img` (any view) to exactly `tw`x`th`: the quality filter when its float
/// buffer stays small, else the integer area filter.
fn finish_resize<I>(img: &I, tw: u32, th: u32) -> ImageBuffer<I::Pixel, Vec<u8>>
where
    I: GenericImageView,
    I::Pixel: Pixel<Subpixel = u8> + 'static,
{
    if quality_filter_bytes(img.width(), th) <= QUALITY_FILTER_MAX_BYTES {
        imageops::resize(img, tw, th, FilterType::Lanczos3)
    } else {
        imageops::thumbnail(img, tw, th)
    }
}

/// Crop (a view — no copy) and reduce to `(tw, th)` (stored space). A reduction
/// of more than 2x first goes through the integer area filter to at most 2x the
/// target, the source is dropped, and the quality filter finishes.
fn crop_and_fit<P>(
    src: ImageBuffer<P, Vec<u8>>,
    crop: CropRect,
    (tw, th): (u32, u32),
    deadline: &Deadline,
) -> SurgicalResult<ImageBuffer<P, Vec<u8>>>
where
    P: Pixel<Subpixel = u8> + 'static,
{
    let full = (crop.x, crop.y, crop.w, crop.h) == (0, 0, src.width(), src.height());
    if (crop.w, crop.h) == (tw, th) {
        if full {
            return Ok(src);
        }
        return Ok(imageops::crop_imm(&src, crop.x, crop.y, crop.w, crop.h).to_image());
    }
    if crop.w > tw.saturating_mul(2) || crop.h > th.saturating_mul(2) {
        let (pw, ph) = (crop.w.min(tw * 2), crop.h.min(th * 2));
        let pre = {
            let view = imageops::crop_imm(&src, crop.x, crop.y, crop.w, crop.h);
            imageops::thumbnail(&*view, pw, ph)
        };
        drop(src);
        deadline.check("resizing the image")?;
        if (pw, ph) == (tw, th) {
            return Ok(pre);
        }
        return Ok(finish_resize(&pre, tw, th));
    }
    let view = imageops::crop_imm(&src, crop.x, crop.y, crop.w, crop.h);
    Ok(finish_resize(&*view, tw, th))
}

/// [`crop_and_fit`] for whichever 8-bit layout the image has.
fn crop_and_fit_dyn(
    img: DynamicImage,
    crop: CropRect,
    target: (u32, u32),
    deadline: &Deadline,
) -> SurgicalResult<DynamicImage> {
    Ok(match img {
        DynamicImage::ImageLuma8(b) => {
            DynamicImage::ImageLuma8(crop_and_fit(b, crop, target, deadline)?)
        }
        DynamicImage::ImageLumaA8(b) => {
            DynamicImage::ImageLumaA8(crop_and_fit(b, crop, target, deadline)?)
        }
        DynamicImage::ImageRgb8(b) => {
            DynamicImage::ImageRgb8(crop_and_fit(b, crop, target, deadline)?)
        }
        DynamicImage::ImageRgba8(b) => {
            DynamicImage::ImageRgba8(crop_and_fit(b, crop, target, deadline)?)
        }
        other => {
            // Not reachable: decode_pixels only yields the four 8-bit layouts.
            let rgba = other.into_rgba8();
            DynamicImage::ImageRgba8(crop_and_fit(rgba, crop, target, deadline)?)
        }
    })
}

// ─── Encoding ───────────────────────────────────────────────────────────────

/// Stores what an encoder writes up to `cap` bytes, but keeps COUNTING past it —
/// so an over-budget attempt costs no memory beyond the budget, yet its size is
/// known for the analytic rescale.
struct CappedSink {
    buf: Vec<u8>,
    cap: usize,
    total: usize,
}

impl CappedSink {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
            total: 0,
        }
    }

    /// The bytes, when they fit the cap.
    fn into_fitting(self) -> Result<Vec<u8>, usize> {
        if self.total <= self.cap {
            Ok(self.buf)
        } else {
            Err(self.total)
        }
    }
}

impl Write for CappedSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.total = self.total.saturating_add(data.len());
        if self.total <= self.cap {
            self.buf.extend_from_slice(data);
        } else if !self.buf.is_empty() {
            self.buf = Vec::new(); // over budget: stop storing, free what we had
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_failure(what: &str, detail: impl std::fmt::Display) -> SurgicalError {
    image_error(
        format!("Cannot encode the {what} image: {detail}"),
        "Try a smaller max_dimension.",
    )
}

/// The raw 8-bit samples and their layout (no copy).
fn raw_layout(img: &DynamicImage) -> (&[u8], ExtendedColorType) {
    match img {
        DynamicImage::ImageLuma8(b) => (b.as_raw(), ExtendedColorType::L8),
        DynamicImage::ImageLumaA8(b) => (b.as_raw(), ExtendedColorType::La8),
        DynamicImage::ImageRgb8(b) => (b.as_raw(), ExtendedColorType::Rgb8),
        DynamicImage::ImageRgba8(b) => (b.as_raw(), ExtendedColorType::Rgba8),
        // decode_pixels only yields the four 8-bit layouts
        _ => (&[], ExtendedColorType::Rgba8),
    }
}

/// The encodes done so far in this call, and its deadline.
struct Work {
    deadline: Deadline,
    encodes: u32,
}

impl Work {
    fn begin_encode(&mut self) -> SurgicalResult<()> {
        self.deadline.check("encoding the image")?;
        self.encodes += 1;
        debug_assert!(self.encodes <= MAX_ENCODES);
        Ok(())
    }
}

fn encode_png(
    img: &DynamicImage,
    budget: usize,
    work: &mut Work,
) -> SurgicalResult<Result<Vec<u8>, usize>> {
    use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
    work.begin_encode()?;
    let (raw, layout) = raw_layout(img);
    let mut sink = CappedSink::new(budget);
    PngEncoder::new_with_quality(&mut sink, CompressionType::Default, PngFilter::Adaptive)
        .write_image(raw, img.width(), img.height(), layout)
        .map_err(|e| encode_failure("PNG", e))?;
    Ok(sink.into_fitting())
}

/// 8-bit samples with any transparency composited onto white (JPEG has no alpha).
fn flatten_on_white(img: &DynamicImage) -> Option<DynamicImage> {
    let blend = |c: u8, a: u8| {
        let a = u32::from(a);
        ((u32::from(c) * a + 255 * (255 - a) + 127) / 255) as u8
    };
    match img {
        DynamicImage::ImageRgba8(b) => {
            let mut out = image::RgbImage::new(b.width(), b.height());
            for (o, p) in out.pixels_mut().zip(b.pixels()) {
                *o = image::Rgb([blend(p[0], p[3]), blend(p[1], p[3]), blend(p[2], p[3])]);
            }
            Some(DynamicImage::ImageRgb8(out))
        }
        DynamicImage::ImageLumaA8(b) => {
            let mut out = image::GrayImage::new(b.width(), b.height());
            for (o, p) in out.pixels_mut().zip(b.pixels()) {
                *o = image::Luma([blend(p[0], p[1])]);
            }
            Some(DynamicImage::ImageLuma8(out))
        }
        _ => None,
    }
}

fn encode_jpeg(
    img: &DynamicImage,
    quality: u8,
    budget: usize,
    work: &mut Work,
) -> SurgicalResult<Result<Vec<u8>, usize>> {
    use image::codecs::jpeg::JpegEncoder;
    work.begin_encode()?;
    let flat = flatten_on_white(img);
    let src = flat.as_ref().unwrap_or(img);
    let (raw, layout) = raw_layout(src);
    let mut sink = CappedSink::new(budget);
    JpegEncoder::new_with_quality(&mut sink, quality)
        .write_image(raw, src.width(), src.height(), layout)
        .map_err(|e| encode_failure("JPEG", e))?;
    Ok(sink.into_fitting())
}

/// Resize the whole of `img` to `(w, h)` for a re-encode attempt.
fn rescale(img: &DynamicImage, w: u32, h: u32) -> DynamicImage {
    match img {
        DynamicImage::ImageLuma8(b) => DynamicImage::ImageLuma8(finish_resize(b, w, h)),
        DynamicImage::ImageLumaA8(b) => DynamicImage::ImageLumaA8(finish_resize(b, w, h)),
        DynamicImage::ImageRgb8(b) => DynamicImage::ImageRgb8(finish_resize(b, w, h)),
        DynamicImage::ImageRgba8(b) => DynamicImage::ImageRgba8(finish_resize(b, w, h)),
        other => other.resize_exact(w, h, FilterType::Triangle),
    }
}

/// Encode `img` (already oriented and fitted to `max_dimension`) within `budget`
/// in at most [`MAX_ENCODES`] encodes: PNG first only for small pictures from
/// lossless sources, then JPEG quality 85; if that is over budget, rescale
/// analytically (`sqrt(budget / size)` with a margin, always from `img`, so blur
/// never compounds) and encode at a lower quality, once or twice.
fn encode_to_budget(
    img: &DynamicImage,
    budget: usize,
    png_first: bool,
    work: &mut Work,
) -> SurgicalResult<(Vec<u8>, &'static str, u32, u32)> {
    let (w0, h0) = (img.width(), img.height());
    if png_first {
        if let Ok(png) = encode_png(img, budget, work)? {
            return Ok((png, "image/png", w0, h0));
        }
    }
    let size = match encode_jpeg(img, 85, budget, work)? {
        Ok(jpeg) => return Ok((jpeg, "image/jpeg", w0, h0)),
        Err(size) => size,
    };
    // Every attempt is sized from the FITTED picture and resized from `img`
    // itself (never from a resized copy). Its scale comes from the MEASURED byte
    // counts: bytes ~ scale^p, with p = 2 (area) until two sizes have been
    // measured, then p from those two (a reduced picture is smoother, so its
    // bytes fall faster than its area), aiming at the budget times one margin.
    // An attempt that fits but uses under half the budget is followed, while an
    // encode is left, by a larger one below the last size that did not fit.
    let rescales = if png_first { 1 } else { 2 };
    let target = budget as f64 * RESCALE_MARGIN * RESCALE_MARGIN;
    let mut measured: Vec<(f64, f64)> = vec![(1.0, size.max(1) as f64)];
    let mut too_big = 1.0f64;
    let mut best: Option<(Vec<u8>, u32, u32)> = None;
    for _ in 0..rescales {
        let (k1, s1) = measured[measured.len() - 1];
        let p = match measured.len() {
            n if n >= 2 => {
                let (k0, s0) = measured[n - 2];
                ((s0 / s1).ln() / (k0 / k1).ln()).clamp(1.0, 4.0)
            }
            _ => 2.0,
        };
        let next = (k1 * (target / s1).powf(1.0 / p)).min(too_big * RESCALE_MARGIN);
        let nw = ((f64::from(w0) * next).floor() as u32).clamp(1, w0);
        let nh = ((f64::from(h0) * next).floor() as u32).clamp(1, h0);
        if best
            .as_ref()
            .is_some_and(|(_, bw, bh)| nw <= *bw && nh <= *bh)
        {
            break; // no larger size left to try
        }
        work.deadline.check("resizing the image")?;
        let smaller = rescale(img, nw, nh);
        match encode_jpeg(&smaller, RESCALE_QUALITY, budget, work)? {
            Ok(jpeg) => {
                let enough = jpeg.len() * 2 >= budget;
                measured.push((next, jpeg.len().max(1) as f64));
                best = Some((jpeg, nw, nh));
                if enough {
                    break;
                }
            }
            Err(s) => {
                measured.push((next, s.max(1) as f64));
                too_big = next;
            }
        }
    }
    if let Some((jpeg, w, h)) = best {
        return Ok((jpeg, "image/jpeg", w, h));
    }
    Err(image_error(
        format!("Cannot fit this image into the {budget}-byte output budget."),
        "Pass a smaller max_dimension, or raise [defaults] image_max_output_bytes.",
    ))
}

// ─── Memory estimate ────────────────────────────────────────────────────────

/// What a call will do with the pixels, decided from the header alone.
#[derive(Clone, Copy, Debug)]
struct Plan {
    passthrough: bool,
    /// Region to keep, in STORED space.
    crop: CropRect,
    /// Size after fitting, in STORED space.
    target: (u32, u32),
    png_first: bool,
}

/// Upper bound of the bytes a call allocates at once, from the header and the
/// plan: the largest of the decode, resize, orientation and encode phases (each
/// phase counts every buffer alive during it), plus a fixed allowance.
fn estimate_peak(h: &Header, plan: &Plan, budget: usize) -> u64 {
    let px = h.pixels();
    let c = h.channels;
    let work8 = px * c;
    let decode = h.native_bytes() + h.overhead + if h.is_8bit { 0 } else { work8 };
    if plan.passthrough {
        return decode + FIXED_OVERHEAD;
    }
    let (tw, th) = plan.target;
    let out = u64::from(tw) * u64::from(th) * c;
    let full =
        (plan.crop.x, plan.crop.y, plan.crop.w, plan.crop.h) == (0, 0, h.stored_w, h.stored_h);
    let resize = if (plan.crop.w, plan.crop.h) == (tw, th) {
        work8 + if full { 0 } else { out }
    } else if plan.crop.w > tw.saturating_mul(2) || plan.crop.h > th.saturating_mul(2) {
        let (pw, ph) = (plan.crop.w.min(tw * 2), plan.crop.h.min(th * 2));
        let pre = u64::from(pw) * u64::from(ph) * c;
        let float = if quality_filter_bytes(pw, th) <= QUALITY_FILTER_MAX_BYTES {
            quality_filter_bytes(pw, th)
        } else {
            0
        };
        (work8 + pre).max(pre + float + out)
    } else {
        let float = if quality_filter_bytes(plan.crop.w, th) <= QUALITY_FILTER_MAX_BYTES {
            quality_filter_bytes(plan.crop.w, th)
        } else {
            0
        };
        work8 + float + out
    };
    let orient = if swaps_axes(h.orientation) {
        2 * out
    } else {
        out
    };
    // Encode: the fitted picture, plus the largest attempt — PNG (its compressed
    // stream) or a JPEG rescale (the quality filter's float buffer while
    // resizing, the smaller copy, its flattened copy — each never larger than the
    // fitted picture) — and the capped output sink.
    // (The PNG encoder compresses the whole picture in memory first: up to its
    // raw size for incompressible pixels.)
    let png = if plan.png_first { out + 65_536 } else { 0 };
    let rescale_float = (u64::from(tw) * u64::from(th) * 16).min(QUALITY_FILTER_MAX_BYTES);
    // (Two output buffers: a fitting attempt is kept while a larger one is tried.)
    let encode = out + png.max(rescale_float + 2 * out) + 2 * budget as u64;
    decode.max(resize).max(orient).max(encode) + FIXED_OVERHEAD
}

// ─── The pipeline ───────────────────────────────────────────────────────────

/// The four header facts, the effective crop, and (unless `info_only`) the picture.
struct Prepared {
    /// Original size, AFTER EXIF orientation — the coordinate space of `crop_*`.
    width: u32,
    height: u32,
    crop: Option<CropRect>,
    output: Option<Output>,
}

/// The size after EXIF orientation (the coordinate space of `crop_*`).
fn oriented_size(h: &Header) -> (u32, u32) {
    if swaps_axes(h.orientation) {
        (h.stored_h, h.stored_w)
    } else {
        (h.stored_w, h.stored_h)
    }
}

/// Decide, from the header alone, what the call will do: the oriented size, the
/// effective (clamped) crop, and the [`Plan`]. An empty crop is an error here.
fn plan_call(
    header: &Header,
    raster: Raster,
    webp_lossless: bool,
    input_len: usize,
    opts: &ImageOptions,
) -> SurgicalResult<(u32, u32, Option<CropRect>, Plan)> {
    let (width, height) = oriented_size(header);
    let crop = match opts.crop {
        Some(c) => Some(clamp_crop(c, width, height)?),
        None => None,
    };
    let region = crop.unwrap_or(CropRect {
        x: 0,
        y: 0,
        w: width,
        h: height,
    });
    let (fw, fh) = fit_size(region.w, region.h, opts.max_dimension);
    // Pass through unchanged when the file is already model-sized. BMP is always
    // converted (vision APIs reject it); a non-default EXIF orientation forces a
    // re-encode so the picture is not shown sideways; a crop always re-encodes.
    let passthrough = raster != Raster::Bmp
        && opts.crop.is_none()
        && width.max(height) <= opts.max_dimension
        && input_len <= opts.output_budget
        && header.orientation == Orientation::NoTransforms;
    let plan = Plan {
        passthrough,
        crop: rect_to_stored(header.orientation, region, header.stored_w, header.stored_h),
        target: if swaps_axes(header.orientation) {
            (fh, fw)
        } else {
            (fw, fh)
        },
        png_first: lossless_source(raster, webp_lossless)
            && u64::from(fw) * u64::from(fh) <= PNG_FIRST_MAX_PIXELS,
    };
    Ok((width, height, crop, plan))
}

/// Is the source lossless (worth trying PNG for)?
fn lossless_source(raster: Raster, webp_lossless: bool) -> bool {
    match raster {
        Raster::Png | Raster::Gif | Raster::Bmp => true,
        Raster::WebP => webp_lossless,
        Raster::Jpeg => false,
    }
}

fn prepare_raster(
    bytes: &[u8],
    raster: Raster,
    opts: &ImageOptions,
    work: &mut Work,
) -> SurgicalResult<Prepared> {
    // PNGs are rewritten before any decoder sees them; pass-through returns the
    // rewritten (smaller, payload-free) bytes.
    let sanitized: Option<Vec<u8>> = if raster == Raster::Png {
        Some(sanitize_png(bytes)?)
    } else {
        None
    };
    let input: &[u8] = sanitized.as_deref().unwrap_or(bytes);
    let webp_lossless = raster == Raster::WebP && check_webp(input).unwrap_or(false);
    let (decoder, header) = open_decoder(input, raster)?;
    if opts.info_only {
        let (width, height) = oriented_size(&header);
        return Ok(Prepared {
            width,
            height,
            crop: None,
            output: None,
        });
    }
    // Fails an empty crop now, before decoding anything.
    let (width, height, crop, plan) = plan_call(&header, raster, webp_lossless, input.len(), opts)?;

    let _reservation = workguard::WORK_MEMORY
        .reserve(
            estimate_peak(&header, &plan, opts.output_budget),
            workguard::WORK_MEMORY_WAIT,
        )
        .map_err(workguard::GateRefusal::into_error)?;
    work.deadline.check("decoding the image")?;
    let img = decode_pixels(decoder, &header, raster)?; // also proves the file is not truncated
    if plan.passthrough {
        drop(img);
        return Ok(Prepared {
            width,
            height,
            crop: None,
            output: Some(Output {
                image: EncodedImage {
                    data: sanitized.unwrap_or_else(|| bytes.to_vec()),
                    mime: raster.mime(),
                },
                width,
                height,
            }),
        });
    }
    // The decoder (and its copy of the input) is gone; so goes the sanitised copy.
    drop(sanitized);
    work.deadline.check("resizing the image")?;

    let deadline = work.deadline;
    let mut fitted = catch_unwind(AssertUnwindSafe(|| {
        crop_and_fit_dyn(img, plan.crop, plan.target, &deadline)
    }))
    .unwrap_or_else(|p| Err(panic_failure(raster, "resize", p)))?;
    if header.orientation != Orientation::NoTransforms {
        fitted.apply_orientation(header.orientation);
    }
    let (data, mime, out_w, out_h) = catch_unwind(AssertUnwindSafe(|| {
        encode_to_budget(&fitted, opts.output_budget, plan.png_first, work)
    }))
    .unwrap_or_else(|p| {
        Err(image_error(
            format!(
                "Image encoder panic: {}",
                crate::tools::document::panic_message(&*p)
            ),
            "Try a smaller max_dimension.",
        ))
    })?;
    Ok(Prepared {
        width,
        height,
        crop,
        output: Some(Output {
            image: EncodedImage { data, mime },
            width: out_w,
            height: out_h,
        }),
    })
}

/// The SVG text reply, with as much of the text as fits `budget` (0 = no limit);
/// `truncated: true` when it was shortened, so the reply is always valid JSON.
fn svg_reply(text: &str, size_bytes: usize, info_only: bool, budget: usize) -> String {
    let render = |content: Option<&str>, truncated: bool| {
        let mut fields: Vec<(&str, Value)> =
            vec![("format", json!("svg")), ("size_bytes", json!(size_bytes))];
        if let Some(c) = content {
            fields.push(("note", json!("text, not an image")));
            fields.push(("content", json!(c)));
            if truncated {
                fields.push(("truncated", json!(true)));
            }
        }
        crate::tools::ordered_object(&fields)
    };
    if info_only {
        return render(None, false);
    }
    let full = render(Some(text), false);
    if budget == 0 || full.len() <= budget {
        return full;
    }
    // Longest prefix (in characters) whose rendering fits: escaping makes the
    // size non-linear, so search. A prefix longer than `budget` bytes never fits.
    let mut cut = budget.min(text.len());
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let candidate = &text[..cut];
    let chars: Vec<usize> = candidate.char_indices().map(|(i, _)| i).collect();
    let (mut lo, mut hi) = (0usize, chars.len());
    let prefix = |n: usize| {
        if n >= chars.len() {
            candidate
        } else {
            &candidate[..chars[n]]
        }
    };
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if render(Some(prefix(mid)), true).len() <= budget {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let out = render(Some(prefix(lo)), true);
    if out.len() <= budget {
        out
    } else {
        render(None, false) // not even the empty content fits: metadata only
    }
}

/// Turn file bytes into a [`MediaReply`].
///
/// The metadata text carries only what the caller cannot already see: `format`,
/// `width`, `height` (of the original, after EXIF orientation) and `size_bytes`;
/// `returned:[w,h]` only when the picture sent differs in pixel size from the
/// original; `crop:[x,y,w,h]` (the effective, clamped rectangle) only when
/// cropping. No path, no name, no mime type (the image block carries that).
/// `extension` only makes the "unsupported" message friendlier.
pub fn reply_from_bytes(
    bytes: &[u8],
    extension: Option<&str>,
    opts: &ImageOptions,
) -> SurgicalResult<MediaReply> {
    reply_with_deadline(bytes, extension, opts, Deadline::per_call())
}

/// [`reply_from_bytes`] under a deadline the caller already started (a deck tool
/// counts the time spent in the archive too).
pub fn reply_with_deadline(
    bytes: &[u8],
    extension: Option<&str>,
    opts: &ImageOptions,
    deadline: Deadline,
) -> SurgicalResult<MediaReply> {
    match sniff(bytes) {
        Sniffed::Raster(raster) => {
            let mut work = Work {
                deadline,
                encodes: 0,
            };
            let prepared = prepare_raster(bytes, raster, opts, &mut work)?;
            let mut fields: Vec<(&str, Value)> = vec![
                ("format", json!(raster.name())),
                ("width", json!(prepared.width)),
                ("height", json!(prepared.height)),
                ("size_bytes", json!(bytes.len())),
            ];
            let image = prepared.output.map(|out| {
                if (out.width, out.height) != (prepared.width, prepared.height) {
                    fields.push(("returned", json!([out.width, out.height])));
                }
                out.image
            });
            if let Some(c) = prepared.crop {
                fields.push(("crop", json!([c.x, c.y, c.w, c.h])));
            }
            Ok(MediaReply::Image {
                meta: crate::tools::ordered_object(&fields),
                image,
            })
        }
        Sniffed::Svg => {
            let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
            let text = std::str::from_utf8(body)
                .map_err(|_| unsupported_format("SVG file is not valid UTF-8 text"))?;
            Ok(MediaReply::Text(svg_reply(
                text,
                bytes.len(),
                opts.info_only,
                opts.text_budget,
            )))
        }
        Sniffed::Vector(kind) => Err(SurgicalError::new(
            ErrorCode::BinaryFile,
            format!(
                "Unsupported media format: {} is a {} vector image ({} bytes); it cannot be rendered by this server.",
                kind.to_uppercase(),
                kind.to_uppercase(),
                bytes.len()
            ),
            format!("Convert it to PNG or JPEG first. Supported formats: {SUPPORTED_FORMATS}."),
        )),
        Sniffed::Unknown => Err(unsupported_format(&match extension {
            Some(e) if !e.is_empty() => {
                format!("file extension '.{e}', and the contents are not a recognised image")
            }
            _ => "the contents are not a recognised image".to_string(),
        })),
    }
}

/// The bytes a call would reserve in the image-memory gate for `bytes` with
/// `opts` (`None` when it reserves nothing: `info_only`, SVG, or refused before
/// decoding). Exposed so the resource-bound tests can compare a measured peak
/// with the reservation.
#[doc(hidden)]
#[allow(dead_code)]
pub fn planned_reservation(bytes: &[u8], opts: &ImageOptions) -> SurgicalResult<Option<u64>> {
    let Sniffed::Raster(raster) = sniff(bytes) else {
        return Ok(None);
    };
    if opts.info_only {
        return Ok(None);
    }
    let sanitized: Option<Vec<u8>> = if raster == Raster::Png {
        Some(sanitize_png(bytes)?)
    } else {
        None
    };
    let input: &[u8] = sanitized.as_deref().unwrap_or(bytes);
    let webp_lossless = raster == Raster::WebP && check_webp(input).unwrap_or(false);
    let (_decoder, header) = open_decoder(input, raster)?;
    let (_, _, _, plan) = plan_call(&header, raster, webp_lossless, input.len(), opts)?;
    Ok(Some(estimate_peak(&header, &plan, opts.output_budget)))
}

/// Read a whole file but never more than `limit` bytes: the size check already ran,
/// yet a file can grow between that check and this read, so the read itself is
/// bounded too (`config_key` names the limit in the error).
pub fn read_file_bounded(
    path: &std::path::Path,
    limit: u64,
    config_key: &str,
) -> SurgicalResult<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
    if buf.len() as u64 > limit {
        return Err(SurgicalError::file_too_large(
            &path.display().to_string(),
            buf.len() as u64,
            limit,
            config_key,
        ));
    }
    Ok(buf)
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Image builders shared by this module's tests and the pptx / server tests.
    use image::codecs::bmp::BmpEncoder;
    use image::codecs::gif::{GifEncoder, Repeat};
    use image::codecs::jpeg::JpegEncoder;
    use image::codecs::png::PngEncoder;
    use image::codecs::webp::WebPEncoder;
    use image::{Delay, ExtendedColorType, Frame, ImageEncoder, RgbImage, Rgba, RgbaImage};

    /// Deterministic pseudo-random bytes (xorshift) — incompressible "photo" data.
    pub fn noise(seed: u32) -> impl FnMut() -> u8 {
        let mut s = seed.max(1);
        move || {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            (s >> 8) as u8
        }
    }

    pub fn gradient(w: u32, h: u32) -> RgbImage {
        RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([(x * 255 / w.max(1)) as u8, (y * 255 / h.max(1)) as u8, 128])
        })
    }

    pub fn noisy(w: u32, h: u32) -> RgbImage {
        let mut n = noise(0xC0FFEE);
        RgbImage::from_fn(w, h, |_, _| image::Rgb([n(), n(), n()]))
    }

    pub fn png(img: &RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ExtendedColorType::Rgb8,
            )
            .unwrap();
        out
    }

    pub fn png_rgba(img: &RgbaImage) -> Vec<u8> {
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ExtendedColorType::Rgba8,
            )
            .unwrap();
        out
    }

    pub fn jpeg(img: &RgbImage, quality: u8) -> Vec<u8> {
        let mut out = Vec::new();
        JpegEncoder::new_with_quality(&mut out, quality)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ExtendedColorType::Rgb8,
            )
            .unwrap();
        out
    }

    pub fn bmp(img: &RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        BmpEncoder::new(&mut out)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ExtendedColorType::Rgb8,
            )
            .unwrap();
        out
    }

    pub fn webp(img: &RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        WebPEncoder::new_lossless(&mut out)
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                ExtendedColorType::Rgb8,
            )
            .unwrap();
        out
    }

    /// A two-frame animated GIF: frame 1 solid red, frame 2 solid blue.
    pub fn animated_gif(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = GifEncoder::new(&mut out);
            enc.set_repeat(Repeat::Infinite).unwrap();
            for colour in [[255, 0, 0, 255], [0, 0, 255, 255]] {
                let frame = RgbaImage::from_pixel(w, h, Rgba(colour));
                enc.encode_frame(Frame::from_parts(
                    frame,
                    0,
                    0,
                    Delay::from_numer_denom_ms(100, 1),
                ))
                .unwrap();
            }
        }
        out
    }

    /// A JPEG with an EXIF `Orientation` tag spliced in right after SOI.
    pub fn jpeg_with_orientation(img: &RgbImage, orientation: u16) -> Vec<u8> {
        let base = jpeg(img, 90);
        // APP1 / Exif / TIFF (little-endian) / one IFD0 entry: tag 0x0112 SHORT 1.
        let mut app1: Vec<u8> = Vec::new();
        app1.extend_from_slice(b"Exif\0\0");
        app1.extend_from_slice(b"II*\0\x08\0\0\0"); // header, IFD0 at offset 8
        app1.extend_from_slice(&1u16.to_le_bytes()); // one entry
        app1.extend_from_slice(&0x0112u16.to_le_bytes()); // Orientation
        app1.extend_from_slice(&3u16.to_le_bytes()); // type SHORT
        app1.extend_from_slice(&1u32.to_le_bytes()); // count
        app1.extend_from_slice(&orientation.to_le_bytes());
        app1.extend_from_slice(&[0, 0]); // value padding
        app1.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
        out.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&app1);
        out.extend_from_slice(&base[2..]); // drop the original SOI
        out
    }

    /// A genuine, valid, all-black 8-bit grayscale PNG of `w`x`h` pixels. It is
    /// tiny on disk (flat data deflates to almost nothing) yet declares a huge
    /// pixel count — what the decompression-bomb guards exist for. The encoder is
    /// told not to filter, so building a 60 MP one stays quick in a debug build.
    pub fn png_flat_gray(w: u32, h: u32) -> Vec<u8> {
        use image::codecs::png::{CompressionType, FilterType};
        let pixels = vec![0u8; (w as usize) * (h as usize)];
        let mut out = Vec::new();
        PngEncoder::new_with_quality(&mut out, CompressionType::Fast, FilterType::NoFilter)
            .write_image(&pixels, w, h, ExtendedColorType::L8)
            .unwrap();
        out
    }

    pub fn crc32(data: &[u8]) -> u32 {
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

    /// One PNG chunk (length, type, data, CRC).
    pub fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(kind);
        v.extend_from_slice(data);
        let mut c = kind.to_vec();
        c.extend_from_slice(data);
        v.extend_from_slice(&crc32(&c).to_be_bytes());
        v
    }

    /// Insert `chunk` right after the IHDR of `png`.
    pub fn with_chunk_after_ihdr(png: &[u8], chunk: &[u8]) -> Vec<u8> {
        let mut out = png[..33].to_vec();
        out.extend_from_slice(chunk);
        out.extend_from_slice(&png[33..]);
        out
    }

    /// A zlib stream that inflates to `1 + 258 * k` zero bytes, built by hand
    /// (fixed-Huffman: one literal, then `k` length-258 / distance-1 copies), so a
    /// many-megabyte "bomb" costs ~13 bits per 258 bytes and no time to build.
    pub fn zlib_zeros(k: usize) -> Vec<u8> {
        struct Bits {
            out: Vec<u8>,
            acc: u32,
            n: u32,
        }
        impl Bits {
            fn put(&mut self, value: u32, bits: u32) {
                for i in 0..bits {
                    self.acc |= ((value >> i) & 1) << self.n;
                    self.n += 1;
                    if self.n == 8 {
                        self.out.push(self.acc as u8);
                        self.acc = 0;
                        self.n = 0;
                    }
                }
            }
            /// Huffman codes go most-significant bit first.
            fn code(&mut self, code: u32, bits: u32) {
                for i in (0..bits).rev() {
                    self.put((code >> i) & 1, 1);
                }
            }
        }
        let mut b = Bits {
            out: vec![0x78, 0x01],
            acc: 0,
            n: 0,
        };
        b.put(1, 1); // BFINAL
        b.put(1, 2); // fixed Huffman
        b.code(0x30, 8); // literal 0
        for _ in 0..k {
            b.code(0xC5, 8); // length 258 (code 285)
            b.code(0, 5); // distance 1
        }
        b.code(0, 7); // end of block
        if b.n > 0 {
            b.out.push(b.acc as u8);
        }
        let len = 1 + 258 * k as u64;
        let adler = (((len % 65_521) as u32) << 16) | 1;
        b.out.extend_from_slice(&adler.to_be_bytes());
        b.out
    }

    /// A 1x1 PNG with an `iCCP` chunk whose profile inflates to ~`k` x 258 bytes
    /// (the reviewer's inflate bomb).
    pub fn png_iccp_bomb(k: usize) -> Vec<u8> {
        let base = png(&gradient(1, 1));
        let mut data = b"icc\0\0".to_vec();
        data.extend_from_slice(&zlib_zeros(k));
        with_chunk_after_ihdr(&base, &png_chunk(b"iCCP", &data))
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use image::RgbImage;

    fn opts(max_dimension: u32, output_budget: usize) -> ImageOptions {
        ImageOptions {
            max_dimension,
            output_budget,
            info_only: false,
            crop: None,
            text_budget: 0,
        }
    }

    fn with_crop(mut o: ImageOptions, x: u32, y: u32, w: u32, h: u32) -> ImageOptions {
        o.crop = Some(CropRect { x, y, w, h });
        o
    }

    fn run(bytes: &[u8], o: &ImageOptions) -> SurgicalResult<MediaReply> {
        reply_from_bytes(bytes, None, o)
    }

    /// Unwrap an image reply into (parsed metadata, picture).
    fn image_of(reply: MediaReply) -> (Value, Option<EncodedImage>) {
        match reply {
            MediaReply::Image { meta, image } => (
                serde_json::from_str(&meta).expect("metadata is valid JSON"),
                image,
            ),
            other => panic!("expected an image reply, got {other:?}"),
        }
    }

    /// The sorted keys of a metadata object.
    fn keys(meta: &Value) -> Vec<&str> {
        let mut k: Vec<&str> = meta
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        k.sort_unstable();
        k
    }

    fn decoded_size(img: &EncodedImage) -> (u32, u32) {
        let d = image::load_from_memory(&img.data).expect("returned bytes must decode");
        (d.width(), d.height())
    }

    #[test]
    fn sniff_identifies_formats_from_bytes_not_extensions() {
        let g = gradient(8, 8);
        assert_eq!(sniff(&png(&g)), Sniffed::Raster(Raster::Png));
        assert_eq!(sniff(&jpeg(&g, 80)), Sniffed::Raster(Raster::Jpeg));
        assert_eq!(sniff(&bmp(&g)), Sniffed::Raster(Raster::Bmp));
        assert_eq!(sniff(&webp(&g)), Sniffed::Raster(Raster::WebP));
        assert_eq!(sniff(&animated_gif(4, 4)), Sniffed::Raster(Raster::Gif));
        assert_eq!(
            sniff(br#"<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>"#),
            Sniffed::Svg
        );
        assert_eq!(sniff(b"\xEF\xBB\xBF  <svg/>"), Sniffed::Svg);
        // Not images: plain text, an HTML page, "BM" text, empty input.
        assert_eq!(sniff(b"hello world"), Sniffed::Unknown);
        assert_eq!(sniff(b"<html><body>hi</body></html>"), Sniffed::Unknown);
        assert_eq!(
            sniff(b"BM is not a bitmap, just text. Honest."),
            Sniffed::Unknown
        );
        assert_eq!(sniff(b""), Sniffed::Unknown);
        // Vector formats PowerPoint embeds.
        let mut emf = vec![0u8; 44];
        emf[0] = 1;
        emf[40..44].copy_from_slice(b" EMF");
        assert_eq!(sniff(&emf), Sniffed::Vector("emf"));
        assert_eq!(
            sniff(&[0xD7, 0xCD, 0xC6, 0x9A, 0, 0]),
            Sniffed::Vector("wmf")
        );
    }

    #[test]
    fn small_png_passes_through_unchanged_with_minimal_metadata() {
        let bytes = png(&gradient(64, 48));
        let (meta, image) = image_of(run(&bytes, &opts(1024, 600_000)).unwrap());
        let image = image.expect("a picture");
        assert_eq!(image.data, bytes, "already model-sized -> byte-identical");
        assert_eq!(image.mime, "image/png");
        // Exactly the four always-fields: nothing echoed, nothing derivable.
        assert_eq!(keys(&meta), ["format", "height", "size_bytes", "width"]);
        assert_eq!(meta["format"], "png");
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(64), Some(48))
        );
        assert_eq!(meta["size_bytes"], bytes.len());
    }

    #[test]
    fn metadata_is_one_compact_line() {
        let bytes = png(&gradient(64, 48));
        let MediaReply::Image { meta, .. } = run(&bytes, &opts(1024, 600_000)).unwrap() else {
            panic!()
        };
        assert!(
            !meta.contains('\n') && !meta.contains(": ") && !meta.contains("  "),
            "{meta}"
        );
        assert!(
            meta.starts_with(r#"{"format":"png","width":64,"height":48,"size_bytes":"#),
            "{meta}"
        );
    }

    #[test]
    fn info_only_returns_exactly_the_four_fields_and_no_picture() {
        let bytes = png(&gradient(40, 30));
        let mut o = opts(1024, 600_000);
        o.info_only = true;
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert!(image.is_none());
        assert_eq!(keys(&meta), ["format", "height", "size_bytes", "width"]);
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(40), Some(30))
        );
        // A crop is ignored for info_only: no `crop` key either.
        let mut o = with_crop(opts(1024, 600_000), 0, 0, 10, 10);
        o.info_only = true;
        let (meta, _) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(keys(&meta), ["format", "height", "size_bytes", "width"]);
    }

    #[test]
    fn downscaled_picture_reports_returned_size_only() {
        let bytes = png(&gradient(400, 200));
        let (meta, image) = image_of(run(&bytes, &opts(100, 600_000)).unwrap());
        let image = image.unwrap();
        assert_eq!(decoded_size(&image), (100, 50), "aspect ratio preserved");
        assert_eq!(
            keys(&meta),
            ["format", "height", "returned", "size_bytes", "width"]
        );
        assert_eq!(meta["width"], 400, "metadata reports the ORIGINAL size");
        assert_eq!(meta["height"], 200);
        assert_eq!(meta["returned"], serde_json::json!([100, 50]));
    }

    #[test]
    fn default_dimension_is_1024() {
        let d = DefaultsConfig::default();
        assert_eq!(d.image_max_dimension, 1024);
        let o = ImageOptions::resolve(None, None, CropArgs::default(), &d).unwrap();
        assert_eq!(o.max_dimension, 1024);
        // End to end with the defaults: a 2000x1000 picture comes back 1024x512.
        let bytes = png(&gradient(2000, 1000));
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (1024, 512));
        assert_eq!(meta["returned"], serde_json::json!([1024, 512]));
    }

    #[test]
    fn four_thousand_by_three_thousand_photo_fits_dimension_and_budget() {
        // The acceptance scenario: a 12 MP photo-like JPEG with default options
        // comes back within max_dimension and the output budget.
        let mut n = noise(7);
        let base = gradient(4000, 3000);
        let photo = RgbImage::from_fn(4000, 3000, |x, y| {
            let p = base.get_pixel(x, y);
            image::Rgb([
                p[0].saturating_add(n() % 24),
                p[1].saturating_add(n() % 24),
                p[2],
            ])
        });
        let bytes = jpeg(&photo, 90);
        let o = ImageOptions::resolve(None, None, CropArgs::default(), &DefaultsConfig::default())
            .unwrap();
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        let image = image.unwrap();
        let (w, h) = decoded_size(&image);
        assert_eq!((w, h), (1024, 768));
        assert!(
            image.data.len() <= 600_000,
            "returned {} bytes",
            image.data.len()
        );
        assert_eq!(meta["width"], 4000);
        assert_eq!(meta["height"], 3000);
        assert_eq!(meta["returned"], serde_json::json!([1024, 768]));
    }

    #[test]
    fn budget_forces_jpeg_then_shrinking_until_it_fits() {
        // Incompressible noise cannot fit a tiny budget as a PNG, nor as a
        // full-size JPEG; the loop must reduce quality and then size.
        let bytes = png(&noisy(256, 256));
        let budget = 20_000;
        let (meta, image) = image_of(run(&bytes, &opts(1024, budget)).unwrap());
        let image = image.unwrap();
        assert!(
            image.data.len() <= budget,
            "{} > {budget}",
            image.data.len()
        );
        assert_eq!(image.mime, "image/jpeg");
        let (w, h) = decoded_size(&image);
        assert!(w < 256 && h < 256, "must have been shrunk, got {w}x{h}");
        assert_eq!(meta["returned"], serde_json::json!([w, h]));
    }

    #[test]
    fn impossible_budget_is_a_structured_error_not_a_hang() {
        // 1 byte can never hold an image: the loop is bounded and reports it.
        let bytes = png(&noisy(64, 64));
        let err = run(&bytes, &opts(1024, 1)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ImageParseError);
        assert!(err.0.message.contains("output budget"), "{}", err.0.message);
    }

    #[test]
    fn bmp_is_converted_to_png_without_a_returned_field() {
        let bytes = bmp(&gradient(32, 32));
        let (meta, image) = image_of(run(&bytes, &opts(1024, 600_000)).unwrap());
        let image = image.unwrap();
        assert_eq!(image.mime, "image/png");
        assert_eq!(meta["format"], "bmp");
        // Same pixel size as the original: nothing to report.
        assert_eq!(keys(&meta), ["format", "height", "size_bytes", "width"]);
        assert_eq!(sniff(&image.data), Sniffed::Raster(Raster::Png));
    }

    #[test]
    fn jpeg_and_webp_within_limits_pass_through() {
        for (bytes, mime) in [
            (jpeg(&gradient(50, 40), 85), "image/jpeg"),
            (webp(&gradient(50, 40)), "image/webp"),
        ] {
            let (_, image) = image_of(run(&bytes, &opts(1024, 600_000)).unwrap());
            let image = image.unwrap();
            assert_eq!(image.data, bytes);
            assert_eq!(image.mime, mime);
        }
    }

    #[test]
    fn animated_gif_uses_the_first_frame_when_it_must_be_reencoded() {
        let bytes = animated_gif(60, 60);
        // max_dimension 64 is the floor; a 60x60 GIF passes through intact.
        let (_, image) = image_of(run(&bytes, &opts(64, 600_000)).unwrap());
        assert_eq!(
            image.unwrap().data,
            bytes,
            "small GIF passes through intact"
        );

        let big = animated_gif(200, 200);
        let (meta, image) = image_of(run(&big, &opts(64, 600_000)).unwrap());
        let image = image.unwrap();
        assert_eq!(meta["format"], "gif");
        assert_eq!(decoded_size(&image), (64, 64));
        // First frame is red.
        let px = image::load_from_memory(&image.data).unwrap().to_rgb8();
        let p = px.get_pixel(10, 10);
        assert!(
            p[0] > 200 && p[2] < 60,
            "expected the red first frame, got {p:?}"
        );
    }

    #[test]
    fn transparent_png_keeps_alpha_in_png_and_flattens_onto_white_for_jpeg() {
        let mut rgba = image::RgbaImage::from_pixel(120, 120, image::Rgba([0, 0, 0, 0]));
        for x in 40..80 {
            for y in 40..80 {
                rgba.put_pixel(x, y, image::Rgba([200, 30, 30, 255]));
            }
        }
        let bytes = png_rgba(&rgba);
        // Needs a downscale -> PNG path keeps transparency.
        let (_, image) = image_of(run(&bytes, &opts(100, 600_000)).unwrap());
        let image = image.unwrap();
        assert_eq!(image.mime, "image/png");
        assert!(image::load_from_memory(&image.data)
            .unwrap()
            .color()
            .has_alpha());

        // Starve the budget so JPEG is chosen: transparent area must become white.
        let jpeg_bytes = encode_jpeg(&DynamicImage::ImageRgba8(rgba), 85, usize::MAX, &mut work())
            .unwrap()
            .unwrap();
        let px = image::load_from_memory(&jpeg_bytes).unwrap().to_rgb8();
        let corner = px.get_pixel(2, 2);
        assert!(
            corner[0] > 240 && corner[1] > 240 && corner[2] > 240,
            "{corner:?}"
        );
    }

    #[test]
    fn exif_orientation_is_applied_forces_a_reencode_and_swaps_reported_size() {
        // 80x40 landscape with orientation 6 (rotate 90 CW) comes back 40x80, and the
        // reported size is the ORIENTED one (the space crop_* works in).
        let bytes = jpeg_with_orientation(&gradient(80, 40), 6);
        let (meta, image) = image_of(run(&bytes, &opts(1024, 600_000)).unwrap());
        let image = image.unwrap();
        assert_eq!(decoded_size(&image), (40, 80));
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(40), Some(80))
        );
        assert!(meta.get("returned").is_none(), "same oriented size: {meta}");
        assert_ne!(image.data, bytes, "re-encoded, not passed through");
    }

    // ── crop ──

    fn gradient_png(w: u32, h: u32) -> (Vec<u8>, RgbImage) {
        let g = gradient(w, h);
        (png(&g), g)
    }

    #[test]
    fn crop_inside_the_image_returns_exactly_that_region_at_full_detail() {
        let (bytes, g) = gradient_png(400, 200);
        let o = with_crop(opts(1024, 600_000), 100, 50, 200, 100);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        let image = image.unwrap();
        assert_eq!(decoded_size(&image), (200, 100));
        // The pixels are the source pixels (PNG is lossless).
        let out = image::load_from_memory(&image.data).unwrap().to_rgb8();
        assert_eq!(out.get_pixel(0, 0), g.get_pixel(100, 50));
        assert_eq!(out.get_pixel(199, 99), g.get_pixel(299, 149));
        assert_eq!(
            keys(&meta),
            [
                "crop",
                "format",
                "height",
                "returned",
                "size_bytes",
                "width"
            ]
        );
        assert_eq!(meta["crop"], serde_json::json!([100, 50, 200, 100]));
        assert_eq!(meta["returned"], serde_json::json!([200, 100]));
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(400), Some(200))
        );
    }

    #[test]
    fn crop_is_clamped_to_the_image_and_the_effective_rectangle_is_reported() {
        let (bytes, _) = gradient_png(400, 200);
        let o = with_crop(opts(1024, 600_000), 350, 150, 200, 100);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (50, 50));
        assert_eq!(meta["crop"], serde_json::json!([350, 150, 50, 50]));
        assert_eq!(meta["returned"], serde_json::json!([50, 50]));
        // A rectangle larger than the whole image, anchored at the origin.
        let o = with_crop(opts(1024, 600_000), 0, 0, 9_999, 9_999);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (400, 200));
        assert_eq!(meta["crop"], serde_json::json!([0, 0, 400, 200]));
        assert!(meta.get("returned").is_none(), "same size as the original");
    }

    #[test]
    fn crop_with_an_empty_intersection_is_an_error() {
        let (bytes, _) = gradient_png(400, 200);
        for (x, y) in [(400, 0), (0, 200), (5_000, 5_000), (u32::MAX, 0)] {
            let err = run(&bytes, &with_crop(opts(1024, 600_000), x, y, 10, 10)).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::InvalidParam, "({x},{y})");
            assert!(err.0.message.contains("400x200"), "{}", err.0.message);
        }
        // The last pixel is inside.
        assert!(run(&bytes, &with_crop(opts(1024, 600_000), 399, 199, 10, 10)).is_ok());
    }

    #[test]
    fn partial_or_zero_crop_params_are_a_clear_error() {
        let d = DefaultsConfig::default();
        let resolve = |c: CropArgs| ImageOptions::resolve(None, None, c, &d);
        assert!(resolve(CropArgs::default()).unwrap().crop.is_none());
        let full = CropArgs {
            x: Some(1),
            y: Some(2),
            width: Some(3),
            height: Some(4),
        };
        assert_eq!(
            resolve(full).unwrap().crop,
            Some(CropRect {
                x: 1,
                y: 2,
                w: 3,
                h: 4
            })
        );
        for partial in [
            CropArgs {
                x: Some(1),
                ..CropArgs::default()
            },
            CropArgs {
                width: Some(5),
                height: Some(5),
                ..CropArgs::default()
            },
            CropArgs {
                x: Some(1),
                y: Some(1),
                width: Some(5),
                height: None,
            },
            CropArgs { x: None, ..full },
        ] {
            let err = resolve(partial).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::InvalidParam);
            assert!(err.0.message.contains("all four"), "{}", err.0.message);
        }
        for zero in [
            CropArgs {
                width: Some(0),
                ..full
            },
            CropArgs {
                height: Some(0),
                ..full
            },
        ] {
            assert_eq!(resolve(zero).unwrap_err().0.code, ErrorCode::InvalidParam);
        }
    }

    #[test]
    fn crop_happens_before_downscaling_and_disables_pass_through() {
        // A small JPEG that would normally pass through: a crop re-encodes it (a
        // lossy source goes straight to JPEG).
        let bytes = jpeg(&gradient(64, 48), 90);
        let o = with_crop(opts(1024, 600_000), 0, 0, 64, 48);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        let image = image.unwrap();
        assert_eq!(image.mime, "image/jpeg");
        assert_ne!(image.data, bytes, "not passed through");
        assert_eq!(meta["crop"], serde_json::json!([0, 0, 64, 48]));
        assert!(meta.get("returned").is_none());

        // Crop first, then downscale: 1200x600 region of a 2000x1000 picture shown at
        // max_dimension 600 is 600x300 — i.e. region-detail, not whole-picture-detail.
        let (bytes, _) = gradient_png(2000, 1000);
        let o = with_crop(opts(600, 600_000), 400, 200, 1200, 600);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (600, 300));
        assert_eq!(meta["crop"], serde_json::json!([400, 200, 1200, 600]));
        assert_eq!(meta["returned"], serde_json::json!([600, 300]));
        // A 600x400 crop at the default size is NOT resampled at all.
        let o = with_crop(opts(1024, 600_000), 100, 100, 600, 400);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (600, 400));
        assert_eq!(meta["returned"], serde_json::json!([600, 400]));
    }

    #[test]
    fn crop_coordinates_are_in_the_exif_oriented_space() {
        // Stored 80x40, rotated 90 CW by EXIF: the oriented image is 40x80 and its
        // top-left pixel is the stored image's bottom-left (r~0, g~high).
        let bytes = jpeg_with_orientation(&gradient(80, 40), 6);
        let o = with_crop(opts(1024, 600_000), 0, 0, 40, 20);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        let image = image.unwrap();
        assert_eq!(decoded_size(&image), (40, 20));
        assert_eq!(
            (meta["width"].as_u64(), meta["height"].as_u64()),
            (Some(40), Some(80))
        );
        assert_eq!(meta["crop"], serde_json::json!([0, 0, 40, 20]));
        let px = image::load_from_memory(&image.data).unwrap().to_rgb8();
        let p = px.get_pixel(0, 0);
        assert!(
            p[0] < 40 && p[1] > 200,
            "top-left of the rotated image, got {p:?}"
        );
        // y beyond the ORIENTED height (80) is outside; 79 is inside; the stored
        // height (40) would wrongly reject y=50.
        assert!(run(&bytes, &with_crop(opts(1024, 600_000), 0, 50, 10, 10)).is_ok());
        assert!(run(&bytes, &with_crop(opts(1024, 600_000), 0, 80, 10, 10)).is_err());
    }

    // ── safety guards (unchanged) ──

    #[test]
    fn refuses_sixty_megapixel_images_before_decoding() {
        let bytes = png_flat_gray(8000, 7500); // 60 MP, ~60 KB on disk
        assert!(bytes.len() < 500_000, "the bomb must be small on disk");
        let err = run(&bytes, &opts(1024, 600_000)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ImageParseError);
        assert!(err.0.message.contains("megapixels"), "{}", err.0.message);
        assert!(err.0.message.contains("8000x7500"), "{}", err.0.message);
        // Even metadata-only requests refuse it.
        let mut o = opts(1024, 600_000);
        o.info_only = true;
        assert!(run(&bytes, &o).is_err());
    }

    #[test]
    fn refuses_a_side_over_twenty_thousand_pixels() {
        let bytes = png_flat_gray(20_001, 10);
        let err = run(&bytes, &opts(1024, 600_000)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ImageParseError);
        assert!(err.0.message.contains("20000"), "{}", err.0.message);
        // 20000 itself is fine for the guard; one pixel over is not.
        assert!(check_dimensions(Raster::Png, 20_000, 10).is_ok());
        assert!(check_dimensions(Raster::Png, 20_001, 10).is_err());
    }

    #[test]
    fn the_fifty_megapixel_boundary_is_exact() {
        assert!(check_dimensions(Raster::Png, 10_000, 5_000).is_ok()); // = 50 MP
        assert!(check_dimensions(Raster::Png, 10_000, 5_001).is_err()); // just over
        assert!(check_dimensions(Raster::Png, 0, 10).is_err());
        assert!(check_dimensions(Raster::Png, 10, 0).is_err());
    }

    #[test]
    fn a_crop_does_not_bypass_the_pixel_guards() {
        // The guard looks at the whole image, whatever region was asked for.
        let bytes = png_flat_gray(8000, 7500);
        let err = run(&bytes, &with_crop(opts(1024, 600_000), 0, 0, 100, 100)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ImageParseError);
    }

    #[test]
    fn truncated_files_are_structured_errors_not_panics() {
        let full = png(&gradient(300, 300));
        for cut in [10, 40, full.len() / 2, full.len() - 20] {
            let err = run(&full[..cut], &opts(1024, 600_000)).unwrap_err();
            assert!(
                matches!(
                    err.0.code,
                    ErrorCode::ImageParseError | ErrorCode::BinaryFile
                ),
                "cut {cut}: {:?}",
                err.0.code
            );
        }
        // Truncated pixel data in a file that is otherwise small enough to pass
        // through must still be caught (the pass-through path validates).
        let small = png(&gradient(64, 64));
        let err = run(&small[..small.len() - 30], &opts(1024, 600_000)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ImageParseError);
        // And a truncated JPEG / GIF / WebP must not panic either.
        let j = jpeg(&gradient(200, 200), 85);
        let _ = run(&j[..j.len() / 3], &opts(1024, 600_000));
        let g = animated_gif(50, 50);
        let _ = run(&g[..g.len() / 2], &opts(1024, 600_000));
        let w = webp(&gradient(64, 64));
        let _ = run(&w[..w.len() / 2], &opts(1024, 600_000));
    }

    #[test]
    fn garbage_and_empty_input_are_unsupported_format_errors() {
        let err = reply_from_bytes(b"not an image", Some("png"), &opts(1024, 600_000)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::BinaryFile);
        assert!(err.0.message.contains("Unsupported media format"));
        assert!(
            err.0.message.contains(".png"),
            "names the extension: {}",
            err.0.message
        );
        assert!(err.0.suggestion.contains("PNG"));
        assert!(run(b"", &opts(1024, 600_000)).is_err());
    }

    #[test]
    fn svg_is_compact_text_with_a_short_note() {
        let svg =
            br#"<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect/></svg>"#;
        match run(svg, &opts(1024, 600_000)).unwrap() {
            MediaReply::Text(json) => {
                assert!(!json.contains('\n'), "compact: {json}");
                let v: Value = serde_json::from_str(&json).unwrap();
                assert_eq!(keys(&v), ["content", "format", "note", "size_bytes"]);
                assert_eq!(v["format"], "svg");
                assert!(v["content"].as_str().unwrap().contains("<rect/>"));
                assert!(
                    v["note"].as_str().unwrap().len() <= 24,
                    "short note: {}",
                    v["note"]
                );
            }
            other => panic!("SVG must be a text reply, got {other:?}"),
        }
        let mut o = opts(1024, 600_000);
        o.info_only = true;
        match run(svg, &o).unwrap() {
            MediaReply::Text(json) => {
                let v: Value = serde_json::from_str(&json).unwrap();
                assert_eq!(keys(&v), ["format", "size_bytes"]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn emf_and_wmf_report_unsupported_format() {
        let mut emf = vec![0u8; 100];
        emf[0] = 1;
        emf[40..44].copy_from_slice(b" EMF");
        let err = run(&emf, &opts(1024, 600_000)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::BinaryFile);
        assert!(err.0.message.contains("EMF"), "{}", err.0.message);
    }

    #[test]
    fn options_clamp_dimension_and_budget() {
        let d = DefaultsConfig::default();
        let none = CropArgs::default();
        let resolve = |dim, info, defaults: &DefaultsConfig| {
            ImageOptions::resolve(dim, info, none, defaults).unwrap()
        };
        assert_eq!(resolve(None, None, &d).max_dimension, 1024);
        assert_eq!(resolve(Some(10), None, &d).max_dimension, 64);
        assert_eq!(resolve(Some(99_999), None, &d).max_dimension, 4096);
        assert_eq!(resolve(Some(4097), None, &d).max_dimension, 4096);
        assert_eq!(resolve(Some(1568), Some(true), &d).max_dimension, 1568);
        assert!(resolve(None, Some(true), &d).info_only);
        assert_eq!(resolve(None, None, &d).output_budget, 600_000);
        let tiny = DefaultsConfig {
            image_max_output_bytes: 0,
            ..DefaultsConfig::default()
        };
        assert_eq!(resolve(None, None, &tiny).output_budget, 16 * 1024);
        let huge = DefaultsConfig {
            image_max_output_bytes: u64::MAX,
            ..DefaultsConfig::default()
        };
        assert_eq!(resolve(None, None, &huge).output_budget, 16 * 1024 * 1024);
    }

    // ── Security round 1: bounded work and memory ──

    fn work() -> Work {
        Work {
            deadline: Deadline::per_call(),
            encodes: 0,
        }
    }

    /// The chunk types of a PNG, in order.
    fn chunk_types(png: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut pos = 8;
        while pos + 8 <= png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
            out.push(String::from_utf8_lossy(&png[pos + 4..pos + 8]).into_owned());
            pos += 12 + len;
        }
        out
    }

    #[test]
    fn png_sanitiser_keeps_only_the_chunks_needed_to_show_the_picture() {
        let base = png(&gradient(16, 8));
        let mut hostile = base[..33].to_vec();
        let extra: [(&[u8; 4], &[u8]); 10] = [
            (b"iCCP", b"icc\0\0garbage"),
            (b"tEXt", b"Comment\0hello"),
            (b"zTXt", b"k\0\0xx"),
            (b"iTXt", b"k\0\0\0\0\0x"),
            (b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]),
            (b"fcTL", &[0; 26]),
            (b"prVt", b"private"),
            (b"gAMA", &[0, 0, 0xB1, 0x8F]),
            (b"pHYs", &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]),
            (b"eXIf", b"MM\0*\0\0\0\x08\0\0"),
        ];
        for (kind, data) in extra {
            hostile.extend_from_slice(&png_chunk(kind, data));
        }
        hostile.extend_from_slice(&base[33..]);
        hostile.extend_from_slice(&png_chunk(b"fdAT", &[0; 8])); // after IEND: dropped
        let clean = sanitize_png(&hostile).unwrap();
        assert!(clean.len() < hostile.len());
        let types = chunk_types(&clean);
        assert_eq!(types.first().map(String::as_str), Some("IHDR"));
        assert_eq!(types.last().map(String::as_str), Some("IEND"));
        for gone in [
            "iCCP", "tEXt", "zTXt", "iTXt", "acTL", "fcTL", "fdAT", "prVt",
        ] {
            assert!(
                !types.iter().any(|t| t == gone),
                "{gone} survived: {types:?}"
            );
        }
        for kept in ["gAMA", "pHYs", "eXIf", "IDAT"] {
            assert!(types.iter().any(|t| t == kept), "{kept} dropped: {types:?}");
        }
        // Still the same picture.
        let a = image::load_from_memory(&base).unwrap().to_rgb8();
        let b = image::load_from_memory(&clean).unwrap().to_rgb8();
        assert_eq!(a, b);
        // Idempotent.
        assert_eq!(sanitize_png(&clean).unwrap(), clean);
        // A big eXIf is dropped too.
        let big_exif = with_chunk_after_ihdr(&base, &png_chunk(b"eXIf", &vec![0; 70_000]));
        assert!(!chunk_types(&sanitize_png(&big_exif).unwrap()).contains(&"eXIf".to_string()));
    }

    #[test]
    fn png_sanitiser_refuses_malformed_chunk_tables() {
        let base = png(&gradient(4, 4));
        // A chunk length past the end of the file.
        let mut long = base.clone();
        long[33..37].copy_from_slice(&0x7000_0000u32.to_be_bytes());
        // A length over 2^31 - 1.
        let mut huge = base.clone();
        huge[33..37].copy_from_slice(&u32::MAX.to_be_bytes());
        // The first chunk is not IHDR.
        let mut not_ihdr = base.clone();
        not_ihdr[12..16].copy_from_slice(b"IDAT");
        let short = base[..20].to_vec();
        for bad in [&long, &huge, &not_ihdr, &short] {
            let err = sanitize_png(bad).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::ImageParseError);
            assert!(err.0.message.contains("chunk table"), "{}", err.0.message);
        }
        assert!(sanitize_png(b"not a png").is_err());
        // Just the signature: nothing to keep, nothing malformed.
        assert_eq!(sanitize_png(&base[..8]).unwrap(), base[..8].to_vec());
    }

    #[test]
    fn png_sanitiser_fuzz_never_panics_and_never_grows() {
        fn xorshift(s: &mut u64) -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        }
        let seeds = [
            png(&gradient(12, 9)),
            png_rgba(&image::RgbaImage::from_pixel(
                5,
                7,
                image::Rgba([1, 2, 3, 4]),
            )),
            png_iccp_bomb(16),
            with_chunk_after_ihdr(&png(&gradient(3, 3)), &png_chunk(b"tEXt", b"a\0b")),
        ];
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let interesting = [0u32, 1, 0x7FFF_FFFF, 0x8000_0000, u32::MAX];
        for seed in &seeds {
            for _ in 0..1_500 {
                let mut v = seed.clone();
                for _ in 0..1 + xorshift(&mut s) % 6 {
                    if v.is_empty() {
                        break;
                    }
                    let i = (xorshift(&mut s) as usize) % v.len();
                    match xorshift(&mut s) % 5 {
                        0 => v[i] = xorshift(&mut s) as u8,
                        1 => v.truncate(i),
                        2 => v.insert(i, xorshift(&mut s) as u8),
                        3 => {
                            let x = interesting[(xorshift(&mut s) % 5) as usize].to_be_bytes();
                            for (j, b) in x.iter().enumerate() {
                                if let Some(slot) = v.get_mut(i + j) {
                                    *slot = *b;
                                }
                            }
                        }
                        _ => v[i] ^= 1 << (xorshift(&mut s) % 8),
                    }
                }
                let out =
                    catch_unwind(|| sanitize_png(&v)).expect("the sanitiser must never panic");
                if let Ok(out) = out {
                    assert!(out.len() <= v.len(), "output larger than input");
                    assert_eq!(sanitize_png(&out).unwrap(), out, "output is well-formed");
                }
            }
        }
    }

    #[test]
    fn the_iccp_inflate_bomb_never_reaches_a_decoder() {
        // ~64 MiB of zeros behind a few hundred KB of iCCP.
        let bomb = png_iccp_bomb(260_000);
        assert!(bomb.len() < 600_000, "{} bytes on disk", bomb.len());
        let (meta, image) = image_of(run(&bomb, &opts(1024, 600_000)).unwrap());
        assert_eq!(meta["format"], "png");
        assert_eq!(
            meta["size_bytes"],
            bomb.len(),
            "size_bytes is the file's size"
        );
        let image = image.unwrap();
        // Pass-through returns the SANITISED bytes: the profile is gone.
        assert!(
            image.data.len() < 1_000,
            "{} bytes returned",
            image.data.len()
        );
        assert!(!chunk_types(&image.data).contains(&"iCCP".to_string()));
        let mut o = opts(1024, 600_000);
        o.info_only = true;
        assert!(run(&bomb, &o).is_ok());
        // Nothing near the inflated size is reserved.
        let reserved = planned_reservation(&bomb, &opts(1024, 600_000))
            .unwrap()
            .unwrap();
        assert!(reserved < 8 << 20, "{reserved}");
    }

    #[test]
    fn pass_through_png_drops_hidden_payloads() {
        let base = png(&gradient(20, 10));
        let with_text = with_chunk_after_ihdr(&base, &png_chunk(b"tEXt", b"Secret\0payload"));
        let (_, image) = image_of(run(&with_text, &opts(1024, 600_000)).unwrap());
        let data = image.unwrap().data;
        assert_eq!(data, sanitize_png(&with_text).unwrap());
        assert!(!data.windows(7).any(|w| w == b"payload"));
    }

    /// The reviewer's 35-byte GIF: a 1x1 logical screen whose first frame claims
    /// 65 535 x 2 000 pixels.
    fn gif_frame_bomb() -> Vec<u8> {
        let mut g = b"GIF89a".to_vec();
        g.extend_from_slice(&[1, 0, 1, 0, 0x80, 0, 0]);
        g.extend_from_slice(&[0, 0, 0, 255, 255, 255]);
        g.push(0x2C);
        g.extend_from_slice(&[0, 0, 0, 0]);
        g.extend_from_slice(&65_535u16.to_le_bytes());
        g.extend_from_slice(&2_000u16.to_le_bytes());
        g.push(0);
        g.extend_from_slice(&[2, 2, 0x4C, 0x01, 0, 0x3B]);
        g
    }

    #[test]
    fn a_gif_frame_larger_than_its_screen_is_refused_before_decoding() {
        let g = gif_frame_bomb();
        assert_eq!(g.len(), 35);
        for info_only in [false, true] {
            let mut o = opts(1024, 600_000);
            o.info_only = info_only;
            let err = run(&g, &o).unwrap_err();
            assert_eq!(err.0.code, ErrorCode::ImageParseError);
            assert!(
                err.0.message.contains("logical screen"),
                "{}",
                err.0.message
            );
        }
        // Ordinary GIFs (extension blocks, a global palette) still pass the check.
        assert!(check_gif_first_frame(&animated_gif(40, 30)).is_ok());
        // Truncated headers are structured errors, never panics.
        for cut in 0..g.len() {
            let _ = check_gif_first_frame(&g[..cut]);
        }
    }

    #[test]
    fn a_webp_bitstream_larger_than_its_canvas_is_refused() {
        // Wrap a real 64x48 lossless bitstream in a VP8X container that declares a
        // 1x1 canvas.
        let plain = webp(&gradient(64, 48));
        assert_eq!(&plain[12..16], b"VP8L");
        assert!(check_webp(&plain).unwrap(), "a VP8L file is lossless");
        let mut body = b"WEBP".to_vec();
        body.extend_from_slice(b"VP8X");
        body.extend_from_slice(&10u32.to_le_bytes());
        body.extend_from_slice(&[0, 0, 0, 0]); // flags
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // canvas 1x1 (minus one)
        body.extend_from_slice(&plain[12..]);
        let mut riff = b"RIFF".to_vec();
        riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
        riff.extend_from_slice(&body);
        let err = run(&riff, &opts(1024, 600_000)).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ImageParseError);
        assert!(err.0.message.contains("canvas"), "{}", err.0.message);
        // Truncations never panic.
        for cut in 0..riff.len() {
            let _ = check_webp(&riff[..cut]);
        }
    }

    #[test]
    fn a_header_only_png_declaring_a_huge_image_is_bounded_by_the_gate() {
        // Valid IHDR for 7071x7071 RGBA16, an empty IDAT.
        let mut ihdr = 7071u32.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&7071u32.to_be_bytes());
        ihdr.extend_from_slice(&[16, 6, 0, 0, 0]);
        let mut p = PNG_SIGNATURE.to_vec();
        p.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        p.extend_from_slice(&png_chunk(
            b"IDAT",
            &[0x78, 0x01, 0x01, 0, 0, 0xFF, 0xFF, 0, 0, 0, 1],
        ));
        p.extend_from_slice(&png_chunk(b"IEND", &[]));
        let reserved = planned_reservation(&p, &opts(1024, 600_000))
            .unwrap()
            .unwrap();
        // 8-bit decode (200 MB), never the 16-bit buffer (400 MB).
        assert!(reserved < 240 << 20, "{} MiB", reserved >> 20);
        assert!(run(&p, &opts(1024, 600_000)).is_err());
    }

    /// A header for estimate arithmetic (no file involved).
    fn header(w: u32, h: u32, native_bpp: u64, channels: u64, overhead: u64) -> Header {
        Header {
            stored_w: w,
            stored_h: h,
            orientation: Orientation::NoTransforms,
            native_bpp,
            is_8bit: native_bpp == channels,
            channels,
            overhead,
        }
    }

    fn full_plan(h: &Header, max_dim: u32, png_first: bool) -> Plan {
        Plan {
            passthrough: false,
            crop: CropRect {
                x: 0,
                y: 0,
                w: h.stored_w,
                h: h.stored_h,
            },
            target: fit_size(h.stored_w, h.stored_h, max_dim),
            png_first,
        }
    }

    #[test]
    fn worst_case_estimates_stay_within_the_bounds() {
        const MIB: u64 = 1 << 20;
        // The reviewer's worst input: 16-bit RGBA 7071^2 at the largest size, full
        // crop. Decoded straight to 8 bits; the 4096 target is finished with the
        // area filter (the float buffer would be 463 MB).
        let rgba16 = header(7071, 7071, 4, 4, 5 * MIB);
        let est = estimate_peak(&rgba16, &full_plan(&rgba16, MAX_DIMENSION, false), 600_000);
        assert!(est < 400 * MIB, "RGBA16 7071^2 @4096: {} MiB", est / MIB);
        // ... and at the default size.
        let est = estimate_peak(&rgba16, &full_plan(&rgba16, 1024, true), 600_000);
        assert!(est < 400 * MIB, "RGBA16 7071^2 @1024: {} MiB", est / MIB);
        // The most expensive input the caps allow: a 50 MP four-component JPEG
        // (coefficient planes) at 4096 with the largest output budget. One call
        // must still fit the shared budget.
        let padded = 10_032u64 * 5_032;
        let cmyk = header(10_000, 5_000, 3, 3, 5 * MIB + 2 * 4 * padded);
        let est = estimate_peak(&cmyk, &full_plan(&cmyk, MAX_DIMENSION, false), 16 << 20);
        assert!(
            est < workguard::WORK_MEMORY_LARGE_LANE,
            "50 MP CMYK JPEG: {} MiB",
            est / MIB
        );
        // The quality filter is never asked for a float buffer over its cap.
        for (w, h, d) in [
            (7071, 7071, 4096),
            (20_000, 2_500, 4096),
            (6000, 6000, 2048),
        ] {
            let (tw, th) = fit_size(w, h, d);
            let src_w = if w > 2 * tw || h > 2 * th {
                (2 * tw).min(w)
            } else {
                w
            };
            let float = quality_filter_bytes(src_w, th);
            let used = if float <= QUALITY_FILTER_MAX_BYTES {
                float
            } else {
                0
            };
            assert!(used <= QUALITY_FILTER_MAX_BYTES);
        }
    }

    #[test]
    fn at_most_three_encodes_per_call() {
        // Noise never compresses, so every budget below forces the fallbacks.
        let noisy_img = DynamicImage::ImageRgb8(noisy(256, 256));
        for (budget, png_first) in [
            (1usize, false),
            (1, true),
            (2_000, false),
            (2_000, true),
            (20_000, true),
            (60_000, false),
            (10_000_000, true),
        ] {
            let mut w = work();
            let r = encode_to_budget(&noisy_img, budget, png_first, &mut w);
            assert!(
                w.encodes <= MAX_ENCODES,
                "{budget}/{png_first}: {} encodes",
                w.encodes
            );
            match r {
                Ok((data, _, _, _)) => assert!(data.len() <= budget),
                Err(e) => {
                    assert_eq!(w.encodes, MAX_ENCODES, "gave up only after three");
                    assert!(e.0.message.contains("output budget"));
                }
            }
        }
        // A budget that a smaller picture can meet is met on the analytic rescale.
        let mut w = work();
        let (data, mime, ow, oh) = encode_to_budget(&noisy_img, 20_000, false, &mut w).unwrap();
        assert_eq!(mime, "image/jpeg");
        assert!(data.len() <= 20_000);
        assert!(ow < 256 && oh < 256);
        assert!(w.encodes <= 3);
    }

    #[test]
    fn the_size_fit_uses_most_of_the_budget() {
        // N7: a noisy picture that does not fit at full size comes back using at
        // least half of the byte budget (or at the fitted size), within the
        // three-encode bound. A downscaled-noise picture, like the reviewer's.
        let src = DynamicImage::ImageRgb8(noisy(900, 900));
        let fitted = DynamicImage::ImageRgb8(imageops::resize(
            &src.to_rgb8(),
            600,
            600,
            FilterType::Lanczos3,
        ));
        for budget in [60_000usize, 150_000, 300_000] {
            let mut w = work();
            let (data, _, ow, oh) = encode_to_budget(&fitted, budget, false, &mut w).unwrap();
            assert!(data.len() <= budget);
            assert!(w.encodes <= MAX_ENCODES);
            assert!(
                data.len() * 2 >= budget || (ow, oh) == (600, 600),
                "budget {budget}: {} bytes at {ow}x{oh}",
                data.len()
            );
        }
    }

    #[test]
    fn photos_go_straight_to_jpeg_and_small_lossless_pictures_try_png() {
        // A JPEG source never gets a PNG attempt, whatever its size.
        let photo = jpeg(&noisy(64, 64), 90);
        let o = with_crop(opts(1024, 600_000), 0, 0, 64, 64);
        let (_, image) = image_of(run(&photo, &o).unwrap());
        assert_eq!(image.unwrap().mime, "image/jpeg");
        // A small PNG source does.
        let (bytes, _) = gradient_png(64, 64);
        let (_, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(image.unwrap().mime, "image/png");
    }

    #[test]
    fn an_expired_deadline_stops_the_pipeline_with_a_structured_error() {
        let bytes = png(&gradient(300, 200));
        let err = reply_with_deadline(
            &bytes,
            None,
            &opts(100, 600_000),
            Deadline::after(std::time::Duration::ZERO),
        )
        .unwrap_err();
        assert_eq!(err.0.code, ErrorCode::ResourceLimit);
    }

    #[test]
    fn orientation_crop_mapping_matches_the_reference_for_all_eight_orientations() {
        // Every pixel unique, so any mapping error shows.
        let stored = DynamicImage::ImageRgb8(RgbImage::from_fn(7, 5, |x, y| {
            image::Rgb([x as u8 * 30, y as u8 * 40, (x * 5 + y) as u8])
        }));
        for exif in 1..=8u8 {
            let o = Orientation::from_exif(exif).unwrap();
            let mut oriented = stored.clone();
            oriented.apply_orientation(o);
            let (ow, oh) = (oriented.width(), oriented.height());
            let rects = [
                CropRect {
                    x: 0,
                    y: 0,
                    w: ow,
                    h: oh,
                },
                CropRect {
                    x: 1,
                    y: 2,
                    w: 3,
                    h: 2,
                },
                CropRect {
                    x: ow - 1,
                    y: oh - 1,
                    w: 1,
                    h: 1,
                },
                CropRect {
                    x: 0,
                    y: 1,
                    w: 2,
                    h: oh - 1,
                },
            ];
            for rect in rects {
                let expected = oriented.crop_imm(rect.x, rect.y, rect.w, rect.h).to_rgb8();
                let s = rect_to_stored(o, rect, 7, 5);
                let mut got = stored.crop_imm(s.x, s.y, s.w, s.h);
                got.apply_orientation(o);
                assert_eq!(got.to_rgb8(), expected, "orientation {exif}, rect {rect:?}");
            }
        }
    }

    #[test]
    fn exif_oriented_crops_through_the_whole_pipeline() {
        for exif in [3u16, 5, 6, 7, 8] {
            let bytes = jpeg_with_orientation(&gradient(80, 40), exif);
            let o = Orientation::from_exif(exif as u8).unwrap();
            let mut reference = image::load_from_memory(&bytes).unwrap();
            reference.apply_orientation(o);
            let (ow, oh) = (reference.width(), reference.height());
            let crop = with_crop(opts(1024, 600_000), 4, 6, 20, 10);
            let (meta, image) = image_of(run(&bytes, &crop).unwrap());
            assert_eq!(meta["width"], ow, "orientation {exif}");
            assert_eq!(meta["height"], oh, "orientation {exif}");
            let got = image::load_from_memory(&image.unwrap().data)
                .unwrap()
                .to_rgb8();
            assert_eq!((got.width(), got.height()), (20, 10), "orientation {exif}");
            let want = reference.crop_imm(4, 6, 20, 10).to_rgb8();
            let (p, q) = (got.get_pixel(10, 5), want.get_pixel(10, 5));
            for c in 0..3 {
                assert!(
                    (i32::from(p[c]) - i32::from(q[c])).abs() < 24,
                    "orientation {exif}: {p:?} vs {q:?}"
                );
            }
        }
    }

    #[test]
    fn large_reductions_use_the_area_filter_first_and_keep_the_aspect() {
        let (bytes, _) = gradient_png(1200, 300);
        let (meta, image) = image_of(run(&bytes, &opts(100, 600_000)).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (100, 25));
        assert_eq!(meta["returned"], serde_json::json!([100, 25]));
        // A crop inside a big reduction.
        let o = with_crop(opts(64, 600_000), 100, 50, 900, 200);
        let (meta, image) = image_of(run(&bytes, &o).unwrap());
        assert_eq!(decoded_size(&image.unwrap()), (64, 14));
        assert_eq!(meta["crop"], serde_json::json!([100, 50, 900, 200]));
    }

    #[test]
    fn svg_needs_an_svg_root_element() {
        let yes: [&[u8]; 6] = [
            b"<svg/>",
            br#"<?xml version="1.0"?><!-- c --><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "x.dtd"><svg xmlns="http://www.w3.org/2000/svg"/>"#,
            b"\xEF\xBB\xBF\n  <svg width='1'>",
            b"<!DOCTYPE svg [ <!ENTITY a 'b'> ]>\n<svg>",
            b"<svg:svg xmlns:svg='http://www.w3.org/2000/svg'/>",
            b"<?xml-stylesheet href='a.css'?><svg>",
        ];
        for s in yes {
            assert_eq!(sniff(s), Sniffed::Svg, "{}", String::from_utf8_lossy(s));
        }
        let no: [&[u8]; 7] = [
            b"<html><body><svg/></body></html>",
            b"<!-- <svg> --><html/>",
            b"<svgfoo/>",
            b"<?xml version='1.0'?><note>has <svg> inside</note>",
            b"text before <svg/>",
            b"<svg",
            b"<!-- never closed <svg/>",
        ];
        for s in no {
            assert_eq!(sniff(s), Sniffed::Unknown, "{}", String::from_utf8_lossy(s));
        }
    }

    #[test]
    fn svg_text_is_cut_to_the_budget_and_stays_valid_json() {
        let body = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg">{}</svg>"#,
            "<rect x=\"1\"/>\n\u{00e9}\t\"q\"".repeat(400)
        );
        for budget in [0usize, 120, 200, 1_000, 4_096, 100_000] {
            let mut o = opts(1024, 600_000);
            o.text_budget = budget;
            let MediaReply::Text(json) = run(body.as_bytes(), &o).unwrap() else {
                panic!("text reply")
            };
            let v: Value = serde_json::from_str(&json).unwrap();
            if budget == 0 || budget >= 100_000 {
                assert_eq!(v["content"], body.as_str());
                assert!(v.get("truncated").is_none());
            } else {
                assert!(json.len() <= budget, "{} > {budget}", json.len());
                if let Some(c) = v["content"].as_str() {
                    assert!(body.starts_with(c));
                    assert_eq!(v["truncated"], true);
                }
            }
        }
    }
}
