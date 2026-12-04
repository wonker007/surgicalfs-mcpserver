use crate::errors::{ErrorCode, SurgicalError};

/// Detect encoding, strip BOM, and decode bytes to a String.
/// When `encoding_hint` is "auto", tries UTF-8 first then falls back to Windows-1252.
pub fn decode_bytes(
    bytes: &[u8],
    encoding_hint: &str,
) -> Result<(String, &'static str), SurgicalError> {
    match encoding_hint {
        "utf-8" => decode_utf8(bytes),
        "utf-8-bom" => decode_utf8_bom(bytes),
        "latin-1" | "windows-1252" => decode_windows1252(bytes),
        _ => decode_auto(bytes),
    }
}

fn decode_utf8(bytes: &[u8]) -> Result<(String, &'static str), SurgicalError> {
    let text = strip_utf8_bom(bytes);
    std::str::from_utf8(text)
        .map(|s| (s.to_string(), "utf-8"))
        .map_err(|e| {
            SurgicalError::new(
                ErrorCode::EncodingError,
                format!("UTF-8 decode failed: {}", e),
                "Try encoding='auto' or encoding='windows-1252'.",
            )
        })
}

fn decode_utf8_bom(bytes: &[u8]) -> Result<(String, &'static str), SurgicalError> {
    let text = strip_utf8_bom(bytes);
    std::str::from_utf8(text)
        .map(|s| (s.to_string(), "utf-8-bom"))
        .map_err(|e| {
            SurgicalError::new(
                ErrorCode::EncodingError,
                format!("UTF-8 BOM decode failed: {}", e),
                "File has BOM but is not valid UTF-8.",
            )
        })
}

fn decode_windows1252(bytes: &[u8]) -> Result<(String, &'static str), SurgicalError> {
    let (decoded, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
    Ok((decoded.into_owned(), "windows-1252"))
}

fn decode_auto(bytes: &[u8]) -> Result<(String, &'static str), SurgicalError> {
    // Check for UTF-8 BOM
    let stripped = strip_utf8_bom(bytes);
    let had_bom = stripped.len() != bytes.len();

    // Try UTF-8 first
    match std::str::from_utf8(stripped) {
        Ok(s) => {
            let enc = if had_bom { "utf-8-bom" } else { "utf-8" };
            Ok((s.to_string(), enc))
        }
        Err(_) => {
            // Fallback to Windows-1252
            let (decoded, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
            Ok((decoded.into_owned(), "windows-1252"))
        }
    }
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        bytes
    }
}

/// How a file starts when it is one of the common binary formats. Some of these
/// (PDF above all) can run for kilobytes without a zero byte, so the zero-byte
/// test alone would call them text.
const BINARY_SIGNATURES: &[&[u8]] = &[
    b"%PDF-",                            // PDF
    b"PK\x03\x04",                       // zip: Office files, archives
    b"PK\x05\x06",                       // empty zip
    b"\x89PNG\r\n\x1a\n",                // PNG
    b"\xFF\xD8\xFF",                     // JPEG
    b"GIF87a",                           // GIF
    b"GIF89a",                           // GIF
    b"\x1F\x8B\x08",                     // gzip
    b"7z\xBC\xAF\x27\x1C",               // 7-Zip
    b"Rar!\x1A\x07",                     // RAR
    b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", // old Office files (OLE2)
];

/// Do these bytes (a whole file, or its start) belong to a binary file? True
/// when the first 8 KB hold a zero byte, or the file starts with the signature of
/// a known binary format.
pub fn is_binary(bytes: &[u8]) -> bool {
    let check_len = bytes.len().min(8192);
    bytes[..check_len].contains(&0) || BINARY_SIGNATURES.iter().any(|sig| bytes.starts_with(sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_utf8_decode() {
        let (text, enc) = decode_bytes(b"hello world", "auto").unwrap();
        assert_eq!(text, "hello world");
        assert_eq!(enc, "utf-8");
    }

    #[test]
    fn test_utf8_bom_strip() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(b"hello");
        let (text, enc) = decode_bytes(&bytes, "auto").unwrap();
        assert_eq!(text, "hello");
        assert_eq!(enc, "utf-8-bom");
    }

    #[test]
    fn test_windows1252_fallback() {
        // 0x80 is not valid UTF-8 but is valid Windows-1252 (€)
        let bytes = &[0x80, 0x41, 0x42];
        let (text, enc) = decode_bytes(bytes, "auto").unwrap();
        assert_eq!(enc, "windows-1252");
        assert!(text.contains('A'));
    }

    #[test]
    fn test_binary_detection() {
        assert!(is_binary(&[0x00, 0x01, 0x02]));
        assert!(!is_binary(b"hello world"));
    }

    #[test]
    fn binary_formats_are_known_by_their_first_bytes_even_without_a_zero_byte() {
        let cases: [&[u8]; 11] = [
            b"%PDF-1.7\n1 0 obj",
            b"PK\x03\x04\x14\x01",
            b"PK\x05\x06",
            b"\x89PNG\r\n\x1a\n....",
            b"\xFF\xD8\xFF\xE0",
            b"GIF87a\x01\x01",
            b"GIF89a\x01\x01",
            b"\x1F\x8B\x08\x08abcd",
            b"7z\xBC\xAF\x27\x1C\x01\x04",
            b"Rar!\x1A\x07\x01",
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        ];
        for bytes in cases {
            assert!(!bytes.contains(&0), "the case must not rely on a zero byte");
            assert!(is_binary(bytes), "{:?}", String::from_utf8_lossy(bytes));
        }
    }

    #[test]
    fn text_that_only_resembles_a_signature_stays_text() {
        let cases: [&[u8]; 9] = [
            b"",
            b"%PDF is how a PDF file starts",
            b"% PDF-1.7",
            b"PK is short for primary key",
            b"GIF images are small",
            b"GIF89 a",
            b"Rar! said the lion",
            b"\xEF\xBB\xBF%PDF- after a byte-order mark is still a text file",
            b"caf\xE9 au lait (Windows-1252)",
        ];
        for bytes in cases {
            assert!(!is_binary(bytes), "{:?}", String::from_utf8_lossy(bytes));
        }
    }

    #[test]
    fn a_signature_counts_only_at_the_very_start() {
        assert!(!is_binary(b"see %PDF-1.7 and PK\x03\x04 below"));
        // Only the first 8 KB are searched for a zero byte.
        let mut late_zero = vec![b'a'; 8192];
        late_zero.push(0);
        assert!(!is_binary(&late_zero));
        let mut early_zero = vec![b'a'; 8191];
        early_zero.push(0);
        assert!(is_binary(&early_zero));
    }
}
