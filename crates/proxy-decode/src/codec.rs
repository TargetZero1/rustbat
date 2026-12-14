#![forbid(unsafe_code)]

use base64::Engine;
use flate2::read::{DeflateDecoder, GzDecoder};
use std::io::Read;
use thiserror::Error;

/// Cap decompressed payload size to prevent decompression-bomb OOMs.
pub const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("decompression failed ({encoding}): {message}")]
    Decompress { encoding: String, message: String },
    #[error("payload exceeds maximum decompressed size ({MAX_DECOMPRESSED_BYTES} bytes)")]
    TooLarge,
}

pub fn decompress_body(raw: &[u8], content_encoding: Option<&str>) -> Result<Vec<u8>, DecodeError> {
    let Some(enc) = content_encoding
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("identity"))
    else {
        return Ok(raw.to_vec());
    };

    // Handle chained encodings (e.g. "gzip, br") in reverse order.
    let mut current = raw.to_vec();
    for layer in enc.split(',').rev().map(str::trim).filter(|s| !s.is_empty()) {
        current = match layer.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => read_bounded(GzDecoder::new(current.as_slice()), layer)?,
            "deflate" => read_bounded(DeflateDecoder::new(current.as_slice()), layer)?,
            "br" => read_bounded(
                brotli::Decompressor::new(current.as_slice(), 4096),
                layer,
            )?,
            "zstd" => {
                let dec = zstd::stream::Decoder::new(current.as_slice()).map_err(|e| {
                    DecodeError::Decompress {
                        encoding: layer.into(),
                        message: e.to_string(),
                    }
                })?;
                read_bounded(dec, layer)?
            }
            "identity" => current,
            _ => current,
        };
    }
    Ok(current)
}

fn read_bounded<R: Read>(mut reader: R, encoding: &str) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let mut limited = reader.by_ref().take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    limited
        .read_to_end(&mut out)
        .map_err(|e| DecodeError::Decompress {
            encoding: encoding.into(),
            message: e.to_string(),
        })?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(DecodeError::TooLarge);
    }
    Ok(out)
}

/// Decode a body into either UTF-8 text or base64 (bounded to `preview_limit`).
/// Returns `(text, b64, truncated)`.
pub fn decode_body_for_display(
    raw: &[u8],
    content_encoding: Option<&str>,
    content_type: Option<&str>,
    preview_limit: usize,
) -> (Option<String>, Option<String>, bool) {
    let bytes = decompress_body(raw, content_encoding).unwrap_or_else(|_| raw.to_vec());
    let truncated = bytes.len() > preview_limit;
    let slice = if truncated {
        &bytes[..preview_limit]
    } else {
        &bytes
    };

    let looks_binary = content_type.is_some_and(|ct| {
        let ct = ct.to_ascii_lowercase();
        ct.starts_with("image/")
            || ct.starts_with("audio/")
            || ct.starts_with("video/")
            || ct.starts_with("font/")
            || ct.contains("octet-stream")
            || ct.contains("application/grpc")
            || ct.contains("protobuf")
            || ct.contains("application/pdf")
    });

    if !looks_binary && let Ok(text) = std::str::from_utf8(slice) {
        return (Some(text.to_string()), None, truncated);
    }

    let b64 = base64::engine::general_purpose::STANDARD.encode(slice);
    (None, Some(b64), truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn roundtrips_gzip_and_zstd() {
        let payload = br#"{"hello":"rustbat","tokens":42}"#;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(payload).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(decompress_body(&gz_bytes, Some("gzip")).unwrap(), payload);

        let zst_bytes = zstd::encode_all(payload.as_slice(), 3).unwrap();
        assert_eq!(decompress_body(&zst_bytes, Some("zstd")).unwrap(), payload);
    }
}
