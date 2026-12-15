#![forbid(unsafe_code)]

use crate::codec::decompress_body;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoField {
    pub field_number: u32,
    pub wire_type: u8,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcFrame {
    pub index: usize,
    pub compressed: bool,
    pub length: usize,
    pub fields: Vec<ProtoField>,
    pub raw_hex: String,
}

/// Strip 5-byte gRPC length-prefixed framing and decode each message using schema-less Protobuf decoding.
pub fn decode_grpc_frames(raw: &[u8], grpc_encoding: Option<&str>) -> Vec<GrpcFrame> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;

    while pos + 5 <= raw.len() {
        let compressed = raw[pos] != 0;
        let len =
            u32::from_be_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + len > raw.len() {
            break;
        }
        let slice = &raw[pos..pos + len];
        pos += len;

        let payload = if compressed {
            decompress_body(slice, grpc_encoding.or(Some("gzip")))
                .unwrap_or_else(|_| slice.to_vec())
        } else {
            slice.to_vec()
        };

        let fields = decode_protobuf_wire(&payload, 0).unwrap_or_default();
        let raw_hex = hex::encode(&payload[..payload.len().min(256)]);
        frames.push(GrpcFrame {
            index: idx,
            compressed,
            length: len,
            fields,
            raw_hex,
        });
        idx += 1;
    }
    frames
}

/// Schema-less Protobuf wire-format decoder (no `.proto` file required).
/// Heuristically distinguishes nested messages, printable UTF-8 strings, and raw bytes.
pub fn decode_protobuf_wire(buf: &[u8], depth: usize) -> Option<Vec<ProtoField>> {
    if depth > 8 {
        return None;
    }
    let mut fields = Vec::new();
    let mut pos = 0usize;

    while pos < buf.len() {
        let (tag, next) = read_varint(buf, pos)?;
        pos = next;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_number == 0 {
            return None;
        }

        let value = match wire_type {
            0 => {
                let (v, n) = read_varint(buf, pos)?;
                pos = n;
                json!(v)
            }
            1 => {
                if pos + 8 > buf.len() {
                    return None;
                }
                let bytes: [u8; 8] = buf[pos..pos + 8].try_into().ok()?;
                pos += 8;
                let as_u64 = u64::from_le_bytes(bytes);
                let as_f64 = f64::from_le_bytes(bytes);
                json!({ "u64": as_u64, "f64": as_f64 })
            }
            2 => {
                let (len, n) = read_varint(buf, pos)?;
                pos = n;
                let len = usize::try_from(len).ok()?;
                if pos + len > buf.len() {
                    return None;
                }
                let slice = &buf[pos..pos + len];
                pos += len;

                if let Some(nested) = try_nested_message(slice, depth + 1) {
                    serde_json::to_value(nested).unwrap_or(Value::Null)
                } else if is_printable_utf8(slice) {
                    Value::String(String::from_utf8_lossy(slice).into_owned())
                } else {
                    json!({ "bytes_len": slice.len(), "hex": hex::encode(&slice[..slice.len().min(64)]) })
                }
            }
            5 => {
                if pos + 4 > buf.len() {
                    return None;
                }
                let bytes: [u8; 4] = buf[pos..pos + 4].try_into().ok()?;
                pos += 4;
                let as_u32 = u32::from_le_bytes(bytes);
                let as_f32 = f32::from_le_bytes(bytes);
                json!({ "u32": as_u32, "f32": as_f32 })
            }
            _ => return None,
        };

        fields.push(ProtoField {
            field_number,
            wire_type,
            value,
        });
    }

    Some(fields)
}

fn try_nested_message(slice: &[u8], depth: usize) -> Option<Vec<ProtoField>> {
    if slice.len() < 2 || is_printable_utf8(slice) {
        return None;
    }
    let fields = decode_protobuf_wire(slice, depth)?;
    if fields.is_empty() {
        return None;
    }
    Some(fields)
}

fn is_printable_utf8(slice: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(slice) else {
        return false;
    };
    !s.is_empty()
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while pos < buf.len() && shift < 64 {
        let b = buf[pos];
        pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_grpc_framed_protobuf_without_schema() {
        // Field 1 (string "hello"), Field 2 (varint 150)
        let proto = [0x0a, 0x05, b'h', b'e', b'l', b'l', b'o', 0x10, 0x96, 0x01];
        let mut framed = vec![0u8, 0, 0, 0, proto.len() as u8];
        framed.extend_from_slice(&proto);

        let frames = decode_grpc_frames(&framed, None);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].fields.len(), 2);
        assert_eq!(frames[0].fields[0].field_number, 1);
        assert_eq!(frames[0].fields[0].value, json!("hello"));
        assert_eq!(frames[0].fields[1].field_number, 2);
        assert_eq!(frames[0].fields[1].value, json!(150));
    }
}
