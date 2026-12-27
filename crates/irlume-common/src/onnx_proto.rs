// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Dependency-free ONNX `ModelProto` protobuf wire walker (ADR-0047).
//!
//! Validates exported prepacked ONNX models and scans source or exported
//! graphs for `MatMulNBits` nodes without pulling in an external protobuf
//! runtime or allocating unbounded memory.

#![forbid(unsafe_code)]

use std::fmt;

/// Maximum nested protobuf message recursion depth permitted while walking an
/// ONNX `ModelProto` wire buffer.
pub const MAX_PROTO_DEPTH: usize = 32;

/// Maximum prefix bytes echoed verbatim when formatting an untrusted string in
/// an [`OnnxProtoError`] message.
const MAX_ERROR_PREVIEW_BYTES: usize = 128;

fn bounded_debug_preview(s: &str) -> String {
    if s.len() <= MAX_ERROR_PREVIEW_BYTES {
        return format!("{s:?}");
    }
    let mut end = MAX_ERROR_PREVIEW_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{:?}... ({} bytes)", &s[..end], s.len())
}

/// Summary extracted while validating an exported ONNX `ModelProto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedOnnxProto {
    /// Whether any `NodeProto` (root graph, nested subgraph, training info, or
    /// function) uses the `MatMulNBits` operator.
    pub has_matmul_nbits: bool,
}

/// Failure returned when an ONNX `ModelProto` wire buffer is malformed or
/// violates prepacked external-data invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnnxProtoError(String);

impl OnnxProtoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Human-readable validation failure detail.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the error and return the underlying detail message.
    #[must_use]
    pub fn into_message(self) -> String {
        self.0
    }
}

impl fmt::Display for OnnxProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OnnxProtoError {}

#[derive(Default)]
struct ProtoScanState {
    graph_seen: bool,
    external_tensors: usize,
    prepacked_0_seen: bool,
    matmul_nbits_seen: bool,
}

/// Fast pre-export scan checking whether a raw source ONNX `ModelProto` uses
/// `MatMulNBits` in any node (root graph, nested subgraphs, training info, or
/// functions).
///
/// Skips tensor initializers and raw weight payloads in O(1) slice arithmetic
/// without requiring external prepacked metadata. Non-protobuf or malformed
/// buffers return `false`; post-export [`validate_prepacked_onnx_proto`] still
/// enforces full structural validation.
#[must_use]
pub fn onnx_proto_has_matmul_nbits(bytes: &[u8]) -> bool {
    let mut state = ProtoScanState::default();
    match scan_model_proto(bytes, None, &mut state, 0) {
        Ok(()) => state.matmul_nbits_seen,
        Err(_) => false,
    }
}

/// Validate a freshly exported ONNX `ModelProto` wire buffer:
/// - Confirm `expected_location` is a single filename without path separators.
/// - Confirm a `GraphProto` (field 7) is present.
/// - Confirm every `TensorProto.external_data` `"location"` entry anywhere in
///   the model (initializers, sparse initializers, node attributes, subgraphs,
///   training info, functions) equals `expected_location` (rejecting `/`, `..`,
///   or any foreign filename).
/// - Confirm every tensor with `data_location == EXTERNAL (1)` declares a
///   validated `"location"`.
/// - Confirm at least one `"prepacked_0"` entry exists (proving ONNX Runtime
///   honored `session.save_external_prepacked_constant_initializers`).
/// - Record whether any `NodeProto` invokes `MatMulNBits`.
///
/// # Errors
/// Returns [`OnnxProtoError`] when `expected_location` is not a single safe
/// filename, when `bytes` is malformed or truncated protobuf wire data, when
/// nesting exceeds [`MAX_PROTO_DEPTH`], when any `external_data` entry uses a
/// non-UTF-8 string or unexpected location, or when the model lacks a
/// `GraphProto`, external tensor initializers, or `"prepacked_0"` metadata.
pub fn validate_prepacked_onnx_proto(
    bytes: &[u8],
    expected_location: &str,
) -> Result<ValidatedOnnxProto, OnnxProtoError> {
    if expected_location.is_empty()
        || expected_location == "."
        || expected_location == ".."
        || expected_location.contains(['/', '\\', '\0'])
    {
        return Err(OnnxProtoError::new(
            "expected external data location is not a single filename",
        ));
    }
    let mut state = ProtoScanState::default();
    scan_model_proto(bytes, Some(expected_location), &mut state, 0)?;
    if !state.graph_seen {
        return Err(OnnxProtoError::new("exported ONNX model has no GraphProto"));
    }
    if state.external_tensors == 0 {
        return Err(OnnxProtoError::new(
            "exported ONNX model has no external tensor initializers",
        ));
    }
    if !state.prepacked_0_seen {
        return Err(OnnxProtoError::new(
            "exported ONNX model lacks prepacked_0 entries (runtime ignored prepacking)",
        ));
    }
    Ok(ValidatedOnnxProto {
        has_matmul_nbits: state.matmul_nbits_seen,
    })
}

fn scan_model_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (7, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                state.graph_seen = true;
                scan_graph_proto(msg, expected_location, state, depth + 1)?;
            }
            // ONNX ModelProto.training_info = 20 (repeated TrainingInfoProto).
            (20, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_training_info_proto(msg, expected_location, state, depth + 1)?;
            }
            // ONNX ModelProto.functions = 25 (repeated FunctionProto).
            (25, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_function_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_training_info_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1 | 2, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_graph_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_function_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            // ONNX FunctionProto.node = 7 (repeated NodeProto).
            (7, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_node_proto(msg, expected_location, state, depth + 1)?;
            }
            // ONNX FunctionProto.attribute_proto = 11 (repeated AttributeProto).
            (11, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_attribute_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_graph_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_node_proto(msg, expected_location, state, depth + 1)?;
            }
            (5, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            (15, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_sparse_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_node_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            // ONNX NodeProto.op_type = 4 (optional string).
            (4, 2) => {
                let op_type = read_len_delimited(&mut buf)?;
                if op_type == b"MatMulNBits" {
                    state.matmul_nbits_seen = true;
                }
            }
            (5, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_attribute_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_attribute_proto(
    mut buf: &[u8],
    expected_location: Option<&str>,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        if expected_location.is_none() && state.matmul_nbits_seen {
            return Ok(());
        }
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (5 | 10, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            (6 | 11, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_graph_proto(msg, expected_location, state, depth + 1)?;
            }
            (22 | 23, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                if let Some(loc) = expected_location {
                    scan_sparse_tensor_proto(msg, loc, state, depth + 1)?;
                }
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_sparse_tensor_proto(
    mut buf: &[u8],
    expected_location: &str,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    while !buf.is_empty() {
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1 | 2, 2) => {
                let msg = read_len_delimited(&mut buf)?;
                scan_tensor_proto(msg, expected_location, state, depth + 1)?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok(())
}

fn scan_tensor_proto(
    mut buf: &[u8],
    expected_location: &str,
    state: &mut ProtoScanState,
    depth: usize,
) -> Result<(), OnnxProtoError> {
    check_proto_depth(depth)?;
    let mut data_location: Option<u64> = None;
    let mut saw_location = false;
    while !buf.is_empty() {
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (13, 2) => {
                let entry_buf = read_len_delimited(&mut buf)?;
                let (key, val) = parse_string_string_entry(entry_buf)?;
                if key == "location" {
                    if val != expected_location {
                        return Err(OnnxProtoError::new(format!(
                            "unexpected external_data location {}, expected {}",
                            bounded_debug_preview(val),
                            bounded_debug_preview(expected_location)
                        )));
                    }
                    saw_location = true;
                } else if key == "prepacked_0" && !val.is_empty() {
                    state.prepacked_0_seen = true;
                }
            }
            (14, 0) => {
                let loc = read_varint(&mut buf)?;
                // ONNX TensorProto.DataLocation only defines DEFAULT (0) and
                // EXTERNAL (1). Rejecting any value > 1 prevents 32-bit
                // libprotobuf enum truncation differentials such as
                // `(1u64 << 32) | 1` decoding as EXTERNAL in C++.
                if loc > 1 {
                    return Err(OnnxProtoError::new(format!(
                        "unsupported TensorProto.data_location value {loc}"
                    )));
                }
                data_location = Some(loc);
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    if data_location == Some(1) {
        if !saw_location {
            return Err(OnnxProtoError::new(
                "EXTERNAL TensorProto is missing external_data location",
            ));
        }
        state.external_tensors = state.external_tensors.saturating_add(1);
    } else if saw_location {
        state.external_tensors = state.external_tensors.saturating_add(1);
    }
    Ok(())
}

fn parse_string_string_entry(mut buf: &[u8]) -> Result<(&str, &str), OnnxProtoError> {
    let mut key = "";
    let mut val = "";
    while !buf.is_empty() {
        let (field_num, wire_type) = read_tag(&mut buf)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw = read_len_delimited(&mut buf)?;
                key = std::str::from_utf8(raw)
                    .map_err(|_| OnnxProtoError::new("non-UTF8 key in external_data"))?;
            }
            (2, 2) => {
                let raw = read_len_delimited(&mut buf)?;
                val = std::str::from_utf8(raw)
                    .map_err(|_| OnnxProtoError::new("non-UTF8 value in external_data"))?;
            }
            _ => skip_wire_value(&mut buf, wire_type)?,
        }
    }
    Ok((key, val))
}

fn check_proto_depth(depth: usize) -> Result<(), OnnxProtoError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(OnnxProtoError::new("ONNX protobuf nesting depth exceeded"));
    }
    Ok(())
}

fn read_tag(buf: &mut &[u8]) -> Result<(u32, u8), OnnxProtoError> {
    let raw = read_varint(buf)?;
    // Protobuf wire tags are 32-bit unsigned integers (max field number
    // `(1 << 29) - 1 = 536_870_911`). Rejecting tags above u32::MAX prevents
    // 32-bit libprotobuf tag truncation differentials.
    let tag =
        u32::try_from(raw).map_err(|_| OnnxProtoError::new("protobuf tag exceeds 32 bits"))?;
    let field_num = tag >> 3;
    if field_num == 0 {
        return Err(OnnxProtoError::new("protobuf field number 0"));
    }
    let wire_type = (tag & 0x7) as u8;
    Ok((field_num, wire_type))
}

fn read_varint(buf: &mut &[u8]) -> Result<u64, OnnxProtoError> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = buf
            .split_first()
            .ok_or_else(|| OnnxProtoError::new("truncated protobuf varint"))?;
        *buf = rest;
        if shift == 63 && byte > 1 {
            return Err(OnnxProtoError::new("protobuf varint overflow"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err(OnnxProtoError::new("protobuf varint exceeds 10 bytes"))
}

fn read_len_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], OnnxProtoError> {
    let len = read_varint(buf)?;
    let len = usize::try_from(len).map_err(|_| OnnxProtoError::new("protobuf length overflow"))?;
    if buf.len() < len {
        return Err(OnnxProtoError::new(
            "truncated protobuf length-delimited field",
        ));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn skip_wire_value(buf: &mut &[u8], wire_type: u8) -> Result<(), OnnxProtoError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf)?;
            Ok(())
        }
        1 => {
            if buf.len() < 8 {
                return Err(OnnxProtoError::new("truncated protobuf 64-bit field"));
            }
            *buf = &buf[8..];
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf)?;
            Ok(())
        }
        5 => {
            if buf.len() < 4 {
                return Err(OnnxProtoError::new("truncated protobuf 32-bit field"));
            }
            *buf = &buf[4..];
            Ok(())
        }
        other => Err(OnnxProtoError::new(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_bytes_field(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
        pb_varint((u64::from(field_num) << 3) | 2, out);
        pb_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn pb_varint_field(field_num: u32, val: u64, out: &mut Vec<u8>) {
        pb_varint(u64::from(field_num) << 3, out);
        pb_varint(val, out);
    }

    fn pb_kv(key: &[u8], val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        pb_bytes_field(1, key, &mut out);
        pb_bytes_field(2, val, &mut out);
        out
    }

    fn prepacked_model(op_type: &[u8], location: &str, prepacked: Option<&str>) -> Vec<u8> {
        let mut tensor = Vec::new();
        pb_bytes_field(13, &pb_kv(b"location", location.as_bytes()), &mut tensor);
        if let Some(p) = prepacked {
            pb_bytes_field(13, &pb_kv(b"prepacked_0", p.as_bytes()), &mut tensor);
        }
        pb_varint_field(14, 1, &mut tensor);
        let mut node = Vec::new();
        pb_bytes_field(4, op_type, &mut node);
        let mut graph = Vec::new();
        pb_bytes_field(1, &node, &mut graph);
        pb_bytes_field(5, &tensor, &mut graph);
        let mut model = Vec::new();
        pb_bytes_field(7, &graph, &mut model);
        model
    }

    #[test]
    fn validates_prepacked_models_and_detects_matmul_nbits() {
        let plain = prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
        assert_eq!(
            validate_prepacked_onnx_proto(&plain, "model.onnx.data"),
            Ok(ValidatedOnnxProto {
                has_matmul_nbits: false
            })
        );
        assert!(!onnx_proto_has_matmul_nbits(&plain));

        let nbits = prepacked_model(b"MatMulNBits", "model.onnx.data", Some("MatMul+1|0;16;0"));
        assert_eq!(
            validate_prepacked_onnx_proto(&nbits, "model.onnx.data"),
            Ok(ValidatedOnnxProto {
                has_matmul_nbits: true
            })
        );
        assert!(onnx_proto_has_matmul_nbits(&nbits));
    }

    #[test]
    fn rejects_malformed_wire_primitives_and_bad_locations() {
        let valid = prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
        for bad_loc in ["", ".", "..", "../evil", "a/b", "a\\b", "a\0b"] {
            let err = validate_prepacked_onnx_proto(&valid, bad_loc)
                .expect_err("unsafe expected_location must fail");
            assert!(err.as_str().contains("single filename"), "{err}");
        }

        // Field number 0 (tag = 0x00)
        assert!(validate_prepacked_onnx_proto(&[0x00], "model.onnx.data").is_err());
        assert!(!onnx_proto_has_matmul_nbits(&[0x00]));

        // Truncated varint (continuation bit set at EOF)
        assert!(validate_prepacked_onnx_proto(&[0x80], "model.onnx.data").is_err());

        // Varint overflow on 10th byte (byte > 1 at shift 63)
        let overflow = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert!(validate_prepacked_onnx_proto(&overflow, "model.onnx.data").is_err());

        // Unsupported wire types 3, 4, 6, 7 (field 1)
        for wt in [3u8, 4, 6, 7] {
            let tag = (1u8 << 3) | wt;
            let err = validate_prepacked_onnx_proto(&[tag], "model.onnx.data")
                .expect_err("unsupported wire type must fail");
            assert!(err.to_string().contains("unsupported protobuf wire type"));
        }

        // Truncated fixed64 (wire type 1) and fixed32 (wire type 5)
        assert!(
            validate_prepacked_onnx_proto(&[(1 << 3) | 1, 0, 1, 2], "model.onnx.data").is_err()
        );
        assert!(validate_prepacked_onnx_proto(&[(1 << 3) | 5, 0, 1], "model.onnx.data").is_err());

        // Truncated length-delimited field
        assert!(
            validate_prepacked_onnx_proto(&[(7 << 3) | 2, 10, 1, 2], "model.onnx.data").is_err()
        );

        // Non-UTF8 key/value in TensorProto.external_data
        let mut bad_utf8_tensor = Vec::new();
        pb_bytes_field(
            13,
            &pb_kv(&[0xff], b"model.onnx.data"),
            &mut bad_utf8_tensor,
        );
        pb_varint_field(14, 1, &mut bad_utf8_tensor);
        let mut graph = Vec::new();
        pb_bytes_field(5, &bad_utf8_tensor, &mut graph);
        let mut model = Vec::new();
        pb_bytes_field(7, &graph, &mut model);
        assert!(validate_prepacked_onnx_proto(&model, "model.onnx.data").is_err());
    }

    #[test]
    fn enforces_max_proto_depth_and_sparse_tensor_traversal_checks() {
        // Build nested GraphProto -> NodeProto -> AttributeProto.g deeper than MAX_PROTO_DEPTH.
        let mut inner_graph = Vec::new();
        for _ in 0..=MAX_PROTO_DEPTH {
            let mut attr = Vec::new();
            pb_bytes_field(6, &inner_graph, &mut attr);
            let mut node = Vec::new();
            pb_bytes_field(5, &attr, &mut node);
            let mut outer_graph = Vec::new();
            pb_bytes_field(1, &node, &mut outer_graph);
            inner_graph = outer_graph;
        }
        let mut deep_model = Vec::new();
        pb_bytes_field(7, &inner_graph, &mut deep_model);
        let err = validate_prepacked_onnx_proto(&deep_model, "model.onnx.data")
            .expect_err("excessive nesting depth must fail");
        assert!(err.as_str().contains("depth exceeded"), "{err}");
        assert!(!onnx_proto_has_matmul_nbits(&deep_model));

        // Traversal hidden inside GraphProto.sparse_initializer (field 15).
        let mut evil_tensor = Vec::new();
        pb_bytes_field(13, &pb_kv(b"location", b"../evil.data"), &mut evil_tensor);
        pb_varint_field(14, 1, &mut evil_tensor);
        let mut sparse = Vec::new();
        pb_bytes_field(1, &evil_tensor, &mut sparse);
        let mut graph = Vec::new();
        pb_bytes_field(15, &sparse, &mut graph);
        let mut model = prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
        pb_bytes_field(7, &graph, &mut model);
        let err = validate_prepacked_onnx_proto(&model, "model.onnx.data")
            .expect_err("sparse initializer traversal must fail");
        assert!(err.as_str().contains("unexpected external_data location"));
    }

    #[test]
    fn bounds_error_message_length_for_hostile_external_data_locations() {
        // 64 KiB of control bytes (0x01) would expand ~6x via Debug escaping if unbounded.
        let hostile_val = "\u{0001}".repeat(64 * 1024);
        let model = prepacked_model(b"Gemm", &hostile_val, Some("Gemm+1|0;16;0"));
        let err = validate_prepacked_onnx_proto(&model, "model.onnx.data")
            .expect_err("hostile 64 KiB location must fail");
        let msg = err.as_str();
        assert!(msg.contains("unexpected external_data location"), "{msg}");
        assert!(msg.contains("... (65536 bytes)"), "{msg}");
        assert!(msg.contains("\"model.onnx.data\""), "{msg}");
        assert!(
            msg.len() < 1024,
            "error message must stay tightly bounded (got {} bytes)",
            msg.len()
        );

        // Multi-byte UTF-8 straddling the 128-byte preview cut-off and oversized
        // expected_location must both truncate cleanly on valid UTF-8 boundaries.
        let utf8_val = format!("{}{}", "a".repeat(126), "\u{00E9}".repeat(40));
        let long_expected = "m".repeat(512);
        let utf8_model = prepacked_model(b"Gemm", &utf8_val, Some("Gemm+1|0;16;0"));
        let utf8_err = validate_prepacked_onnx_proto(&utf8_model, &long_expected)
            .expect_err("mismatched long UTF-8 location must fail");
        let utf8_msg = utf8_err.as_str();
        assert!(utf8_msg.contains("... (206 bytes)"), "{utf8_msg}");
        assert!(utf8_msg.contains("... (512 bytes)"), "{utf8_msg}");
        assert!(
            utf8_msg.len() < 1024,
            "UTF-8 error message must stay bounded (got {} bytes)",
            utf8_msg.len()
        );
    }

    #[test]
    fn rejects_over_32bit_tags_and_invalid_data_location_values() {
        // Boundary valid 32-bit tag: max protobuf field number (1 << 29) - 1
        // with wire type 0 (varint) fits in u32::MAX and is skipped cleanly.
        let mut with_max_field = prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
        let max_valid_field = (1u32 << 29) - 1;
        pb_varint(u64::from(max_valid_field) << 3, &mut with_max_field);
        pb_varint(42, &mut with_max_field);
        assert_eq!(
            validate_prepacked_onnx_proto(&with_max_field, "model.onnx.data"),
            Ok(ValidatedOnnxProto {
                has_matmul_nbits: false
            })
        );

        // Top-level 35-bit tag (1 << 32 | valid field tag) must be rejected so
        // 32-bit libprotobuf tag truncation cannot hide an external_data entry.
        let mut over32_top = prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
        let truncated_tag = (1u64 << 32) | ((13u64 << 3) | 2);
        let evil_entry = pb_kv(b"location", b"../evil.data");
        pb_varint(truncated_tag, &mut over32_top);
        pb_varint(evil_entry.len() as u64, &mut over32_top);
        over32_top.extend_from_slice(&evil_entry);
        let err = validate_prepacked_onnx_proto(&over32_top, "model.onnx.data")
            .expect_err("35-bit tag must fail");
        assert!(err.as_str().contains("32 bits"), "{err}");
        assert!(!onnx_proto_has_matmul_nbits(&over32_top));

        // Same 35-bit tag hidden inside TensorProto (where 32-bit truncation
        // would decode it as TensorProto.external_data = field 13).
        let mut smuggled_tensor = Vec::new();
        pb_bytes_field(
            13,
            &pb_kv(b"location", b"model.onnx.data"),
            &mut smuggled_tensor,
        );
        pb_bytes_field(
            13,
            &pb_kv(b"prepacked_0", b"Gemm+1|0;16;0"),
            &mut smuggled_tensor,
        );
        pb_varint_field(14, 1, &mut smuggled_tensor);
        pb_varint(truncated_tag, &mut smuggled_tensor);
        pb_varint(evil_entry.len() as u64, &mut smuggled_tensor);
        smuggled_tensor.extend_from_slice(&evil_entry);
        let mut smuggled_graph = Vec::new();
        pb_bytes_field(5, &smuggled_tensor, &mut smuggled_graph);
        let mut smuggled_model = Vec::new();
        pb_bytes_field(7, &smuggled_graph, &mut smuggled_model);
        let err = validate_prepacked_onnx_proto(&smuggled_model, "model.onnx.data")
            .expect_err("35-bit tag inside TensorProto must fail");
        assert!(err.as_str().contains("32 bits"), "{err}");

        // First field number above 2^29 - 1 (tag = 1 << 32) must also fail.
        let mut min_over32 = Vec::new();
        pb_varint(1u64 << 32, &mut min_over32);
        pb_varint(0, &mut min_over32);
        assert!(validate_prepacked_onnx_proto(&min_over32, "model.onnx.data").is_err());

        // TensorProto.data_location = (1 << 32) | 1 (truncates to EXTERNAL=1 in
        // 32-bit libprotobuf) and unknown enum values like 2 must be rejected.
        for bad_data_location in [(1u64 << 32) | 1, 1u64 << 32, 2, u64::MAX] {
            let mut bad_tensor = Vec::new();
            pb_varint_field(14, bad_data_location, &mut bad_tensor);
            let mut graph = Vec::new();
            pb_bytes_field(5, &bad_tensor, &mut graph);
            let mut model = prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
            pb_bytes_field(7, &graph, &mut model);
            let err = validate_prepacked_onnx_proto(&model, "model.onnx.data")
                .expect_err("invalid TensorProto.data_location must fail");
            assert!(
                err.as_str().contains("data_location"),
                "bad_data_location={bad_data_location}: {err}"
            );
        }

        // Valid DEFAULT (0) data_location on an inline tensor beside a valid
        // external tensor remains accepted.
        let mut inline_tensor = Vec::new();
        pb_varint_field(14, 0, &mut inline_tensor);
        let mut inline_graph = Vec::new();
        pb_bytes_field(5, &inline_tensor, &mut inline_graph);
        let mut valid_with_default =
            prepacked_model(b"Gemm", "model.onnx.data", Some("Gemm+1|0;16;0"));
        pb_bytes_field(7, &inline_graph, &mut valid_with_default);
        assert_eq!(
            validate_prepacked_onnx_proto(&valid_with_default, "model.onnx.data"),
            Ok(ValidatedOnnxProto {
                has_matmul_nbits: false
            })
        );
    }

    #[test]
    fn checked_in_differential_fuzz_seeds_are_rejected() {
        let over32_seed =
            include_bytes!("../../../fuzz/seeds/onnx_proto/malformed_tag_over_32bit.pb");
        let err = validate_prepacked_onnx_proto(over32_seed, "model.onnx.data")
            .expect_err("over-32-bit tag fuzz seed must fail");
        assert!(
            err.as_str().contains("protobuf tag exceeds 32 bits"),
            "{err}"
        );

        let trunc_loc_seed =
            include_bytes!("../../../fuzz/seeds/onnx_proto/malformed_data_location_truncated.pb");
        let err = validate_prepacked_onnx_proto(trunc_loc_seed, "model.onnx.data")
            .expect_err("truncated data_location fuzz seed must fail");
        assert!(
            err.as_str()
                .contains("unsupported TensorProto.data_location value"),
            "{err}"
        );
    }
}
