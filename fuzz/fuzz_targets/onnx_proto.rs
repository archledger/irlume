#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The dependency-free ONNX `ModelProto` protobuf wire walker
//! (`crates/irlume-common/src/onnx_proto.rs`, ADR-0047).
//!
//! `irlumed` runs as root and walks ONNX protobuf wire bytes both before and
//! after prepacked model export to detect `MatMulNBits` nodes and enforce
//! external-data location containment. Arbitrary byte buffers must remain
//! bounded, deterministic, and panic-free, and whenever full validation
//! succeeds its `has_matmul_nbits` verdict must match the fast pre-export scan.

use irlume_common::onnx_proto::{onnx_proto_has_matmul_nbits, validate_prepacked_onnx_proto};
use libfuzzer_sys::fuzz_target;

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

fn check_proto(bytes: &[u8], expected_location: &str) {
    let has_nbits = onnx_proto_has_matmul_nbits(bytes);
    assert_eq!(
        has_nbits,
        onnx_proto_has_matmul_nbits(bytes),
        "onnx_proto_has_matmul_nbits must be deterministic"
    );

    let validated = validate_prepacked_onnx_proto(bytes, expected_location);
    assert_eq!(
        validated,
        validate_prepacked_onnx_proto(bytes, expected_location),
        "validate_prepacked_onnx_proto must be deterministic"
    );

    if let Ok(summary) = validated {
        assert_eq!(
            summary.has_matmul_nbits, has_nbits,
            "validated ModelProto must agree with fast MatMulNBits scan"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    check_proto(data, "model.onnx.data");

    // Unsafe expected_location strings must always fail closed regardless of input.
    for bad_loc in [
        "",
        ".",
        "..",
        "../evil.data",
        "sub/model.onnx.data",
        "sub\\model.onnx.data",
        "bad\0name",
    ] {
        assert!(
            validate_prepacked_onnx_proto(data, bad_loc).is_err(),
            "unsafe expected_location {bad_loc:?} must always be rejected"
        );
    }

    // Exercise fuzzer-controlled expected_location alongside wire payload.
    if let [len_byte, rest @ ..] = data {
        let split = usize::from(*len_byte % 32).min(rest.len());
        let (loc_bytes, proto_bytes) = rest.split_at(split);
        if let Ok(loc) = std::str::from_utf8(loc_bytes) {
            check_proto(proto_bytes, loc);
            if loc.is_empty() || loc == "." || loc == ".." || loc.contains(['/', '\\', '\0']) {
                assert!(validate_prepacked_onnx_proto(proto_bytes, loc).is_err());
            }
        }
    }

    // Wrap bounded fuzzer bytes inside each top-level and nested ONNX message
    // envelope so libFuzzer immediately explores all sub-message scanners.
    let bounded = &data[..data.len().min(4096)];

    // ModelProto.graph (field 7)
    let mut as_graph = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(7, bounded, &mut as_graph);
    check_proto(&as_graph, "model.onnx.data");

    // ModelProto.graph -> GraphProto.node (field 1)
    let mut node_graph = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(1, bounded, &mut node_graph);
    let mut as_node = Vec::with_capacity(node_graph.len() + 16);
    pb_bytes_field(7, &node_graph, &mut as_node);
    check_proto(&as_node, "model.onnx.data");

    // ModelProto.graph -> GraphProto.initializer (field 5)
    let mut tensor_graph = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(5, bounded, &mut tensor_graph);
    let mut as_tensor = Vec::with_capacity(tensor_graph.len() + 16);
    pb_bytes_field(7, &tensor_graph, &mut as_tensor);
    check_proto(&as_tensor, "model.onnx.data");

    // ModelProto.graph -> GraphProto.sparse_initializer (field 15, SparseTensorProto)
    let mut sparse_graph = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(15, bounded, &mut sparse_graph);
    let mut as_sparse = Vec::with_capacity(sparse_graph.len() + 16);
    pb_bytes_field(7, &sparse_graph, &mut as_sparse);
    check_proto(&as_sparse, "model.onnx.data");

    // ModelProto.graph -> GraphProto.initializer (5) -> TensorProto.external_data (13, StringStringEntryProto)
    let mut ext_tensor = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(13, bounded, &mut ext_tensor);
    let mut ext_graph = Vec::with_capacity(ext_tensor.len() + 16);
    pb_bytes_field(5, &ext_tensor, &mut ext_graph);
    let mut as_ext_entry = Vec::with_capacity(ext_graph.len() + 16);
    pb_bytes_field(7, &ext_graph, &mut as_ext_entry);
    check_proto(&as_ext_entry, "model.onnx.data");

    // ModelProto.graph -> GraphProto.node (1) -> NodeProto.attribute (5, AttributeProto)
    let mut attr_node = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(5, bounded, &mut attr_node);
    let mut attr_graph = Vec::with_capacity(attr_node.len() + 16);
    pb_bytes_field(1, &attr_node, &mut attr_graph);
    let mut as_attr = Vec::with_capacity(attr_graph.len() + 16);
    pb_bytes_field(7, &attr_graph, &mut as_attr);
    check_proto(&as_attr, "model.onnx.data");

    // ModelProto.training_info (field 20)
    let mut as_training = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(20, bounded, &mut as_training);
    check_proto(&as_training, "model.onnx.data");

    // ModelProto.functions (field 25)
    let mut as_function = Vec::with_capacity(bounded.len() + 16);
    pb_bytes_field(25, bounded, &mut as_function);
    check_proto(&as_function, "model.onnx.data");
});
