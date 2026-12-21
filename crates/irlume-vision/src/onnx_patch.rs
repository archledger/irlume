// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Zero-dependency protobuf wire patcher for YuNet dynamic spatial shapes.
//!
//! Pinned `face_detection_yunet_2023mar.onnx` declares static `[1, 3, 640, 640]`
//! input and static output/`value_info` shapes even though all 106 internal ops
//! are spatially dynamic for `(H, W)` multiples of 32 (`>= 64`). Patching the
//! verified in-memory bytes before ORT session creation replaces the static
//! spatial input dimensions with symbolic `dim_param` names `("h", "w")`,
//! replaces each of the 12 output anchor dimensions with distinct per-output
//! symbolic names `"n_0"`..`"n_11"` (`"n_<i>"`), and drops stale
//! `GraphProto.value_info` entries while copying all weights and node payloads
//! verbatim.

struct WireField<'a> {
    field_num: u32,
    wire_type: u8,
    raw: &'a [u8],
    payload: &'a [u8],
    next_pos: usize,
}

fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(pos)?;
        pos += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        val |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((val, pos));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn write_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn write_len_delimited(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
    write_varint((u64::from(field_num) << 3) | 2, out);
    write_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn read_field(buf: &[u8], start: usize) -> Option<WireField<'_>> {
    let (tag, after_tag) = read_varint(buf, start)?;
    let wire_type = (tag & 7) as u8;
    let field_num_u64 = tag >> 3;
    if field_num_u64 == 0 || field_num_u64 > ((1u64 << 29) - 1) {
        return None;
    }
    let field_num = field_num_u64 as u32;
    let (payload, next_pos) = match wire_type {
        0 => {
            let (_, end) = read_varint(buf, after_tag)?;
            (&buf[after_tag..end], end)
        }
        1 => {
            let end = after_tag.checked_add(8)?;
            (buf.get(after_tag..end)?, end)
        }
        2 => {
            let (len_u64, data_start) = read_varint(buf, after_tag)?;
            let len = usize::try_from(len_u64).ok()?;
            let end = data_start.checked_add(len)?;
            (buf.get(data_start..end)?, end)
        }
        5 => {
            let end = after_tag.checked_add(4)?;
            (buf.get(after_tag..end)?, end)
        }
        _ => return None,
    };
    Some(WireField {
        field_num,
        wire_type,
        raw: &buf[start..next_pos],
        payload,
        next_pos,
    })
}

/// Read an exact static `dim_value` from a `TensorShapeProto.Dimension`
/// message, rejecting symbolic `dim_param` entries and unexpected wire types.
fn read_static_dim_value(dim_bytes: &[u8]) -> Option<u64> {
    let mut pos = 0;
    let mut found: Option<u64> = None;
    while pos < dim_bytes.len() {
        let field = read_field(dim_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            (1, 0) => {
                if found.is_some() {
                    return None;
                }
                let (val, end) = read_varint(field.payload, 0)?;
                if end != field.payload.len() {
                    return None;
                }
                found = Some(val);
            }
            (1 | 2, _) => return None,
            _ => {}
        }
    }
    found
}

fn patch_dimension(dim_bytes: &[u8], param_name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(dim_bytes.len() + param_name.len() + 2);
    let mut pos = 0;
    while pos < dim_bytes.len() {
        let field = read_field(dim_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            // Replace static dim_value (field 1, varint) or dim_param (field 2, bytes).
            (1, 0) | (2, 2) => continue,
            (1 | 2, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    write_len_delimited(2, param_name.as_bytes(), &mut out);
    Some(out)
}

fn patch_tensor_shape(
    shape_bytes: &[u8],
    expected_rank: usize,
    replacements: &[(usize, &str)],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let mut out = Vec::with_capacity(shape_bytes.len());
    let mut dims = Vec::with_capacity(expected_rank);
    let mut pos = 0;
    let mut dim_idx = 0usize;
    while pos < shape_bytes.len() {
        let field = read_field(shape_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            (1, 2) => {
                let static_val = read_static_dim_value(field.payload)?;
                dims.push(static_val);
                if let Some(&(_, param)) = replacements.iter().find(|&&(idx, _)| idx == dim_idx) {
                    let patched = patch_dimension(field.payload, param)?;
                    write_len_delimited(1, &patched, &mut out);
                } else {
                    out.extend_from_slice(field.raw);
                }
                dim_idx += 1;
            }
            (1, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    if dim_idx != expected_rank {
        return None;
    }
    Some((out, dims))
}

fn patch_tensor_type(
    tt_bytes: &[u8],
    expected_rank: usize,
    replacements: &[(usize, &str)],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let mut out = Vec::with_capacity(tt_bytes.len());
    let mut pos = 0;
    let mut parsed_dims: Option<Vec<u64>> = None;
    while pos < tt_bytes.len() {
        let field = read_field(tt_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            (2, 2) => {
                if parsed_dims.is_some() {
                    return None;
                }
                let (patched, dims) =
                    patch_tensor_shape(field.payload, expected_rank, replacements)?;
                write_len_delimited(2, &patched, &mut out);
                parsed_dims = Some(dims);
            }
            (2, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    Some((out, parsed_dims?))
}

fn patch_type_proto(
    tp_bytes: &[u8],
    expected_rank: usize,
    replacements: &[(usize, &str)],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let mut out = Vec::with_capacity(tp_bytes.len());
    let mut pos = 0;
    let mut parsed_dims: Option<Vec<u64>> = None;
    while pos < tp_bytes.len() {
        let field = read_field(tp_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            (1, 2) => {
                if parsed_dims.is_some() {
                    return None;
                }
                let (patched, dims) =
                    patch_tensor_type(field.payload, expected_rank, replacements)?;
                write_len_delimited(1, &patched, &mut out);
                parsed_dims = Some(dims);
            }
            (1, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    Some((out, parsed_dims?))
}

fn patch_value_info(
    vi_bytes: &[u8],
    expected_rank: usize,
    replacements: &[(usize, &str)],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let mut out = Vec::with_capacity(vi_bytes.len());
    let mut pos = 0;
    let mut parsed_dims: Option<Vec<u64>> = None;
    while pos < vi_bytes.len() {
        let field = read_field(vi_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            (2, 2) => {
                if parsed_dims.is_some() {
                    return None;
                }
                let (patched, dims) = patch_type_proto(field.payload, expected_rank, replacements)?;
                write_len_delimited(2, &patched, &mut out);
                parsed_dims = Some(dims);
            }
            (2, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    Some((out, parsed_dims?))
}

fn patch_graph(graph_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(graph_bytes.len());
    let mut pos = 0;
    let mut inputs_patched = 0usize;
    let mut outputs_patched = 0usize;
    // Exact YuNet 640x640 head multiset: strides {8, 16, 32} => anchor counts
    // {6400, 1600, 400}, each with channel multiset {1, 1, 4, 10}.
    let mut head_counts = [[0u8; 3]; 3];
    while pos < graph_bytes.len() {
        let field = read_field(graph_bytes, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            // GraphProto.input (11): require exact NCHW [1, 3, 640, 640] -> [1, 3, "h", "w"]
            (11, 2) => {
                let (patched, dims) = patch_value_info(field.payload, 4, &[(2, "h"), (3, "w")])?;
                if dims.as_slice() != [1, 3, 640, 640] {
                    return None;
                }
                write_len_delimited(11, &patched, &mut out);
                inputs_patched += 1;
            }
            // GraphProto.output (12): require exact YuNet 12-head [1, N, C] -> [1, "n_<i>", C].
            // Distinct symbolic names ("n_0".."n_11") avoid asserting cross-stride dim equality
            // between stride 8, 16, and 32 outputs in strict ONNX shape checkers.
            (12, 2) => {
                let sym = format!("n_{outputs_patched}");
                let (patched, dims) = patch_value_info(field.payload, 3, &[(1, sym.as_str())])?;
                if dims[0] != 1 {
                    return None;
                }
                let anchor_idx = match dims[1] {
                    6400 => 0,
                    1600 => 1,
                    400 => 2,
                    _ => return None,
                };
                let ch_idx = match dims[2] {
                    1 => 0,
                    4 => 1,
                    10 => 2,
                    _ => return None,
                };
                head_counts[anchor_idx][ch_idx] = head_counts[anchor_idx][ch_idx].saturating_add(1);
                write_len_delimited(12, &patched, &mut out);
                outputs_patched += 1;
            }
            // GraphProto.value_info (13): drop stale static intermediate shapes.
            (13, 2) => {}
            (11..=13, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    if inputs_patched != 1 || outputs_patched != 12 || head_counts != [[2, 1, 1]; 3] {
        return None;
    }
    Some(out)
}

/// Rewrite a verified YuNet `ModelProto` buffer in memory so its static
/// `[1, 3, 640, 640]` input spatial dimensions become symbolic `("h", "w")`,
/// its 12 output anchor dimensions become distinct per-output symbolic names
/// `"n_0"`..`"n_11"` (`"n_<i>"`), and stale `GraphProto.value_info` entries are
/// removed.
///
/// Returns `None` if `model` does not match valid protobuf wire encoding or the
/// exact YuNet `[1, 3, 640, 640]` input and 12-head output schema, letting the
/// caller fall back cleanly to the unmodified static model bytes.
pub(crate) fn onnx_dynamic_yunet_shapes(model: &[u8]) -> Option<Vec<u8>> {
    if model.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(model.len());
    let mut pos = 0;
    let mut graphs_patched = 0usize;
    while pos < model.len() {
        let field = read_field(model, pos)?;
        pos = field.next_pos;
        match (field.field_num, field.wire_type) {
            (7, 2) => {
                let patched = patch_graph(field.payload)?;
                write_len_delimited(7, &patched, &mut out);
                graphs_patched += 1;
            }
            (7, _) => return None,
            _ => out.extend_from_slice(field.raw),
        }
    }
    if graphs_patched != 1 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    fn push_len_field(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
        push_varint(((u64::from(field_num)) << 3) | 2, out);
        push_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn push_varint_field(field_num: u32, value: u64, out: &mut Vec<u8>) {
        push_varint((u64::from(field_num)) << 3, out);
        push_varint(value, out);
    }

    fn make_dim_value(v: u64) -> Vec<u8> {
        let mut d = Vec::new();
        push_varint_field(1, v, &mut d);
        d
    }

    fn make_value_info(name: &str, elem_type: u64, dims: &[u64]) -> Vec<u8> {
        let mut shape = Vec::new();
        for &d in dims {
            push_len_field(1, &make_dim_value(d), &mut shape);
        }
        let mut tensor_type = Vec::new();
        push_varint_field(1, elem_type, &mut tensor_type);
        push_len_field(2, &shape, &mut tensor_type);
        let mut type_proto = Vec::new();
        push_len_field(1, &tensor_type, &mut type_proto);
        let mut vi = Vec::new();
        push_len_field(1, name.as_bytes(), &mut vi);
        push_len_field(2, &type_proto, &mut vi);
        vi
    }

    fn yunet_outputs() -> Vec<(&'static str, &'static [u64])> {
        vec![
            ("cls_8", &[1, 6400, 1]),
            ("cls_16", &[1, 1600, 1]),
            ("cls_32", &[1, 400, 1]),
            ("obj_8", &[1, 6400, 1]),
            ("obj_16", &[1, 1600, 1]),
            ("obj_32", &[1, 400, 1]),
            ("bbox_8", &[1, 6400, 4]),
            ("bbox_16", &[1, 1600, 4]),
            ("bbox_32", &[1, 400, 4]),
            ("kps_8", &[1, 6400, 10]),
            ("kps_16", &[1, 1600, 10]),
            ("kps_32", &[1, 400, 10]),
        ]
    }

    fn make_synthetic_graph(
        inputs: &[(&str, &[u64])],
        outputs: &[(&str, &[u64])],
        value_infos: &[(&str, &[u64])],
    ) -> Vec<u8> {
        let mut graph = Vec::new();
        // NodeProto stub (field 1)
        push_len_field(1, b"node_stub", &mut graph);
        // Graph name (field 2)
        push_len_field(2, b"yunet_test", &mut graph);
        // TensorProto initializer stub (field 5)
        push_len_field(5, b"weights_0123456789", &mut graph);
        for &(name, dims) in inputs {
            push_len_field(11, &make_value_info(name, 1, dims), &mut graph);
        }
        for &(name, dims) in outputs {
            push_len_field(12, &make_value_info(name, 1, dims), &mut graph);
        }
        for &(name, dims) in value_infos {
            push_len_field(13, &make_value_info(name, 1, dims), &mut graph);
        }
        graph
    }

    fn make_synthetic_model(
        inputs: &[(&str, &[u64])],
        outputs: &[(&str, &[u64])],
        value_infos: &[(&str, &[u64])],
    ) -> Vec<u8> {
        let graph = make_synthetic_graph(inputs, outputs, value_infos);
        let mut model = Vec::new();
        // ir_version = 7 (field 1)
        push_varint_field(1, 7, &mut model);
        // graph (field 7)
        push_len_field(7, &graph, &mut model);
        model
    }

    #[derive(Debug, PartialEq, Eq)]
    enum DimSpec {
        Value(u64),
        Param(String),
    }

    fn read_varint_test(buf: &[u8], mut i: usize) -> Option<(u64, usize)> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *buf.get(i)?;
            i += 1;
            if shift == 63 && b > 1 {
                return None;
            }
            val |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some((val, i));
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    fn iter_len_fields(buf: &[u8]) -> Vec<(u32, u8, &[u8])> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < buf.len() {
            let (tag, next) = read_varint_test(buf, i).expect("valid tag");
            i = next;
            let fn_num = (tag >> 3) as u32;
            let wt = (tag & 7) as u8;
            match wt {
                0 => {
                    let (_, n) = read_varint_test(buf, i).expect("valid varint");
                    out.push((fn_num, wt, &buf[i..n]));
                    i = n;
                }
                1 => {
                    out.push((fn_num, wt, &buf[i..i + 8]));
                    i += 8;
                }
                2 => {
                    let (len, n) = read_varint_test(buf, i).expect("valid len");
                    let end = n + len as usize;
                    out.push((fn_num, wt, &buf[n..end]));
                    i = end;
                }
                5 => {
                    out.push((fn_num, wt, &buf[i..i + 4]));
                    i += 4;
                }
                other => panic!("unexpected wire type {other}"),
            }
        }
        out
    }

    fn extract_vi_dims(vi: &[u8]) -> (String, Vec<DimSpec>) {
        let mut name = String::new();
        let mut dims = Vec::new();
        for (fn_num, wt, payload) in iter_len_fields(vi) {
            if fn_num == 1 && wt == 2 {
                name = String::from_utf8(payload.to_vec()).expect("utf8 name");
            } else if fn_num == 2 && wt == 2 {
                for (tfn, twt, tp) in iter_len_fields(payload) {
                    if tfn == 1 && twt == 2 {
                        for (pfn, pwt, pp) in iter_len_fields(tp) {
                            if pfn == 2 && pwt == 2 {
                                for (sfn, swt, sp) in iter_len_fields(pp) {
                                    if sfn == 1 && swt == 2 {
                                        for (dfn, dwt, dp) in iter_len_fields(sp) {
                                            if dfn == 1 && dwt == 0 {
                                                let (v, _) = read_varint_test(dp, 0).expect("dim");
                                                dims.push(DimSpec::Value(v));
                                            } else if dfn == 2 && dwt == 2 {
                                                dims.push(DimSpec::Param(
                                                    String::from_utf8(dp.to_vec()).expect("param"),
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        (name, dims)
    }

    #[test]
    fn patches_synthetic_yunet_model_and_drops_value_info() {
        let outs = yunet_outputs();
        let raw = make_synthetic_model(
            &[("input", &[1, 3, 640, 640])],
            &outs,
            &[("tmp_0", &[1, 16, 320, 320]), ("tmp_1", &[1, 32, 160, 160])],
        );
        let patched = onnx_dynamic_yunet_shapes(&raw).expect("synthetic model patches cleanly");
        let top = iter_len_fields(&patched);
        let graph = top
            .iter()
            .find(|&&(fn_num, wt, _)| fn_num == 7 && wt == 2)
            .expect("graph present")
            .2;
        let fields = iter_len_fields(graph);
        assert_eq!(
            fields
                .iter()
                .filter(|&&(fn_num, _, _)| fn_num == 13)
                .count(),
            0,
            "all value_info entries must be dropped"
        );
        let init = fields
            .iter()
            .find(|&&(fn_num, wt, _)| fn_num == 5 && wt == 2)
            .expect("initializer preserved")
            .2;
        assert_eq!(init, b"weights_0123456789");

        let inputs: Vec<_> = fields
            .iter()
            .filter(|&&(fn_num, wt, _)| fn_num == 11 && wt == 2)
            .map(|&(_, _, p)| extract_vi_dims(p))
            .collect();
        assert_eq!(
            inputs,
            vec![(
                "input".to_string(),
                vec![
                    DimSpec::Value(1),
                    DimSpec::Value(3),
                    DimSpec::Param("h".to_string()),
                    DimSpec::Param("w".to_string()),
                ]
            )]
        );

        let outputs: Vec<_> = fields
            .iter()
            .filter(|&&(fn_num, wt, _)| fn_num == 12 && wt == 2)
            .map(|&(_, _, p)| extract_vi_dims(p))
            .collect();
        assert_eq!(outputs.len(), 12);
        for (idx, ((name, dims), &(exp_name, exp_dims))) in
            outputs.iter().zip(outs.iter()).enumerate()
        {
            assert_eq!(name, exp_name);
            assert_eq!(
                dims,
                &vec![
                    DimSpec::Value(1),
                    DimSpec::Param(format!("n_{idx}")),
                    DimSpec::Value(exp_dims[2]),
                ]
            );
        }
    }

    #[test]
    fn rejects_malformed_truncated_or_unexpected_wire_inputs() {
        let outs = yunet_outputs();
        assert_eq!(onnx_dynamic_yunet_shapes(&[]), None);
        // Truncated length-delimited field
        assert_eq!(onnx_dynamic_yunet_shapes(&[0x3a, 0x20, 0x01]), None);
        // Invalid wire type 3 (deprecated group start)
        assert_eq!(onnx_dynamic_yunet_shapes(&[(7 << 3) | 3]), None);
        // Invalid wire type 6
        assert_eq!(onnx_dynamic_yunet_shapes(&[(1 << 3) | 6]), None);
        // Overlong varint (> 10 bytes)
        assert_eq!(onnx_dynamic_yunet_shapes(&[0x80; 12]), None);
        // Field number 0
        assert_eq!(onnx_dynamic_yunet_shapes(&[0x00, 0x01]), None);
        // Missing graph
        let mut no_graph = Vec::new();
        push_varint_field(1, 7, &mut no_graph);
        assert_eq!(onnx_dynamic_yunet_shapes(&no_graph), None);
        // Multi-graph (graphs_patched == 2)
        let g = make_synthetic_graph(&[("input", &[1, 3, 640, 640])], &outs, &[]);
        let mut two_graphs = Vec::new();
        push_varint_field(1, 7, &mut two_graphs);
        push_len_field(7, &g, &mut two_graphs);
        push_len_field(7, &g, &mut two_graphs);
        assert_eq!(onnx_dynamic_yunet_shapes(&two_graphs), None);

        // Wrong input rank (3-D instead of 4-D)
        let bad_in = make_synthetic_model(&[("input", &[1, 3, 640])], &outs, &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&bad_in), None);
        // NHWC input [1, 640, 640, 3] rejected (must be exact NCHW [1, 3, 640, 640])
        let nhwc_in = make_synthetic_model(&[("input", &[1, 640, 640, 3])], &outs, &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&nhwc_in), None);
        // Wrong spatial size [1, 3, 320, 320] rejected
        let wrong_hw = make_synthetic_model(&[("input", &[1, 3, 320, 320])], &outs, &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&wrong_hw), None);
        // Wrong output rank (2-D instead of 3-D)
        let bad_out =
            make_synthetic_model(&[("input", &[1, 3, 640, 640])], &[("out", &[1, 400])], &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&bad_out), None);
        // Zero outputs
        let no_out = make_synthetic_model(&[("input", &[1, 3, 640, 640])], &[], &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&no_out), None);
        // Non-12 output count (only 2 valid YuNet outputs)
        let two_outs = make_synthetic_model(
            &[("input", &[1, 3, 640, 640])],
            &[("cls_8", &[1, 6400, 1]), ("bbox_8", &[1, 6400, 4])],
            &[],
        );
        assert_eq!(onnx_dynamic_yunet_shapes(&two_outs), None);
        // Wrong head multiset (12 outputs, replacing kps_32 [1,400,10] with duplicate bbox_32 [1,400,4])
        let mut wrong_multiset = outs.clone();
        wrong_multiset[11] = ("kps_32", &[1, 400, 4]);
        let bad_multiset =
            make_synthetic_model(&[("input", &[1, 3, 640, 640])], &wrong_multiset, &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&bad_multiset), None);
        // Wrong output batch dim (batch = 2 instead of 1)
        let mut wrong_batch = outs.clone();
        wrong_batch[0] = ("cls_8", &[2, 6400, 1]);
        let bad_batch = make_synthetic_model(&[("input", &[1, 3, 640, 640])], &wrong_batch, &[]);
        assert_eq!(onnx_dynamic_yunet_shapes(&bad_batch), None);
        // Multiple inputs (e.g. legacy IR < 4 graph with 4-D initializer in graph.input)
        let multi_in = make_synthetic_model(
            &[("input", &[1, 3, 640, 640]), ("weight", &[1, 3, 640, 640])],
            &outs,
            &[],
        );
        assert_eq!(onnx_dynamic_yunet_shapes(&multi_in), None);
    }

    #[test]
    fn rejects_unexpected_wire_types_on_all_matched_fields() {
        let outs = yunet_outputs();
        let valid_graph = make_synthetic_graph(&[("input", &[1, 3, 640, 640])], &outs, &[]);

        // 1. ModelProto field 7 (graph) with varint wire type 0 instead of 2
        let mut bad_model_f7 = Vec::new();
        push_len_field(7, &valid_graph, &mut bad_model_f7);
        push_varint_field(7, 42, &mut bad_model_f7);
        assert_eq!(onnx_dynamic_yunet_shapes(&bad_model_f7), None);

        // 2. GraphProto fields 11, 12, 13 with varint wire type 0 instead of 2
        for bad_field in [11u32, 12, 13] {
            let mut bad_g = valid_graph.clone();
            push_varint_field(bad_field, 1, &mut bad_g);
            let mut m = Vec::new();
            push_len_field(7, &bad_g, &mut m);
            assert_eq!(
                onnx_dynamic_yunet_shapes(&m),
                None,
                "GraphProto field {bad_field} with wt=0 must fail"
            );
        }

        // 3. ValueInfoProto field 2 (type) with varint wire type 0
        let mut bad_vi = make_value_info("input", 1, &[1, 3, 640, 640]);
        push_varint_field(2, 99, &mut bad_vi);
        assert_eq!(patch_value_info(&bad_vi, 4, &[(2, "h"), (3, "w")]), None);

        // 4. TypeProto field 1 (tensor_type) with varint wire type 0
        let mut bad_tp = Vec::new();
        push_varint_field(1, 99, &mut bad_tp);
        assert_eq!(patch_type_proto(&bad_tp, 4, &[(2, "h"), (3, "w")]), None);

        // 5. TypeProto.Tensor field 2 (shape) with varint wire type 0
        let mut bad_tt = Vec::new();
        push_varint_field(2, 99, &mut bad_tt);
        assert_eq!(patch_tensor_type(&bad_tt, 4, &[(2, "h"), (3, "w")]), None);

        // 6. TensorShapeProto field 1 (dim) with varint wire type 0
        let mut bad_shape = Vec::new();
        push_varint_field(1, 640, &mut bad_shape);
        assert_eq!(
            patch_tensor_shape(&bad_shape, 4, &[(2, "h"), (3, "w")]),
            None
        );

        // 7. Dimension field 1 (dim_value) with len-delimited wt=2, or field 2 (dim_param) with wt=0
        let mut bad_dim_f1 = Vec::new();
        push_len_field(1, b"640", &mut bad_dim_f1);
        assert_eq!(read_static_dim_value(&bad_dim_f1), None);
        assert_eq!(patch_dimension(&bad_dim_f1, "h"), None);

        let mut bad_dim_f2 = Vec::new();
        push_varint_field(2, 640, &mut bad_dim_f2);
        assert_eq!(read_static_dim_value(&bad_dim_f2), None);
        assert_eq!(patch_dimension(&bad_dim_f2, "h"), None);
    }

    #[test]
    fn patches_real_yunet_onnx_structure() {
        let path = format!(
            "{}/../../models/face_detection_yunet_2023mar.onnx",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read(&path).expect("models/face_detection_yunet_2023mar.onnx");
        let patched = onnx_dynamic_yunet_shapes(&raw).expect("real YuNet patches cleanly");
        let top = iter_len_fields(&patched);
        let graph = top
            .iter()
            .find(|&&(fn_num, wt, _)| fn_num == 7 && wt == 2)
            .expect("graph")
            .2;
        let fields = iter_len_fields(graph);
        assert_eq!(fields.iter().filter(|&&(f, _, _)| f == 1).count(), 106);
        assert_eq!(fields.iter().filter(|&&(f, _, _)| f == 5).count(), 112);
        assert_eq!(fields.iter().filter(|&&(f, _, _)| f == 13).count(), 0);
        let inputs: Vec<_> = fields
            .iter()
            .filter(|&&(f, wt, _)| f == 11 && wt == 2)
            .map(|&(_, _, p)| extract_vi_dims(p))
            .collect();
        assert_eq!(inputs.len(), 1);
        assert_eq!(
            inputs[0].1,
            vec![
                DimSpec::Value(1),
                DimSpec::Value(3),
                DimSpec::Param("h".to_string()),
                DimSpec::Param("w".to_string()),
            ]
        );
        let outputs: Vec<_> = fields
            .iter()
            .filter(|&&(f, wt, _)| f == 12 && wt == 2)
            .map(|&(_, _, p)| extract_vi_dims(p))
            .collect();
        assert_eq!(outputs.len(), 12);
        for (idx, (name, dims)) in outputs.iter().enumerate() {
            assert_eq!(dims.len(), 3, "output {name} rank");
            assert_eq!(dims[0], DimSpec::Value(1), "output {name} dim 0");
            assert_eq!(
                dims[1],
                DimSpec::Param(format!("n_{idx}")),
                "output {name} dim 1 must use a distinct symbolic param"
            );
        }
    }
}
