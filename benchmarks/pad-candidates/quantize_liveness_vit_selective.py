#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Reproducible selective post-GELU-exempt quantization builder for irlume's
liveness_vit.onnx (google/vit-base-patch16-224 fine-tune).

Why post-GELU fc2 projections are exempt from dynamic INT8 activation quantization:
  In liveness_vit.onnx, activations entering the 12 MLP down-projections
  (/vit/encoder/layer.N/output/dense/MatMul) exhibit 27-160 sigma positive
  outliers (peaking at +46.16 in layer 6 with std ~0.29). Per-tensor
  DynamicQuantizeLinear crushes 99.9% of activations into ~10 integer levels,
  introducing a -0.006 to -0.011 downward p_spoof bias and regressing spoof
  rejection. Keeping the 12 fc2 projections out of INT8 activation quantization
  (either as FP32 or 8-bit weight-only MatMulNBits with FP32 activations)
  eliminates that regression while retaining 1.44-1.73x offline interleaved p50
  and 1.39-1.78x live webcam CPU inference speedups.

Why reduce_range=True is required on quantized QInt8 weights:
  Non-VNNI x86-64 AVX2 CPUs (e.g. AMD Zen 1-3) saturate 16-bit VPMADDUBSW
  accumulation when reduce_range=False (measured up to 0.0244 p_spoof divergence
  vs AVX-VNNI VPDPBUSD). Setting reduce_range=True produces bit-exact (0.0000000
  delta) outputs across non-VNNI AVX2 and AVX-VNNI CPUs on ONNX Runtime 1.32.0.
"""
import argparse
import hashlib
import os
import tempfile
from collections import Counter
from pathlib import Path

EXPECTED_SOURCE_SHA256 = "c7f8a6f3054b11f9719f5e24d37ec227721608fff8b90373c6c3e7659864161c"
SUPPORTED_MODES = ("hybrid-nbits8", "skip-fc2-fp32")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_fc2_matmul(name: str) -> bool:
    return "/output/dense/" in name and "/attention/" not in name


def build(src: Path, out: Path, mode: str, verify_source_hash: bool = True) -> None:
    if mode not in SUPPORTED_MODES:
        raise ValueError(f"Unsupported mode: {mode!r} (expected one of {SUPPORTED_MODES})")
    if out.exists() and out.samefile(src):
        raise ValueError(f"Output path {out} must not refer to the same file as source {src}")

    src_hash = sha256_file(src)
    if verify_source_hash and src_hash != EXPECTED_SOURCE_SHA256:
        raise ValueError(
            f"Unexpected source SHA-256: got {src_hash}, expected {EXPECTED_SOURCE_SHA256}"
        )

    import onnx
    import onnxruntime
    from onnxruntime.quantization import QuantType, quant_pre_process, quantize_dynamic
    from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{out.name}.tmp-", dir=str(out.parent)
    )
    os.close(tmp_fd)
    tmp_out = Path(tmp_name)

    try:
        with tempfile.TemporaryDirectory(prefix="irlume-vit-quant-") as td:
            prep = Path(td) / "prep.onnx"
            quant_pre_process(str(src), str(prep), skip_symbolic_shape=False)

            m = onnx.load(str(prep), load_external_data=False)
            inits = {i.name for i in m.graph.initializer}
            const_mm = [
                n.name
                for n in m.graph.node
                if n.op_type == "MatMul" and len(n.input) >= 2 and n.input[1] in inits
            ]
            if len(const_mm) != 72:
                raise RuntimeError(
                    f"Expected 72 transformer constant-B MatMuls, found {len(const_mm)}"
                )

            non_fc2_60 = [name for name in const_mm if not is_fc2_matmul(name)]
            if len(non_fc2_60) != 60:
                raise RuntimeError(
                    f"Expected 60 non-fc2 MatMuls, found {len(non_fc2_60)}"
                )

            stage1 = tmp_out if mode == "skip-fc2-fp32" else Path(td) / "stage1.onnx"
            quantize_dynamic(
                str(prep),
                str(stage1),
                weight_type=QuantType.QInt8,
                per_channel=True,
                reduce_range=True,
                nodes_to_quantize=non_fc2_60,
                extra_options={"MatMulConstBOnly": True},
            )

            if mode == "hybrid-nbits8":
                s1_model = onnx.load(str(stage1), load_external_data=False)
                fc2_12 = [
                    n.name
                    for n in s1_model.graph.node
                    if n.op_type == "MatMul" and is_fc2_matmul(n.name)
                ]
                if len(fc2_12) != 12:
                    raise RuntimeError(
                        f"Expected 12 remaining fc2 MatMuls after stage 1, found {len(fc2_12)}"
                    )
                excl = [
                    n.name
                    for n in s1_model.graph.node
                    if n.op_type == "MatMul" and not is_fc2_matmul(n.name)
                ]
                q = MatMulNBitsQuantizer(
                    model=str(stage1),
                    bits=8,
                    block_size=128,
                    is_symmetric=True,
                    accuracy_level=4,
                    op_types_to_quantize=("MatMul",),
                    nodes_to_exclude=excl,
                )
                q.process()
                q.model.save_model_to_file(str(tmp_out), use_external_data_format=False)

        om = onnx.load(str(tmp_out), load_external_data=False)
        ops = Counter(n.op_type for n in om.graph.node)
        if ops["MatMulInteger"] != 60:
            raise RuntimeError(
                f"Expected 60 MatMulInteger ops in output, found {ops['MatMulInteger']}"
            )
        if mode == "hybrid-nbits8" and ops["MatMulNBits"] != 12:
            raise RuntimeError(
                f"Expected 12 MatMulNBits ops in hybrid-nbits8 output, found {ops['MatMulNBits']}"
            )
        if mode == "skip-fc2-fp32" and ops["MatMulNBits"] != 0:
            raise RuntimeError(
                f"Expected 0 MatMulNBits ops in skip-fc2-fp32 output, found {ops['MatMulNBits']}"
            )

        os.replace(tmp_out, out)
    except BaseException:
        tmp_out.unlink(missing_ok=True)
        raise

    key_ops = {
        k: ops[k]
        for k in sorted(ops)
        if any(w in k for w in ("MatMul", "Gemm", "DynamicQuant", "Conv", "Softmax"))
    }
    print(f"Versions: onnx={onnx.__version__}, onnxruntime={onnxruntime.__version__}")
    print(f"Output:   {out}")
    print(f"Size:     {out.stat().st_size} bytes ({out.stat().st_size / 1048576:.2f} MiB)")
    print(f"SHA-256:  {sha256_file(out)}")
    print(f"Key ops:  {key_ops}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--src", type=Path, required=True, help="Input FP32 liveness_vit.onnx")
    ap.add_argument("--out", type=Path, required=True, help="Output quantized ONNX path")
    ap.add_argument(
        "--mode",
        choices=SUPPORTED_MODES,
        default="hybrid-nbits8",
        help="hybrid-nbits8: 60 QInt8 + 12 MatMulNBits-8b fc2 (85.8 MiB, ORT >= 1.32); "
        "skip-fc2-fp32: 60 QInt8 + 12 FP32 fc2 (166.0 MiB, standard ONNX, ORT >= 1.24)",
    )
    ap.add_argument("--skip-source-hash", action="store_true")
    args = ap.parse_args()
    build(args.src, args.out, args.mode, verify_source_hash=not args.skip_source_hash)


if __name__ == "__main__":
    main()
