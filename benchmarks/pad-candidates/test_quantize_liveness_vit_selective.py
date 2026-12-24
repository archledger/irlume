#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit tests for quantize_liveness_vit_selective.py (stdlib-only mocks)."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import quantize_liveness_vit_selective as q


def _vit_graph_nodes() -> tuple[list[dict], list[str]]:
    """Construct 72 ViT constant-B MatMul nodes (60 non-fc2 + 12 fc2) plus extras."""
    nodes = [
        {"op_type": "Conv", "name": "/vit/embeddings/patch_embeddings/projection/Conv", "input": ["x", "w_conv"]},
        # Activation-activation MatMul (B is not an initializer): must be ignored.
        {"op_type": "MatMul", "name": "/vit/encoder/layer.0/attention/attention/MatMul", "input": ["q", "k"]},
        # Degenerate 1-input MatMul: must not crash len(n.input) >= 2 guard.
        {"op_type": "MatMul", "name": "/vit/degenerate/MatMul", "input": ["only_a"]},
    ]
    inits = ["w_conv"]
    for layer in range(12):
        for suffix in (
            "attention/attention/query/MatMul",
            "attention/attention/key/MatMul",
            "attention/attention/value/MatMul",
            "attention/output/dense/MatMul",
            "intermediate/dense/MatMul",
            "output/dense/MatMul",
        ):
            name = f"/vit/encoder/layer.{layer}/{suffix}"
            w = f"w_{layer}_{suffix}"
            inits.append(w)
            nodes.append({"op_type": "MatMul", "name": name, "input": ["act", w]})
    return nodes, inits


def _make_fake_modules(
    *,
    fail_stage1: bool = False,
    fail_stage2: bool = False,
    corrupt_output_ops: bool = False,
) -> tuple[dict[str, types.ModuleType], dict]:
    """Build lightweight fake onnx / onnxruntime modules recording call args."""
    recorded: dict = {}

    def _model_from_json(path: str) -> types.SimpleNamespace:
        data = json.loads(Path(path).read_text())
        nodes = [types.SimpleNamespace(**n) for n in data["nodes"]]
        inits = [types.SimpleNamespace(name=i) for i in data["inits"]]
        return types.SimpleNamespace(graph=types.SimpleNamespace(node=nodes, initializer=inits))

    fake_onnx = types.ModuleType("onnx")
    fake_onnx.__version__ = "1.17.0-mock"
    fake_onnx.load = lambda path, load_external_data=False: _model_from_json(path)

    fake_ort = types.ModuleType("onnxruntime")
    fake_ort.__version__ = "1.32.0-mock"

    fake_quant = types.ModuleType("onnxruntime.quantization")
    fake_quant.QuantType = types.SimpleNamespace(QInt8="QInt8")

    def fake_pre_process(src: str, dst: str, skip_symbolic_shape: bool = False) -> None:
        recorded["pre_process_skip_symbolic_shape"] = skip_symbolic_shape
        nodes, inits = _vit_graph_nodes()
        Path(dst).write_text(json.dumps({"nodes": nodes, "inits": inits}))

    def fake_quantize_dynamic(
        model_input: str,
        model_output: str,
        *,
        weight_type: object,
        per_channel: bool,
        reduce_range: bool,
        nodes_to_quantize: list[str],
        extra_options: dict,
    ) -> None:
        recorded["quantize_dynamic"] = {
            "weight_type": weight_type,
            "per_channel": per_channel,
            "reduce_range": reduce_range,
            "nodes_to_quantize": list(nodes_to_quantize),
            "extra_options": dict(extra_options),
        }
        if fail_stage1:
            raise RuntimeError("injected stage1 failure")
        data = json.loads(Path(model_input).read_text())
        q_set = set(nodes_to_quantize)
        out_nodes = []
        for n in data["nodes"]:
            if n["name"] in q_set:
                out_nodes.append({**n, "op_type": "MatMulInteger"})
            else:
                out_nodes.append(n)
        if corrupt_output_ops:
            out_nodes = [n for n in out_nodes if n["op_type"] != "MatMulInteger"][:5]
        Path(model_output).write_text(json.dumps({"nodes": out_nodes, "inits": data["inits"]}))

    fake_quant.quant_pre_process = fake_pre_process
    fake_quant.quantize_dynamic = fake_quantize_dynamic

    fake_nbits = types.ModuleType("onnxruntime.quantization.matmul_nbits_quantizer")

    class FakeMatMulNBitsQuantizer:
        def __init__(
            self,
            *,
            model: str,
            bits: int,
            block_size: int,
            is_symmetric: bool,
            accuracy_level: int,
            op_types_to_quantize: tuple[str, ...],
            nodes_to_exclude: list[str],
        ) -> None:
            recorded["nbits_args"] = {
                "bits": bits,
                "block_size": block_size,
                "is_symmetric": is_symmetric,
                "accuracy_level": accuracy_level,
                "op_types_to_quantize": op_types_to_quantize,
                "nodes_to_exclude": list(nodes_to_exclude),
            }
            self._src = model
            self._data: dict | None = None
            self.model = types.SimpleNamespace(save_model_to_file=self._save)

        def process(self) -> None:
            if fail_stage2:
                raise RuntimeError("injected stage2 failure")
            data = json.loads(Path(self._src).read_text())
            excl = set(recorded["nbits_args"]["nodes_to_exclude"])
            out_nodes = []
            for n in data["nodes"]:
                if n["op_type"] == "MatMul" and n["name"] not in excl:
                    out_nodes.append({**n, "op_type": "MatMulNBits"})
                else:
                    out_nodes.append(n)
            if corrupt_output_ops:
                out_nodes = [n for n in out_nodes if n["op_type"] != "MatMulNBits"]
            self._data = {"nodes": out_nodes, "inits": data["inits"]}

        def _save(self, path: str, use_external_data_format: bool = False) -> None:
            recorded["nbits_external_data"] = use_external_data_format
            Path(path).write_text(json.dumps(self._data))

    fake_nbits.MatMulNBitsQuantizer = FakeMatMulNBitsQuantizer

    modules = {
        "onnx": fake_onnx,
        "onnxruntime": fake_ort,
        "onnxruntime.quantization": fake_quant,
        "onnxruntime.quantization.matmul_nbits_quantizer": fake_nbits,
    }
    return modules, recorded


class TestQuantizeLivenessVitSelective(unittest.TestCase):
    def test_is_fc2_matmul_distinguishes_mlp_fc2_from_attention_output(self) -> None:
        self.assertTrue(q.is_fc2_matmul("/vit/encoder/layer.6/output/dense/MatMul"))
        self.assertFalse(q.is_fc2_matmul("/vit/encoder/layer.6/attention/output/dense/MatMul"))
        self.assertFalse(q.is_fc2_matmul("/vit/encoder/layer.6/intermediate/dense/MatMul"))

    def test_rejects_invalid_mode_samefile_and_bad_source_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src.onnx"
            out = Path(td) / "out.onnx"
            src.write_bytes(b"not-the-real-fp32-vit")

            with self.assertRaisesRegex(ValueError, "Unsupported mode"):
                q.build(src, out, "invalid-mode", verify_source_hash=False)
            with self.assertRaisesRegex(ValueError, "same file"):
                q.build(src, src, "hybrid-nbits8", verify_source_hash=False)
            with self.assertRaisesRegex(ValueError, "Unexpected source SHA-256"):
                q.build(src, out, "hybrid-nbits8", verify_source_hash=True)
            self.assertFalse(out.exists())

    def test_build_hybrid_nbits8_selects_60_qint8_and_12_fc2_nbits(self) -> None:
        modules, recorded = _make_fake_modules()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src.onnx"
            out = Path(td) / "hybrid.onnx"
            src.write_bytes(b"source-bytes")
            with mock.patch.dict(sys.modules, modules):
                q.build(src, out, "hybrid-nbits8", verify_source_hash=False)

            self.assertTrue(out.is_file())
            self.assertEqual(len(recorded["quantize_dynamic"]["nodes_to_quantize"]), 60)
            self.assertTrue(recorded["quantize_dynamic"]["reduce_range"])
            self.assertTrue(recorded["quantize_dynamic"]["per_channel"])
            self.assertEqual(
                recorded["quantize_dynamic"]["extra_options"], {"MatMulConstBOnly": True}
            )
            for name in recorded["quantize_dynamic"]["nodes_to_quantize"]:
                self.assertFalse(q.is_fc2_matmul(name))
            self.assertEqual(recorded["nbits_args"]["bits"], 8)
            self.assertEqual(recorded["nbits_args"]["block_size"], 128)
            self.assertEqual(recorded["nbits_args"]["accuracy_level"], 4)
            self.assertEqual(recorded["nbits_external_data"], False)
            # Non-fc2 activation MatMuls remain excluded from MatMulNBitsQuantizer.
            self.assertIn(
                "/vit/encoder/layer.0/attention/attention/MatMul",
                recorded["nbits_args"]["nodes_to_exclude"],
            )
            leftover_tmps = [p.name for p in Path(td).iterdir() if ".tmp-" in p.name]
            self.assertEqual(leftover_tmps, [])

    def test_build_skip_fc2_fp32_skips_nbits_and_publishes_60_qint8(self) -> None:
        modules, recorded = _make_fake_modules()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src.onnx"
            out = Path(td) / "skip_fc2.onnx"
            src.write_bytes(b"source-bytes")
            with mock.patch.dict(sys.modules, modules):
                q.build(src, out, "skip-fc2-fp32", verify_source_hash=False)

            self.assertTrue(out.is_file())
            self.assertEqual(len(recorded["quantize_dynamic"]["nodes_to_quantize"]), 60)
            self.assertNotIn("nbits_args", recorded)

    def test_existing_output_preserved_and_temp_cleaned_on_quantization_or_validation_failure(
        self,
    ) -> None:
        for label, kwargs, mode in [
            ("stage1_err", {"fail_stage1": True}, "skip-fc2-fp32"),
            ("stage2_err", {"fail_stage2": True}, "hybrid-nbits8"),
            ("bad_ops_hybrid", {"corrupt_output_ops": True}, "hybrid-nbits8"),
            ("bad_ops_fp32", {"corrupt_output_ops": True}, "skip-fc2-fp32"),
        ]:
            with self.subTest(label):
                modules, _ = _make_fake_modules(**kwargs)
                with tempfile.TemporaryDirectory() as td:
                    src = Path(td) / "src.onnx"
                    out = Path(td) / "existing.onnx"
                    src.write_bytes(b"source-bytes")
                    out.write_bytes(b"known-good-previous-artifact")
                    with mock.patch.dict(sys.modules, modules):
                        with self.assertRaises(RuntimeError):
                            q.build(src, out, mode, verify_source_hash=False)
                    self.assertEqual(out.read_bytes(), b"known-good-previous-artifact")
                    leftover_tmps = [p.name for p in Path(td).iterdir() if ".tmp-" in p.name]
                    self.assertEqual(leftover_tmps, [])


if __name__ == "__main__":
    unittest.main()
