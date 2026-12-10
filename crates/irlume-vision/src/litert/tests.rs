// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
};

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn make_private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn private_file(path: &Path) -> File {
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

fn refusal<T>(result: Result<T>) -> Error {
    result.err().expect("incompatible payload was accepted")
}

#[test]
fn payload_rejects_wrong_abi_same_length_runtime_and_missing_or_short_model() {
    let scratch = private_tempdir();
    let root = File::open(scratch.path()).unwrap();
    let owner = root.metadata().unwrap().uid();
    let receipt = scratch.path().join("payload-abi");
    let mut bad = PAYLOAD_ABI.as_bytes().to_vec();
    bad[0] = b'X';
    private_file(&receipt).write_all(&bad).unwrap();
    assert!(matches!(
        refusal(check_abi(&root, owner)),
        Error::Policy(reason) if reason.contains("application ABI mismatch")
    ));
    private_file(&receipt)
        .write_all(PAYLOAD_ABI.as_bytes())
        .unwrap();
    check_abi(&root, owner).unwrap();

    let runtime = private_file(&scratch.path().join("libtensorflowlite_c.so"));
    runtime.set_len(9_040_968).unwrap();
    assert!(matches!(
        refusal(read_runtime(&root, owner)),
        Error::Policy(reason) if reason.contains("runtime digest mismatch")
    ));
    runtime.set_len(9_040_967).unwrap();
    assert!(matches!(
        refusal(read_runtime(&root, owner)),
        Error::Policy(reason) if reason.contains("libtensorflowlite_c.so: unexpected file length")
    ));

    assert!(matches!(
        refusal(read_model(&root, &FLIR, owner)),
        Error::Io(reason) if reason.starts_with("LiteRT flir_float32.tflite:")
    ));
    drop(private_file(&scratch.path().join("flir_float32.tflite")));
    assert!(matches!(
        refusal(read_model(&root, &FLIR, owner)),
        Error::Policy(reason) if reason.contains("flir_float32.tflite: unexpected file length")
    ));
}

#[test]
fn payload_rejects_untrusted_roots_and_members() {
    let scratch = private_tempdir();
    let base = scratch.path();
    let open_base = || File::open(base).unwrap();
    let owner = open_base().metadata().unwrap().uid();
    let walk = |relative: &str| walk_root(open_base(), Path::new(relative), owner);

    let direct = base.join("direct");
    make_private_dir(&direct);
    make_private_dir(&direct.join("models"));
    private_file(&direct.join("models/payload-abi"))
        .write_all(PAYLOAD_ABI.as_bytes())
        .unwrap();
    let dir = walk("direct/models").unwrap();
    check_abi(&dir, owner).unwrap();
    let member_owner = fs::metadata(direct.join("models/payload-abi"))
        .unwrap()
        .uid();
    assert_eq!(member_owner, owner);
    assert!(matches!(
        refusal(check_abi(&dir, member_owner ^ 1)),
        Error::Policy(reason) if reason.contains("not a root-owned direct path")
    ));

    assert!(matches!(
        refusal(open_root(Path::new("direct/models"))),
        Error::Policy(_)
    ));
    assert!(matches!(
        refusal(walk("direct/../direct/models")),
        Error::Policy(_)
    ));
    std::os::unix::fs::symlink(&direct, base.join("link")).unwrap();
    assert!(matches!(
        refusal(walk("link/models")),
        Error::Io(reason) if reason.starts_with("LiteRT open payload directory:")
    ));
    fs::set_permissions(&direct, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(matches!(refusal(walk("direct/models")), Error::Policy(_)));
}

fn synthetic(shape: &[usize], sample: usize, low: f32, high: f32) -> Vec<f32> {
    (0..shape.iter().product::<usize>())
        .map(|i| {
            if sample == 0 {
                return (high + low) / 2.0;
            }
            let index = (i * (43 + 10 * sample) + (i / 73) * 17 + 29 * sample) % 251;
            low + (high - low) * (index as f32 / 250.0)
        })
        .collect()
}

fn max_delta(reference: &[f32], candidate: &[f32]) -> f64 {
    assert_eq!(reference.len(), candidate.len());
    assert!(reference.iter().chain(candidate).all(|x| x.is_finite()));
    reference
        .iter()
        .zip(candidate)
        .map(|(&a, &b)| (f64::from(a) - f64::from(b)).abs())
        .fold(0.0, f64::max)
}

fn vector_metrics(reference: &[f32], candidate: &[f32]) -> (f64, f64, f64) {
    let norm = |v: &[f32]| v.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>().sqrt();
    let (a_norm, b_norm) = (norm(reference), norm(candidate));
    assert!(a_norm.is_finite() && b_norm.is_finite() && a_norm > 0.0 && b_norm > 0.0);
    let mut dot = 0.0;
    let mut unit_delta: f64 = 0.0;
    for (&a, &b) in reference.iter().zip(candidate) {
        let (a, b) = (f64::from(a) / a_norm, f64::from(b) / b_norm);
        dot += a * b;
        unit_delta = unit_delta.max((a - b).abs());
    }
    (dot, unit_delta, (a_norm - b_norm).abs())
}

fn probability(logits: &[f32], class: usize) -> f64 {
    assert_eq!(logits.len(), 2);
    let margin = f64::from(logits[1 - class]) - f64::from(logits[class]);
    1.0 / (1.0 + margin.exp())
}

#[test]
#[ignore = "requires the private pinned payload and both shipped runtimes in an isolated root"]
fn backend_litert_reports_synthetic_numerical_comparison() {
    // Run alone, this would be the first load of the runtime in its process:
    // the helper sets the telemetry switch before any session does.
    crate::model_tests::ort_init();
    use ort::value::TensorRef;

    let VerifiedLiteRtPayload {
        runtime,
        yunet,
        auraface,
        mesh,
        blaze,
        vit,
        flir,
    } = VerifiedLiteRtPayload::verify(
        Path::new("/opt/litert-test/runtime"),
        Path::new("/opt/litert-test/models"),
    )
    .unwrap();
    let runtime = LiteRtRuntime::load(&runtime).unwrap();
    let stable = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models");
    for (spec, candidate, baseline, heavy, range, class) in [
        (
            YUNET,
            yunet,
            "face_detection_yunet_2023mar.onnx",
            false,
            (0.0, 255.0),
            None,
        ),
        (
            BLAZE,
            blaze,
            "blaze_face_short_range.onnx",
            false,
            (-1.0, 1.0),
            None,
        ),
        (FLIR, flir, "flir.onnx", false, (-1.0, 1.0), Some(0)),
        (VIT, vit, "liveness_vit.onnx", true, (-1.0, 1.0), Some(1)),
        (
            AURAFACE,
            auraface,
            "glintr100.onnx",
            true,
            (-1.0, 1.0),
            None,
        ),
    ] {
        let mut reference =
            crate::onnx::comparison_session(&fs::read(stable.join(baseline)).unwrap(), heavy)
                .unwrap();
        let mut maximum = vec![0.0f64; spec.outputs.len()];
        let mut min_cos: f64 = 1.0;
        let mut max_unit_delta: f64 = 0.0;
        let mut max_norm_delta: f64 = 0.0;
        let mut max_probability_delta: f64 = 0.0;
        let [mut max_class0_delta, mut max_class1_delta] = [0.0f64; 2];
        let mut candidate = ModelSession::new(candidate, spec, runtime).unwrap();
        let spec = &candidate.spec;
        for sample in 0..3 {
            let input = synthetic(spec.input.1, sample, range.0, range.1);
            let tensor = TensorRef::from_array_view((spec.input.1, input.as_slice())).unwrap();
            let reference = reference.run(ort::inputs![tensor]).unwrap();
            let candidate = candidate.session.run_f32(&input).unwrap();
            assert_eq!(reference.len(), maximum.len(), "{baseline}");
            assert_eq!(candidate.len(), maximum.len(), "{baseline}");
            for (i, ((name, expected), (shape, candidate))) in
                spec.outputs.iter().zip(&candidate).enumerate()
            {
                let reference = match baseline {
                    "face_detection_yunet_2023mar.onnx" => &reference[*name],
                    // Regressors and scores are unambiguous by element count;
                    // their naming conventions are not shared across exports.
                    "blaze_face_short_range.onnx" => {
                        let elements = expected.iter().product::<usize>();
                        let index = (0..reference.len())
                            .find(|&i| {
                                reference[i].try_extract_tensor::<f32>().unwrap().1.len()
                                    == elements
                            })
                            .unwrap();
                        &reference[index]
                    }
                    _ => &reference[0],
                };
                let (reference_shape, reference) = reference.try_extract_tensor::<f32>().unwrap();
                assert_eq!(shape, expected, "{baseline} {name}");
                assert_eq!(
                    reference_shape
                        .iter()
                        .copied()
                        .map(|d| usize::try_from(d).unwrap())
                        .collect::<Vec<_>>(),
                    *expected,
                    "{baseline} {name}"
                );
                maximum[i] = maximum[i].max(max_delta(reference, candidate));
                if baseline == "glintr100.onnx" {
                    let (cos, unit, norm) = vector_metrics(reference, candidate);
                    min_cos = min_cos.min(cos);
                    max_unit_delta = max_unit_delta.max(unit);
                    max_norm_delta = max_norm_delta.max(norm);
                }
                if let Some(class) = class {
                    max_probability_delta = max_probability_delta
                        .max((probability(reference, class) - probability(candidate, class)).abs());
                    max_class0_delta =
                        max_class0_delta.max(max_delta(&reference[..1], &candidate[..1]));
                    max_class1_delta =
                        max_class1_delta.max(max_delta(&reference[1..], &candidate[1..]));
                }
            }
        }
        for ((name, _), max) in spec.outputs.iter().zip(maximum) {
            println!("{baseline} {name}: max_abs={max:.9e}");
        }
        if baseline == "glintr100.onnx" {
            println!("{baseline}: min_cos={min_cos:.12} max_unit_abs={max_unit_delta:.9e} max_norm_abs={max_norm_delta:.9e}");
        }
        if let Some(class) = class {
            println!("{baseline}: class={class} max_probability_abs={max_probability_delta:.9e} max_logit_abs_by_class=[{max_class0_delta:.9e},{max_class1_delta:.9e}]");
        }
    }

    let fixture = HashedModel::new(fs::read(stable.join(MESH.file)).unwrap());
    let mut reference = TfliteSession::from_pinned_model(fixture, MESH.sha256, 2).unwrap();
    let mut candidate = ModelSession::new(mesh, MESH, runtime).unwrap();
    let mut maximum = [0.0f64; 3];
    for sample in 0..3 {
        let input = synthetic(MESH.input.1, sample, 0.0, 1.0);
        let reference = reference.run_f32(&input).unwrap();
        let outputs = candidate.run(&input).unwrap();
        assert_eq!(reference.len(), MESH.outputs.len());
        for (i, ((shape, reference), candidate)) in reference.iter().zip(&outputs).enumerate() {
            assert_eq!(shape, MESH.outputs[i].1);
            maximum[i] = maximum[i].max(max_delta(reference, candidate));
        }
    }
    for ((name, _), max) in MESH.outputs.iter().zip(maximum) {
        println!("{} {name}: max_abs={max:.9e}", MESH.file);
    }
}
