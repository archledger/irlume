// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

#![cfg(feature = "litert-backend")]

use irlume_auth::litert::VerifiedLiteRtPayload;
use std::path::Path;

#[test]
#[ignore = "requires the private pinned payload in a root-mapped device-free sandbox"]
fn backend_litert_cpu_model_contract() {
    let payload = VerifiedLiteRtPayload::verify(
        Path::new("/opt/litert-test/runtime"),
        Path::new("/opt/litert-test/models"),
    )
    .unwrap();
    let mut models = payload.load_models().unwrap();
    models.smoke().unwrap();
    let (mut det, mut emb, mut mesh, mut blaze, mut vit, mut ir) = models.into_roles();
    use irlume_vision::align::RgbView;
    let blank = vec![0; 320 * 240 * 3];
    let view = RgbView {
        data: &blank,
        width: 320,
        height: 240,
    };
    let short = RgbView {
        data: &blank[..4],
        ..view
    };
    let collapsed = [80.0, 40.0, 80.0, 200.0];
    assert!(det.detect(&short).is_err());
    assert!(blaze.detect_top(&short).is_err());
    assert!(mesh.landmarks(&view, &collapsed, 0.25).is_err());
    assert!(emb.embed(&blank[..4]).is_err());
    assert!(vit.p_spoof(&view, &collapsed).is_err());
    assert!(ir.p_fake(&view, &collapsed).is_err());
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    assert!(maps.contains("irlume-litert-runtime"));
    assert!(!maps.contains("libonnxruntime"));
}

#[test]
#[ignore = "requires the private pinned payload in a root-mapped device-free sandbox"]
fn backend_litert_engine_refuses_unapplied_selection() {
    use irlume_common::{
        backend::{Backend, Selection},
        Error,
    };

    for selection in [
        Selection {
            backend: Backend::Hybrid,
            generation: [9; 16],
        },
        Selection {
            backend: Backend::LiteRt,
            generation: [0; 16],
        },
    ] {
        let models = VerifiedLiteRtPayload::verify(
            Path::new("/opt/litert-test/runtime"),
            Path::new("/opt/litert-test/models"),
        )
        .unwrap()
        .load_models()
        .unwrap();
        assert!(
            matches!(
                irlume_auth::Engine::from_litert_models(models, selection),
                Err(Error::Policy(reason)) if reason.contains("requires an explicit applied selection")
            ),
            "{selection:?}"
        );
    }
}
