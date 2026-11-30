// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::{
    backend::{Backend, Selection},
    backend_status::{BackendReadiness, BackendStatus},
    Request, Response,
};

#[test]
fn backend_status_wire_is_additive_and_needs_matching_ready_evidence() {
    #[derive(serde::Deserialize)]
    enum Legacy {
        Ping,
    }

    let request = serde_json::to_string(&Request::BackendStatus).unwrap();
    assert_eq!(request, "\"BackendStatus\"");
    assert!(serde_json::from_str::<Legacy>(&request).is_err());
    let selection = Selection {
        backend: Backend::Hybrid,
        generation: [91; 16],
    };
    let stale = Selection {
        generation: [90; 16],
        ..selection
    };
    for (wire, expected) in [
        (BackendStatus::starting(), false),
        (BackendStatus::ready(stale), false),
        (BackendStatus::ready(selection), true),
    ] {
        let message = serde_json::to_vec(&Response::BackendStatus(wire)).unwrap();
        let Response::BackendStatus(reply) = serde_json::from_slice(&message).unwrap() else {
            panic!("unexpected response type");
        };
        assert_eq!(reply.confirmed(selection), expected);
    }
    let inconsistent = BackendStatus {
        readiness: BackendReadiness::Starting,
        active: Some(selection),
    };
    assert!(!inconsistent.confirmed(selection));

    // A readiness this build does not know (a newer daemon) decodes, and
    // never confirms an engine (ADR-0043 §8).
    let newer: Response = serde_json::from_str(
        r#"{"BackendStatus":{"active":{"backend":"hybrid","generation":[91,91,91,91,91,91,91,91,91,91,91,91,91,91,91,91]},"readiness":"quiescent"}}"#,
    )
    .unwrap();
    let Response::BackendStatus(newer) = newer else {
        panic!("unexpected response type");
    };
    assert_eq!(newer.readiness, BackendReadiness::Unknown);
    assert!(!newer.confirmed(selection));
}
