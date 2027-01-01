// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_camera::contracts::{
    BackendKind, CameraCapabilities, CameraDescriptor, CameraGeneration, CameraInstanceId,
    IdentityStrength, IlluminationProvenance, PhysicalCameraId, StreamRole,
    SynchronizationProvenance,
};

const TOPOLOGY: &str = "/devices/pci0000:00/usb1/1-2/1-2.1";
const INSTANCE_ID: &str = "00000000000000000000000000000001";

#[test]
fn ordinary_inventory_keeps_its_public_construction_contract() {
    let view = irlume_camera::ConnectedPairs {
        state: Default::default(),
        reason: None,
        supervisor_id: None,
        revision: 0,
        pairs: Vec::new(),
        unclassified: Vec::new(),
    };
    assert_eq!(view, irlume_camera::ConnectedPairs::default());
}

fn physical_id() -> PhysicalCameraId {
    PhysicalCameraId::new(TOPOLOGY, Some("200901010001".into()))
        .expect("valid raw identity evidence")
}

fn instance_id() -> CameraInstanceId {
    CameraInstanceId::new(INSTANCE_ID).expect("valid process camera-instance id")
}

fn capabilities() -> CameraCapabilities {
    CameraCapabilities::new(
        vec![StreamRole::Rgb, StreamRole::Ir],
        SynchronizationProvenance::HostCorrelated,
        vec![
            IlluminationProvenance::Ambient,
            IlluminationProvenance::ActiveIr,
        ],
    )
    .expect("coherent capability evidence")
}

#[test]
fn camera_descriptor_v1_has_a_stable_wire_shape() {
    let descriptor = CameraDescriptor::new(
        BackendKind::UvcV4l2,
        physical_id(),
        instance_id(),
        CameraGeneration::new(7).expect("non-zero generation"),
        capabilities(),
    );

    assert_eq!(descriptor.identity_strength(), IdentityStrength::Ambiguous);
    let wire = serde_json::to_string(&descriptor).expect("serialize descriptor");
    assert_eq!(
        wire,
        r#"{"schema_version":1,"backend":"uvc_v4l2","physical_id":{"topology_path":"/devices/pci0000:00/usb1/1-2/1-2.1","serial":"200901010001"},"identity_strength":"ambiguous","camera_instance_id":"00000000000000000000000000000001","generation":7,"capabilities":{"stream_roles":["rgb","ir"],"synchronization":"host_correlated","illumination_provenance":["ambient","active_ir"]}}"#
    );
}

#[test]
fn identity_evidence_is_canonical_and_rejects_empty_serials() {
    for topology in ["", "x", "/devices/", "/devices/a//b", "/devices/a/../b"] {
        assert!(PhysicalCameraId::new(topology, None).is_err());
    }
    assert!(PhysicalCameraId::new(TOPOLOGY, Some(String::new())).is_err());
}

#[test]
fn instance_and_generation_identifiers_reject_zero_or_malformed_values() {
    assert!(CameraGeneration::new(0).is_err());
    assert!(CameraGeneration::new(u64::MAX)
        .expect("maximum is a valid current generation")
        .next()
        .is_err());
    for id in [
        "",
        "00000000000000000000000000000000",
        "0000000000000000000000000000000g",
        "000000000000000000000000000000001",
    ] {
        assert!(CameraInstanceId::new(id).is_err());
    }
}

#[test]
fn contradictory_and_duplicate_capability_claims_are_rejected() {
    assert!(CameraCapabilities::new(
        vec![StreamRole::Rgb, StreamRole::Rgb],
        SynchronizationProvenance::Unknown,
        Vec::new(),
    )
    .is_err());
    assert!(CameraCapabilities::new(
        vec![StreamRole::Rgb],
        SynchronizationProvenance::Unknown,
        vec![IlluminationProvenance::ActiveIr],
    )
    .is_err());
    assert!(CameraCapabilities::new(
        vec![StreamRole::Rgb],
        SynchronizationProvenance::HardwareSynchronized,
        Vec::new(),
    )
    .is_err());
    assert!(CameraCapabilities::new(
        Vec::new(),
        SynchronizationProvenance::Unknown,
        vec![
            IlluminationProvenance::Ambient,
            IlluminationProvenance::Ambient,
        ],
    )
    .is_err());
}
