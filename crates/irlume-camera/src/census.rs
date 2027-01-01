// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The camera census (#575): every video-adjacent device on the machine,
//! classified once, each classification printing the evidence it keyed on.
//!
//! The census answers the support question that keeps needing hours to
//! resolve: is the camera broken, is it a class irlume cannot use, or is it
//! configuration? Doctor prose answered it piecewise; this is the one
//! surface that answers it whole, in a shape a script can read and a
//! reporter can paste.
//!
//! Diagnostics only: nothing here feeds capture decisions, and no probe here
//! writes to any device.

use crate::Role;
use std::path::Path;

/// Drivers and classes that manufacture video nodes without manufacturing
/// cameras. A node backed by one of these is working software pretending to
/// be hardware, and must never read as a broken camera. `virtual-device` is
/// the census's name for a node with no hardware bus at all (its sysfs
/// device path resolves under `/sys/devices/virtual/`, which is how
/// v4l2loopback registers).
const DUMMY_DRIVERS: [&str; 3] = ["v4l2loopback", "vivid", "virtual-device"];

/// One census row: one video-adjacent node, or one machine-level fact (a
/// MIPI pipeline, an unbound USB camera). The class and verdict flatten
/// into the row (`"class":"uvc_rgb"` beside its `"paired":true`), so a
/// consumer reads one flat object per device.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CensusEntry {
    /// The `/dev/videoN` node this row describes; `None` for machine-level
    /// rows (MIPI generation, unbound USB device).
    pub node: Option<String>,
    #[serde(flatten)]
    pub class: CensusClass,
    #[serde(flatten)]
    pub verdict: CensusVerdict,
    /// The hardware privacy shutter is engaged on this node: nothing is
    /// wrong, the shutter needs opening. `None` when the probe could not
    /// read the control.
    pub privacy_engaged: Option<bool>,
    /// Every fact the classification keyed on (driver, USB identity, format
    /// fourccs, bus, pairing), as printed evidence. Never empty: a bare
    /// verdict is exactly what the census exists to replace.
    pub evidence: Vec<String>,
}

/// The census taxonomy: the classes from the #575 table.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "class")]
pub enum CensusClass {
    /// A UVC colour camera. `paired` says whether a pairing IR sensor makes
    /// this the RGB half of a face-auth pair.
    UvcRgb { paired: bool },
    /// A UVC greyscale sensor. `paired` says whether an RGB partner exists.
    UvcIr { paired: bool },
    /// An IR-classified node advertising only the unbranded Y8/Y800 shape
    /// (`UVC_QUIRK_FORCE_Y8` territory).
    Y8Ir,
    /// A node that answered and advertises no capture format at all: the
    /// metadata interface of a streaming node, not a camera.
    MetadataOnly,
    /// A node manufactured by a loopback/test driver: not hardware.
    DummyNode,
    /// A node that exists but could not be read (errno evidence attached).
    UnreadableNode,
    /// A node whose format list is not camera evidence (`V4L2_CAP_IO_MC`).
    McCentric,
    /// Machine-level: an Intel IPU3/IPU6/IPU7/IPU8 MIPI pipeline is present.
    MipiIpu { generation: &'static str },
    /// A non-Intel MIPI ISP camera pipeline (such as AMD ISP4 or Qualcomm
    /// Spectra), either as a machine-level row (`node: None`) or a per-node
    /// platform capture row (such as `amd_isp_capture`).
    MipiIsp { platform: &'static str },
    /// Machine-level: a verified vendor MIPI camera bridge (#574 table).
    MipiVendorBridge { usb_id: String },
    /// Machine-level: a USB device or interface with camera class code
    /// `0x0e` and no driver bound to it.
    UsbCameraWithoutDriver { usb_id: String },
}

/// What irlume can do with the thing the row describes. The payload is the
/// printed explanation; it names the supported path where the class is
/// unsupported, and the next step where the thing is broken.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "verdict", content = "note")]
pub enum CensusVerdict {
    /// Usable by irlume; the note names the tier (`null` when the tier needs
    /// no qualifier, the same explicit-null style `skew_us` uses).
    Supported(Option<&'static str>),
    /// Usable, with limits the note states.
    SupportedWithLimits(&'static str),
    /// Real, working, and not a camera. Nothing to fix.
    Informational(&'static str),
    /// Not hardware at all.
    NotHardware(&'static str),
    /// A camera class irlume cannot use; the note names the supported path.
    Unsupported(&'static str),
    /// Present but not working, or not readable; the note is the next step.
    Broken(&'static str),
}

/// The facts one answering node's classification is decided from. Gathered
/// by the walkers; the decision itself is [`node_entry_from_facts`], pure.
#[derive(Clone, Debug)]
pub(crate) struct NodeFacts {
    pub node: String,
    pub role: crate::Role,
    /// The node's advertised capture formats. `None` means the formats were
    /// NOT probed (open or lease refused), which is a different statement
    /// from an empty advertisement and must never print as one.
    pub fourccs: Option<Vec<[u8; 4]>>,
    pub driver: String,
    pub on_usb: bool,
    /// `vid:pid` when the node sits on USB and the identity was readable.
    pub usb_id: Option<String>,
    /// The kernel's `removable` answer: `Some(true)` external,
    /// `Some(false)` internal, `None` unknown.
    pub removable: Option<bool>,
    /// The hardware privacy shutter control read.
    pub privacy: Option<bool>,
    /// Whether a pairing exists that includes this node.
    pub paired: bool,
    /// The USB descriptor's answer for a node that offers only YUYV: the
    /// infrared function it attests, or the clause that refused
    /// (ADR-0031 §1). `None` for every other node, which the rule does not
    /// apply to and whose descriptor is never read for it.
    pub luma_ir_check: Option<
        Result<crate::uvc_descriptor::IrFunctionEvidence, crate::uvc_descriptor::IrFunctionRefusal>,
    >,
    /// The USB descriptor's answer for an `[MJPG]`-only node when
    /// `IRLUME_IR_MJPG=1` is enabled: either `KSMEDIA_MJPG_IR` or ADR-0031 §1
    /// MS-XU evidence, or the clause that refused. `None` when the lab gate is
    /// off or the node does not offer `[MJPG]` alone.
    pub mjpg_ir_check: Option<
        Result<crate::uvc_descriptor::MjpgIrEvidence, crate::uvc_descriptor::IrFunctionRefusal>,
    >,
    /// Microsoft `KSDATAFORMAT_SUBTYPE_*_IR` format GUIDs read passively from
    /// sysfs on single-streaming-interface UVC functions. `None` when absent,
    /// unreadable, or multi-stream (where sysfs cannot attribute one VS
    /// interface to a single `/dev/videoN` node).
    pub ir_format_guids: Option<Vec<crate::uvc_descriptor::IrFormatGuid>>,
    /// Ordinary (non-IR) V4L2 fourccs (`MJPG`, `Y16 `, `GREY`) also advertised
    /// on the same single VideoStreaming interface. Used to avoid suppressing a
    /// kernel-dropped IR GUID warning when an ordinary format independently
    /// accounts for the observed V4L2 fourcc.
    pub non_ir_overlapping_fourccs: Option<Vec<[u8; 4]>>,
    /// Passive UVC descriptor metadata (`bcdDevice`, `bcdUVC`, MS-XU summary)
    /// read from sysfs on USB `uvcvideo` nodes. `None` when non-USB, non-UVC,
    /// or unreadable.
    pub uvc_descriptor: Option<crate::uvc_descriptor::UvcDescriptorSummary>,
}

fn push_uvc_descriptor_evidence(
    evidence: &mut Vec<String>,
    summary: &crate::uvc_descriptor::UvcDescriptorSummary,
) {
    let rev = irlume_common::diagnostics::format_usb_bcd(summary.bcd_device);
    if let Some(uvc) = summary.bcd_uvc {
        evidence.push(format!(
            "USB rev {rev}, UVC {}",
            irlume_common::diagnostics::format_usb_bcd(uvc)
        ));
    } else {
        evidence.push(format!("USB rev {rev}"));
    }
    if let Some(xu) = summary.ms_xu {
        evidence.push(format!(
            "MS-XU unit {}: {}",
            xu.unit_id,
            xu.controls_label()
        ));
    }
}

const EVIDENCE_UVC_ON_USB: &str = "driver uvcvideo on USB";
const EVIDENCE_INTERNAL: &str = "internal";

/// Classify one answering node from gathered facts. Pure, and the part worth
/// testing: the table's every row is a rule here.
pub(crate) fn node_entry_from_facts(facts: &NodeFacts) -> CensusEntry {
    let fourcc_list = || match &facts.fourccs {
        None => "not probed (the node could not be opened to list its formats)".to_string(),
        Some(list) => {
            let names: Vec<String> = list
                .iter()
                .map(|f| String::from_utf8_lossy(f).trim_end().to_string())
                .collect();
            if names.is_empty() {
                "no capture format advertised".to_string()
            } else {
                names.join("/")
            }
        }
    };
    let mut evidence = vec![
        match (facts.driver.as_str(), facts.on_usb) {
            ("uvcvideo", true) => EVIDENCE_UVC_ON_USB.to_string(),
            (driver, true) => format!("driver {driver} on USB"),
            (driver, false) => format!("driver {driver}, not USB"),
        },
        facts.removable.map_or_else(
            || "removable: unknown".to_string(),
            |r| {
                if r {
                    "external".to_string()
                } else {
                    EVIDENCE_INTERNAL.to_string()
                }
            },
        ),
        format!("formats {}", fourcc_list()),
    ];
    if let Some(id) = &facts.usb_id {
        evidence.insert(1, format!("USB {id}"));
    }

    // A software-created node can never be the face camera, so whether its
    // formats were probeable answers a question nobody has; dropping the
    // formats claim keeps dummy rows to driver and placement facts.
    if DUMMY_DRIVERS.contains(&facts.driver.as_str()) {
        evidence.retain(|e| !e.starts_with("formats "));
    }

    // Mainline Linux 7.3+ amd_isp4_capture exposes NV12/YUYV capture nodes
    // without V4L2_CAP_IO_MC; keep them out of the UVC RGB convenience tier
    // while leaving metadata-only (Role::Other) nodes as MetadataOnly.
    let is_amd_isp_capture =
        !facts.on_usb && facts.driver == "amd_isp_capture" && facts.role != Role::Other;

    // A YUYV-only node's role rests on its USB descriptor (ADR-0031 §1), so
    // the row prints what the descriptor said: the attestation, or the
    // clause that kept the node RGB. The rule covers no other format list,
    // so no other row carries the line even when its facts hold an answer,
    // and a dummy or platform ISP node has no USB descriptor, so its row
    // carries no USB descriptor claim.
    let luma_ir =
        matches!(&facts.fourccs, Some(list) if crate::offers_only_luma_ir_container(list));
    let descriptor_answer = facts.luma_ir_check.as_ref().filter(|check| {
        luma_ir
                && !DUMMY_DRIVERS.contains(&facts.driver.as_str())
                && !is_amd_isp_capture
                // The role came from an earlier scan. A second descriptor
                // read can disagree across a reconfiguration; do not print
                // that new answer as evidence for the old role.
                && match facts.role {
                    Role::Ir => check.is_ok(),
                    Role::Rgb => check.is_err(),
                    Role::Other => false,
                }
    });
    if let Some(check) = descriptor_answer {
        evidence.push(match check {
            Ok(attested) => format!(
                "IR by USB descriptor: one video stream (interface {}), Microsoft \
                 face-authentication control (unit {}), no colour controls",
                attested.streaming_interface, attested.msxu_unit
            ),
            Err(refusal) => format!("not IR by USB descriptor: {refusal}"),
        });
    }

    let mjpg_ir =
        matches!(&facts.fourccs, Some(list) if crate::offers_only_mjpg_ir_container(list));
    let mjpg_descriptor_answer = facts.mjpg_ir_check.as_ref().filter(|check| {
        mjpg_ir
            && !DUMMY_DRIVERS.contains(&facts.driver.as_str())
            && !is_amd_isp_capture
            && match facts.role {
                Role::Ir => check.is_ok(),
                Role::Rgb => check.is_err(),
                Role::Other => false,
            }
    });
    if let Some(check) = mjpg_descriptor_answer {
        evidence.push(match check {
            Ok(crate::uvc_descriptor::MjpgIrEvidence::MjpgIrGuid {
                streaming_interface,
            }) => format!(
                "IR by USB descriptor: one video stream (interface {streaming_interface}), \
                 KSMEDIA_MJPG_IR format GUID (IRLUME_IR_MJPG lab gate)"
            ),
            Ok(crate::uvc_descriptor::MjpgIrEvidence::MsXuFunction(attested)) => format!(
                "IR by USB descriptor: one video stream (interface {}), Microsoft \
                 face-authentication control (unit {}), no colour controls \
                 (IRLUME_IR_MJPG lab gate)",
                attested.streaming_interface, attested.msxu_unit
            ),
            Err(refusal) => format!("not IR by USB descriptor: {refusal}"),
        });
    }

    if !DUMMY_DRIVERS.contains(&facts.driver.as_str()) && !is_amd_isp_capture {
        if let Some(guids) = facts.ir_format_guids.as_deref() {
            if !guids.is_empty() {
                if facts.role == Role::Ir {
                    let labels: Vec<&str> = guids.iter().map(|g| g.label()).collect();
                    let noun = if labels.len() == 1 {
                        "format"
                    } else {
                        "formats"
                    };
                    evidence.push(format!("UVC descriptor IR {noun}: {}", labels.join(", ")));
                }
                let is_dropped = |g: crate::uvc_descriptor::IrFormatGuid| match &facts.fourccs {
                    Some(list) if !list.is_empty() && facts.role != Role::Other => {
                        let fourcc = g.expected_v4l2_fourcc();
                        if !list.contains(&fourcc) {
                            true
                        } else if g.kernel_drops_guid() {
                            // Suppress a known kernel-dropped IR GUID warning only
                            // when descriptor inspection confirms no ordinary (non-IR)
                            // format on this VS interface can independently expose
                            // the observed fourcc (for example ordinary VS_FORMAT_MJPEG
                            // alongside KSMEDIA_MJPG_IR, or ordinary Y16 alongside
                            // KSMEDIA_L16_IR).
                            facts
                                .non_ir_overlapping_fourccs
                                .as_deref()
                                .is_none_or(|ordinary| ordinary.contains(&fourcc))
                        } else {
                            false
                        }
                    }
                    _ => g.kernel_drops_guid(),
                };
                let dropped: Vec<&str> = guids
                    .iter()
                    .copied()
                    .filter(|g| is_dropped(*g))
                    .map(crate::uvc_descriptor::IrFormatGuid::label)
                    .collect();
                if !dropped.is_empty() {
                    let noun = if dropped.len() == 1 {
                        "format"
                    } else {
                        "formats"
                    };
                    evidence.push(format!(
                        "UVC descriptor IR {noun} not mapped by Linux uvcvideo: {}",
                        dropped.join(", ")
                    ));
                }
            }
        }
    }

    let y8_only = |fourccs: &Option<Vec<[u8; 4]>>| match fourccs {
        None => false,
        Some(list) => {
            let grey = list.iter().any(|f| f == b"GREY");
            let y8 = list.iter().any(|f| f == b"Y8  " || f == b"Y800");
            y8 && !grey
        }
    };

    // doctor's tested-path honesty, carried as evidence: anything but
    // uvcvideo-on-USB is a first-fact-for-a-bug-report, not a verdict change.
    if !DUMMY_DRIVERS.contains(&facts.driver.as_str()) && facts.driver != "uvcvideo" {
        evidence.push("not the uvcvideo-on-USB case irlume is built for".to_string());
    }

    // An RGB node whose formats contain nothing irlume can decode detects
    // fine and then fails at capture; doctor warned, the census carries it
    // as the verdict. Must match the capture path's DECODABLE_RGB (YUYV,
    // NV12, MJPG; ADR-0045 §3): listing RGB3/BGR3 here would pass the census
    // then fail at capture, the exact bug that warning existed to prevent.
    // Judging decodability needs formats that were actually probed: an
    // unprobed list neither clears nor convicts.
    let undecodable_rgb = matches!(&facts.fourccs, Some(list)
        if facts.role == Role::Rgb
            && !list.is_empty()
            && !list
                .iter()
                .any(|f| f == b"YUYV" || f == b"NV12" || f == b"MJPG"));

    let (class, verdict) = if DUMMY_DRIVERS.contains(&facts.driver.as_str()) {
        (
            CensusClass::DummyNode,
            CensusVerdict::NotHardware(
                "created by software; it can never be the machine's face camera",
            ),
        )
    } else if is_amd_isp_capture {
        (
            CensusClass::MipiIsp {
                platform: "AMD ISP4",
            },
            CensusVerdict::Unsupported(
                "AMD ISP4 platform capture is not a pinned USB UVC camera, and mainline Linux \
                 amd_isp4_capture exposes RGB only without discrete IR sensor or IR strobe \
                 support. Use a supported USB IR camera for face authentication",
            ),
        )
    } else {
        match facts.role {
            Role::Other => (
                CensusClass::MetadataOnly,
                CensusVerdict::Informational(
                    "nothing to fix; this row exists so a metadata interface never reads \
                     as a missing or broken camera",
                ),
            ),
            // A paired YUYV IR sensor completes a pair, but no YUYV frame
            // has a measured sensor ceiling yet (ADR-0031 §4), so every
            // credential-releasing attempt on it refuses as exposure
            // unmeasurable. "secure IR tier" would promise what the capture
            // path refuses.
            Role::Ir if facts.paired && luma_ir => (
                CensusClass::UvcIr { paired: true },
                CensusVerdict::SupportedWithLimits(
                    "supported with limits: IR delivered as YUYV has no measured exposure \
                     ceiling yet, so face authentication refuses it as exposure unmeasurable",
                ),
            ),
            Role::Ir if facts.paired && mjpg_ir => (
                CensusClass::UvcIr { paired: true },
                CensusVerdict::SupportedWithLimits(
                    "supported with limits: IR delivered as MJPEG is gated behind \
                     IRLUME_IR_MJPG=1 and has no measured exposure ceiling yet, so face \
                     authentication refuses it as exposure unmeasurable",
                ),
            ),
            Role::Ir if facts.paired && !facts.fourccs.as_ref().is_some_and(|formats| {
                !formats.is_empty() && crate::role_from_formats(formats) == Role::Ir
            }) => (
                CensusClass::UvcIr { paired: true },
                CensusVerdict::SupportedWithLimits(
                    "supported with limits: IR capture formats could not be confirmed; \
                     secure IR support is unverified",
                ),
            ),
            Role::Ir if facts.paired => (
                CensusClass::UvcIr { paired: true },
                CensusVerdict::Supported(Some("secure IR tier")),
            ),
            Role::Ir if y8_only(&facts.fourccs) => (
                CensusClass::Y8Ir,
                CensusVerdict::SupportedWithLimits(
                    "supported with limits: unbranded Y8 IR advertisement shape; usable, \
                     but report it so the class stays known",
                ),
            ),
            Role::Ir => (
                CensusClass::UvcIr { paired: false },
                CensusVerdict::SupportedWithLimits(
                    "supported with limits: standalone IR sensor with no RGB pair, \
                     so no paired face authentication",
                ),
            ),
            Role::Rgb if undecodable_rgb => (
                CensusClass::UvcRgb { paired: facts.paired },
                CensusVerdict::SupportedWithLimits(
                    "detects but fails at capture: offers no RGB format irlume can decode (needs YUYV, NV12, or MJPG)",
                ),
            ),
            Role::Rgb if facts.paired => (CensusClass::UvcRgb { paired: true }, CensusVerdict::Supported(None)),
            Role::Rgb => (
                CensusClass::UvcRgb { paired: false },
                CensusVerdict::Supported(Some("RGB-only convenience tier")),
            ),
        }
    };
    if !matches!(
        class,
        CensusClass::DummyNode | CensusClass::MetadataOnly | CensusClass::MipiIsp { .. }
    ) {
        if let Some(uvc) = facts.uvc_descriptor.as_ref() {
            push_uvc_descriptor_evidence(&mut evidence, uvc);
        }
    }
    if matches!(facts.role, Role::Ir) && !matches!(class, CensusClass::MipiIsp { .. }) {
        evidence.push(if facts.paired {
            "paired: this sensor completes a face-auth pair".to_string()
        } else {
            "paired: no RGB partner found for this sensor".to_string()
        });
    }
    CensusEntry {
        node: Some(facts.node.clone()),
        class,
        verdict,
        privacy_engaged: facts.privacy,
        evidence,
    }
}

/// Run the census over this machine: every `/dev/videoN` node, plus the
/// machine-level facts (MIPI pipelines, unbound USB camera-class devices).
#[must_use]
pub fn census() -> Vec<CensusEntry> {
    census_from(&crate::scan_nodes())
}

/// [`census`] over a scan the caller already holds, so `doctor` classifies
/// every node exactly once: its capability check and the census rows come
/// from the same answers.
#[must_use]
pub fn census_from(scan: &crate::NodeScan) -> Vec<CensusEntry> {
    let pairs = crate::pairs_from(&scan.classified);
    let mut entries = node_entries(scan, &pairs);
    // Numeric node order across every bucket, double digits included: the
    // scan's buckets (classified, other, mc_centric, unreadable) are book
    // structure, not an order a person reading a census wants.
    entries.sort_by_key(|entry| {
        entry
            .node
            .as_deref()
            .map(crate::ir_metadata::node_number)
            .unwrap_or(u32::MAX)
    });
    entries.extend(machine_entries());
    entries
}

/// Per-node rows from one scan and the pair list. The facts walk (driver,
/// USB identity, formats, privacy) runs here; the verdict mapping is
/// [`node_entry_from_facts`].
fn node_entries(scan: &crate::NodeScan, pairs: &[crate::CameraPair]) -> Vec<CensusEntry> {
    let mut paired: std::collections::HashSet<String> = std::collections::HashSet::new();
    for pair in pairs {
        paired.insert(pair.rgb.clone());
        paired.insert(pair.ir.clone());
    }
    let mut out = Vec::new();
    for (path, role) in &scan.classified {
        out.push(node_entry_from_facts(&facts_for(path, *role, &paired)));
    }
    for path in &scan.other {
        let mut facts = facts_for(path, crate::Role::Other, &paired);
        facts.paired = false;
        out.push(node_entry_from_facts(&facts));
    }
    for (path, mc) in &scan.mc_centric {
        out.push(mc_centric_entry(path, mc));
    }
    for unreadable in &scan.unreadable {
        let uvc = sysfs_is_usb_uvcvideo(&unreadable.path)
            .then(|| crate::uvc_descriptor::uvc_descriptor_summary_for_node(&unreadable.path))
            .flatten();
        out.push(unreadable_entry_with_uvc(unreadable, uvc));
    }
    out
}

/// True when `path`'s sysfs video4linux entry points to a physical USB
/// interface bound to `uvcvideo`, checked purely via sysfs without opening
/// `/dev/videoN`. Used for unreadable nodes whose device node cannot be opened.
fn sysfs_is_usb_uvcvideo(path: &str) -> bool {
    let Some(entry) = crate::video_class_entry_for_device(path) else {
        return false;
    };
    let dev_link = entry.join("device");
    let Ok(resolved_dev) = std::fs::canonicalize(dev_link) else {
        return false;
    };
    let Some(dev_str) = resolved_dev.to_str() else {
        return false;
    };
    if !dev_str.contains("/usb") || dev_str.contains("/devices/virtual") {
        return false;
    }
    let driver_name = std::fs::read_link(resolved_dev.join("driver"))
        .ok()
        .and_then(|link| link.file_name().map(std::ffi::OsStr::to_os_string));
    driver_name.as_deref() == Some(std::ffi::OsStr::new("uvcvideo"))
        && crate::physical_device_id(path).is_some()
}

/// Keep failed observations distinct from known released or absent controls.
fn privacy_from_state(observed: std::io::Result<Option<bool>>) -> Option<bool> {
    match observed {
        Ok(Some(engaged)) => Some(engaged),
        Ok(None) => Some(false), // The control is known to be absent.
        Err(_) => None,
    }
}

// Query formats and privacy shutter from a single V4L2 device open so census
// does not open each real video node twice. Unlike the capture path's
// best-effort privacy boolean, a census observation distinguishes a failed
// read from a confirmed released/absent privacy control.
fn probe_formats_and_privacy(device: &str) -> (Option<Vec<[u8; 4]>>, Option<bool>) {
    crate::hostfs::check_probe(device);
    let Ok(_permit) = crate::lease::permit_for_endpoint(
        device,
        crate::lease::CameraOperationKind::Diagnostics,
        std::time::Duration::from_secs(2),
    ) else {
        return (None, None);
    };
    let Ok(dev) = crate::hostfs::open_video(device) else {
        return (None, None);
    };
    let fourccs = v4l::video::Capture::enum_formats(&dev)
        .ok()
        .map(|v| v.into_iter().map(|d| d.fourcc.repr).collect());
    let privacy = privacy_from_state(crate::privacy_state(&dev));
    (fourccs, privacy)
}

/// Gather one node's classification facts from the live device and sysfs.
/// Hardware-only surface: the mapping from facts to a row is pure above.
fn facts_for(
    path: &str,
    role: crate::Role,
    paired: &std::collections::HashSet<String>,
) -> NodeFacts {
    facts_for_with_probe(
        path,
        role,
        paired,
        crate::media_graph::node_is_capture,
        probe_formats_and_privacy,
    )
}

fn facts_for_with_probe(
    path: &str,
    role: crate::Role,
    paired: &std::collections::HashSet<String>,
    media_graph_is_capture: impl FnOnce(&str) -> Option<bool>,
    probe: impl FnOnce(&str) -> (Option<Vec<[u8; 4]>>, Option<bool>),
) -> NodeFacts {
    let (driver, on_usb) = crate::node_backend(path).unwrap_or_else(|error| {
        // node_backend resolves the PHYSICAL device, which virtual nodes
        // (v4l2loopback, vivid) do not have; their driver name still exists
        // as the /sys/class/video4linux/<node>/driver symlink, and it is the
        // one fact the dummy classification keys on.
        let node_name = std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| crate::hostfs::video_class_root().join(n));
        // A driver symlink on the class entry names the driver directly.
        let driver_link = node_name
            .as_deref()
            .map(|dir| std::fs::read_link(dir.join("driver")))
            .and_then(|link| link.ok())
            .and_then(|link| {
                link.file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
            });
        if let Some(driver) = driver_link {
            return (driver, false);
        }
        // No driver link: a device with no hardware bus at all is virtual by
        // structure (v4l2loopback registers under /sys/devices/virtual/),
        // which is the dummy classification's evidence, not an error.
        let virtual_by_path = node_name
            .as_deref()
            .and_then(|dir| std::fs::canonicalize(dir).ok())
            .is_some_and(|resolved| {
                resolved.starts_with(crate::hostfs::sys_root().join("devices/virtual"))
            });
        if virtual_by_path {
            return ("virtual-device".into(), false);
        }
        (format!("unknown driver ({error})"), false)
    });
    let usb_id = crate::physical_device_id(path).and_then(|dir| crate::read_vidpid(&dir));
    // Virtual drivers never feed camera evidence and their formats are
    // discarded in `node_entry_from_facts`. UVC metadata companion nodes
    // classified by `/dev/media*` must not be opened either, because opening a
    // UVC metadata node on kernels before 6.16 powers up the camera and blinks
    // the privacy LED (see `media_graph.rs`).
    let (fourccs, privacy) = if DUMMY_DRIVERS.contains(&driver.as_str()) {
        (None, None)
    } else if role == Role::Other && media_graph_is_capture(path) == Some(false) {
        (Some(Vec::new()), None)
    } else {
        probe(path)
    };
    // sysfs only, and only for the one format shape the rule covers: the
    // census never streams a frame to decide a role (ADR-0031 §1).
    let luma_ir_check = fourccs
        .as_deref()
        .filter(|list| crate::offers_only_luma_ir_container(list))
        .map(|_| crate::uvc_descriptor::ir_function_evidence_for_node(path));
    let mjpg_ir_check = fourccs
        .as_deref()
        .filter(|list| crate::ir_mjpg_enabled() && crate::offers_only_mjpg_ir_container(list))
        .map(|_| crate::uvc_descriptor::mjpg_ir_evidence_for_node(path));
    let (ir_format_guids, non_ir_overlapping_fourccs, uvc_descriptor) =
        if on_usb && driver == "uvcvideo" {
            let (guids, overlapping) = match crate::uvc_descriptor::ir_format_scan_for_node(path) {
                Some((guids, overlapping)) => (Some(guids), Some(overlapping)),
                None => (None, None),
            };
            (
                guids,
                overlapping,
                crate::uvc_descriptor::uvc_descriptor_summary_for_node(path),
            )
        } else {
            (None, None, None)
        };
    NodeFacts {
        node: path.to_string(),
        role,
        fourccs,
        driver,
        on_usb,
        usb_id,
        removable: match crate::node_removable_class(path) {
            "fixed" => Some(false),
            "removable" => Some(true),
            _ => None,
        },
        privacy,
        paired: paired.contains(path),
        luma_ir_check,
        mjpg_ir_check,
        ir_format_guids,
        non_ir_overlapping_fourccs,
        uvc_descriptor,
    }
}

/// Machine-level rows: MIPI pipelines and unbound USB camera-class devices.
fn machine_entries() -> Vec<CensusEntry> {
    let mut out = Vec::new();
    if let Some(generation) = crate::intel_ipu_present() {
        out.push(mipi_ipu_entry(generation));
    }
    if let Some(amd) = crate::amd_isp_present() {
        out.push(amd_isp_entry(amd));
    }
    if let Some(qcom) = crate::qcom_camss_present() {
        out.push(qcom_camss_entry(qcom));
    }
    if let Some(usb_id) = crate::vendor_mipi_bridge_present() {
        out.push(vendor_bridge_entry(&usb_id));
    }
    for camera in unbound_camera_class() {
        out.push(unbound_camera_entry(&camera));
    }
    out
}

/// One USB device with a camera-class device or interface that no driver
/// is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnboundCamera {
    /// `vid:pid`.
    pub usb_id: String,
    /// The device's sysfs name, such as `2-1`.
    pub name: String,
    /// The unbound camera-class device or interfaces whose `authorized`
    /// attribute reads 0, by sysfs name, in walk order. The kernel lets no
    /// driver probe or claim a deauthorized interface (sysfs-bus-usb ABI),
    /// so these are a deliberate setting, not a fault.
    pub deauthorized: Vec<String>,
    /// The other unbound camera-class interfaces, by sysfs name.
    pub unbound: Vec<String>,
    /// Unbound VideoStreaming interfaces on this device whose UVC format
    /// descriptors advertise exclusively kernel-unmapped Microsoft IR GUIDs
    /// (`KSMEDIA_L16_IR` / `KSMEDIA_MJPG_IR`), read passively from sysfs.
    pub unmapped_ir_streams: Vec<crate::uvc_descriptor::UnmappedIrStream>,
}

/// USB camera-class devices with no driver bound.
#[must_use]
pub fn unbound_camera_class() -> Vec<UnboundCamera> {
    unbound_camera_class_in(&crate::hostfs::usb_devices_root())
}

/// [`unbound_camera_class`] with the sysfs devices root passed in, so a
/// fixture tree can exercise the whole walk.
///
/// A camera-class device or interface with no driver bound is the kernel's
/// side of "my camera does not show up": the hardware enumerated, the class
/// code says camera (`0x0e`, USB video class at either level), and nothing
/// claimed it. That is a driver or firmware problem, never an irlume one,
/// and the census says so instead of letting it read as absent hardware,
/// unless the device or interface reads `authorized` 0: then an
/// administrator, USBGuard or a udev rule deauthorized it on purpose.
fn unbound_camera_class_in(devices_root: &Path) -> Vec<UnboundCamera> {
    const CAMERA_CLASS: &str = "0e";
    let Ok(devices) = std::fs::read_dir(devices_root) else {
        return Vec::new();
    };
    let names: Vec<String> = devices
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    // Deterministic across machines: read_dir order is filesystem order.
    let mut names = names;
    names.sort();
    let mut out = Vec::new();
    for name in &names {
        // Interface entries (`2-1:1.0`) are visited as part of their device.
        if !name
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '.')
        {
            continue;
        }
        let dir = devices_root.join(name);
        let read = |file: &str| {
            std::fs::read_to_string(dir.join(file))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        };
        let (vendor, product) = (read("idVendor"), read("idProduct"));
        let id = |vendor: &str, product: &str| {
            (!vendor.is_empty() && !product.is_empty()).then(|| format!("{vendor}:{product}"))
        };
        let deauthorized = |dir: &Path| {
            std::fs::read_to_string(dir.join("authorized")).is_ok_and(|value| value.trim() == "0")
        };
        let device_class = read("bDeviceClass");
        // A device deauthorized as a whole is unconfigured: the USB core
        // removes its interfaces but leaves the generic driver bound and its
        // configuration descriptors readable (Linux v7.2 hub.c
        // `usb_deauthorize_device`, sysfs.c `descriptors_read`), so those
        // descriptors say whether it is a camera.
        if deauthorized(&dir) {
            let camera = device_class == CAMERA_CLASS
                || std::fs::read(dir.join("descriptors"))
                    .is_ok_and(|raw| declares_camera_interface(&raw));
            if let Some(usb_id) = id(&vendor, &product).filter(|_| camera) {
                out.push(UnboundCamera {
                    usb_id,
                    name: name.clone(),
                    deauthorized: vec![name.clone()],
                    unbound: Vec::new(),
                    unmapped_ir_streams: Vec::new(),
                });
            }
            continue;
        }
        // The device-level class first: some cameras set it and carry no
        // class per interface.
        let device_bound = dir.join("driver").exists();
        if device_class == CAMERA_CLASS && !device_bound {
            if let Some(usb_id) = id(&vendor, &product) {
                out.push(UnboundCamera {
                    usb_id,
                    name: name.clone(),
                    deauthorized: Vec::new(),
                    unbound: vec![name.clone()],
                    unmapped_ir_streams: Vec::new(),
                });
                continue;
            }
        }
        // Then per interface: class 0x0e with nothing bound to the
        // interface. A bound sibling interface (the UVC video control one)
        // means the camera is claimed and working.
        let prefix = format!("{name}:");
        let (mut deauthorized_ifaces, mut unbound_ifaces) = (Vec::new(), Vec::new());
        for iface in names.iter().filter(|n| n.starts_with(&prefix)) {
            let iface_dir = devices_root.join(iface);
            let Ok(class) = std::fs::read_to_string(iface_dir.join("bInterfaceClass")) else {
                continue;
            };
            if class.trim().eq_ignore_ascii_case(CAMERA_CLASS) && !iface_dir.join("driver").exists()
            {
                if deauthorized(&iface_dir) {
                    deauthorized_ifaces.push(iface.clone());
                } else {
                    unbound_ifaces.push(iface.clone());
                }
            }
        }
        if deauthorized_ifaces.is_empty() && unbound_ifaces.is_empty() {
            continue;
        }
        let unmapped_ir_streams = if unbound_ifaces.is_empty() {
            Vec::new()
        } else {
            crate::uvc_descriptor::unmapped_ir_streams_for_usb_device(&dir, &unbound_ifaces)
        };
        if let Some(usb_id) = id(&vendor, &product) {
            out.push(UnboundCamera {
                usb_id,
                name: name.clone(),
                deauthorized: deauthorized_ifaces,
                unbound: unbound_ifaces,
                unmapped_ir_streams,
            });
        }
    }
    out
}

/// Whether a `descriptors` file (the device descriptor, then every raw
/// configuration) declares an interface of camera class `0x0e`. A
/// malformed length ends the walk.
fn declares_camera_interface(raw: &[u8]) -> bool {
    const DEVICE_DESCRIPTOR_LEN: usize = 18;
    const INTERFACE: u8 = 4;
    let mut at = DEVICE_DESCRIPTOR_LEN;
    while let Some(&len) = raw.get(at) {
        let len = usize::from(len);
        let Some(descriptor) = raw.get(at..at + len).filter(|_| len >= 2) else {
            return false;
        };
        if descriptor[1] == INTERFACE && len >= 9 && descriptor[5] == 0x0e {
            return true;
        }
        at += len;
    }
    false
}

fn mipi_ipu_entry(generation: &'static str) -> CensusEntry {
    CensusEntry {
        node: None,
        class: CensusClass::MipiIpu { generation },
        verdict: CensusVerdict::Unsupported(
            "irlume does not support capture through this Intel MIPI pipeline. \
             Use a supported USB IR camera for IR authentication",
        ),
        privacy_engaged: None,
        evidence: vec![format!(
            "Intel {generation} pipeline detected (PCI driver or module present)"
        )],
    }
}

fn amd_isp_entry(detected: crate::AmdIspDetection) -> CensusEntry {
    CensusEntry {
        node: None,
        class: CensusClass::MipiIsp {
            platform: detected.generation,
        },
        verdict: CensusVerdict::Unsupported(
            "irlume does not support capture through this AMD ISP4 MIPI pipeline: mainline \
             Linux amd_isp4_capture exposes RGB only without discrete IR sensor or IR strobe \
             support. Use a supported USB IR camera for face authentication",
        ),
        privacy_engaged: None,
        evidence: detected.evidence,
    }
}

fn qcom_camss_entry(detected: crate::QcomCamssDetection) -> CensusEntry {
    CensusEntry {
        node: None,
        class: CensusClass::MipiIsp {
            platform: detected.platform,
        },
        verdict: CensusVerdict::Unsupported(
            "irlume does not support capture through this Qualcomm Spectra MIPI pipeline \
             (qcom-camss). Use a supported USB IR camera for face authentication",
        ),
        privacy_engaged: None,
        evidence: detected.evidence,
    }
}

fn vendor_bridge_entry(usb_id: &str) -> CensusEntry {
    CensusEntry {
        node: None,
        class: CensusClass::MipiVendorBridge {
            usb_id: usb_id.to_string(),
        },
        verdict: CensusVerdict::Unsupported(
            "MIPI sensor behind a verified vendor bridge: uvcvideo binds nothing, so irlume \
             cannot use it. An external USB IR camera is the supported path on this machine",
        ),
        privacy_engaged: None,
        evidence: vec![format!("verified bridge USB {usb_id} (the #574 table)")],
    }
}

fn unbound_camera_entry(camera: &UnboundCamera) -> CensusEntry {
    let UnboundCamera {
        usb_id,
        name,
        deauthorized,
        unbound,
        unmapped_ir_streams,
    } = camera;
    let mut evidence = vec![
        format!("USB {usb_id} carries camera class 0x0e with nothing bound"),
        format!("sysfs {name}"),
    ];
    // A deauthorized interface explains its own missing driver. A UVC
    // streaming interface is claimed through its control interface, so a
    // deauthorized control interface can leave an authorized streaming one
    // unbound too, but without walking the function associations that is
    // not known, so a device with both keeps the fault warning for the rest.
    if !deauthorized.is_empty() {
        evidence.push(format!("authorized=0: {}", deauthorized.join(", ")));
    }
    if !deauthorized.is_empty() && !unbound.is_empty() {
        evidence.push(format!("also unbound: {}", unbound.join(", ")));
    }
    let mut has_unmapped_ir = false;
    for stream in unmapped_ir_streams {
        if stream.guids.is_empty() {
            continue;
        }
        has_unmapped_ir = true;
        let labels: Vec<&str> = stream.guids.iter().map(|g| g.label()).collect();
        let noun = if labels.len() == 1 {
            "format"
        } else {
            "formats"
        };
        evidence.push(format!(
            "UVC streaming interface {} advertises IR {noun} not mapped by upstream Linux \
             uvcvideo: {} (uvcvideo creates no capture node when all formats on a stream are \
             unmapped)",
            stream.vs_interface,
            labels.join(", ")
        ));
    }
    let verdict = CensusVerdict::Broken(match (deauthorized.is_empty(), unbound.is_empty()) {
        (true, _) if has_unmapped_ir => {
            "USB camera-class hardware enumerated with no driver bound and advertises IR format \
             GUID(s) that upstream Linux uvcvideo does not map, which can prevent uvcvideo from \
             creating a V4L2 video node for an IR-only function. Check `dmesg | grep -iE \
             \"uvc|usb\"` and that the uvcvideo module is loaded to rule out a missing driver or \
             other probe failure; if uvcvideo is running, report the USB identity and descriptor \
             evidence with `irlume support-report`"
        }
        (true, _) => {
            "USB camera-class hardware enumerated with no driver bound: a kernel or firmware \
             problem, not irlume. Check `dmesg | grep -iE \"uvc|usb\"` and that the uvcvideo \
             module is loaded"
        }
        (false, true) => {
            "USB camera-class hardware deauthorized in sysfs (authorized=0), so no driver may \
             claim it: a deliberate setting by an administrator, USBGuard or a udev rule, not a \
             kernel or firmware fault. To use it, write 1 to each authorized attribute the \
             evidence names, then replug the camera or rebind uvcvideo"
        }
        (false, false) => {
            "USB camera-class hardware partly deauthorized in sysfs (authorized=0): write 1 to \
             each authorized attribute the evidence names, then replug the camera or rebind \
             uvcvideo. The interfaces listed as also unbound are authorized; if they stay \
             unbound after that, it is a kernel or firmware problem, not irlume. Check `dmesg | \
             grep -iE \"uvc|usb\"` and that the uvcvideo module is loaded"
        }
    });
    CensusEntry {
        node: None,
        class: CensusClass::UsbCameraWithoutDriver {
            usb_id: usb_id.clone(),
        },
        verdict,
        privacy_engaged: None,
        evidence,
    }
}

fn mc_centric_entry(path: &str, mc: &crate::McCentric) -> CensusEntry {
    CensusEntry {
        node: Some(path.to_string()),
        class: CensusClass::McCentric,
        verdict: CensusVerdict::Unsupported(
            "media-controller-centric node whose format list is not camera evidence: irlume \
             refuses to classify it rather than guess (#425)",
        ),
        privacy_engaged: None,
        evidence: vec![mc.cause()],
    }
}

#[cfg(test)]
fn unreadable_entry(unreadable: &crate::Unreadable) -> CensusEntry {
    unreadable_entry_with_uvc(unreadable, None)
}

fn unreadable_entry_with_uvc(
    unreadable: &crate::Unreadable,
    uvc_descriptor: Option<crate::uvc_descriptor::UvcDescriptorSummary>,
) -> CensusEntry {
    let mut evidence = Vec::new();
    if let Some(uvc) = uvc_descriptor.as_ref() {
        push_uvc_descriptor_evidence(&mut evidence, uvc);
    }
    evidence.push(unreadable.cause());
    CensusEntry {
        node: Some(unreadable.path.clone()),
        class: CensusClass::UnreadableNode,
        verdict: CensusVerdict::Broken(
            "the node exists but could not be read; fix access or free the holder, then re-run",
        ),
        privacy_engaged: None,
        evidence,
    }
}

/// The one-line human rendering shared by `doctor` and `camera census`:
/// every row prints its class, its verdict, and the evidence it keyed on,
/// because a bare verdict is what the census exists to replace.
#[must_use]
pub fn render_line(entry: &CensusEntry) -> String {
    let mut line = String::new();
    if let Some(node) = &entry.node {
        line.push_str(node);
        line.push_str(": ");
    }
    line.push_str(&render_class(&entry.class));
    line.push_str(", ");
    line.push_str(&render_verdict(&entry.verdict));
    if entry.privacy_engaged == Some(true) {
        line.push_str(" | privacy shutter engaged: nothing wrong, open the shutter");
    }
    if !entry.evidence.is_empty() {
        line.push_str("; ");
        line.push_str(&entry.evidence.join(" | "));
    }
    line
}

/// Advisory human-output hint when a census contains both an unpaired internal
/// UVC RGB camera and an unpaired internal UVC IR sensor on separate USB
/// devices (ADR-0032). Does not require matching USB vendor IDs, so
/// cross-vendor pairs (such as SunplusIT RGB + Realtek IR) are detected too.
///
/// Returns `None` when cameras are already paired on one device, when either
/// role is absent, when an RGB candidate cannot be decoded, or when either
/// side is external, non-UVC, or has unknown removability.
///
/// This text is advisory only: split pairs are never paired or activated
/// automatically, and no device paths, serials, or controller/topology facts
/// are exposed (ADR-0030 §4, ADR-0032 §6).
#[must_use]
pub fn split_pair_candidate_hint(entries: &[CensusEntry]) -> Option<&'static str> {
    let is_internal_usb_uvc = |entry: &CensusEntry| {
        entry.evidence.iter().any(|e| e == EVIDENCE_UVC_ON_USB)
            && entry.evidence.iter().any(|e| e == EVIDENCE_INTERNAL)
    };
    let has_unpaired_internal_rgb = entries.iter().any(|entry| {
        matches!(entry.class, CensusClass::UvcRgb { paired: false })
            && matches!(entry.verdict, CensusVerdict::Supported(_))
            && is_internal_usb_uvc(entry)
    });
    let has_unpaired_internal_ir = entries.iter().any(|entry| {
        matches!(
            entry.class,
            CensusClass::UvcIr { paired: false } | CensusClass::Y8Ir
        ) && is_internal_usb_uvc(entry)
    });
    (has_unpaired_internal_rgb && has_unpaired_internal_ir).then_some(
        "Separate internal RGB and IR USB cameras detected; split pairs are not paired \
         automatically. An administrator can inspect candidates with `sudo irlume split list` \
         or authorize a pair with `sudo irlume split setup`.",
    )
}

fn render_class(class: &CensusClass) -> String {
    match class {
        CensusClass::UvcRgb { paired } => format!(
            "UVC RGB camera ({})",
            if *paired { "paired" } else { "unpaired" }
        ),
        CensusClass::UvcIr { paired } => format!(
            "UVC IR sensor ({})",
            if *paired { "paired" } else { "unpaired" }
        ),
        CensusClass::Y8Ir => "unbranded Y8 IR sensor".into(),
        CensusClass::MetadataOnly => "metadata-only node (not a camera)".into(),
        CensusClass::DummyNode => "dummy node (not hardware)".into(),
        CensusClass::UnreadableNode => "unreadable node".into(),
        CensusClass::McCentric => "media-controller node (format list not camera evidence)".into(),
        CensusClass::MipiIpu { generation } => format!("Intel {generation} MIPI camera pipeline"),
        CensusClass::MipiIsp { platform } => format!("{platform} MIPI camera pipeline"),
        CensusClass::MipiVendorBridge { usb_id } => {
            format!("vendor MIPI camera bridge (USB {usb_id})")
        }
        CensusClass::UsbCameraWithoutDriver { usb_id } => {
            format!("USB camera-class device with no driver (USB {usb_id})")
        }
    }
}

fn render_verdict(verdict: &CensusVerdict) -> String {
    match verdict {
        CensusVerdict::Supported(None) => "supported".into(),
        CensusVerdict::Supported(Some(tier)) => format!("supported ({tier})"),
        CensusVerdict::SupportedWithLimits(note)
        | CensusVerdict::Informational(note)
        | CensusVerdict::NotHardware(note)
        | CensusVerdict::Unsupported(note)
        | CensusVerdict::Broken(note) => (*note).into(),
    }
}

#[cfg(test)]
mod tests {
    include!("census_privacy_tests.rs");
    use super::*;

    fn facts(node: &str, role: Role, fourccs: &[&[u8; 4]]) -> NodeFacts {
        NodeFacts {
            node: node.into(),
            role,
            fourccs: Some(fourccs.iter().map(|f| **f).collect()),
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("046d:085e".into()),
            removable: Some(false),
            privacy: Some(false),
            paired: true,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: Some(Vec::new()),
            uvc_descriptor: None,
        }
    }

    #[test]
    fn a_fixture_virtual_node_without_a_driver_link_is_a_dummy_node() {
        let _env = crate::testenv::env_lock();
        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            let target = sys.join("devices/virtual/video4linux/video0");
            std::fs::create_dir_all(&target).unwrap();
            std::fs::create_dir_all(sys.join("class/video4linux")).unwrap();
            std::os::unix::fs::symlink(target, sys.join("class/video4linux/video0")).unwrap();
            std::fs::write(dev.join("video0"), b"").unwrap();
        });
        let path = fixture.dev().join("video0").to_string_lossy().into_owned();
        let facts = facts_for(&path, Role::Rgb, &Default::default());
        assert_eq!(facts.driver, "virtual-device");
        let entry = node_entry_from_facts(&facts);
        assert_eq!(entry.class, CensusClass::DummyNode);
        assert!(matches!(entry.verdict, CensusVerdict::NotHardware(_)));
    }

    #[test]
    fn a_paired_ir_node_is_supported_secure_tier_with_full_evidence() {
        let entry = node_entry_from_facts(&facts("/dev/video2", Role::Ir, &[b"GREY"]));
        assert_eq!(
            entry.class,
            CensusClass::UvcIr { paired: true },
            "a paired IR sensor is the secure-tier half of a face-auth pair"
        );
        assert_eq!(entry.node.as_deref(), Some("/dev/video2"));
        assert_eq!(
            entry.verdict,
            CensusVerdict::Supported(Some("secure IR tier"))
        );
        let evidence = entry.evidence.join(" | ");
        for needle in ["uvcvideo", "USB", "046d:085e", "GREY", "internal"] {
            assert!(
                evidence.contains(needle),
                "evidence must name {needle}: {evidence}"
            );
        }
        assert_eq!(entry.privacy_engaged, Some(false));
    }

    #[test]
    fn an_unpaired_ir_node_is_supported_with_limits_and_says_why() {
        let mut f = facts("/dev/video4", Role::Ir, &[b"GREY"]);
        f.paired = false;
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: false });
        assert!(matches!(
            entry.verdict,
            CensusVerdict::SupportedWithLimits(_)
        ));
    }

    #[test]
    fn a_y8_only_ir_node_is_its_own_class_not_plain_standalone() {
        let mut f = facts("/dev/video2", Role::Ir, &[b"Y8  ", b"Y800"]);
        f.paired = false;
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::Y8Ir);
        assert!(matches!(
            entry.verdict,
            CensusVerdict::SupportedWithLimits(_)
        ));
        let evidence = entry.evidence.join(" | ");
        assert!(
            evidence.contains("Y8") && evidence.contains("Y800"),
            "the Y8 shape must be printed as the evidence: {evidence}"
        );
    }

    use crate::uvc_descriptor::{IrFunctionEvidence, IrFunctionRefusal};

    const T480_IR: IrFunctionEvidence = IrFunctionEvidence {
        msxu_unit: 8,
        streaming_interface: 1,
    };

    /// #887: the ThinkPad T480 IR camera, a YUYV-only node its descriptor
    /// attests, reads as an unpaired UVC IR sensor and prints the
    /// attestation. The class phrase stays the one
    /// `scripts/ir-node-from-doctor.sh` maps to Ir.
    #[test]
    fn attested_yuyv_ir_node_is_uvc_ir_with_descriptor_evidence() {
        let mut f = facts("/dev/video0", Role::Ir, &[b"YUYV"]);
        f.usb_id = Some("5986:1141".into());
        f.paired = false;
        f.luma_ir_check = Some(Ok(T480_IR));
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: false });
        assert!(matches!(
            entry.verdict,
            CensusVerdict::SupportedWithLimits(note) if note.contains("standalone IR sensor")
        ));
        assert!(
            entry.evidence.contains(
                &"IR by USB descriptor: one video stream (interface 1), Microsoft \
                  face-authentication control (unit 8), no colour controls"
                    .to_string()
            ),
            "{:?}",
            entry.evidence
        );
        assert!(
            render_line(&entry).starts_with("/dev/video0: UVC IR sensor (unpaired), "),
            "{}",
            render_line(&entry)
        );
    }

    /// A paired YUYV IR sensor would complete a pair, but YUYV has no
    /// measured exposure ceiling yet (ADR-0031 §4): the row must not promise
    /// the secure tier the capture path refuses.
    #[test]
    fn a_paired_yuyv_ir_node_does_not_claim_the_secure_tier() {
        let mut f = facts("/dev/video2", Role::Ir, &[b"YUYV"]);
        f.luma_ir_check = Some(Ok(T480_IR));
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: true });
        assert!(
            matches!(entry.verdict, CensusVerdict::SupportedWithLimits(note)
                if note.contains("exposure unmeasurable")),
            "{:?}",
            entry.verdict
        );
        // A paired GREY sensor is unaffected.
        let grey = node_entry_from_facts(&facts("/dev/video2", Role::Ir, &[b"GREY"]));
        assert_eq!(
            grey.verdict,
            CensusVerdict::Supported(Some("secure IR tier"))
        );
    }

    #[test]
    fn a_paired_ir_node_with_no_reprobe_does_not_claim_the_secure_tier() {
        let mut f = facts("/dev/video2", Role::Ir, &[b"YUYV"]);
        for formats in [
            None,
            Some(Vec::new()),
            Some(vec![*b"MJPG", *b"YUYV"]),
            Some(vec![*b"GREY", *b"YUYV"]),
        ] {
            f.fourccs = formats;
            f.luma_ir_check = None;
            let entry = node_entry_from_facts(&f);
            assert_eq!(entry.class, CensusClass::UvcIr { paired: true });
            assert!(
                matches!(entry.verdict, CensusVerdict::SupportedWithLimits(note)
                if note.contains("secure IR support is unverified"))
            );
            assert!(!render_line(&entry).contains("secure IR tier"));
        }
    }

    #[test]
    fn changed_descriptor_evidence_does_not_contradict_the_scanned_role() {
        for (role, check) in [
            (Role::Ir, Err(IrFunctionRefusal::Unreadable)),
            (Role::Rgb, Ok(T480_IR)),
        ] {
            let mut f = facts("/dev/video2", role, &[b"YUYV"]);
            f.luma_ir_check = Some(check);
            let entry = node_entry_from_facts(&f);
            assert!(!entry
                .evidence
                .iter()
                .any(|line| line.contains("IR by USB descriptor")));
        }
    }

    /// A YUYV-only colour webcam stays RGB and says which clause kept it
    /// there, so a reporter can tell "not an IR function" from "could not
    /// read the descriptor".
    #[test]
    fn unattested_yuyv_rgb_node_names_why_it_is_not_ir() {
        for (refusal, text) in [
            (
                IrFunctionRefusal::NoMicrosoftXu,
                "not IR by USB descriptor: no Microsoft camera-control unit",
            ),
            (
                IrFunctionRefusal::ColourProcessing(0x104C),
                "not IR by USB descriptor: colour controls advertised (Processing Unit bits 0x104c)",
            ),
            (
                IrFunctionRefusal::Unreadable,
                "not IR by USB descriptor: no readable USB descriptor",
            ),
            (
                IrFunctionRefusal::Malformed,
                "not IR by USB descriptor: the USB descriptor is malformed",
            ),
            (
                IrFunctionRefusal::NotVideoControl,
                "not IR by USB descriptor: its USB interface is not a UVC VideoControl interface",
            ),
        ] {
            let mut f = facts("/dev/video2", Role::Rgb, &[b"YUYV"]);
            f.paired = false;
            f.luma_ir_check = Some(Err(refusal));
            let entry = node_entry_from_facts(&f);
            assert_eq!(entry.class, CensusClass::UvcRgb { paired: false });
            assert_eq!(
                entry.verdict,
                CensusVerdict::Supported(Some("RGB-only convenience tier"))
            );
            assert!(
                entry.evidence.contains(&text.to_string()),
                "{:?}",
                entry.evidence
            );
        }
    }

    /// The rule covers YUYV-only nodes; every other row carries no
    /// descriptor line, because no descriptor was read for it. The row
    /// builder holds that line itself rather than trusting the facts: an
    /// answer on a GREY or MJPG+YUYV row would claim the rule decided a
    /// role it never applies to (ADR-0031 §1).
    #[test]
    fn grey_ir_and_mjpg_rgb_nodes_have_no_descriptor_line() {
        for (node, role, fourccs) in [
            ("/dev/video2", Role::Ir, &[b"GREY"][..]),
            ("/dev/video0", Role::Rgb, &[b"MJPG", b"YUYV"][..]),
            ("/dev/video4", Role::Rgb, &[b"YUYV", b"GREY"][..]),
        ] {
            for check in [
                None,
                Some(Ok(T480_IR)),
                Some(Err(IrFunctionRefusal::NoMicrosoftXu)),
            ] {
                let mut f = facts(node, role, fourccs);
                f.luma_ir_check = check;
                let entry = node_entry_from_facts(&f);
                assert!(
                    !entry
                        .evidence
                        .iter()
                        .any(|e| e.contains("by USB descriptor")),
                    "{node} {check:?}: {:?}",
                    entry.evidence
                );
            }
        }
    }

    /// The CI loopback feeder offers only YUYV and has no USB descriptor.
    /// Its row is a dummy node exactly as before: no descriptor line.
    #[test]
    fn the_loopback_yuyv_feeder_row_is_unchanged() {
        let mut feeder = facts("/dev/video8", Role::Rgb, &[b"YUYV"]);
        feeder.driver = "v4l2loopback".into();
        feeder.on_usb = false;
        feeder.usb_id = None;
        feeder.paired = false;
        let before = node_entry_from_facts(&feeder);
        feeder.luma_ir_check = Some(Err(IrFunctionRefusal::Unreadable));
        let after = node_entry_from_facts(&feeder);
        assert_eq!(after, before);
        assert_eq!(after.class, CensusClass::DummyNode);
    }

    #[test]
    fn a_paired_rgb_node_is_supported_and_an_unpaired_one_names_the_tier() {
        let paired = node_entry_from_facts(&facts("/dev/video0", Role::Rgb, &[b"YUYV", b"MJPG"]));
        assert_eq!(paired.class, CensusClass::UvcRgb { paired: true });
        assert_eq!(paired.verdict, CensusVerdict::Supported(None));

        let mut f = facts("/dev/video0", Role::Rgb, &[b"YUYV", b"MJPG"]);
        f.paired = false;
        let unpaired = node_entry_from_facts(&f);
        assert_eq!(unpaired.class, CensusClass::UvcRgb { paired: false });
        assert_eq!(
            unpaired.verdict,
            CensusVerdict::Supported(Some("RGB-only convenience tier"))
        );
    }

    #[test]
    fn a_dummy_driver_node_is_not_hardware_and_says_so() {
        for driver in ["v4l2loopback", "vivid", "virtual-device"] {
            let mut f = facts("/dev/video9", Role::Rgb, &[b"YUYV"]);
            f.driver = driver.into();
            f.on_usb = false;
            f.usb_id = None;
            f.paired = false;
            let entry = node_entry_from_facts(&f);
            assert_eq!(entry.class, CensusClass::DummyNode, "driver {driver}");
            assert!(matches!(entry.verdict, CensusVerdict::NotHardware(_)));
            assert!(
                entry.evidence.join(" | ").contains(driver),
                "the driver/class name is the whole evidence for this class"
            );
        }
    }

    #[test]
    fn a_dummy_node_with_unprobed_formats_drops_the_probe_noise() {
        // The verdict already says a software node can never be the face
        // camera, so "formats not probed (could not be opened)" answers a
        // question nobody has about a device that does not exist.
        for driver in ["v4l2loopback", "vivid", "virtual-device"] {
            let mut f = facts("/dev/video9", Role::Rgb, &[b"YUYV"]);
            f.driver = driver.into();
            f.on_usb = false;
            f.usb_id = None;
            f.paired = false;
            f.fourccs = None;
            let entry = node_entry_from_facts(&f);
            assert_eq!(entry.class, CensusClass::DummyNode, "driver {driver}");
            let evidence = entry.evidence.join(" | ");
            assert!(
                !evidence.contains("formats"),
                "a dummy row carries no formats claim: {evidence}"
            );
        }
    }

    #[test]
    fn a_node_with_no_capture_formats_is_informational_metadata_not_a_camera() {
        let mut f = facts("/dev/video1", Role::Other, &[]);
        f.fourccs = Some(Vec::new());
        f.paired = false;
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::MetadataOnly);
        assert!(matches!(entry.verdict, CensusVerdict::Informational(_)));
        let evidence = entry.evidence.join(" | ");
        assert!(
            evidence.contains("no capture format"),
            "the absence itself is the evidence: {evidence}"
        );
    }

    #[test]
    fn privacy_engaged_is_carried_as_its_own_flag_not_a_class_change() {
        let mut f = facts("/dev/video0", Role::Rgb, &[b"YUYV"]);
        f.privacy = Some(true);
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::UvcRgb { paired: true });
        assert_eq!(entry.privacy_engaged, Some(true));
    }

    #[test]
    fn an_external_node_prints_external() {
        let mut f = facts("/dev/video0", Role::Rgb, &[b"YUYV"]);
        f.removable = Some(true);
        let entry = node_entry_from_facts(&f);
        assert!(
            entry.evidence.join(" | ").contains("external"),
            "the removable attribute is printed so the classification is verifiable"
        );
    }

    /// #575's "no driver bind" class: a USB device or interface with camera
    /// class code 0x0e and nothing bound to it. Fixture tree shaped like
    /// /sys/bus/usb/devices.
    #[test]
    fn usb_camera_class_devices_without_a_driver_are_listed_with_identity() {
        let root = std::env::temp_dir().join(format!("irlume-census-usb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // Device 2-1: camera class at the DEVICE level, no driver bound.
        let unbound = root.join("2-1");
        std::fs::create_dir_all(&unbound).unwrap();
        std::fs::write(unbound.join("bDeviceClass"), "0e").unwrap();
        std::fs::write(unbound.join("idVendor"), "05a3").unwrap();
        std::fs::write(unbound.join("idProduct"), "9331").unwrap();
        // Device 3-2: class 00 at device level, camera-class INTERFACE bound
        // to uvcvideo (a normal working camera; must NOT be listed).
        // Interface entries are SIBLINGS of the device entry in sysfs.
        let bound = root.join("3-2");
        std::fs::create_dir_all(&bound).unwrap();
        std::fs::create_dir_all(root.join("3-2:1.0")).unwrap();
        std::fs::write(bound.join("bDeviceClass"), "00").unwrap();
        std::fs::write(bound.join("idVendor"), "046d").unwrap();
        std::fs::write(bound.join("idProduct"), "085e").unwrap();
        std::fs::write(root.join("3-2:1.0/bInterfaceClass"), "0e").unwrap();
        std::fs::create_dir(root.join("3-2:1.0/driver")).unwrap();
        // Device 4-1: camera-class interface with NO driver (must be listed).
        let iface_unbound = root.join("4-1");
        std::fs::create_dir_all(&iface_unbound).unwrap();
        std::fs::create_dir_all(root.join("4-1:1.0")).unwrap();
        std::fs::write(iface_unbound.join("bDeviceClass"), "00").unwrap();
        std::fs::write(iface_unbound.join("idVendor"), "06cb").unwrap();
        std::fs::write(iface_unbound.join("idProduct"), "0701").unwrap();
        std::fs::write(root.join("4-1:1.0/bInterfaceClass"), "0e").unwrap();
        // Device 5-1: a hub (class 09), unbound: not a camera, not listed.
        let hub = root.join("5-1");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::write(hub.join("bDeviceClass"), "09").unwrap();
        std::fs::write(hub.join("idVendor"), "1d6b").unwrap();
        std::fs::write(hub.join("idProduct"), "0002").unwrap();

        let found = unbound_camera_class_in(&root);
        let _ = std::fs::remove_dir_all(&root);
        let unbound = |usb_id: &str, name: &str, ifaces: &[&str]| UnboundCamera {
            usb_id: usb_id.into(),
            name: name.into(),
            deauthorized: Vec::new(),
            unbound: ifaces.iter().map(|iface| (*iface).to_string()).collect(),
            unmapped_ir_streams: Vec::new(),
        };
        assert_eq!(
            found,
            vec![
                unbound("05a3:9331", "2-1", &["2-1"]),
                unbound("06cb:0701", "4-1", &["4-1:1.0"]),
            ],
            "exactly the unbound camera-class devices, with identity, in walk order"
        );
    }

    /// #1063: interfaces an administrator deauthorized (`authorized` 0)
    /// have no driver by design. The archhost split rig's two shapes: the
    /// BRIO with its IR streaming interface deauthorized while uvcvideo
    /// holds the rest, and the NexiGo with its RGB function's control and
    /// streaming interfaces deauthorized. A device with both a deauthorized
    /// and an otherwise unbound interface names both.
    #[test]
    fn deauthorized_camera_interfaces_are_named_as_deliberate() {
        let root =
            std::env::temp_dir().join(format!("irlume-census-deauth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let device = |name: &str, vendor: &str, product: &str| {
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("bDeviceClass"), "ef").unwrap();
            std::fs::write(root.join(name).join("idVendor"), vendor).unwrap();
            std::fs::write(root.join(name).join("idProduct"), product).unwrap();
        };
        let iface = |name: &str, bound: bool, authorized: &str| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bInterfaceClass"), "0e").unwrap();
            std::fs::write(dir.join("authorized"), format!("{authorized}\n")).unwrap();
            if bound {
                std::fs::create_dir(dir.join("driver")).unwrap();
            }
        };
        device("1-1", "046d", "085e");
        iface("1-1:1.0", true, "1");
        iface("1-1:1.1", true, "1");
        iface("1-1:1.2", false, "0");
        device("1-2", "3443", "c803");
        iface("1-2:1.0", false, "0");
        iface("1-2:1.1", false, "0");
        iface("1-2:1.2", true, "1");
        iface("1-2:1.3", true, "1");
        device("1-3", "04f2", "b74f");
        iface("1-3:1.0", false, "0");
        iface("1-3:1.2", false, "1");
        // Deauthorized as a whole: no interfaces, the generic driver still
        // bound, the descriptors still readable. A camera is listed by its
        // descriptors; a deauthorized keyboard is not.
        let whole = |name: &str, product: &str, interface_class: u8| {
            device(name, "05a3", product);
            std::fs::write(root.join(name).join("authorized"), "0\n").unwrap();
            std::fs::create_dir(root.join(name).join("driver")).unwrap();
            let mut raw = vec![18, 1];
            raw.resize(18, 0);
            raw.extend([9, 2, 26, 0, 1, 1, 0, 0x80, 50]);
            raw.extend([8, 0x0b, 0, 2, interface_class, 3, 0, 0]);
            raw.extend([9, 4, 0, 0, 1, interface_class, 1, 0, 0]);
            std::fs::write(root.join(name).join("descriptors"), raw).unwrap();
        };
        whole("1-4", "9331", 0x0e);
        whole("1-5", "0001", 0x03);

        let found = unbound_camera_class_in(&root);
        let _ = std::fs::remove_dir_all(&root);
        let names = |list: &[&str]| list.iter().map(|n| (*n).to_string()).collect::<Vec<_>>();
        assert_eq!(
            found,
            vec![
                UnboundCamera {
                    usb_id: "046d:085e".into(),
                    name: "1-1".into(),
                    deauthorized: names(&["1-1:1.2"]),
                    unbound: Vec::new(),
                    unmapped_ir_streams: Vec::new(),
                },
                UnboundCamera {
                    usb_id: "3443:c803".into(),
                    name: "1-2".into(),
                    deauthorized: names(&["1-2:1.0", "1-2:1.1"]),
                    unbound: Vec::new(),
                    unmapped_ir_streams: Vec::new(),
                },
                UnboundCamera {
                    usb_id: "04f2:b74f".into(),
                    name: "1-3".into(),
                    deauthorized: names(&["1-3:1.0"]),
                    unbound: names(&["1-3:1.2"]),
                    unmapped_ir_streams: Vec::new(),
                },
                UnboundCamera {
                    usb_id: "05a3:9331".into(),
                    name: "1-4".into(),
                    deauthorized: names(&["1-4"]),
                    unbound: Vec::new(),
                    unmapped_ir_streams: Vec::new(),
                },
            ]
        );

        let entry = unbound_camera_entry(&found[1]);
        let CensusVerdict::Broken(note) = entry.verdict else {
            panic!(
                "a deauthorized camera still cannot be used: {:?}",
                entry.verdict
            );
        };
        assert!(note.contains("deauthorized") && note.contains("not a kernel or firmware fault"));
        assert!(entry
            .evidence
            .contains(&"authorized=0: 1-2:1.0, 1-2:1.1".to_string()));
        let mixed = unbound_camera_entry(&found[2]);
        let evidence = mixed.evidence.join(" | ");
        assert!(
            evidence.contains("authorized=0: 1-3:1.0 | also unbound: 1-3:1.2"),
            "{evidence}"
        );
        let CensusVerdict::Broken(note) = mixed.verdict else {
            panic!("{:?}", mixed.verdict);
        };
        assert!(
            note.contains("partly deauthorized") && note.contains("kernel or firmware problem"),
            "a mixed device keeps the fault warning for its authorized interfaces: {note}"
        );
    }

    #[test]
    fn descriptors_declare_a_camera_interface_only_when_well_formed() {
        let mut raw = vec![18, 1];
        raw.resize(18, 0);
        raw.extend([9, 2, 18, 0, 1, 1, 0, 0x80, 50]);
        let camera = [raw.clone(), vec![9, 4, 0, 0, 1, 0x0e, 1, 0, 0]].concat();
        assert!(declares_camera_interface(&camera));
        let keyboard = [raw.clone(), vec![9, 4, 0, 0, 1, 0x03, 1, 0, 0]].concat();
        assert!(!declares_camera_interface(&keyboard));
        // Class 0x0e outside an interface descriptor does not count.
        let association = [raw.clone(), vec![8, 0x0b, 0, 2, 0x0e, 3, 0, 0]].concat();
        assert!(!declares_camera_interface(&association));
        for broken in [
            [raw.clone(), vec![0, 4, 0, 0, 1, 0x0e, 1, 0, 0]].concat(),
            [raw.clone(), vec![9, 4, 0, 0, 1, 0x0e]].concat(),
            raw[..10].to_vec(),
            Vec::new(),
        ] {
            assert!(!declares_camera_interface(&broken), "{broken:?}");
        }
    }

    #[test]
    fn machine_level_rows_carry_class_verdict_and_evidence() {
        let ipu = mipi_ipu_entry("IPU6");
        assert_eq!(ipu.class, CensusClass::MipiIpu { generation: "IPU6" });
        assert!(matches!(ipu.verdict, CensusVerdict::Unsupported(_)));
        assert!(
            ipu.evidence.join(" | ").contains("IPU6"),
            "the generation is the evidence: {:?}",
            ipu.evidence
        );

        let bridge = vendor_bridge_entry("06cb:0701");
        assert_eq!(
            bridge.class,
            CensusClass::MipiVendorBridge {
                usb_id: "06cb:0701".into()
            }
        );
        assert!(matches!(bridge.verdict, CensusVerdict::Unsupported(_)));
        assert!(bridge.evidence.join(" | ").contains("06cb:0701"));

        let unbound = unbound_camera_entry(&UnboundCamera {
            usb_id: "05a3:9331".into(),
            name: "2-1".into(),
            deauthorized: Vec::new(),
            unbound: vec!["2-1".into()],
            unmapped_ir_streams: Vec::new(),
        });
        assert_eq!(
            unbound.class,
            CensusClass::UsbCameraWithoutDriver {
                usb_id: "05a3:9331".into()
            }
        );
        assert!(matches!(
            unbound.verdict,
            CensusVerdict::Broken(note) if note.contains("a kernel or firmware problem")
        ));
        let evidence = unbound.evidence.join(" | ");
        assert!(
            evidence.contains("05a3:9331") && evidence.contains("2-1"),
            "identity and sysfs location are the evidence: {evidence}"
        );
    }

    #[test]
    fn embedded_capture_refusal_reports_irlume_support_not_sensor_presence() {
        let ipu = mipi_ipu_entry("IPU3");
        let CensusVerdict::Unsupported(note) = ipu.verdict else {
            panic!("expected unsupported IPU3 pipeline, got {:?}", ipu.verdict);
        };
        assert!(
            note.contains("irlume does not support capture through this Intel MIPI pipeline"),
            "{note}"
        );
        assert!(note.contains("supported USB IR camera"), "{note}");
        assert!(!note.contains("not exposed"), "{note}");
    }

    #[test]
    fn unreadable_and_mc_centric_rows_state_cause_and_action() {
        let unreadable = crate::Unreadable {
            path: "/dev/video4".into(),
            at: crate::FailedAt::Open,
            errno: Some(libc::EACCES),
            holder: None,
        };
        let entry = unreadable_entry(&unreadable);
        assert_eq!(entry.node.as_deref(), Some("/dev/video4"));
        assert_eq!(entry.class, CensusClass::UnreadableNode);
        assert!(matches!(entry.verdict, CensusVerdict::Broken(_)));
        assert!(
            entry.evidence.join(" | ").contains("could not be opened"),
            "the cause is evidence: {:?}",
            entry.evidence
        );

        let mc_scan = crate::NodeScan::default();
        assert!(
            mc_scan.other.is_empty(),
            "the new other bucket starts empty"
        );
    }

    /// A busy row whose holder is this irlume process, a different-PID
    /// irlumed, or could not be seen ends with the report pointer and never
    /// gives an unconditional close instruction (#1338). Its evidence names no
    /// device path, the node field being the only one a census document may
    /// carry.
    #[test]
    fn a_busy_row_never_asks_to_close_irlume() {
        for holder in [
            crate::Holders::SelfOnly,
            crate::Holders::UnknownBlind,
            crate::Holders::Other("irlumed (pid 42)".into()),
        ] {
            let external_irlumed =
                matches!(&holder, crate::Holders::Other(who) if who == "irlumed (pid 42)");
            let entry = unreadable_entry(&crate::Unreadable {
                path: "/dev/video4".into(),
                at: crate::FailedAt::Open,
                errno: Some(libc::EBUSY),
                holder: Some(holder),
            });
            let line = render_line(&entry);
            assert!(
                line.ends_with("please report it (`irlume support-report` says where)"),
                "{line}"
            );
            assert!(!line.contains("Close that app and retry"), "{line}");
            if external_irlumed {
                assert!(line.contains("in use by irlumed (pid 42)"), "{line}");
                assert!(
                    line.contains("For irlumed, let it finish, then retry"),
                    "{line}"
                );
                assert!(
                    line.contains("otherwise close that app and retry"),
                    "{line}"
                );
            }
            assert!(
                entry.evidence.iter().all(|e| !e.contains("/dev/")),
                "{:?}",
                entry.evidence
            );
        }
    }

    #[test]
    fn render_line_prints_class_verdict_and_evidence_together() {
        let entry = node_entry_from_facts(&facts("/dev/video2", Role::Ir, &[b"GREY"]));
        let line = render_line(&entry);
        assert!(
            line.starts_with("/dev/video2: UVC IR sensor (paired), supported (secure IR tier); "),
            "class and verdict lead, node first: {line}"
        );
        assert!(
            line.contains("driver uvcvideo on USB") && line.contains("formats GREY"),
            "the evidence is in the line, not behind it: {line}"
        );

        let mut engaged = facts("/dev/video0", Role::Rgb, &[b"YUYV"]);
        engaged.privacy = Some(true);
        let line = render_line(&node_entry_from_facts(&engaged));
        assert!(
            line.contains("privacy shutter engaged: nothing wrong, open the shutter"),
            "the shutter row the #575 table demands: {line}"
        );

        let machine = mipi_ipu_entry("IPU6");
        let line = render_line(&machine);
        assert!(
            line.starts_with("Intel IPU6 MIPI camera pipeline, "),
            "machine rows have no node prefix: {line}"
        );
    }

    #[test]
    fn a_non_uvcvideo_backend_is_flagged_in_the_evidence() {
        let mut f = facts("/dev/video0", Role::Rgb, &[b"YUYV"]);
        f.driver = "bttv".into();
        f.on_usb = false;
        f.usb_id = None;
        let entry = node_entry_from_facts(&f);
        assert!(
            entry
                .evidence
                .join(" | ")
                .contains("not the uvcvideo-on-USB case irlume is built for"),
            "the tested-path honesty doctor printed survives into the census: {:?}",
            entry.evidence
        );
    }

    #[test]
    fn an_rgb_node_without_decodable_formats_is_supported_with_limits() {
        let entry = node_entry_from_facts(&facts("/dev/video0", Role::Rgb, &[b"RGB3"]));
        assert_eq!(
            entry.verdict,
            CensusVerdict::SupportedWithLimits(
                "detects but fails at capture: offers no RGB format irlume can decode (needs YUYV, NV12, or MJPG)"
            )
        );
        assert!(
            entry.evidence.join(" | ").contains("RGB3"),
            "the offered formats are the evidence"
        );
    }

    #[test]
    fn an_mjpg_only_rgb_node_is_supported_under_bounded_mjpg_decode() {
        let mut standalone = facts("/dev/video0", Role::Rgb, &[b"MJPG"]);
        standalone.paired = false;
        let entry = node_entry_from_facts(&standalone);
        assert_eq!(
            entry.verdict,
            CensusVerdict::Supported(Some("RGB-only convenience tier"))
        );
        assert!(entry.evidence.join(" | ").contains("MJPG"));

        let paired = node_entry_from_facts(&facts("/dev/video0", Role::Rgb, &[b"MJPG"]));
        assert_eq!(paired.verdict, CensusVerdict::Supported(None));
    }

    #[test]
    fn an_unprobed_formats_list_never_prints_as_an_empty_advertisement() {
        let mut f = facts("/dev/video8", Role::Rgb, &[b"YUYV"]);
        f.fourccs = None;
        f.paired = false;
        let entry = node_entry_from_facts(&f);
        let evidence = entry.evidence.join(" | ");
        assert!(
            evidence.contains("not probed"),
            "a refused probe is a different statement from an empty advertisement: {evidence}"
        );
        assert!(
            !evidence.contains("no capture format advertised"),
            "the unprobed case must not borrow the empty-advertisement wording: {evidence}"
        );
        assert_eq!(
            entry.verdict,
            CensusVerdict::Supported(Some("RGB-only convenience tier")),
            "an unprobed list neither clears nor convicts decodability"
        );
    }

    #[test]
    fn node_rows_render_in_numeric_order_across_buckets() {
        // The facts walk behind census_from probes the paths a scan carries,
        // so the scan names nodes under the fixture /dev, never the host's:
        // on a machine with cameras the host nodes would be opened for real.
        let roots = crate::hostfs::test::empty_fixture();
        let dev = roots.dev();
        let scan = crate::NodeScan {
            other: vec![dev.join("video1").to_string_lossy().into_owned()],
            classified: vec![
                (
                    dev.join("video10").to_string_lossy().into_owned(),
                    Role::Rgb,
                ),
                (dev.join("video2").to_string_lossy().into_owned(), Role::Ir),
            ],
            unreadable: Vec::new(),
            mc_centric: Vec::new(),
            listing_error: None,
        };
        let want: Vec<String> = ["video1", "video2", "video10"]
            .into_iter()
            .map(|node| dev.join(node).to_string_lossy().into_owned())
            .collect();
        let nodes: Vec<String> = census_from(&scan)
            .into_iter()
            .filter_map(|entry| entry.node)
            .collect();
        assert_eq!(
            nodes, want,
            "numeric order, double digits after single, buckets interleaved"
        );
    }

    #[test]
    fn census_from_covers_every_bucket_of_a_scan_exactly_once() {
        let _roots = crate::hostfs::test::empty_fixture();
        let scan = crate::NodeScan {
            other: vec!["/dev/fixture-meta".into()],
            classified: vec![
                ("/dev/fixture-rgb".into(), Role::Rgb),
                ("/dev/fixture-ir".into(), Role::Ir),
            ],
            unreadable: vec![crate::Unreadable {
                path: "/dev/fixture-busy".into(),
                at: crate::FailedAt::Open,
                errno: Some(libc::EBUSY),
                holder: Some(crate::Holders::Other("ffmpeg".into())),
            }],
            mc_centric: Vec::new(),
            listing_error: None,
        };
        let mut nodes: Vec<String> = census_from(&scan)
            .into_iter()
            .filter_map(|entry| entry.node)
            .collect();
        nodes.sort();
        assert_eq!(
            nodes,
            vec![
                "/dev/fixture-busy".to_string(),
                "/dev/fixture-ir".to_string(),
                "/dev/fixture-meta".to_string(),
                "/dev/fixture-rgb".to_string(),
            ],
            "one row per node, every bucket, nothing dropped"
        );
    }

    #[test]
    fn grey_with_mjpg_ir_node_is_supported_secure_tier_and_reports_ir_guid() {
        let mut f = facts("/dev/video2", Role::Ir, &[b"GREY", b"MJPG"]);
        f.usb_id = Some("3277:0033".into());
        f.ir_format_guids = Some(vec![crate::uvc_descriptor::IrFormatGuid::L8Ir]);
        let entry = node_entry_from_facts(&f);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: true });
        assert_eq!(
            entry.verdict,
            CensusVerdict::Supported(Some("secure IR tier"))
        );
        assert!(entry.evidence.iter().any(|e| e == "formats GREY/MJPG"));
        assert!(entry
            .evidence
            .iter()
            .any(|e| e == "UVC descriptor IR format: KSMEDIA_L8_IR"));
        assert!(!entry
            .evidence
            .iter()
            .any(|e| e.contains("not mapped by Linux uvcvideo")));
    }

    #[test]
    fn metadata_node_with_mapped_l8_ir_emits_no_extra_line_but_unmapped_guids_do() {
        let mut meta_mapped = facts("/dev/video3", Role::Other, &[]);
        meta_mapped.paired = false;
        meta_mapped.ir_format_guids = Some(vec![crate::uvc_descriptor::IrFormatGuid::L8Ir]);
        let entry = node_entry_from_facts(&meta_mapped);
        assert_eq!(entry.class, CensusClass::MetadataOnly);
        assert!(!entry
            .evidence
            .iter()
            .any(|e| e.contains("UVC descriptor IR")));

        let mut dropped = facts("/dev/video2", Role::Other, &[]);
        dropped.paired = false;
        dropped.ir_format_guids = Some(vec![
            crate::uvc_descriptor::IrFormatGuid::L16Ir,
            crate::uvc_descriptor::IrFormatGuid::MjpgIr,
        ]);
        let entry = node_entry_from_facts(&dropped);
        assert!(entry.evidence.iter().any(|e| {
            e == "UVC descriptor IR formats not mapped by Linux uvcvideo: KSMEDIA_L16_IR, KSMEDIA_MJPG_IR"
        }));

        // Dummy software nodes never print USB descriptor IR format lines.
        let mut dummy = dropped;
        dummy.driver = "v4l2loopback".into();
        let entry = node_entry_from_facts(&dummy);
        assert!(!entry
            .evidence
            .iter()
            .any(|e| e.contains("UVC descriptor IR")));
    }

    #[test]
    fn uvc_descriptor_evidence_appears_on_uvc_nodes_and_skips_dummy_and_metadata() {
        use crate::uvc_descriptor::{MsXuSummary, UvcDescriptorSummary};

        let full = UvcDescriptorSummary {
            bcd_device: 0x0013,
            bcd_uvc: Some(0x0150),
            ms_xu: Some(MsXuSummary {
                unit_id: 10,
                face_auth: true,
                metadata: true,
                ir_torch: false,
            }),
        };

        // UvcIr, UvcRgb, and Y8Ir all surface USB rev, UVC, and MS-XU evidence.
        for (role, fourccs, paired) in [
            (Role::Ir, &[b"GREY"][..], true),
            (Role::Rgb, &[b"YUYV"][..], true),
            (Role::Ir, &[b"Y8  "][..], false),
        ] {
            let mut f = facts("/dev/video2", role, fourccs);
            f.paired = paired;
            f.uvc_descriptor = Some(full);
            let entry = node_entry_from_facts(&f);
            assert!(
                entry.evidence.iter().any(|e| e == "USB rev 0.13, UVC 1.50"),
                "{:?}",
                entry.evidence
            );
            assert!(
                entry
                    .evidence
                    .iter()
                    .any(|e| e == "MS-XU unit 10: face-auth, metadata"),
                "{:?}",
                entry.evidence
            );
        }

        // No bcd_uvc + MS-XU with all three bits clear
        let mut partial = facts("/dev/video0", Role::Rgb, &[b"YUYV"]);
        partial.uvc_descriptor = Some(UvcDescriptorSummary {
            bcd_device: 0x0013,
            bcd_uvc: None,
            ms_xu: Some(MsXuSummary {
                unit_id: 10,
                face_auth: false,
                metadata: false,
                ir_torch: false,
            }),
        });
        let entry = node_entry_from_facts(&partial);
        assert!(entry.evidence.iter().any(|e| e == "USB rev 0.13"));
        assert!(entry.evidence.iter().any(|e| e == "MS-XU unit 10: none"));

        // MetadataOnly and DummyNode omit passive UVC descriptor lines.
        let mut meta = facts("/dev/video3", Role::Other, &[]);
        meta.paired = false;
        meta.uvc_descriptor = Some(full);
        let meta_entry = node_entry_from_facts(&meta);
        assert_eq!(meta_entry.class, CensusClass::MetadataOnly);
        assert!(!meta_entry
            .evidence
            .iter()
            .any(|e| e.starts_with("USB rev ")));
        assert!(!meta_entry.evidence.iter().any(|e| e.starts_with("MS-XU ")));

        let mut dummy = facts("/dev/video9", Role::Rgb, &[b"YUYV"]);
        dummy.driver = "v4l2loopback".into();
        dummy.uvc_descriptor = Some(full);
        let dummy_entry = node_entry_from_facts(&dummy);
        assert_eq!(dummy_entry.class, CensusClass::DummyNode);
        assert!(!dummy_entry
            .evidence
            .iter()
            .any(|e| e.starts_with("USB rev ")));
        assert!(!dummy_entry.evidence.iter().any(|e| e.starts_with("MS-XU ")));
    }

    #[test]
    fn unreadable_uvc_node_places_descriptor_evidence_before_cause() {
        use crate::uvc_descriptor::{MsXuSummary, UvcDescriptorSummary};

        let summary = UvcDescriptorSummary {
            bcd_device: 0x0013,
            bcd_uvc: Some(0x0150),
            ms_xu: Some(MsXuSummary {
                unit_id: 10,
                face_auth: true,
                metadata: false,
                ir_torch: true,
            }),
        };
        let unreadable = crate::Unreadable {
            path: "/dev/video4".into(),
            at: crate::FailedAt::Open,
            errno: Some(libc::EBUSY),
            holder: Some(crate::Holders::Other("irlumed (pid 42)".into())),
        };
        let entry = unreadable_entry_with_uvc(&unreadable, Some(summary));
        assert_eq!(entry.class, CensusClass::UnreadableNode);
        assert_eq!(entry.evidence[0], "USB rev 0.13, UVC 1.50");
        assert_eq!(entry.evidence[1], "MS-XU unit 10: face-auth, ir-torch");
        assert_eq!(entry.evidence.last().unwrap(), &unreadable.cause());
        let line = render_line(&entry);
        assert!(
            line.ends_with("please report it (`irlume support-report` says where)"),
            "{line}"
        );
    }

    #[test]
    fn unreadable_usb_uvc_node_reads_descriptor_purely_from_sysfs_without_opening_device() {
        let _env = crate::testenv::env_lock();
        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            let usb_dev = sys.join("devices/pci0000:00/0000:00:14.0/usb1/1-4");
            let usb_if = usb_dev.join("1-4:1.0");
            let drv_dir = sys.join("bus/usb/drivers/uvcvideo");
            let v4l_uvc = sys.join("class/video4linux/video4");
            let virt_dev = sys.join("devices/virtual/video4linux/video9");
            let v4l_virt = sys.join("class/video4linux/video9");
            std::fs::create_dir_all(&usb_if).unwrap();
            std::fs::create_dir_all(&drv_dir).unwrap();
            std::fs::create_dir_all(&v4l_uvc).unwrap();
            std::fs::create_dir_all(&virt_dev).unwrap();
            std::fs::create_dir_all(&v4l_virt).unwrap();

            std::fs::write(usb_dev.join("idVendor"), "04f2\n").unwrap();
            std::fs::write(usb_dev.join("idProduct"), "b6bf\n").unwrap();
            std::fs::write(usb_dev.join("bcdDevice"), "0013\n").unwrap();
            std::fs::write(usb_dev.join("bConfigurationValue"), "1\n").unwrap();
            // Minimal valid USB device descriptor (bcdDevice=0x0013) + single
            // configuration descriptor with VC interface 0, VC_HEADER (bcdUVC=0x0150),
            // and MS-XU unit 10 (face-auth + metadata).
            let mut vc_hdr = vec![13, 0x24, 0x01, 0x50, 0x01, 0, 0, 0, 0, 0, 0, 1, 1];
            let mut xu = vec![29, 0x24, 0x06, 10];
            xu.extend_from_slice(&crate::uvc_descriptor::MS_CAMERA_CONTROL_XU);
            let bm = (1u32 << (crate::uvc_descriptor::MSXU_FACE_AUTHENTICATION - 1))
                | (1u32 << (crate::uvc_descriptor::MSXU_METADATA - 1));
            xu.extend_from_slice(&[2, 1, 1, 4]);
            xu.extend_from_slice(&bm.to_le_bytes());
            xu.push(0);
            let vc_total = (vc_hdr.len() + xu.len()) as u16;
            vc_hdr[5..7].copy_from_slice(&vc_total.to_le_bytes());
            let mut body = vec![
                8, 0x0b, 0, 2, 0x0e, 0x03, 0, 0, // IAD
                9, 0x04, 0, 0, 0, 0x0e, 0x01, 0, 0, // VC interface 0
            ];
            body.extend_from_slice(&vc_hdr);
            body.extend_from_slice(&xu);
            body.extend_from_slice(&[9, 0x04, 1, 0, 0, 0x0e, 0x02, 0, 0]); // VS interface 1
            let cfg_total = (9 + body.len()) as u16;
            let mut raw = vec![
                18,
                0x01,
                0x00,
                0x02,
                0xef,
                0x02,
                0x01,
                64,
                0xf2,
                0x04,
                0xbf,
                0xb6,
                0x13,
                0x00,
                0,
                0,
                0,
                1,
                9,
                0x02,
                (cfg_total & 0xff) as u8,
                (cfg_total >> 8) as u8,
                2,
                1,
                0,
                0x80,
                250,
            ];
            raw.extend_from_slice(&body);
            std::fs::write(usb_dev.join("descriptors"), raw).unwrap();
            std::fs::write(usb_if.join("bInterfaceNumber"), "00\n").unwrap();
            std::os::unix::fs::symlink(&drv_dir, usb_if.join("driver")).unwrap();
            std::os::unix::fs::symlink(&usb_if, v4l_uvc.join("device")).unwrap();
            std::os::unix::fs::symlink(&virt_dev, v4l_virt.join("device")).unwrap();

            // Regular files (not V4L2 devices, cannot be opened as cameras).
            std::fs::write(dev.join("video4"), b"").unwrap();
            std::fs::write(dev.join("video9"), b"").unwrap();
        });
        let uvc_path = fixture.dev().join("video4").to_string_lossy().into_owned();
        let virt_path = fixture.dev().join("video9").to_string_lossy().into_owned();
        let scan = crate::NodeScan {
            classified: Vec::new(),
            other: Vec::new(),
            mc_centric: Vec::new(),
            unreadable: vec![
                crate::Unreadable {
                    path: uvc_path.clone(),
                    at: crate::FailedAt::Open,
                    errno: Some(libc::EACCES),
                    holder: None,
                },
                crate::Unreadable {
                    path: virt_path.clone(),
                    at: crate::FailedAt::Open,
                    errno: Some(libc::EACCES),
                    holder: None,
                },
            ],
            listing_error: None,
        };
        let entries = node_entries(&scan, &[]);
        let uvc_entry = entries
            .iter()
            .find(|e| e.node.as_deref() == Some(uvc_path.as_str()))
            .expect("uvc unreadable entry");
        assert_eq!(uvc_entry.class, CensusClass::UnreadableNode);
        assert_eq!(
            uvc_entry.evidence[0], "USB rev 0.13, UVC 1.50",
            "unreadable USB uvcvideo node must attach sysfs UVC evidence without opening device: {:?}",
            uvc_entry.evidence
        );
        assert_eq!(
            uvc_entry.evidence[1], "MS-XU unit 10: face-auth, metadata",
            "{:?}",
            uvc_entry.evidence
        );
        assert_eq!(
            uvc_entry.evidence.last().unwrap(),
            &scan.unreadable[0].cause()
        );

        let virt_entry = entries
            .iter()
            .find(|e| e.node.as_deref() == Some(virt_path.as_str()))
            .expect("virtual unreadable entry");
        assert_eq!(virt_entry.class, CensusClass::UnreadableNode);
        assert_eq!(virt_entry.evidence, vec![scan.unreadable[1].cause()]);
    }

    fn test_usb_uvc_blob(body: &[u8]) -> Vec<u8> {
        let mut raw = vec![0u8; 18];
        raw[0] = 18;
        raw[1] = 0x01; // DEVICE
        raw[17] = 1; // bNumConfigurations
        let total = (9 + body.len()) as u16;
        let [lo, hi] = total.to_le_bytes();
        raw.extend_from_slice(&[9, 0x02, lo, hi, 0, 1, 0, 0x80, 50]);
        raw.extend_from_slice(body);
        raw
    }

    fn test_vc_if(vc: u8, streams: &[u8]) -> Vec<u8> {
        let mut out = vec![9, 0x04, vc, 0, 0, 0x0e, 0x01, 0, 0];
        let hdr_len = (12 + streams.len()) as u8;
        out.extend_from_slice(&[
            hdr_len,
            0x24,
            0x01,
            0x50,
            0x01,
            hdr_len,
            0,
            0,
            0,
            0,
            0,
            streams.len() as u8,
        ]);
        out.extend_from_slice(streams);
        out
    }

    fn test_vs_uncompressed(vs: u8, guids: &[[u8; 16]]) -> Vec<u8> {
        let mut out = vec![9, 0x04, vs, 0, 0, 0x0e, 0x02, 0, 0];
        for (idx, guid) in guids.iter().enumerate() {
            out.extend_from_slice(&[27, 0x24, 0x04, (idx + 1) as u8, 1]);
            out.extend_from_slice(guid);
            out.extend_from_slice(&[0; 6]);
        }
        out
    }

    fn test_vs_frame_based(vs: u8, guids: &[[u8; 16]]) -> Vec<u8> {
        let mut out = vec![9, 0x04, vs, 0, 0, 0x0e, 0x02, 0, 0];
        for (idx, guid) in guids.iter().enumerate() {
            out.extend_from_slice(&[28, 0x24, 0x10, (idx + 1) as u8, 1]);
            out.extend_from_slice(guid);
            out.extend_from_slice(&[0; 7]);
        }
        out
    }

    const TEST_YUY2_GUID: [u8; 16] = [
        0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B,
        0x71,
    ];

    fn assert_no_dev_path_in_entry_text(entry: &CensusEntry) {
        assert!(
            entry.evidence.iter().all(|e| !e.contains("/dev/")),
            "census evidence must never contain /dev/: {:?}",
            entry.evidence
        );
        let verdict_text = render_verdict(&entry.verdict);
        assert!(
            !verdict_text.contains("/dev/"),
            "census verdict must never contain /dev/: {verdict_text}"
        );
        if entry.node.is_none() {
            let line = render_line(entry);
            assert!(
                !line.contains("/dev/"),
                "machine-level census line must never contain /dev/: {line}"
            );
        }
    }

    #[test]
    fn ghost_ir_case_a_separate_vc_l16_and_mjpg_only_enrich_unbound_camera() {
        let root =
            std::env::temp_dir().join(format!("irlume-census-ghost-case-a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        // Device 2-1: RGB VC 0/VS 1 bound to uvcvideo, separate IR VC 2/VS 3 unbound
        // because VS 3 advertises only KSMEDIA_L16_IR.
        let mut body_l16 = test_vc_if(0, &[1]);
        body_l16.extend_from_slice(&test_vs_uncompressed(1, &[TEST_YUY2_GUID]));
        body_l16.extend_from_slice(&test_vc_if(2, &[3]));
        body_l16.extend_from_slice(&test_vs_uncompressed(
            3,
            &[crate::uvc_descriptor::KSMEDIA_L16_IR],
        ));
        let dev_l16 = root.join("2-1");
        std::fs::create_dir_all(&dev_l16).unwrap();
        std::fs::write(dev_l16.join("bDeviceClass"), "ef\n").unwrap();
        std::fs::write(dev_l16.join("idVendor"), "1234\n").unwrap();
        std::fs::write(dev_l16.join("idProduct"), "5678\n").unwrap();
        std::fs::write(dev_l16.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(dev_l16.join("descriptors"), test_usb_uvc_blob(&body_l16)).unwrap();
        for (iface, hex_num, bound) in [
            ("2-1:1.0", "00", true),
            ("2-1:1.1", "01", true),
            ("2-1:1.2", "02", false),
            ("2-1:1.3", "03", false),
        ] {
            let dir = root.join(iface);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bInterfaceClass"), "0e\n").unwrap();
            std::fs::write(dir.join("bInterfaceNumber"), format!("{hex_num}\n")).unwrap();
            if bound {
                std::fs::create_dir(dir.join("driver")).unwrap();
            }
        }

        // Device 2-2: separate IR VC 2/VS 3 unbound because VS 3 advertises only KSMEDIA_MJPG_IR.
        let mut body_mjpg = test_vc_if(0, &[1]);
        body_mjpg.extend_from_slice(&test_vs_uncompressed(1, &[TEST_YUY2_GUID]));
        body_mjpg.extend_from_slice(&test_vc_if(2, &[3]));
        body_mjpg.extend_from_slice(&test_vs_frame_based(
            3,
            &[crate::uvc_descriptor::KSMEDIA_MJPG_IR],
        ));
        let dev_mjpg = root.join("2-2");
        std::fs::create_dir_all(&dev_mjpg).unwrap();
        std::fs::write(dev_mjpg.join("bDeviceClass"), "ef\n").unwrap();
        std::fs::write(dev_mjpg.join("idVendor"), "1234\n").unwrap();
        std::fs::write(dev_mjpg.join("idProduct"), "9abc\n").unwrap();
        std::fs::write(dev_mjpg.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(dev_mjpg.join("descriptors"), test_usb_uvc_blob(&body_mjpg)).unwrap();
        for (iface, bound) in [
            ("2-2:1.0", true),
            ("2-2:1.1", true),
            ("2-2:1.2", false),
            ("2-2:1.3", false),
        ] {
            let dir = root.join(iface);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bInterfaceClass"), "0e\n").unwrap();
            if bound {
                std::fs::create_dir(dir.join("driver")).unwrap();
            }
        }

        let found = unbound_camera_class_in(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.len(), 2);

        let entry_l16 = unbound_camera_entry(&found[0]);
        assert_eq!(
            entry_l16.class,
            CensusClass::UsbCameraWithoutDriver {
                usb_id: "1234:5678".into()
            }
        );
        assert!(
            entry_l16.evidence.iter().any(|e| {
                e == "UVC streaming interface 3 advertises IR format not mapped by upstream Linux \
                      uvcvideo: KSMEDIA_L16_IR (uvcvideo creates no capture node when all formats \
                      on a stream are unmapped)"
            }),
            "{:?}",
            entry_l16.evidence
        );
        let CensusVerdict::Broken(note) = entry_l16.verdict else {
            panic!("expected Broken verdict, got {:?}", entry_l16.verdict);
        };
        assert!(
            note.contains("uvcvideo") && note.contains("does not map"),
            "verdict must explain unmapped IR GUIDs: {note}"
        );
        assert!(
            note.contains("module is loaded")
                && note.contains("dmesg")
                && !note.contains("not a missing module"),
            "verdict must keep missing-module and probe-failure checks open: {note}"
        );
        assert_no_dev_path_in_entry_text(&entry_l16);

        let entry_mjpg = unbound_camera_entry(&found[1]);
        assert_eq!(
            entry_mjpg.class,
            CensusClass::UsbCameraWithoutDriver {
                usb_id: "1234:9abc".into()
            }
        );
        assert!(
            entry_mjpg.evidence.iter().any(|e| {
                e == "UVC streaming interface 3 advertises IR format not mapped by upstream Linux \
                      uvcvideo: KSMEDIA_MJPG_IR (uvcvideo creates no capture node when all formats \
                      on a stream are unmapped)"
            }),
            "{:?}",
            entry_mjpg.evidence
        );
        assert_no_dev_path_in_entry_text(&entry_mjpg);
    }

    #[test]
    fn ghost_ir_case_b_composite_single_vc_abort_names_only_unmapped_ir_vs() {
        let root =
            std::env::temp_dir().join(format!("irlume-census-ghost-case-b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        // Composite single-VC device: shared VC 0 owns RGB VS 1 (YUY2) + IR VS 2 (MJPG_IR only).
        // uvc_probe unwound every interface, leaving 1-2:1.0, 1-2:1.1, and 1-2:1.2 unbound.
        let mut body = test_vc_if(0, &[1, 2]);
        body.extend_from_slice(&test_vs_uncompressed(1, &[TEST_YUY2_GUID]));
        body.extend_from_slice(&test_vs_frame_based(
            2,
            &[crate::uvc_descriptor::KSMEDIA_MJPG_IR],
        ));
        let dev = root.join("1-2");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("bDeviceClass"), "ef\n").unwrap();
        std::fs::write(dev.join("idVendor"), "046d\n").unwrap();
        std::fs::write(dev.join("idProduct"), "0999\n").unwrap();
        std::fs::write(dev.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(dev.join("descriptors"), test_usb_uvc_blob(&body)).unwrap();
        for (iface, hex_num) in [("1-2:1.0", "00"), ("1-2:1.1", "01"), ("1-2:1.2", "02")] {
            let dir = root.join(iface);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bInterfaceClass"), "0e\n").unwrap();
            std::fs::write(dir.join("bInterfaceNumber"), format!("{hex_num}\n")).unwrap();
        }

        let found = unbound_camera_class_in(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].unmapped_ir_streams,
            vec![crate::uvc_descriptor::UnmappedIrStream {
                vs_interface: 2,
                guids: vec![crate::uvc_descriptor::IrFormatGuid::MjpgIr],
            }]
        );

        let entry = unbound_camera_entry(&found[0]);
        assert_eq!(
            entry.class,
            CensusClass::UsbCameraWithoutDriver {
                usb_id: "046d:0999".into()
            }
        );
        assert!(
            entry.evidence.iter().any(|e| {
                e == "UVC streaming interface 2 advertises IR format not mapped by upstream Linux \
                      uvcvideo: KSMEDIA_MJPG_IR (uvcvideo creates no capture node when all formats \
                      on a stream are unmapped)"
            }),
            "{:?}",
            entry.evidence
        );
        assert!(
            !entry
                .evidence
                .iter()
                .any(|e| e.contains("UVC streaming interface 1")),
            "RGB VS 1 must not be flagged as unmapped IR: {:?}",
            entry.evidence
        );
        let CensusVerdict::Broken(note) = entry.verdict else {
            panic!("expected Broken verdict, got {:?}", entry.verdict);
        };
        assert!(
            note.contains("uvcvideo")
                && note.contains("does not map")
                && note.contains("module is loaded")
                && note.contains("dmesg"),
            "{note}"
        );
        assert_no_dev_path_in_entry_text(&entry);
    }

    #[test]
    fn live_fourccs_cross_check_suppresses_mapped_guids_and_preserves_metadata_only() {
        use crate::uvc_descriptor::IrFormatGuid;

        // Patched kernel mapping L16_IR -> Y16 suppresses the dropped-GUID warning.
        let mut l16_patched = facts("/dev/video2", Role::Ir, &[b"Y16 "]);
        l16_patched.ir_format_guids = Some(vec![IrFormatGuid::L16Ir]);
        let entry = node_entry_from_facts(&l16_patched);
        assert!(entry
            .evidence
            .iter()
            .any(|e| e == "UVC descriptor IR format: KSMEDIA_L16_IR"));
        assert!(
            !entry
                .evidence
                .iter()
                .any(|e| e.contains("not mapped by Linux uvcvideo")),
            "patched kernel exposing Y16 must suppress false L16_IR warning: {:?}",
            entry.evidence
        );

        // Patched kernel mapping MJPG_IR -> MJPG (with no ordinary MJPEG on the
        // same VS interface) suppresses the dropped-GUID warning.
        let mut mjpg_patched = facts("/dev/video2", Role::Rgb, &[b"MJPG"]);
        mjpg_patched.ir_format_guids = Some(vec![IrFormatGuid::MjpgIr]);
        let entry = node_entry_from_facts(&mjpg_patched);
        assert!(
            !entry
                .evidence
                .iter()
                .any(|e| e.contains("not mapped by Linux uvcvideo")),
            "patched kernel exposing unambiguous MJPG must suppress false MJPG_IR warning: {:?}",
            entry.evidence
        );

        // Mixed ordinary MJPEG + KSMEDIA_MJPG_IR on one VS interface must NOT
        // suppress the warning on an unpatched kernel merely because ordinary
        // MJPEG exposes MJPG.
        let mut mjpg_ambiguous = facts("/dev/video2", Role::Rgb, &[b"MJPG"]);
        mjpg_ambiguous.ir_format_guids = Some(vec![IrFormatGuid::MjpgIr]);
        mjpg_ambiguous.non_ir_overlapping_fourccs = Some(vec![*b"MJPG"]);
        let entry = node_entry_from_facts(&mjpg_ambiguous);
        assert!(
            entry.evidence.iter().any(|e| {
                e == "UVC descriptor IR format not mapped by Linux uvcvideo: KSMEDIA_MJPG_IR"
            }),
            "overlapping ordinary MJPEG must preserve KSMEDIA_MJPG_IR warning: {:?}",
            entry.evidence
        );

        // Same disambiguation for ordinary Y16 alongside KSMEDIA_L16_IR.
        let mut y16_ambiguous = facts("/dev/video2", Role::Ir, &[b"Y16 "]);
        y16_ambiguous.ir_format_guids = Some(vec![IrFormatGuid::L16Ir]);
        y16_ambiguous.non_ir_overlapping_fourccs = Some(vec![*b"Y16 "]);
        let entry = node_entry_from_facts(&y16_ambiguous);
        assert!(
            entry.evidence.iter().any(|e| {
                e == "UVC descriptor IR format not mapped by Linux uvcvideo: KSMEDIA_L16_IR"
            }),
            "overlapping ordinary Y16 must preserve KSMEDIA_L16_IR warning: {:?}",
            entry.evidence
        );

        // Missing disambiguation (None) fails safe and preserves the warning.
        let mut unknown_overlap = facts("/dev/video2", Role::Rgb, &[b"MJPG"]);
        unknown_overlap.ir_format_guids = Some(vec![IrFormatGuid::MjpgIr]);
        unknown_overlap.non_ir_overlapping_fourccs = None;
        let entry = node_entry_from_facts(&unknown_overlap);
        assert!(
            entry.evidence.iter().any(|e| {
                e == "UVC descriptor IR format not mapped by Linux uvcvideo: KSMEDIA_MJPG_IR"
            }),
            "missing overlap disambiguation must preserve KSMEDIA_MJPG_IR warning: {:?}",
            entry.evidence
        );

        // Partial kernel mapping (Y16 present, MJPG absent) flags only the still-unmapped GUID.
        let mut partial = facts("/dev/video2", Role::Ir, &[b"Y16 "]);
        partial.ir_format_guids = Some(vec![IrFormatGuid::L16Ir, IrFormatGuid::MjpgIr]);
        let entry = node_entry_from_facts(&partial);
        assert!(
            entry.evidence.iter().any(|e| {
                e == "UVC descriptor IR format not mapped by Linux uvcvideo: KSMEDIA_MJPG_IR"
            }),
            "{:?}",
            entry.evidence
        );

        // Unprobed node (fourccs == None) retains kernel_drops_guid() fallback.
        let mut unprobed = facts("/dev/video2", Role::Ir, &[]);
        unprobed.fourccs = None;
        unprobed.ir_format_guids = Some(vec![IrFormatGuid::L8Ir, IrFormatGuid::L16Ir]);
        let entry = node_entry_from_facts(&unprobed);
        assert!(
            entry.evidence.iter().any(|e| {
                e == "UVC descriptor IR format not mapped by Linux uvcvideo: KSMEDIA_L16_IR"
            }),
            "{:?}",
            entry.evidence
        );

        // MetadataOnly node (Role::Other, fourccs == Some([])) retains kernel_drops_guid() fallback.
        let mut meta = facts("/dev/video3", Role::Other, &[]);
        meta.paired = false;
        meta.ir_format_guids = Some(vec![IrFormatGuid::L8Ir]);
        let entry = node_entry_from_facts(&meta);
        assert_eq!(entry.class, CensusClass::MetadataOnly);
        assert!(!entry
            .evidence
            .iter()
            .any(|e| e.contains("UVC descriptor IR")));
    }

    #[test]
    fn ghost_ir_plural_formats_partly_deauthorized_and_mixed_mapped_behavior() {
        use crate::uvc_descriptor::{IrFormatGuid, UnmappedIrStream};

        // Multiple unmapped IR GUIDs on one VS interface use plural "formats".
        let plural = unbound_camera_entry(&UnboundCamera {
            usb_id: "1234:5678".into(),
            name: "2-1".into(),
            deauthorized: Vec::new(),
            unbound: vec!["2-1:1.2".into(), "2-1:1.3".into()],
            unmapped_ir_streams: vec![UnmappedIrStream {
                vs_interface: 3,
                guids: vec![IrFormatGuid::L16Ir, IrFormatGuid::MjpgIr],
            }],
        });
        assert!(
            plural.evidence.iter().any(|e| {
                e == "UVC streaming interface 3 advertises IR formats not mapped by upstream Linux \
                      uvcvideo: KSMEDIA_L16_IR, KSMEDIA_MJPG_IR (uvcvideo creates no capture node \
                      when all formats on a stream are unmapped)"
            }),
            "{:?}",
            plural.evidence
        );
        assert_no_dev_path_in_entry_text(&plural);

        // Partly deauthorized device retains the partly-deauthorized verdict while
        // still surfacing unmapped IR evidence for its authorized-but-unbound stream.
        let partly = unbound_camera_entry(&UnboundCamera {
            usb_id: "1234:5678".into(),
            name: "2-1".into(),
            deauthorized: vec!["2-1:1.0".into()],
            unbound: vec!["2-1:1.2".into(), "2-1:1.3".into()],
            unmapped_ir_streams: vec![UnmappedIrStream {
                vs_interface: 3,
                guids: vec![IrFormatGuid::L16Ir],
            }],
        });
        let CensusVerdict::Broken(note) = partly.verdict else {
            panic!("expected Broken verdict, got {:?}", partly.verdict);
        };
        assert!(note.contains("partly deauthorized"), "{note}");
        assert!(
            partly
                .evidence
                .iter()
                .any(|e| e.contains("UVC streaming interface 3 advertises IR format not mapped by upstream Linux uvcvideo:")),
            "{:?}",
            partly.evidence
        );
        assert_no_dev_path_in_entry_text(&partly);

        // Mixed L8_IR + L16_IR on an unbound VS interface is NOT flagged as ghost-IR.
        let root =
            std::env::temp_dir().join(format!("irlume-census-ghost-mixed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut body = test_vc_if(2, &[3]);
        body.extend_from_slice(&test_vs_uncompressed(
            3,
            &[
                crate::uvc_descriptor::KSMEDIA_L8_IR,
                crate::uvc_descriptor::KSMEDIA_L16_IR,
            ],
        ));
        let dev = root.join("3-1");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("bDeviceClass"), "ef\n").unwrap();
        std::fs::write(dev.join("idVendor"), "1234\n").unwrap();
        std::fs::write(dev.join("idProduct"), "0001\n").unwrap();
        std::fs::write(dev.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(dev.join("descriptors"), test_usb_uvc_blob(&body)).unwrap();
        for iface in ["3-1:1.2", "3-1:1.3"] {
            let dir = root.join(iface);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("bInterfaceClass"), "0e\n").unwrap();
        }
        let found = unbound_camera_class_in(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.len(), 1);
        assert!(found[0].unmapped_ir_streams.is_empty());
        let entry = unbound_camera_entry(&found[0]);
        let CensusVerdict::Broken(note) = entry.verdict else {
            panic!("expected Broken verdict, got {:?}", entry.verdict);
        };
        assert!(note.contains("a kernel or firmware problem"), "{note}");
    }

    #[test]
    fn mjpg_only_ir_census_rows_report_lab_gate_and_unmeasured_ceiling_without_dev_paths() {
        use crate::uvc_descriptor::{IrFunctionEvidence, IrFunctionRefusal, MjpgIrEvidence};

        // 1. Paired [MJPG]-only IR attested via KSMEDIA_MJPG_IR GUID.
        let mut guid_ir = facts("/dev/video2", Role::Ir, &[b"MJPG"]);
        guid_ir.mjpg_ir_check = Some(Ok(MjpgIrEvidence::MjpgIrGuid {
            streaming_interface: 3,
        }));
        let entry = node_entry_from_facts(&guid_ir);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: true });
        assert!(
            matches!(
                entry.verdict,
                CensusVerdict::SupportedWithLimits(note)
                    if note.contains("IRLUME_IR_MJPG=1")
                        && note.contains("exposure unmeasurable")
                        && !note.contains("IR capture formats could not be confirmed")
            ),
            "{:?}",
            entry.verdict
        );
        assert!(
            entry.evidence.iter().any(|e| {
                e == "IR by USB descriptor: one video stream (interface 3), \
                      KSMEDIA_MJPG_IR format GUID (IRLUME_IR_MJPG lab gate)"
            }),
            "{:?}",
            entry.evidence
        );
        assert_no_dev_path_in_entry_text(&entry);

        // 2. Paired [MJPG]-only IR attested via MS-XU 0x06 + no colour controls.
        let mut msxu_ir = facts("/dev/video2", Role::Ir, &[b"MJPG"]);
        msxu_ir.mjpg_ir_check = Some(Ok(MjpgIrEvidence::MsXuFunction(IrFunctionEvidence {
            msxu_unit: 10,
            streaming_interface: 3,
        })));
        let entry = node_entry_from_facts(&msxu_ir);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: true });
        assert!(
            matches!(
                entry.verdict,
                CensusVerdict::SupportedWithLimits(note)
                    if note.contains("IRLUME_IR_MJPG=1") && note.contains("exposure unmeasurable")
            ),
            "{:?}",
            entry.verdict
        );
        assert!(
            entry.evidence.iter().any(|e| {
                e == "IR by USB descriptor: one video stream (interface 3), Microsoft \
                      face-authentication control (unit 10), no colour controls \
                      (IRLUME_IR_MJPG lab gate)"
            }),
            "{:?}",
            entry.evidence
        );
        assert_no_dev_path_in_entry_text(&entry);

        // 3. Unpaired [MJPG]-only IR keeps standalone IR verdict with descriptor evidence.
        let mut unpaired = msxu_ir;
        unpaired.paired = false;
        let entry = node_entry_from_facts(&unpaired);
        assert_eq!(entry.class, CensusClass::UvcIr { paired: false });
        assert!(matches!(
            entry.verdict,
            CensusVerdict::SupportedWithLimits(note) if note.contains("standalone IR sensor")
        ));
        assert_no_dev_path_in_entry_text(&entry);

        // 4. Unattested [MJPG]-only RGB node prints the refusal when checked, and
        //    prints nothing when the lab gate was off (mjpg_ir_check == None).
        let mut rgb_refused = facts("/dev/video0", Role::Rgb, &[b"MJPG"]);
        rgb_refused.paired = false;
        rgb_refused.mjpg_ir_check = Some(Err(IrFunctionRefusal::NoMicrosoftXu));
        let entry = node_entry_from_facts(&rgb_refused);
        assert_eq!(entry.class, CensusClass::UvcRgb { paired: false });
        assert!(entry
            .evidence
            .iter()
            .any(|e| e == "not IR by USB descriptor: no Microsoft camera-control unit"));
        assert_no_dev_path_in_entry_text(&entry);

        let mut rgb_default = facts("/dev/video0", Role::Rgb, &[b"MJPG"]);
        rgb_default.paired = false;
        let entry = node_entry_from_facts(&rgb_default);
        assert_eq!(entry.class, CensusClass::UvcRgb { paired: false });
        assert!(!entry
            .evidence
            .iter()
            .any(|e| e.contains("by USB descriptor")));

        // 5. Dummy loopback [MJPG] node never prints USB descriptor lines.
        let mut dummy = rgb_refused;
        dummy.driver = "v4l2loopback".into();
        let entry = node_entry_from_facts(&dummy);
        assert_eq!(entry.class, CensusClass::DummyNode);
        assert!(!entry
            .evidence
            .iter()
            .any(|e| e.contains("by USB descriptor")));
    }

    #[test]
    fn amd_isp_capture_node_is_mipi_isp_unsupported_not_uvc_rgb_convenience() {
        // Mainline Linux 7.3+ amd_isp4_capture exposes NV12/YUYV without
        // V4L2_CAP_IO_MC. It must classify as MipiIsp / Unsupported, never
        // UvcRgb / Supported("RGB-only convenience tier").
        let mut capture = facts("/dev/video0", Role::Rgb, &[b"NV12", b"YUYV"]);
        capture.driver = "amd_isp_capture".into();
        capture.on_usb = false;
        capture.usb_id = None;
        capture.paired = false;
        let entry = node_entry_from_facts(&capture);
        assert_eq!(entry.node.as_deref(), Some("/dev/video0"));
        assert_eq!(
            entry.class,
            CensusClass::MipiIsp {
                platform: "AMD ISP4"
            }
        );
        let CensusVerdict::Unsupported(note) = entry.verdict else {
            panic!("expected Unsupported verdict, got {:?}", entry.verdict);
        };
        assert!(
            note.contains("AMD ISP4")
                && note.contains("amd_isp4_capture")
                && note.contains("RGB only")
                && note.contains("supported USB IR camera"),
            "{note}"
        );
        assert_no_dev_path_in_entry_text(&entry);
        let rendered = render_line(&entry);
        assert!(
            rendered.starts_with("/dev/video0: AMD ISP4 MIPI camera pipeline, "),
            "{rendered}"
        );
        let serialized = serde_json::to_value(&entry).unwrap();
        assert_eq!(serialized["class"], "mipi_isp");
        assert_eq!(serialized["platform"], "AMD ISP4");
        assert_eq!(serialized["verdict"], "unsupported");

        // YUYV-only amd_isp_capture must not attach misleading USB descriptor refusal evidence.
        let mut yuyv_only = capture.clone();
        yuyv_only.fourccs = Some(vec![*b"YUYV"]);
        yuyv_only.luma_ir_check = Some(Err(IrFunctionRefusal::Unreadable));
        let yuyv_entry = node_entry_from_facts(&yuyv_only);
        assert_eq!(
            yuyv_entry.class,
            CensusClass::MipiIsp {
                platform: "AMD ISP4"
            }
        );
        assert!(!yuyv_entry
            .evidence
            .iter()
            .any(|e| e.contains("by USB descriptor")));

        // Synthetic on_usb = true with driver = "amd_isp_capture" must NOT classify as MipiIsp.
        let mut usb_synthetic = capture.clone();
        usb_synthetic.on_usb = true;
        let usb_entry = node_entry_from_facts(&usb_synthetic);
        assert_eq!(usb_entry.class, CensusClass::UvcRgb { paired: false });

        // Role::Ir on non-USB amd_isp_capture classifies as MipiIsp (Unsupported)
        // and suppresses UVC "paired: ..." evidence.
        let mut ir_role = capture.clone();
        ir_role.role = Role::Ir;
        ir_role.fourccs = Some(vec![*b"GREY"]);
        let ir_entry = node_entry_from_facts(&ir_role);
        assert_eq!(
            ir_entry.class,
            CensusClass::MipiIsp {
                platform: "AMD ISP4"
            }
        );
        assert!(matches!(ir_entry.verdict, CensusVerdict::Unsupported(_)));
        assert!(!ir_entry.evidence.iter().any(|e| e.starts_with("paired:")));
        assert_no_dev_path_in_entry_text(&ir_entry);

        // Metadata-only node (Role::Other) stays MetadataOnly.
        let mut meta = capture;
        meta.role = Role::Other;
        meta.fourccs = Some(Vec::new());
        let meta_entry = node_entry_from_facts(&meta);
        assert_eq!(meta_entry.class, CensusClass::MetadataOnly);
        assert!(matches!(
            meta_entry.verdict,
            CensusVerdict::Informational(_)
        ));

        // NodeScan carrying mc_centric (V4L2_CAP_IO_MC) for amd_isp_capture stays McCentric.
        let _fixture = crate::hostfs::test::empty_fixture();
        let mc_scan = crate::NodeScan {
            mc_centric: vec![(
                "/dev/video0".to_string(),
                crate::McCentric {
                    driver: "amd_isp_capture".to_string(),
                    io_mc: true,
                    mplane_only: false,
                },
            )],
            ..crate::NodeScan::default()
        };
        let mc_entries = census_from(&mc_scan);
        assert_eq!(mc_entries.len(), 1);
        assert_eq!(mc_entries[0].node.as_deref(), Some("/dev/video0"));
        assert_eq!(mc_entries[0].class, CensusClass::McCentric);
        assert!(matches!(
            mc_entries[0].verdict,
            CensusVerdict::Unsupported(_)
        ));
    }

    #[test]
    fn machine_level_census_emits_mipi_isp_ipu8_and_verified_bridge_rows_via_hostfs() {
        let _fixture = crate::hostfs::test::fixture_with(|_, sys| {
            // Intel IPU8 (Nova Lake) PCI ID.
            let pci = sys.join("bus/pci/devices/0000:00:05.0");
            std::fs::create_dir_all(&pci).unwrap();
            std::fs::write(pci.join("vendor"), "0x8086\n").unwrap();
            std::fs::write(pci.join("device"), "0xd719\n").unwrap();

            // AMD ISP4.0 ACPI HID + present discrete IR sensor HID.
            let acpi = sys.join("bus/acpi/devices");
            let amd = acpi.join("AMDI0201:00");
            std::fs::create_dir_all(&amd).unwrap();
            std::fs::write(amd.join("hid"), "AMDI0201\n").unwrap();
            std::fs::write(amd.join("status"), "15\n").unwrap();
            let ir = acpi.join("HIMX1092:00");
            std::fs::create_dir_all(&ir).unwrap();
            std::fs::write(ir.join("hid"), "HIMX1092\n").unwrap();
            std::fs::write(ir.join("status"), "15\n").unwrap();

            // Qualcomm Spectra X1E80100 DeviceTree compatible.
            let qcom = sys.join("bus/platform/devices/acb6000.camss/of_node");
            std::fs::create_dir_all(&qcom).unwrap();
            std::fs::write(qcom.join("compatible"), b"qcom,x1e80100-camss\0").unwrap();

            // Verified Intel LJCA USB bridge (8086:0b63).
            let usb = sys.join("bus/usb/devices");
            std::fs::create_dir_all(usb.join("2-1")).unwrap();
            std::fs::create_dir_all(usb.join("2-1:1.0")).unwrap();
            std::fs::write(usb.join("2-1/idVendor"), "8086\n").unwrap();
            std::fs::write(usb.join("2-1/idProduct"), "0b63\n").unwrap();
            std::fs::write(usb.join("2-1:1.0/bInterfaceClass"), "ff\n").unwrap();
        });

        let entries = census_from(&crate::NodeScan::default());
        assert_eq!(entries.len(), 4, "{entries:?}");

        assert_eq!(entries[0].node, None);
        assert_eq!(
            entries[0].class,
            CensusClass::MipiIpu { generation: "IPU8" }
        );
        assert!(render_line(&entries[0]).starts_with("Intel IPU8 MIPI camera pipeline, "));
        assert_no_dev_path_in_entry_text(&entries[0]);

        assert_eq!(entries[1].node, None);
        assert_eq!(
            entries[1].class,
            CensusClass::MipiIsp {
                platform: "AMD ISP4.0"
            }
        );
        assert!(matches!(
            entries[1].verdict,
            CensusVerdict::Unsupported(note) if note.contains("supported USB IR camera")
        ));
        assert!(entries[1].evidence.iter().any(|e| e.contains("AMDI0201")));
        assert!(entries[1].evidence.iter().any(|e| e.contains("HIMX1092")));
        assert!(render_line(&entries[1]).starts_with("AMD ISP4.0 MIPI camera pipeline, "));
        assert_no_dev_path_in_entry_text(&entries[1]);

        assert_eq!(entries[2].node, None);
        assert_eq!(
            entries[2].class,
            CensusClass::MipiIsp {
                platform: "Qualcomm Spectra (X1E80100)"
            }
        );
        assert!(matches!(
            entries[2].verdict,
            CensusVerdict::Unsupported(note) if note.contains("supported USB IR camera")
        ));
        assert!(entries[2]
            .evidence
            .iter()
            .any(|e| e.contains("qcom,x1e80100-camss")));
        assert!(render_line(&entries[2])
            .starts_with("Qualcomm Spectra (X1E80100) MIPI camera pipeline, "));
        assert_no_dev_path_in_entry_text(&entries[2]);

        assert_eq!(entries[3].node, None);
        assert_eq!(
            entries[3].class,
            CensusClass::MipiVendorBridge {
                usb_id: "8086:0b63".into()
            }
        );
        assert_no_dev_path_in_entry_text(&entries[3]);
    }

    #[test]
    fn split_pair_hint_detects_cross_vendor_and_same_vendor_unpaired_internal_pairs() {
        let rgb_sunplus = node_entry_from_facts(&NodeFacts {
            node: "/dev/video0".into(),
            role: Role::Rgb,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("5986:2113".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"YUYV"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let ir_realtek = node_entry_from_facts(&NodeFacts {
            node: "/dev/video2".into(),
            role: Role::Ir,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("0bda:5538".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"GREY"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let ir_same_vendor = node_entry_from_facts(&NodeFacts {
            node: "/dev/video2".into(),
            role: Role::Ir,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("5986:1141".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"YUYV"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let ir_y8 = node_entry_from_facts(&NodeFacts {
            node: "/dev/video2".into(),
            role: Role::Ir,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("0bda:5538".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"Y8  "]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });

        for pair in [
            vec![rgb_sunplus.clone(), ir_realtek],
            vec![rgb_sunplus.clone(), ir_same_vendor],
            vec![rgb_sunplus, ir_y8],
        ] {
            let hint = split_pair_candidate_hint(&pair)
                .expect("unpaired internal RGB + IR must produce advisory split hint");
            assert!(hint.contains("sudo irlume split list"), "{hint}");
            assert!(hint.contains("sudo irlume split setup"), "{hint}");
            assert!(
                hint.contains("not paired automatically"),
                "hint must clarify zero automatic pairing: {hint}"
            );
            // ADR-0030 §4 / ADR-0032 §6: advisory text must never leak device paths or topology.
            assert!(!hint.contains("/dev/"), "{hint}");
            assert!(!hint.contains("5986"), "{hint}");
            assert!(!hint.contains("0bda"), "{hint}");
        }
    }

    #[test]
    fn split_pair_hint_is_absent_for_composite_single_external_or_undecodable_cameras() {
        let paired_rgb = node_entry_from_facts(&NodeFacts {
            node: "/dev/video0".into(),
            role: Role::Rgb,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("046d:085e".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"YUYV"]),
            privacy: Some(false),
            paired: true,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let paired_ir = node_entry_from_facts(&NodeFacts {
            node: "/dev/video2".into(),
            role: Role::Ir,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("046d:085e".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"GREY"]),
            privacy: Some(false),
            paired: true,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        assert_eq!(
            split_pair_candidate_hint(&[paired_rgb.clone(), paired_ir.clone()]),
            None
        );

        let unpaired_internal_rgb = node_entry_from_facts(&NodeFacts {
            node: "/dev/video0".into(),
            role: Role::Rgb,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("5986:2113".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"YUYV"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let unpaired_internal_ir = node_entry_from_facts(&NodeFacts {
            node: "/dev/video2".into(),
            role: Role::Ir,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("0bda:5538".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"GREY"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let external_ir = node_entry_from_facts(&NodeFacts {
            node: "/dev/video2".into(),
            role: Role::Ir,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("0bda:5538".into()),
            removable: Some(true),
            fourccs: Some(vec![*b"GREY"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let unknown_removable_rgb = node_entry_from_facts(&NodeFacts {
            node: "/dev/video0".into(),
            role: Role::Rgb,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("5986:2113".into()),
            removable: None,
            fourccs: Some(vec![*b"YUYV"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let undecodable_rgb = node_entry_from_facts(&NodeFacts {
            node: "/dev/video0".into(),
            role: Role::Rgb,
            driver: "uvcvideo".into(),
            on_usb: true,
            usb_id: Some("5986:2113".into()),
            removable: Some(false),
            fourccs: Some(vec![*b"RGB3"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });

        assert_eq!(
            split_pair_candidate_hint(std::slice::from_ref(&unpaired_internal_rgb)),
            None
        );
        assert_eq!(
            split_pair_candidate_hint(std::slice::from_ref(&unpaired_internal_ir)),
            None
        );
        assert_eq!(
            split_pair_candidate_hint(&[unpaired_internal_rgb.clone(), external_ir]),
            None
        );
        assert_eq!(
            split_pair_candidate_hint(&[unknown_removable_rgb, unpaired_internal_ir.clone()]),
            None
        );
        assert_eq!(
            split_pair_candidate_hint(&[undecodable_rgb, unpaired_internal_ir.clone()]),
            None
        );

        // Non-USB platform driver (amd_isp_capture) and software dummy
        // (v4l2loopback) must not satisfy the RGB side.
        let amd_isp_rgb = node_entry_from_facts(&NodeFacts {
            node: "/dev/video0".into(),
            role: Role::Rgb,
            driver: "amd_isp_capture".into(),
            on_usb: false,
            usb_id: None,
            removable: Some(false),
            fourccs: Some(vec![*b"NV12"]),
            privacy: Some(false),
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        let loopback_rgb = node_entry_from_facts(&NodeFacts {
            node: "/dev/video8".into(),
            role: Role::Rgb,
            driver: "v4l2loopback".into(),
            on_usb: false,
            usb_id: None,
            removable: Some(false),
            fourccs: Some(vec![*b"YUYV"]),
            privacy: None,
            paired: false,
            luma_ir_check: None,
            mjpg_ir_check: None,
            ir_format_guids: None,
            non_ir_overlapping_fourccs: None,
            uvc_descriptor: None,
        });
        assert_eq!(
            split_pair_candidate_hint(&[amd_isp_rgb, unpaired_internal_ir.clone()]),
            None
        );
        assert_eq!(
            split_pair_candidate_hint(&[loopback_rgb, unpaired_internal_ir.clone()]),
            None
        );

        // Mixed composite pair plus only one extra standalone role must not
        // hint a split pair.
        assert_eq!(
            split_pair_candidate_hint(&[
                paired_rgb.clone(),
                paired_ir.clone(),
                unpaired_internal_ir,
            ]),
            None
        );
        assert_eq!(
            split_pair_candidate_hint(&[paired_rgb, paired_ir, unpaired_internal_rgb]),
            None
        );
    }

    #[test]
    fn facts_for_skips_device_probes_for_dummy_and_media_graph_metadata_nodes() {
        let _env = crate::testenv::env_lock();
        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            // Virtual driver node (v4l2loopback).
            let v_dir = sys.join("class/video4linux/video10");
            std::fs::create_dir_all(&v_dir).unwrap();
            std::fs::create_dir_all(sys.join("module/v4l2loopback")).unwrap();
            std::os::unix::fs::symlink(sys.join("module/v4l2loopback"), v_dir.join("driver"))
                .unwrap();
            std::fs::write(dev.join("video10"), b"").unwrap();

            // Physical UVC video + metadata nodes under USB.
            let usb = sys.join("devices/pci0000:00/usb1/1-2");
            let iface = usb.join("1-2:1.0");
            std::fs::create_dir_all(&iface).unwrap();
            std::fs::create_dir_all(sys.join("bus/usb/drivers/uvcvideo")).unwrap();
            std::os::unix::fs::symlink(sys.join("bus/usb/drivers/uvcvideo"), iface.join("driver"))
                .unwrap();
            std::fs::write(usb.join("idVendor"), "046d").unwrap();
            std::fs::write(usb.join("idProduct"), "085e").unwrap();
            for name in ["video0", "video1"] {
                let class = sys.join("class/video4linux").join(name);
                std::fs::create_dir_all(&class).unwrap();
                std::os::unix::fs::symlink(&iface, class.join("device")).unwrap();
                std::fs::write(dev.join(name), b"").unwrap();
            }
        });

        let dummy_path = fixture.dev().join("video10").to_string_lossy().into_owned();
        let mut dummy_probes = 0usize;
        let dummy_facts = facts_for_with_probe(
            &dummy_path,
            Role::Rgb,
            &Default::default(),
            |_| panic!("dummy node must not query media graph"),
            |_| {
                dummy_probes += 1;
                (Some(vec![*b"YUYV"]), Some(false))
            },
        );
        assert_eq!(dummy_probes, 0);
        assert_eq!(dummy_facts.fourccs, None);
        assert_eq!(dummy_facts.privacy, None);
        assert_eq!(
            node_entry_from_facts(&dummy_facts).class,
            CensusClass::DummyNode
        );

        let meta_path = fixture.dev().join("video1").to_string_lossy().into_owned();
        let mut meta_probes = 0usize;
        let meta_facts = facts_for_with_probe(
            &meta_path,
            Role::Other,
            &Default::default(),
            |_| Some(false),
            |_| {
                meta_probes += 1;
                (Some(Vec::new()), Some(false))
            },
        );
        assert_eq!(meta_probes, 0);
        assert_eq!(meta_facts.fourccs, Some(Vec::new()));
        assert_eq!(meta_facts.privacy, None);
        let meta_entry = node_entry_from_facts(&meta_facts);
        assert_eq!(meta_entry.class, CensusClass::MetadataOnly);
        assert!(meta_entry
            .evidence
            .iter()
            .any(|line| line.contains("no capture format advertised")));

        let rgb_path = fixture.dev().join("video0").to_string_lossy().into_owned();
        let mut rgb_probes = 0usize;
        let rgb_facts = facts_for_with_probe(
            &rgb_path,
            Role::Rgb,
            &Default::default(),
            |_| Some(true),
            |_| {
                rgb_probes += 1;
                (Some(vec![*b"YUYV"]), Some(false))
            },
        );
        assert_eq!(rgb_probes, 1);
        assert_eq!(rgb_facts.fourccs, Some(vec![*b"YUYV"]));
        assert_eq!(rgb_facts.privacy, Some(false));
    }
}
