#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The UVC MS-XU illumination metadata parser.
//!
//! uvcvideo hands the daemon whatever bytes the camera appended to its UVC
//! payload headers, and until the "Avoid partial metadata buffers" series
//! (Fixes 088ead255245, in stable from 6.12.97 on) the FIRST buffer of a
//! metadata queue that transitioned from empty to ready started mid-header.
//! A camera is external hardware on a USB port, so this is attacker-reachable
//! input to a root daemon: a panic or hang here is a local denial of service
//! against authentication. The parser must answer or return None on every
//! byte string, and burst selection must stay inside the burst and never let
//! a camera-flagged-dark frame beat a flagged-lit one while a lit one exists.
use irlume_camera::ir_metadata::{
    brightest_lit, parse_frame_metadata, parse_illumination, parse_uvc_timing_sample,
    parse_uvch_timing_sample, wrap_delta, FrameCaptureStats, Illumination, ParsedFrameMetadata,
    UvcClockTelemetry, UvcTimingSample,
};
use irlume_camera::uvc_descriptor::{
    active_descriptor_view, all_vc_streaming_capabilities, extension_units_for_interface,
    hs_uncompressed_bytes_per_uframe, ir_format_guids_for_function, ir_format_scan_for_function,
    select_hs_isoch_alt, unmapped_ir_streams_in_descriptors, video_control_function,
    video_streaming_capabilities, CameraIdentity, VsTransferMode, MS_CAMERA_CONTROL_XU,
};
use libfuzzer_sys::fuzz_target;

// Encode the same frame-level bytes with different USB payload boundaries.
// Chunk size is bounded by bHeaderLength, not metadata item boundaries.
fn frame_bytes(items: &[u8], chunk: usize, flags: u8) -> Vec<u8> {
    let standard = usize::from(flags & 4 != 0) * 4 + usize::from(flags & 8 != 0) * 6;
    let mut frame = Vec::new();
    for part in items.chunks(chunk) {
        frame.extend_from_slice(&[0; 10]);
        frame.push((2 + standard + part.len()) as u8);
        frame.push(flags);
        frame.resize(frame.len() + standard, 0);
        frame.extend_from_slice(part);
    }
    frame
}

fn usb_configuration(value: u8, unit: u8, total: [u8; 2]) -> Vec<u8> {
    let mut descriptor = vec![9, 2, total[0], total[1], 1, value, 0, 0x80, 50];
    descriptor.extend_from_slice(&[9, 4, 0, 0, 0, 0x0e, 1, 0, 0]);
    descriptor.extend_from_slice(&[26, 0x24, 6, unit]);
    descriptor.extend_from_slice(&MS_CAMERA_CONTROL_XU);
    descriptor.extend_from_slice(&[1, 1, 1, 1, 0x20, 0]);
    descriptor
}

fuzz_target!(|data: &[u8]| {
    // Parsing is deterministic: identical bytes must classify identically,
    // whatever the ring state around them.
    let parsed = parse_frame_metadata(data);
    assert_eq!(parsed, parse_frame_metadata(data));
    assert_eq!(
        parse_illumination(data),
        parsed.and_then(|meta| meta.illumination)
    );
    let timing = parse_uvc_timing_sample(data);
    assert_eq!(timing, parse_uvc_timing_sample(data));
    if !data.is_empty() && timing.is_none() {
        assert_eq!(
            parsed, None,
            "malformed UVC framing rejected by parse_uvc_timing_sample must also fail parse_frame_metadata"
        );
    }
    for sample in [timing, parse_uvch_timing_sample(data)]
        .into_iter()
        .flatten()
    {
        assert!(sample.fid <= 1);
        assert!(sample.host_sof <= 0x07FF);
        assert_eq!(sample.scr_stc.is_some(), sample.scr_sof.is_some());
        if let Some(scr_sof) = sample.scr_sof {
            assert!(scr_sof <= 0x07FF);
        }
        if sample.scr_reserved_nonzero {
            assert!(sample.scr_stc.is_none() && sample.scr_sof.is_none());
        }
    }

    if data.is_empty() {
        return;
    }
    // USB configuration scope is also externally supplied data. Arbitrary
    // inputs must remain bounded and deterministic; the constructed valid
    // case checks meaning even when random input mostly fails framing.
    let arbitrary_view = active_descriptor_view(data, data[0]);
    assert_eq!(arbitrary_view, active_descriptor_view(data, data[0]));
    // The role walker (ADR-0031 §1) shares the emitter parser's framing and
    // unit parsing and must never disagree with it about units: whenever it
    // answers at all, its units are exactly the emitter parser's. It is also
    // deterministic, like every parser here.
    for view in [Some(data), arbitrary_view.as_deref()]
        .into_iter()
        .flatten()
    {
        for interface in [data[0], 0, 1, 2] {
            let function = video_control_function(view, interface);
            assert_eq!(function, video_control_function(view, interface));
            let ir_scan = ir_format_scan_for_function(view, interface);
            assert_eq!(ir_scan, ir_format_scan_for_function(view, interface));
            let ir_guids = ir_format_guids_for_function(view, interface);
            assert_eq!(ir_guids, ir_scan.as_ref().map(|(guids, _)| guids.clone()));
            match &function {
                Some(function) => {
                    assert_eq!(
                        function.extension_units,
                        extension_units_for_interface(view, interface)
                    );
                    if function.streaming_interfaces.len() != 1 {
                        assert!(
                            ir_guids.is_none(),
                            "multi-stream functions must never attribute IR format GUIDs to one node"
                        );
                    }
                }
                None => {
                    assert!(
                        ir_guids.is_none(),
                        "malformed or non-VC descriptors must never yield IR format GUIDs"
                    );
                }
            }
        }
        let all_caps = all_vc_streaming_capabilities(view);
        assert_eq!(all_caps, all_vc_streaming_capabilities(view));
        if let Some(caps) = &all_caps {
            for cap in caps {
                let func = video_control_function(view, cap.vc_interface)
                    .expect("all_vc_streaming_capabilities must agree with video_control_function");
                let stream_ifaces: Vec<u8> = cap.streams.iter().map(|s| s.vs_interface).collect();
                assert_eq!(stream_ifaces, func.streaming_interfaces);
                for stream in &cap.streams {
                    if let VsTransferMode::Isochronous { alt_settings } = &stream.transfer_mode {
                        for frame in &stream.uncompressed_frames {
                            if let Some(req) = hs_uncompressed_bytes_per_uframe(frame) {
                                if let Some(alt) = select_hs_isoch_alt(alt_settings, req) {
                                    assert!(u32::from(alt.hs_bytes_per_uframe) >= req);
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(
            video_streaming_capabilities(view, data[0]),
            all_caps
                .as_ref()
                .and_then(|caps| caps.iter().find(|c| c.vc_interface == data[0]).cloned())
        );
    }
    for cfg in [data[0], 1] {
        let streams = unmapped_ir_streams_in_descriptors(data, cfg, &[0, 1, 2, 3]);
        assert_eq!(
            streams,
            unmapped_ir_streams_in_descriptors(data, cfg, &[0, 1, 2, 3])
        );
        assert!(
            streams
                .windows(2)
                .all(|pair| pair[0].vs_interface < pair[1].vs_interface),
            "unmapped IR streams must be strictly ascending by vs_interface"
        );
        for stream in &streams {
            assert!(
                !stream.guids.is_empty(),
                "unmapped IR stream must carry at least one GUID"
            );
            assert!(
                stream.guids.windows(2).all(|pair| pair[0] < pair[1]),
                "unmapped IR stream GUIDs must be sorted and deduplicated"
            );
            assert!(
                stream.guids.iter().all(|g| g.kernel_drops_guid()),
                "unmapped IR stream must only report kernel-dropped GUIDs"
            );
        }
    }
    if let Some(view) = arbitrary_view {
        assert!(view.len() <= data.len());
        let _ = extension_units_for_interface(&view, data[0]);
    }
    let active = data[0] % 2 + 1;
    let total = [data[0], *data.get(1).unwrap_or(&0)];
    let mut usb = vec![
        18, 1, 0, 2, 0, 0, 0, 64, 0x77, 0x32, 0x59, 0, 0, 1, 0, 0, 0, 2,
    ];
    usb.extend(usb_configuration(1, 14, total));
    usb.extend(usb_configuration(2, 4, total));
    let view =
        active_descriptor_view(&usb, active).expect("valid bLength-framed USB configurations");
    let units = extension_units_for_interface(&view, 0);
    assert_eq!(
        units.len(),
        1,
        "inactive duplicate Microsoft units are not visible"
    );
    assert_eq!(units[0].unit_id, if active == 1 { 14 } else { 4 });
    assert!(units[0].advertises(6));
    assert!(
        extension_units_for_interface(&usb, 0).is_empty(),
        "unscoped input carries no selection authority"
    );
    let mut identity = CameraIdentity {
        descriptors: usb,
        active_configuration: 1,
        interface_number: 0,
        vid: 0x3277,
        pid: 0x0059,
        serial: None,
        usb_devpath: "/devices/synthetic".into(),
    };
    let first = identity.descriptor_fingerprint();
    identity.active_configuration = 2;
    assert_ne!(first, identity.descriptor_fingerprint());
    identity.active_configuration = 1;
    // Change the inactive configuration's GUID, retaining the active view.
    identity.descriptors[18 + 44 + 9 + 9 + 4] ^= 1;
    assert_ne!(first, identity.descriptor_fingerprint());
    let chunk = usize::from(data[0]) % 243 + 1;
    // Select FID and EOH independently of the illumination bit used below.
    let flags = (data[0] & 0x8c) | ((data[0] >> 4) & 1);
    // Malformed as well as valid item streams must be partition-independent.
    // Limit transport expansion when the fuzzer chooses one-byte fragments.
    let items = &data[..data.len().min(4096)];
    assert_eq!(
        parse_frame_metadata(&frame_bytes(items, 243, 0x8c)),
        parse_frame_metadata(&frame_bytes(items, chunk, flags)),
    );
    assert_eq!(
        parse_illumination(&frame_bytes(items, 243, 0x8c)),
        parse_illumination(&frame_bytes(items, chunk, flags)),
    );

    // An independent expected-value oracle prevents "always unknown" from
    // satisfying equivalence. Opaque custom bytes of any length (not only
    // 8-byte multiples, #1540) may themselves look like records; the only
    // actual illumination item follows the custom item.
    let mut valid = 0x8000_0000u32.to_le_bytes().to_vec();
    valid.extend_from_slice(&((8 + items.len()) as u32).to_le_bytes());
    valid.extend_from_slice(items);
    valid.extend_from_slice(&[6, 0, 0, 0, 16, 0, 0, 0]);
    valid.extend_from_slice(&u32::from(data[0] & 1).to_le_bytes());
    valid.extend_from_slice(&[0; 4]);
    let expected = Some(if data[0] & 1 != 0 {
        Illumination::Lit
    } else {
        Illumination::Dark
    });
    assert_eq!(
        parse_illumination(&frame_bytes(&valid, chunk, flags)),
        expected
    );

    // Non-zero reserved SCR[47:43] bits must invalidate ONLY SCR timing fields
    // and never fail parse_frame_metadata's illumination decoding.
    let quirky_pts = u32::from_le_bytes([
        data[0],
        *data.get(1).unwrap_or(&0),
        *data.get(2).unwrap_or(&0),
        *data.get(3).unwrap_or(&0),
    ]);
    let quirky_scr_hi = ((u16::from(data[0]) << 11) | 0x0800) | (u16::from(data[0]) & 0x07FF);
    let quirky_flags = 0x8c | (data[0] & 1);
    let mut quirky_frame = Vec::new();
    for part in valid.chunks(chunk.min(243)) {
        quirky_frame.extend_from_slice(&[0; 10]);
        quirky_frame.push((12 + part.len()) as u8);
        quirky_frame.push(quirky_flags);
        quirky_frame.extend_from_slice(&quirky_pts.to_le_bytes());
        quirky_frame.extend_from_slice(&quirky_pts.wrapping_add(150_000).to_le_bytes());
        quirky_frame.extend_from_slice(&quirky_scr_hi.to_le_bytes());
        quirky_frame.extend_from_slice(part);
    }
    assert_eq!(
        parse_illumination(&quirky_frame),
        expected,
        "SCR[47:43] != 0 must preserve valid FrameIllumination"
    );
    let quirky_timing = parse_uvc_timing_sample(&quirky_frame)
        .expect("SCR[47:43] != 0 still yields valid timing sample");
    assert!(quirky_timing.scr_reserved_nonzero);
    assert!(quirky_timing.scr_stc.is_none() && quirky_timing.scr_sof.is_none());
    assert_eq!(quirky_timing.pts, Some(quirky_pts));

    // Shipping cameras such as Logitech BRIO emit EOH=0 and shift PTS mid-frame
    // while keeping FID and FrameIllumination constant: illumination must stay
    // intact while timing invalidates only `pts`.
    let brio_flags = 0x0c | (data[0] & 1);
    let brio_scr_hi =
        u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)]) & 0x07FF;
    let brio_pts_a = quirky_pts;
    let brio_pts_b = quirky_pts.wrapping_add(1_000_000);
    let mut brio_frame = Vec::new();
    for (idx, (pts, eof)) in [(brio_pts_a, 0u8), (brio_pts_b, 0x12u8)].into_iter().enumerate() {
        let mut item = Vec::with_capacity(16);
        item.extend_from_slice(&[6, 0, 0, 0, 16, 0, 0, 0]);
        item.extend_from_slice(&u32::from(data[0] & 1).to_le_bytes());
        item.extend_from_slice(&[0; 4]);
        brio_frame.extend_from_slice(&[0; 10]);
        brio_frame.push((12 + item.len()) as u8);
        brio_frame.push(brio_flags | eof);
        brio_frame.extend_from_slice(&pts.to_le_bytes());
        brio_frame.extend_from_slice(&pts.wrapping_add(idx as u32 + 1).to_le_bytes());
        brio_frame.extend_from_slice(&brio_scr_hi.to_le_bytes());
        brio_frame.extend_from_slice(&item);
    }
    assert_eq!(
        parse_illumination(&brio_frame),
        expected,
        "EOH=0 with mid-frame PTS shift must preserve FrameIllumination"
    );
    let brio_timing =
        parse_uvc_timing_sample(&brio_frame).expect("EOH=0 with mid-frame PTS shift keeps timing");
    assert_eq!(brio_timing.fid, data[0] & 1);
    assert_eq!(brio_timing.pts, None);
    assert_eq!(brio_timing.scr_stc, Some(brio_pts_a.wrapping_add(1)));
    assert_eq!(brio_timing.scr_sof, Some(brio_scr_hi));
    assert!(!brio_timing.scr_reserved_nonzero);

    // CaptureStats (id = 3, 80 B) combined with FrameIllumination must also
    // decode identically across arbitrary USB payload boundaries.
    let exposure = u64::from(data[0]) + 1;
    let iso = u32::from(data[data.len() - 1]) + 1;
    let mut stats_item = vec![0u8; 80];
    stats_item[0..4].copy_from_slice(&3u32.to_le_bytes());
    stats_item[4..8].copy_from_slice(&80u32.to_le_bytes());
    stats_item[8..12].copy_from_slice(&0x0000_0405u32.to_le_bytes());
    stats_item[16..24].copy_from_slice(&exposure.to_le_bytes());
    stats_item[36..40].copy_from_slice(&iso.to_le_bytes());
    stats_item[72..80].copy_from_slice(&((30u64 << 32) | 1u64).to_le_bytes());
    let mut with_stats = stats_item;
    with_stats.extend_from_slice(&valid);
    assert_eq!(
        parse_frame_metadata(&frame_bytes(&with_stats, chunk, flags)),
        Some(ParsedFrameMetadata {
            illumination: expected,
            capture_stats: Some(FrameCaptureStats {
                exposure_time_100ns: Some(exposure),
                iso_speed: Some(iso),
                sensor_framerate_num: Some(30),
                sensor_framerate_den: Some(1),
            }),
        })
    );

    // A complete record does not authorize crossing a retained frame boundary.
    let mut framed = frame_bytes(&valid, chunk, flags);
    let mut at = 0;
    let mut last = 0;
    while at < framed.len() {
        last = at;
        at += 10 + usize::from(framed[at + 10]);
    }
    framed[last + 11] |= 2; // EOF is accepted on the last retained header.
    assert_eq!(parse_illumination(&framed), expected);
    let mut empty = vec![0; 10];
    empty.extend_from_slice(&[2, 0x80 | (flags & 1)]);
    framed.extend_from_slice(&empty);
    assert_eq!(
        parse_illumination(&framed),
        None,
        "no header after observed EOF"
    );
    let mut crossed = frame_bytes(&valid, chunk, flags);
    empty[11] ^= 1;
    crossed.extend_from_slice(&empty);
    assert_eq!(parse_illumination(&crossed), None, "no cross-FID assembly");

    // Derive a small selection problem from the bytes so the invariant runs
    // on fuzzer-shaped inputs rather than only the unit fixtures.
    let n = usize::from(data[data.len() - 1]) % 8 + 1;
    let means: Vec<f64> = (0..n).map(|i| f64::from(data[i % data.len()])).collect();
    let flags: Vec<Option<Illumination>> = (0..n)
        .map(|i| match data[(i + n) % data.len()] % 3 {
            0 => None,
            1 => Some(Illumination::Lit),
            _ => Some(Illumination::Dark),
        })
        .collect();
    if let Some(best) = brightest_lit(&means, &flags) {
        assert!(best < means.len(), "selection must stay inside the burst");
        let any_lit = flags
            .iter()
            .any(|flag| matches!(flag, Some(Illumination::Lit)));
        if any_lit {
            assert!(
                matches!(flags[best], Some(Illumination::Lit)),
                "a lit frame exists, so a dark-flagged frame must not win"
            );
        }
    }

    // Exercise overflow-free wrap_delta across fixed and fuzzer-derived moduli.
    let read_u32 = |offset: usize| -> u32 {
        u32::from_le_bytes([
            data[offset % data.len()],
            data[(offset + 1) % data.len()],
            data[(offset + 2) % data.len()],
            data[(offset + 3) % data.len()],
        ])
    };
    let a = read_u32(0);
    let b = read_u32(4);
    let fuzz_mod = u64::from(read_u32(8));
    for modulus in [
        0u64,
        1,
        2,
        5,
        2048,
        15_000_000,
        1u64 << 32,
        (1u64 << 32) + 1,
        fuzz_mod,
    ] {
        let d = wrap_delta(a, b, modulus);
        assert_eq!(d, wrap_delta(a, b, modulus));
        if let Some(delta) = d {
            assert!((2..=(1u64 << 32)).contains(&modulus));
            assert!(u64::from(a) < modulus && u64::from(b) < modulus);
            let half = (modulus / 2) as i64;
            assert!((-half..=half).contains(&delta));
            assert_eq!(
                (i128::from(b) + i128::from(delta)).rem_euclid(i128::from(modulus)),
                i128::from(a)
            );
        }
    }

    // Exercise UvcClockTelemetry determinism and range invariants across a
    // fuzzer-driven sequence of timing samples.
    let mut samples = Vec::new();
    if let Some(sample) = timing {
        samples.push(sample);
    }
    for chunk_bytes in data.chunks(16).take(64) {
        let mut raw = [0u8; 16];
        raw[..chunk_bytes.len()].copy_from_slice(chunk_bytes);
        let fid = raw[0] & 1;
        let has_pts = raw[0] & 2 != 0;
        let has_scr = raw[0] & 4 != 0;
        let scr_res = raw[0] & 8 != 0;
        let pts = has_pts.then_some(u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]));
        let stc =
            (has_scr && !scr_res).then_some(u32::from_le_bytes([raw[5], raw[6], raw[7], raw[8]]));
        let scr_sof =
            (has_scr && !scr_res).then_some(u16::from_le_bytes([raw[9], raw[10]]) & 0x07FF);
        let host_sof = u16::from_le_bytes([raw[11], raw[12]]) & 0x07FF;
        let host_ns = u64::from(u32::from_le_bytes([raw[13], raw[14], raw[15], raw[0]]));
        samples.push(UvcTimingSample {
            fid,
            pts,
            host_ns,
            host_sof,
            scr_stc: stc,
            scr_sof,
            scr_reserved_nonzero: scr_res,
        });
    }
    for clk in [0u32, 15_000_000, read_u32(12)] {
        let mut t1 = UvcClockTelemetry::new(clk);
        let mut t2 = UvcClockTelemetry::new(clk);
        for &s in &samples {
            t1.observe(s);
            t2.observe(s);
            let snap = t1.snapshot();
            assert_eq!(snap, t2.snapshot());
            if let Some(ns) = snap.device_delay_ns {
                assert!(clk > 0);
                assert!((-50_000_000..=500_000_000).contains(&ns));
            }
            if let Some(ms) = snap.transport_delay_ms {
                assert!((-50..=500).contains(&ms));
            }
            if snap.accum_sof_ms < 2000 || clk == 0 {
                assert!(snap.clock_slave_ratio.is_none());
                assert!(!snap.clock_slope_out_of_range);
            } else if let Some(ratio) = snap.clock_slave_ratio {
                assert!(ratio.is_finite());
                assert_eq!(snap.clock_slope_out_of_range, !(0.8..=1.2).contains(&ratio));
            }
            assert_eq!(
                snap.fid_alternations + snap.fid_same_count,
                snap.frames_observed.saturating_sub(1)
            );
        }
    }
});
