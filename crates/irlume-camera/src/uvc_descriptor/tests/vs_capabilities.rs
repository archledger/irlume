// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Unit tests for passive UVC 1.50 VideoStreaming capability, bandwidth,
//! transfer-mode, and colorimetry parsing (`#2.6`).

use super::super::{
    active_descriptor_view, all_vc_streaming_capabilities, extension_units_for_interface,
    hs_uncompressed_bytes_per_uframe, hs_uncompressed_bytes_per_uframe_at_default_interval,
    select_hs_isoch_alt, video_control_function, video_streaming_capabilities, VsColorFormat,
    VsIsochAltSetting, VsTransferMode, VsUncompressedFrame,
    USB2_HS_CONSERVATIVE_PAIR_THRESHOLD_BYTES_PER_UFRAME,
};

const ASUS: &[u8] = include_bytes!("../../../tests/fixtures/asus-3277-0059.descriptors");
const T480_IR: &[u8] = include_bytes!("../../../tests/fixtures/bison-5986-1141.descriptors");
const T480_RGB: &[u8] = include_bytes!("../../../tests/fixtures/bison-5986-2113.descriptors");
const BRIO: &[u8] = include_bytes!("../../../tests/fixtures/logitech-046d-085e.descriptors");
const NEXIGO_C803: &[u8] = include_bytes!("../../../tests/fixtures/nexigo-3443-c803.descriptors");
const NEXIGO_930D: &[u8] = include_bytes!("../../../tests/fixtures/nexigo-3443-930d.descriptors");

fn active(raw: &[u8]) -> Vec<u8> {
    active_descriptor_view(raw, 1).expect("fixture has active configuration 1")
}

fn find_frame(
    frames: &[VsUncompressedFrame],
    fourcc: [u8; 4],
    width: u16,
    height: u16,
) -> Option<VsUncompressedFrame> {
    frames
        .iter()
        .copied()
        .find(|f| f.fourcc == fourcc && f.width == width && f.height == height)
}

#[test]
fn real_hardware_fixtures_parse_clock_colorimetry_alts_and_frames() {
    // 1. ASUS 3277:0059: VC 0 -> VS 1 (RGB), VC 2 -> VS 3 (IR).
    let asus = active(ASUS);
    let asus_all = all_vc_streaming_capabilities(&asus).expect("ASUS capabilities");
    assert_eq!(asus_all.len(), 2);
    let asus_rgb = video_streaming_capabilities(&asus, 0).expect("ASUS RGB VC 0");
    let asus_ir = video_streaming_capabilities(&asus, 2).expect("ASUS IR VC 2");
    assert_eq!(asus_all, vec![asus_rgb.clone(), asus_ir.clone()]);
    assert_eq!(asus_rgb.clock_frequency_hz, 15_000_000);
    assert_eq!(asus_ir.clock_frequency_hz, 15_000_000);
    assert_eq!(asus_rgb.streams.len(), 1);
    assert_eq!(asus_ir.streams.len(), 1);
    assert_eq!(asus_rgb.streams[0].vs_interface, 1);
    assert_eq!(asus_ir.streams[0].vs_interface, 3);
    assert!(asus_rgb.streams[0].color_formats.contains(&VsColorFormat {
        color_primaries: 1,
        transfer_characteristics: 1,
        matrix_coefficients: 4,
    }));
    let asus_rgb_alts = match &asus_rgb.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        other => panic!("expected ASUS RGB isochronous, got {other:?}"),
    };
    let asus_ir_alts = match &asus_ir.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        other => panic!("expected ASUS IR isochronous, got {other:?}"),
    };
    assert_eq!(
        asus_rgb_alts.iter().map(|a| a.hs_bytes_per_uframe).max(),
        Some(2940)
    );
    assert_eq!(
        asus_ir_alts.iter().map(|a| a.hs_bytes_per_uframe).max(),
        Some(1300)
    );
    let asus_yuyv = find_frame(&asus_rgb.streams[0].uncompressed_frames, *b"YUYV", 640, 480)
        .expect("ASUS YUYV 640x480");
    let asus_ir_grey = find_frame(&asus_ir.streams[0].uncompressed_frames, *b"GREY", 640, 400)
        .expect("ASUS GREY 640x400");
    assert!(asus_ir_grey.is_ms_ir_guid);
    let asus_yuyv_req = hs_uncompressed_bytes_per_uframe(&asus_yuyv).expect("ASUS YUYV req");
    let asus_ir_req = hs_uncompressed_bytes_per_uframe(&asus_ir_grey).expect("ASUS IR req");
    assert_eq!(asus_yuyv_req, 2317);
    assert_eq!(asus_ir_req, 493);
    assert_eq!(
        select_hs_isoch_alt(asus_rgb_alts, asus_yuyv_req)
            .expect("ASUS RGB alt")
            .hs_bytes_per_uframe,
        2940
    );
    assert_eq!(
        select_hs_isoch_alt(asus_ir_alts, asus_ir_req)
            .expect("ASUS IR alt")
            .hs_bytes_per_uframe,
        512
    );

    // 2. ThinkPad T480 IR 5986:1141: VC 0 -> VS 1, 15 MHz, max 3072 B/uf.
    let t480_ir = active(T480_IR);
    let ir_cap = video_streaming_capabilities(&t480_ir, 0).expect("T480 IR VC 0");
    assert_eq!(ir_cap.clock_frequency_hz, 15_000_000);
    assert_eq!(ir_cap.streams.len(), 1);
    assert!(ir_cap.streams[0].color_formats.contains(&VsColorFormat {
        color_primaries: 1,
        transfer_characteristics: 1,
        matrix_coefficients: 4,
    }));
    let ir_alts = match &ir_cap.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        other => panic!("expected T480 IR isoch, got {other:?}"),
    };
    assert_eq!(
        ir_alts.iter().map(|a| a.hs_bytes_per_uframe).max(),
        Some(3072)
    );
    assert!(find_frame(&ir_cap.streams[0].uncompressed_frames, *b"YUYV", 340, 340).is_some());

    // 3. ThinkPad T480 RGB 5986:2113: VC 0 -> VS 1, 48 MHz, max 3060 B/uf.
    let t480_rgb = active(T480_RGB);
    let rgb_cap = video_streaming_capabilities(&t480_rgb, 0).expect("T480 RGB VC 0");
    assert_eq!(rgb_cap.clock_frequency_hz, 48_000_000);
    assert_eq!(rgb_cap.streams.len(), 1);
    assert!(rgb_cap.streams[0].color_formats.contains(&VsColorFormat {
        color_primaries: 1,
        transfer_characteristics: 1,
        matrix_coefficients: 4,
    }));
    let rgb_alts = match &rgb_cap.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        other => panic!("expected T480 RGB isoch, got {other:?}"),
    };
    assert_eq!(
        rgb_alts.iter().map(|a| a.hs_bytes_per_uframe).max(),
        Some(3060)
    );
    assert!(find_frame(&rgb_cap.streams[0].uncompressed_frames, *b"YUYV", 640, 480).is_some());

    // 4. Logitech BRIO 046d:085e: VC 0 -> VS [1, 2], 30 MHz, SuperSpeed 30720 / 1024 B/int.
    let brio = active(BRIO);
    let brio_cap = video_streaming_capabilities(&brio, 0).expect("BRIO VC 0");
    assert_eq!(brio_cap.clock_frequency_hz, 30_000_000);
    assert_eq!(brio_cap.streams.len(), 2);
    assert_eq!(brio_cap.streams[0].vs_interface, 1);
    assert_eq!(brio_cap.streams[1].vs_interface, 2);
    let brio_vs1_alts = match &brio_cap.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        other => panic!("expected BRIO VS1 isoch, got {other:?}"),
    };
    let brio_vs2_alts = match &brio_cap.streams[1].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        other => panic!("expected BRIO VS2 isoch, got {other:?}"),
    };
    assert_eq!(
        brio_vs1_alts
            .iter()
            .filter_map(|a| a.ss_bytes_per_interval)
            .max(),
        Some(30_720)
    );
    assert_eq!(
        brio_vs2_alts
            .iter()
            .filter_map(|a| a.ss_bytes_per_interval)
            .max(),
        Some(1_024)
    );
    assert!(find_frame(&brio_cap.streams[0].uncompressed_frames, *b"YUYV", 800, 600).is_some());
    assert!(find_frame(&brio_cap.streams[0].uncompressed_frames, *b"NV12", 640, 480).is_some());
    assert!(find_frame(&brio_cap.streams[1].uncompressed_frames, *b"GREY", 340, 340).is_some());

    // 5. NexiGo N930W 3443:c803 & 3443:930d: VC 0 -> VS 1, VC 2 -> VS 3, 15 MHz.
    for (raw, expected_rgb_alt, expected_ir_alt) in [
        (NEXIGO_C803, 2400u16, 1280u16),
        (NEXIGO_930D, 2832u16, 1280u16),
    ] {
        let view = active(raw);
        let rgb = video_streaming_capabilities(&view, 0).expect("NexiGo RGB VC 0");
        let ir = video_streaming_capabilities(&view, 2).expect("NexiGo IR VC 2");
        assert_eq!(rgb.clock_frequency_hz, 15_000_000);
        assert_eq!(ir.clock_frequency_hz, 15_000_000);
        let rgb_alts = match &rgb.streams[0].transfer_mode {
            VsTransferMode::Isochronous { alt_settings } => alt_settings,
            other => panic!("expected NexiGo RGB isoch, got {other:?}"),
        };
        let ir_alts = match &ir.streams[0].transfer_mode {
            VsTransferMode::Isochronous { alt_settings } => alt_settings,
            other => panic!("expected NexiGo IR isoch, got {other:?}"),
        };
        assert_eq!(
            rgb_alts.iter().map(|a| a.hs_bytes_per_uframe).max(),
            Some(3072)
        );
        assert_eq!(
            ir_alts.iter().map(|a| a.hs_bytes_per_uframe).max(),
            Some(3072)
        );
        let yuyv = find_frame(&rgb.streams[0].uncompressed_frames, *b"YUYV", 640, 480)
            .expect("NexiGo YUYV 640x480");
        let ir_grey = find_frame(&ir.streams[0].uncompressed_frames, *b"GREY", 640, 360)
            .expect("NexiGo GREY 640x360");
        assert!(ir_grey.is_ms_ir_guid);
        let yuyv_alt = select_hs_isoch_alt(
            rgb_alts,
            hs_uncompressed_bytes_per_uframe(&yuyv).expect("NexiGo YUYV req"),
        )
        .expect("NexiGo RGB alt");
        let ir_alt = select_hs_isoch_alt(
            ir_alts,
            hs_uncompressed_bytes_per_uframe(&ir_grey).expect("NexiGo IR req"),
        )
        .expect("NexiGo IR alt");
        assert_eq!(yuyv_alt.hs_bytes_per_uframe, expected_rgb_alt);
        assert_eq!(ir_alt.hs_bytes_per_uframe, expected_ir_alt);
        assert!(
            u32::from(yuyv_alt.hs_bytes_per_uframe) + u32::from(ir_alt.hs_bytes_per_uframe)
                > USB2_HS_CONSERVATIVE_PAIR_THRESHOLD_BYTES_PER_UFRAME
        );
    }

    // Consistency with video_control_function across every fixture.
    for raw in [ASUS, T480_IR, T480_RGB, BRIO, NEXIGO_C803, NEXIGO_930D] {
        let view = active(raw);
        let caps = all_vc_streaming_capabilities(&view).expect("fixture caps");
        for vc in caps {
            let func = video_control_function(&view, vc.vc_interface).expect("VC func");
            let stream_ifaces: Vec<u8> = vc.streams.iter().map(|s| s.vs_interface).collect();
            assert_eq!(stream_ifaces, func.streaming_interfaces);
        }
    }
}

#[test]
fn hs_uncompressed_bandwidth_formula_matches_uvc_kernel_math_and_rejects_zeros() {
    let make =
        |fourcc: [u8; 4], bpp: u8, width: u16, height: u16, interval: u32| VsUncompressedFrame {
            fourcc,
            is_ms_ir_guid: false,
            bpp,
            width,
            height,
            default_frame_interval_100ns: interval,
        };
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 16, 640, 480, 333_333)),
        Some(2317)
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"NV12", 12, 640, 480, 333_333)),
        Some(1741)
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"GREY", 8, 640, 360, 333_333)),
        Some(877)
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"GREY", 8, 640, 400, 666_666)),
        Some(493)
    );
    // Exact fractional 7.5 fps (1_333_333) does not undercount to 7 fps.
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 16, 640, 480, 1_333_333)),
        Some(589)
    );
    // Clamping >30fps (e.g. 60fps = 166_666) to 30fps matches irlume's 30fps cap,
    // while the default-interval helper preserves the exact faster streaming rate.
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 16, 640, 480, 166_666)),
        Some(2317)
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe_at_default_interval(&make(
            *b"NV12", 12, 640, 480, 250_000
        )),
        Some(2316)
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"NV12", 12, 640, 480, 250_000)),
        Some(1741)
    );
    // Zero dimensions, bpp below format minimum, or zero interval fail closed.
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 16, 0, 480, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 16, 640, 0, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 0, 640, 480, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"NV12", 8, 640, 480, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 12, 640, 480, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"Y16 ", 8, 640, 480, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"GREY", 4, 640, 480, 333_333)),
        None
    );
    assert_eq!(
        hs_uncompressed_bytes_per_uframe(&make(*b"YUYV", 16, 640, 480, 0)),
        None
    );
}

fn synthetic_single_vc_vs(vs_tail: &[u8], alt0_num_endpoints: u8) -> Vec<u8> {
    let mut cfg = Vec::new();
    // Placeholder Configuration descriptor (9 bytes, 2 interfaces, config value 1).
    cfg.extend_from_slice(&[9, 2, 0, 0, 2, 1, 0, 0x80, 50]);
    // VC interface 0, alt 0, 0 endpoints, class 0e:01.
    cfg.extend_from_slice(&[9, 4, 0, 0, 0, 0x0e, 0x01, 0, 0]);
    // VC_HEADER (13 bytes), UVC 1.50, wTotalLength = 13 + 17 + 9 = 39, 15 MHz, 1 stream (VS 1).
    let clock = 15_000_000u32.to_le_bytes();
    cfg.extend_from_slice(&[
        13, 0x24, 0x01, 0x50, 0x01, 39, 0, clock[0], clock[1], clock[2], clock[3], 1, 1,
    ]);
    // Camera Input Terminal id 1 (17 bytes, 2 bytes bmControls).
    cfg.extend_from_slice(&[
        17, 0x24, 0x02, 1, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0,
    ]);
    // Output Terminal id 2 (9 bytes, bSourceID = 1).
    cfg.extend_from_slice(&[9, 0x24, 0x03, 2, 0x01, 0x01, 0, 1, 0]);
    // VS interface 1, alt 0, class 0e:02 + matching VS_INPUT_HEADER naming endpoint 0x81.
    cfg.extend_from_slice(&[9, 4, 1, 0, alt0_num_endpoints, 0x0e, 0x02, 0, 0]);
    cfg.extend_from_slice(&[14, 0x24, 0x01, 1, 14, 0, 0x81, 0, 1, 0, 0, 0, 1, 0]);
    cfg.extend_from_slice(vs_tail);
    let total = u16::try_from(cfg.len())
        .expect("len fits u16")
        .to_le_bytes();
    cfg[2] = total[0];
    cfg[3] = total[1];
    cfg
}

#[test]
fn synthetic_bulk_and_ssp_isoch_companions_parse_accurately() {
    // 1. Bulk VS interface on alt 0 with SuperSpeed companion (0x30).
    let mut bulk_tail = Vec::new();
    // Bulk IN endpoint 0x81, bmAttributes=0x02, wMaxPacketSize=1024.
    bulk_tail.extend_from_slice(&[7, 0x05, 0x81, 0x02, 0x00, 0x04, 0]);
    // SS endpoint companion (0x30), bMaxBurst=15.
    bulk_tail.extend_from_slice(&[6, 0x30, 15, 0, 0, 0]);
    let bulk_cfg = synthetic_single_vc_vs(&bulk_tail, 1);
    let cap = video_streaming_capabilities(&bulk_cfg, 0).expect("Bulk VS parses");
    assert_eq!(cap.uvc_version, 0x0150);
    assert_eq!(cap.clock_frequency_hz, 15_000_000);
    assert_eq!(
        cap.streams[0].transfer_mode,
        VsTransferMode::Bulk {
            endpoint_address: 0x81,
            max_packet_size: 1024,
            ss_max_burst: Some(15),
        }
    );

    // 2. SuperSpeedPlus Isochronous companion (0x30 with bmAttributes bit 7 + 0x31 32-bit dwBytesPerInterval).
    let mut ssp_tail = Vec::new();
    // VS interface 1, alt 1, 1 endpoint.
    ssp_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    // Isoch IN endpoint 0x81, wMaxPacketSize=1024 (1x1024 = 1024).
    ssp_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    // SS companion 0x30: bmAttributes=0x80 (SSP companion follows), wBytesPerInterval=0.
    ssp_tail.extend_from_slice(&[6, 0x30, 15, 0x80, 0, 0]);
    // SSP Isoch companion 0x31: dwBytesPerInterval = 98_304 (0x0001_8000).
    let bpi = 98_304u32.to_le_bytes();
    ssp_tail.extend_from_slice(&[8, 0x31, 0, 0, bpi[0], bpi[1], bpi[2], bpi[3]]);
    let ssp_cfg = synthetic_single_vc_vs(&ssp_tail, 0);
    let ssp_cap = video_streaming_capabilities(&ssp_cfg, 0).expect("SSP Isoch parses");
    assert_eq!(
        ssp_cap.streams[0].transfer_mode,
        VsTransferMode::Isochronous {
            alt_settings: vec![VsIsochAltSetting {
                alt_setting: 1,
                endpoint_address: 0x81,
                b_interval: 1,
                raw_max_packet_size: 1024,
                hs_bytes_per_uframe: 1024,
                ss_bytes_per_interval: Some(98_304),
            }],
        }
    );
}

#[test]
fn malformed_vs_descriptors_fail_closed_without_affecting_extension_units() {
    // Helper to build a single Isoch alt-1 VS tail with custom raw wMaxPacketSize and extra trailing bytes.
    let make_isoch_cfg = |raw_mps: u16, extra: &[u8]| {
        let mut tail = Vec::new();
        tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
        let mps = raw_mps.to_le_bytes();
        tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, mps[0], mps[1], 1]);
        tail.extend_from_slice(extra);
        synthetic_single_vc_vs(&tail, 0)
    };

    // Valid baseline parses.
    assert!(video_streaming_capabilities(&make_isoch_cfg(0x1400, &[]), 0).is_some());
    // Reserved extra_tx == 3 (bits 12..11 == 0b11 -> 0x1800 | 512).
    assert!(video_streaming_capabilities(&make_isoch_cfg(0x1a00, &[]), 0).is_none());
    // base > 1024 (1025 = 0x0401).
    assert!(video_streaming_capabilities(&make_isoch_cfg(0x0401, &[]), 0).is_none());
    // Reserved high bits (raw >> 13 != 0 -> 0x2400).
    assert!(video_streaming_capabilities(&make_isoch_cfg(0x2400, &[]), 0).is_none());
    // Orphan 0x31 right after 0x05 (missing 0x30).
    assert!(
        video_streaming_capabilities(&make_isoch_cfg(0x0400, &[8, 0x31, 0, 0, 0, 1, 0, 0]), 0)
            .is_none()
    );
    // Orphan 0x31 after 0x30 whose bmAttributes bit 7 is 0.
    assert!(video_streaming_capabilities(
        &make_isoch_cfg(0x0400, &[6, 0x30, 0, 0x00, 0, 4, 8, 0x31, 0, 0, 0, 1, 0, 0]),
        0
    )
    .is_none());
    // Orphan 0x30 before any endpoint (right after VS alt 0 interface).
    let orphan_ss = synthetic_single_vc_vs(&[6, 0x30, 0, 0, 0, 0], 0);
    assert!(video_streaming_capabilities(&orphan_ss, 0).is_none());
    // Duplicate (iface=1, alt=1).
    let mut dup_tail = Vec::new();
    dup_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    dup_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    dup_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    dup_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    assert!(video_streaming_capabilities(&synthetic_single_vc_vs(&dup_tail, 0), 0).is_none());
    // Unfulfilled SS companion with bmAttributes bit 7 (expect_ssp=true) at EOF.
    assert!(
        video_streaming_capabilities(&make_isoch_cfg(0x0400, &[6, 0x30, 15, 0x80, 0, 0]), 0)
            .is_none()
    );
    // Unfulfilled SS companion with expect_ssp=true followed by another interface alt.
    assert!(video_streaming_capabilities(
        &make_isoch_cfg(
            0x0400,
            &[
                6, 0x30, 15, 0x80, 0, 0, 9, 4, 1, 2, 1, 0x0e, 0x02, 0, 0, 7, 0x05, 0x81, 0x05,
                0x00, 0x04, 1,
            ]
        ),
        0
    )
    .is_none());
    // Bulk wMaxPacketSize == 0 fails closed.
    assert!(video_streaming_capabilities(
        &synthetic_single_vc_vs(&[7, 0x05, 0x81, 0x02, 0, 0, 0], 1),
        0
    )
    .is_none());
    // Bulk SS companion bMaxBurst > 15 (16) fails closed.
    assert!(video_streaming_capabilities(
        &synthetic_single_vc_vs(
            &[7, 0x05, 0x81, 0x02, 0x00, 0x04, 0, 6, 0x30, 16, 0, 0, 0],
            1
        ),
        0
    )
    .is_none());
    // Two VCs claiming the same VS interface fails closed.
    let mut shared_vs = Vec::new();
    shared_vs.extend_from_slice(&[9, 2, 0, 0, 3, 1, 0, 0x80, 50]);
    let clock = 15_000_000u32.to_le_bytes();
    for vc_iface in [0u8, 2u8] {
        shared_vs.extend_from_slice(&[9, 4, vc_iface, 0, 0, 0x0e, 0x01, 0, 0]);
        shared_vs.extend_from_slice(&[
            13, 0x24, 0x01, 0x50, 0x01, 39, 0, clock[0], clock[1], clock[2], clock[3], 1, 1,
        ]);
        shared_vs.extend_from_slice(&[
            17, 0x24, 0x02, 1, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0,
        ]);
        shared_vs.extend_from_slice(&[9, 0x24, 0x03, 2, 0x01, 0x01, 0, 1, 0]);
    }
    shared_vs.extend_from_slice(&[9, 4, 1, 0, 0, 0x0e, 0x02, 0, 0]);
    shared_vs.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    shared_vs.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    let shared_len = u16::try_from(shared_vs.len()).unwrap().to_le_bytes();
    shared_vs[2] = shared_len[0];
    shared_vs[3] = shared_len[1];
    assert!(all_vc_streaming_capabilities(&shared_vs).is_none());
    // Truncated tail & zero bLength.
    let mut trunc = make_isoch_cfg(0x0400, &[]);
    trunc.pop();
    assert!(video_streaming_capabilities(&trunc, 0).is_none());
    let mut zero_len = make_isoch_cfg(0x0400, &[]);
    zero_len.push(0);
    zero_len.push(0x05);
    assert!(video_streaming_capabilities(&zero_len, 0).is_none());

    // #159 isolation: patching an ASUS VS endpoint to reserved extra_tx==3 makes
    // video_streaming_capabilities fail closed while extension_units_for_interface
    // stays completely unchanged!
    let asus = active(ASUS);
    let xus_before = extension_units_for_interface(&asus, 2);
    assert!(!xus_before.is_empty());
    let mut patched = asus.clone();
    // Find the first VS isoch endpoint (type 0x05, attr&3 == 1) and set reserved extra_tx == 3.
    let mut idx = 0usize;
    let mut mutated = false;
    while idx + 2 <= patched.len() {
        let len = usize::from(patched[idx]);
        if len >= 7 && patched[idx + 1] == 0x05 && (patched[idx + 3] & 0x03) == 0x01 {
            patched[idx + 5] |= 0x18;
            mutated = true;
            break;
        }
        idx += len;
    }
    assert!(mutated, "must mutate a real ASUS isoch endpoint");
    assert!(video_streaming_capabilities(&patched, 0).is_none());
    assert_eq!(extension_units_for_interface(&patched, 2), xus_before);
}

#[test]
fn fuzz_seeds_for_vs_capabilities_exercise_positive_and_negative_paths() {
    let bulk = include_bytes!("../../../../../fuzz/seeds/uvc_illumination/uvc-vs-bulk-ss.bin");
    let ssp = include_bytes!("../../../../../fuzz/seeds/uvc_illumination/uvc-vs-ssp-isoch.bin");
    let reserved =
        include_bytes!("../../../../../fuzz/seeds/uvc_illumination/uvc-vs-reserved-extra-tx.bin");
    let orphan = include_bytes!(
        "../../../../../fuzz/seeds/uvc_illumination/uvc-vs-orphan-ssp-companion.bin"
    );

    assert!(matches!(
        video_streaming_capabilities(bulk, 0)
            .expect("bulk seed parses")
            .streams[0]
            .transfer_mode,
        VsTransferMode::Bulk {
            ss_max_burst: Some(15),
            ..
        }
    ));
    assert!(matches!(
        video_streaming_capabilities(ssp, 0)
            .expect("ssp seed parses")
            .streams[0]
            .transfer_mode,
        VsTransferMode::Isochronous { ref alt_settings }
            if alt_settings.len() == 1 && alt_settings[0].ss_bytes_per_interval == Some(98_304)
    ));
    assert!(video_streaming_capabilities(reserved, 0).is_none());
    assert!(video_streaming_capabilities(orphan, 0).is_none());
}

#[test]
fn truncated_frame_interval_tables_mismatched_input_header_and_binterval_are_enforced() {
    let yuy2_guid: [u8; 16] = [
        b'Y', b'U', b'Y', b'2', 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B,
        0x71,
    ];

    // 1. Truncated VS_FRAME_UNCOMPRESSED (len=26 with bFrameIntervalType=1) and
    //    truncated continuous interval (len=34 with bFrameIntervalType=0) fail closed.
    let mut trunc_uncomp_tail = Vec::new();
    let mut fmt = [0u8; 27];
    fmt[0] = 27;
    fmt[1] = 0x24;
    fmt[2] = 0x04;
    fmt[3] = 1;
    fmt[4] = 1;
    fmt[5..21].copy_from_slice(&yuy2_guid);
    fmt[21] = 16;
    trunc_uncomp_tail.extend_from_slice(&fmt);
    let mut bad_fr = [0u8; 26];
    bad_fr[0] = 26;
    bad_fr[1] = 0x24;
    bad_fr[2] = 0x05;
    bad_fr[3] = 1;
    bad_fr[5..7].copy_from_slice(&640u16.to_le_bytes());
    bad_fr[7..9].copy_from_slice(&480u16.to_le_bytes());
    bad_fr[21..25].copy_from_slice(&333_333u32.to_le_bytes());
    bad_fr[25] = 1; // declares 1 discrete interval (requires 30 bytes), truncated at 26!
    trunc_uncomp_tail.extend_from_slice(&bad_fr);
    trunc_uncomp_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    trunc_uncomp_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    assert!(
        video_streaming_capabilities(&synthetic_single_vc_vs(&trunc_uncomp_tail, 0), 0).is_none()
    );

    let mut trunc_cont_tail = Vec::new();
    trunc_cont_tail.extend_from_slice(&fmt);
    let mut bad_cont = [0u8; 34];
    bad_cont[0] = 34;
    bad_cont[1] = 0x24;
    bad_cont[2] = 0x05;
    bad_cont[3] = 1;
    bad_cont[5..7].copy_from_slice(&640u16.to_le_bytes());
    bad_cont[7..9].copy_from_slice(&480u16.to_le_bytes());
    bad_cont[21..25].copy_from_slice(&333_333u32.to_le_bytes());
    bad_cont[25] = 0; // continuous requires 38 bytes, truncated at 34!
    trunc_cont_tail.extend_from_slice(&bad_cont);
    trunc_cont_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    trunc_cont_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    assert!(
        video_streaming_capabilities(&synthetic_single_vc_vs(&trunc_cont_tail, 0), 0).is_none()
    );

    // 2. Truncated VS_FRAME_FRAME_BASED (bFrameIntervalType at offset 21 = 1, len=26 < 30).
    let mut trunc_fb_tail = Vec::new();
    let mut fb_fmt = [0u8; 28];
    fb_fmt[0] = 28;
    fb_fmt[1] = 0x24;
    fb_fmt[2] = 0x10;
    fb_fmt[3] = 1;
    fb_fmt[4] = 1;
    fb_fmt[5..21].copy_from_slice(&yuy2_guid);
    fb_fmt[21] = 16;
    trunc_fb_tail.extend_from_slice(&fb_fmt);
    let mut bad_fb_fr = [0u8; 26];
    bad_fb_fr[0] = 26;
    bad_fb_fr[1] = 0x24;
    bad_fb_fr[2] = 0x11;
    bad_fb_fr[3] = 1;
    bad_fb_fr[5..7].copy_from_slice(&640u16.to_le_bytes());
    bad_fb_fr[7..9].copy_from_slice(&480u16.to_le_bytes());
    bad_fb_fr[17..21].copy_from_slice(&333_333u32.to_le_bytes());
    bad_fb_fr[21] = 1; // declares 1 discrete interval (requires 30 bytes), truncated at 26!
    trunc_fb_tail.extend_from_slice(&bad_fb_fr);
    trunc_fb_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    trunc_fb_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    assert!(video_streaming_capabilities(&synthetic_single_vc_vs(&trunc_fb_tail, 0), 0).is_none());

    // 3. Mismatched VS_INPUT_HEADER endpoint (header names 0x81, alt 1 only declares 0x82).
    let mut mismatch_tail = Vec::new();
    mismatch_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    mismatch_tail.extend_from_slice(&[7, 0x05, 0x82, 0x05, 0x00, 0x04, 1]);
    assert!(
        video_streaming_capabilities(&synthetic_single_vc_vs(&mismatch_tail, 0), 0).is_none(),
        "endpoint address differing from VS_INPUT_HEADER must fail closed"
    );

    // 4. Paired bInterval test: changing only bInterval from 1 to 2 excludes the
    //    alternate from High-Speed per-uframe selection while preserving bInterval=1.
    let make_binterval_cap = |b_interval: u8| {
        let mut tail = Vec::new();
        tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
        tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, b_interval]);
        video_streaming_capabilities(&synthetic_single_vc_vs(&tail, 0), 0)
            .expect("valid bInterval parses")
    };
    let cap_i1 = make_binterval_cap(1);
    let cap_i2 = make_binterval_cap(2);
    let alts_i1 = match &cap_i1.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        _ => panic!("expected isoch"),
    };
    let alts_i2 = match &cap_i2.streams[0].transfer_mode {
        VsTransferMode::Isochronous { alt_settings } => alt_settings,
        _ => panic!("expected isoch"),
    };
    assert_eq!(alts_i1[0].b_interval, 1);
    assert_eq!(alts_i2[0].b_interval, 2);
    assert_eq!(
        select_hs_isoch_alt(alts_i1, 877).map(|a| a.hs_bytes_per_uframe),
        Some(1024)
    );
    assert_eq!(
        select_hs_isoch_alt(alts_i2, 877),
        None,
        "bInterval=2 endpoint must not be selected as full per-uframe HS capacity"
    );

    // 5. Paired truncated VS_INPUT_HEADER control table test: bNumFormats=1 and
    //    bControlSize=1 requires 14 bytes; removing only the control byte and
    //    adjusting bLength to 13 fails closed while 14 parses cleanly.
    let mut valid_hdr = synthetic_single_vc_vs(
        &[
            9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0, // VS 1 alt 1
            7, 0x05, 0x81, 0x05, 0x00, 0x04, 1, // isoc IN 0x81
        ],
        0,
    );
    assert!(video_streaming_capabilities(&valid_hdr, 0).is_some());
    let hdr_pos = valid_hdr
        .windows(7)
        .position(|w| w == [14, 0x24, 0x01, 1, 14, 0, 0x81])
        .expect("VS_INPUT_HEADER in synthetic descriptor");
    valid_hdr[hdr_pos] = 13; // bLength = 13 (< 13 + 1 * 1)
    valid_hdr.remove(hdr_pos + 13); // drop the single bmaControls byte
    let new_total = u16::try_from(valid_hdr.len() - 18).unwrap().to_le_bytes();
    valid_hdr[20] = new_total[0];
    valid_hdr[21] = new_total[1];
    assert!(
        video_streaming_capabilities(&valid_hdr, 0).is_none(),
        "truncated VS_INPUT_HEADER control table must fail closed"
    );

    // 6. Standard Y16/Y10/Y12 uncompressed GUIDs, MJPEG flag, and unmapped-format flag.
    let make_std_guid = |fourcc: [u8; 4]| -> [u8; 16] {
        [
            fourcc[0], fourcc[1], fourcc[2], fourcc[3], 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00,
            0xAA, 0x00, 0x38, 0x9B, 0x71,
        ]
    };
    let mut fmt_tail = Vec::new();
    for (idx, (fourcc, bpp)) in [(*b"Y16 ", 16u8), (*b"Y10 ", 16), (*b"Y12 ", 16)]
        .into_iter()
        .enumerate()
    {
        let mut f = [0u8; 27];
        f[0] = 27;
        f[1] = 0x24;
        f[2] = 0x04;
        f[3] = (idx + 1) as u8;
        f[4] = 1;
        f[5..21].copy_from_slice(&make_std_guid(fourcc));
        f[21] = bpp;
        fmt_tail.extend_from_slice(&f);
        let mut fr = [0u8; 30];
        fr[0] = 30;
        fr[1] = 0x24;
        fr[2] = 0x05;
        fr[3] = 1;
        fr[5..7].copy_from_slice(&640u16.to_le_bytes());
        fr[7..9].copy_from_slice(&400u16.to_le_bytes());
        fr[21..25].copy_from_slice(&333_333u32.to_le_bytes());
        fr[25] = 1;
        fr[26..30].copy_from_slice(&333_333u32.to_le_bytes());
        fmt_tail.extend_from_slice(&fr);
    }
    // Add VS_FORMAT_MJPEG (len=11).
    fmt_tail.extend_from_slice(&[11, 0x24, 0x06, 4, 1, 1, 1, 0, 0, 0, 0]);
    fmt_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    fmt_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    let cap_fmt = video_streaming_capabilities(&synthetic_single_vc_vs(&fmt_tail, 0), 0)
        .expect("Y16/Y10/Y12 + MJPEG parses");
    let vs = &cap_fmt.streams[0];
    let fourccs: Vec<[u8; 4]> = vs.uncompressed_frames.iter().map(|f| f.fourcc).collect();
    assert_eq!(fourccs, vec![*b"Y16 ", *b"Y10 ", *b"Y12 "]);
    assert!(vs.has_mjpeg_format);
    assert!(!vs.has_unmapped_format);

    // An unknown uncompressed GUID sets has_unmapped_format = true.
    let mut unmapped_tail = Vec::new();
    let mut uf = [0u8; 27];
    uf[0] = 27;
    uf[1] = 0x24;
    uf[2] = 0x04;
    uf[3] = 1;
    uf[4] = 1;
    uf[5..21].copy_from_slice(&make_std_guid(*b"ZZ99"));
    uf[21] = 16;
    unmapped_tail.extend_from_slice(&uf);
    unmapped_tail.extend_from_slice(&[9, 4, 1, 1, 1, 0x0e, 0x02, 0, 0]);
    unmapped_tail.extend_from_slice(&[7, 0x05, 0x81, 0x05, 0x00, 0x04, 1]);
    let cap_unmapped = video_streaming_capabilities(&synthetic_single_vc_vs(&unmapped_tail, 0), 0)
        .expect("unmapped format descriptor parses");
    assert!(cap_unmapped.streams[0].has_unmapped_format);
}
