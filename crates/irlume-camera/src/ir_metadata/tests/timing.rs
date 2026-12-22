// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Unit tests for UVC `PTS`/`SCR`/`FID` header extraction, overflow-free
//! wrap-safe deltas, and `UvcClockTelemetry` (FAQ 2.12 and 2.23).

use super::super::*;

fn packet_with_host_and_clocks(
    host_ns: u64,
    host_sof: u16,
    flags: u8,
    pts: Option<u32>,
    scr: Option<[u8; 6]>,
    extra: &[u8],
) -> Vec<u8> {
    let standard = usize::from(flags & 0x04 != 0) * 4 + usize::from(flags & 0x08 != 0) * 6;
    let mut block = Vec::with_capacity(12 + standard + extra.len());
    block.extend_from_slice(&host_ns.to_le_bytes());
    block.extend_from_slice(&host_sof.to_le_bytes());
    block.push(u8::try_from(2 + standard + extra.len()).expect("header fits u8"));
    block.push(flags);
    if flags & 0x04 != 0 {
        block.extend_from_slice(&pts.unwrap_or(0).to_le_bytes());
    }
    if flags & 0x08 != 0 {
        block.extend_from_slice(&scr.unwrap_or([0; 6]));
    }
    block.extend_from_slice(extra);
    block
}

fn encode_scr(stc: u32, sof_and_reserved: u16) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0..4].copy_from_slice(&stc.to_le_bytes());
    out[4..6].copy_from_slice(&sof_and_reserved.to_le_bytes());
    out
}

fn illum_item(lit: bool) -> Vec<u8> {
    let mut item = vec![6, 0, 0, 0, 16, 0, 0, 0];
    item.extend_from_slice(&u32::from(lit).to_le_bytes());
    item.extend_from_slice(&[0; 4]);
    item
}

fn stats_item(exposure_100ns: u64, iso: u32, fps_num: u32, fps_den: u32) -> Vec<u8> {
    let mut item = vec![0u8; 80];
    item[0..4].copy_from_slice(&3u32.to_le_bytes());
    item[4..8].copy_from_slice(&80u32.to_le_bytes());
    item[8..12].copy_from_slice(&0x0000_0405u32.to_le_bytes());
    item[16..24].copy_from_slice(&exposure_100ns.to_le_bytes());
    item[36..40].copy_from_slice(&iso.to_le_bytes());
    item[72..80].copy_from_slice(&((u64::from(fps_num) << 32) | u64::from(fps_den)).to_le_bytes());
    item
}

fn sample(
    fid: u8,
    pts: Option<u32>,
    host_ns: u64,
    host_sof: u16,
    scr_stc: Option<u32>,
    scr_sof: Option<u16>,
    scr_reserved_nonzero: bool,
) -> UvcTimingSample {
    UvcTimingSample {
        fid,
        pts,
        host_ns,
        host_sof,
        scr_stc,
        scr_sof,
        scr_reserved_nonzero,
    }
}

#[test]
fn parse_uvc_timing_sample_extracts_seeds_and_first_valid_scr_packet() {
    let uvch_only =
        include_bytes!("../../../../../fuzz/seeds/uvc_illumination/uvch-pts-scr-only.bin");
    assert_eq!(
        parse_frame_metadata(uvch_only),
        Some(ParsedFrameMetadata {
            illumination: None,
            capture_stats: None,
        })
    );
    assert_eq!(
        parse_uvc_timing_sample(uvch_only),
        Some(UvcTimingSample {
            fid: 0,
            pts: Some(1_500_000),
            host_ns: 1_000_000_000,
            host_sof: 505,
            scr_stc: Some(1_800_000),
            scr_sof: Some(500),
            scr_reserved_nonzero: false,
        })
    );

    let dual_wrap =
        include_bytes!("../../../../../fuzz/seeds/uvc_illumination/pts-stc-dual-wrap.bin");
    assert_eq!(
        parse_frame_metadata(dual_wrap),
        Some(ParsedFrameMetadata {
            illumination: None,
            capture_stats: None,
        })
    );
    assert_eq!(
        parse_uvc_timing_sample(dual_wrap),
        Some(UvcTimingSample {
            fid: 1,
            pts: Some(14_850_000),
            host_ns: 2_000_000_000,
            host_sof: 2047,
            scr_stc: Some(150_000),
            scr_sof: Some(2046),
            scr_reserved_nonzero: false,
        })
    );

    let matching_pts =
        include_bytes!("../../../../../fuzz/seeds/uvc_illumination/matching-pts-advancing-scr-lit");
    assert_eq!(
        parse_frame_metadata(matching_pts).and_then(|m| m.illumination),
        Some(Illumination::Lit)
    );
    assert_eq!(
        parse_uvc_timing_sample(matching_pts),
        Some(UvcTimingSample {
            fid: 0,
            pts: Some(100),
            host_ns: 924_485_039_416,
            host_sof: 817,
            scr_stc: Some(1),
            scr_sof: Some(0),
            scr_reserved_nonzero: false,
        })
    );

    // Packet 1 has no SCR; packet 2 carries the first valid SCR and becomes the anchor.
    let mut deferred_scr =
        packet_with_host_and_clocks(100, 0xF800 | 10, 0x84 | 1, Some(500), None, &[]);
    deferred_scr.extend(packet_with_host_and_clocks(
        200,
        0xE000 | 12,
        0x8e | 1,
        Some(500),
        Some(encode_scr(600, 11)),
        &[],
    ));
    assert_eq!(
        parse_uvc_timing_sample(&deferred_scr),
        Some(UvcTimingSample {
            fid: 1,
            pts: Some(500),
            host_ns: 200,
            host_sof: 12,
            scr_stc: Some(600),
            scr_sof: Some(11),
            scr_reserved_nonzero: false,
        })
    );

    // No SCR in any packet falls back to packet 1's host_ns and 11-bit host_sof.
    let mut no_scr = packet_with_host_and_clocks(333, 0xF800 | 42, 0x84, Some(900), None, &[]);
    no_scr.extend(packet_with_host_and_clocks(
        444,
        0x0043,
        0x86,
        Some(900),
        None,
        &[],
    ));
    assert_eq!(
        parse_uvc_timing_sample(&no_scr),
        Some(UvcTimingSample {
            fid: 0,
            pts: Some(900),
            host_ns: 333,
            host_sof: 42,
            scr_stc: None,
            scr_sof: None,
            scr_reserved_nonzero: false,
        })
    );
}

#[test]
fn parse_uvc_timing_sample_rejects_empty_and_malformed_frames() {
    assert_eq!(parse_uvc_timing_sample(&[]), None);

    // Shipping cameras such as Logitech BRIO emit EOH=0 (`missing-eoh-lit`) and
    // shift PTS mid-frame (`conflicting-pts-lit`); only STI remains malformed.
    let no_eoh = parse_uvc_timing_sample(include_bytes!(
        "../../../../../fuzz/seeds/uvc_illumination/missing-eoh-lit"
    ))
    .expect("EOH=0 frame is accepted");
    assert_eq!(no_eoh.fid, 0);
    assert_eq!(no_eoh.pts, Some(100));
    assert_eq!(
        parse_uvc_timing_sample(include_bytes!(
            "../../../../../fuzz/seeds/uvc_illumination/sti-still-image-lit"
        )),
        None
    );
    let shifted_pts = parse_uvc_timing_sample(include_bytes!(
        "../../../../../fuzz/seeds/uvc_illumination/conflicting-pts-lit"
    ))
    .expect("intra-frame PTS shift keeps frame while invalidating pts");
    assert_eq!(shifted_pts.fid, 0);
    assert_eq!(shifted_pts.pts, None);

    // length < 2
    let mut short_len = vec![0u8; 12];
    short_len[10] = 1;
    short_len[11] = 0x80;
    assert_eq!(parse_uvc_timing_sample(&short_len), None);

    // ERR bit set
    let err_pkt = packet_with_host_and_clocks(1, 1, 0x80 | 0x40, None, None, &[]);
    assert_eq!(parse_uvc_timing_sample(&err_pkt), None);

    // Conflicting FID
    let mut bad_fid = packet_with_host_and_clocks(1, 1, 0x80, None, None, &[]);
    bad_fid.extend(packet_with_host_and_clocks(2, 2, 0x81, None, None, &[]));
    assert_eq!(parse_uvc_timing_sample(&bad_fid), None);

    // Continuation after EOF
    let mut post_eof = packet_with_host_and_clocks(1, 1, 0x82, None, None, &[]);
    post_eof.extend(packet_with_host_and_clocks(2, 2, 0x80, None, None, &[]));
    assert_eq!(parse_uvc_timing_sample(&post_eof), None);

    // Truncated header / body / SCR
    let good = packet_with_host_and_clocks(10, 20, 0x8c, Some(100), Some(encode_scr(200, 19)), &[]);
    for cut in 1..good.len() {
        assert_eq!(parse_uvc_timing_sample(&good[..cut]), None, "cut={cut}");
    }
    let mut short_scr = good.clone();
    short_scr[10] = 11; // claims PTS+SCR (12 bytes) in only 11
    short_scr.pop();
    assert_eq!(parse_uvc_timing_sample(&short_scr), None);
}

#[test]
fn uvch_and_telemetry_handle_eoh_zero_and_sticky_pts_shifts() {
    // UVCH carries camera bHeaderLength=28 even after uvcvideo strips the 16 B
    // vendor extension; test EOH=0 and sticky `None -> 100 -> 200 -> 100` PTS.
    let mut uvch = Vec::new();
    // Packet 0: EOH=0, FID=1, no PTS/SCR, claimed vendor len=18 (0 B copied in UVCH).
    uvch.extend_from_slice(&1_000_000u64.to_le_bytes());
    uvch.extend_from_slice(&10u16.to_le_bytes());
    uvch.push(18);
    uvch.push(0x01);
    for (host_ns, host_sof, flags, pts, stc, scr_sof) in [
        (2_000_000u64, 15u16, 0x0du8, 100u32, 300_000u32, 12u16),
        (3_000_000, 16, 0x0d, 200, 330_000, 13),
        (4_000_000, 17, 0x1f, 100, 360_000, 14),
    ] {
        uvch.extend_from_slice(&host_ns.to_le_bytes());
        uvch.extend_from_slice(&host_sof.to_le_bytes());
        uvch.push(28); // bHeaderLength includes 16 B stripped by uvcvideo
        uvch.push(flags);
        uvch.extend_from_slice(&pts.to_le_bytes());
        uvch.extend_from_slice(&encode_scr(stc, scr_sof));
    }
    let shifted_uvch = parse_uvch_timing_sample(&uvch).expect("UVCH EOH=0 + PTS shift");
    assert_eq!(
        shifted_uvch,
        UvcTimingSample {
            fid: 1,
            pts: None,
            host_ns: 2_000_000,
            host_sof: 15,
            scr_stc: Some(300_000),
            scr_sof: Some(12),
            scr_reserved_nonzero: false,
        }
    );

    // UvcClockTelemetry clears device_delay_ns on pts=None without latching
    // pts_wrap on a later low PTS, while FID and SCR transport/slope continue.
    let mut telemetry = UvcClockTelemetry::new(30_000_000);
    telemetry.observe(UvcTimingSample {
        fid: 0,
        pts: Some(29_500_000),
        host_ns: 1_000_000,
        host_sof: 10,
        scr_stc: Some(29_800_000),
        scr_sof: Some(8),
        scr_reserved_nonzero: false,
    });
    assert!(telemetry.snapshot().device_delay_ns.is_some());
    telemetry.observe(shifted_uvch);
    let mid = telemetry.snapshot();
    assert_eq!(mid.device_delay_ns, None);
    assert_eq!(mid.transport_delay_ms, Some(3));
    assert_eq!(mid.fid_alternations, 1);
    assert_eq!(mid.accum_sof_ms, 4);
    telemetry.observe(UvcTimingSample {
        fid: 0,
        pts: Some(100_000),
        host_ns: 35_000_000,
        host_sof: 48,
        scr_stc: Some(1_290_000),
        scr_sof: Some(45),
        scr_reserved_nonzero: false,
    });
    let after = telemetry.snapshot();
    assert_eq!(after.pts_wrap, None);
    assert_eq!(after.fid_alternations, 2);
    assert_eq!(after.accum_sof_ms, 37);
}

#[test]
fn scr_reserved_bits_nonzero_invalidates_only_scr_and_preserves_metadata() {
    // Dedicated seed fixture with SCR[47:43] != 0 and valid FrameIllumination::Lit.
    let seed =
        include_bytes!("../../../../../fuzz/seeds/uvc_illumination/scr-reserved-bits-nonzero.bin");
    assert_eq!(
        parse_frame_metadata(seed),
        Some(ParsedFrameMetadata {
            illumination: Some(Illumination::Lit),
            capture_stats: None,
        })
    );
    assert_eq!(
        parse_uvc_timing_sample(seed),
        Some(UvcTimingSample {
            fid: 1,
            pts: Some(2_115_448),
            host_ns: 924_485_039_416,
            host_sof: 817,
            scr_stc: None,
            scr_sof: None,
            scr_reserved_nonzero: true,
        })
    );

    // Every individual reserved bit in SCR[47:43] (0x0800..=0x8000) must invalidate
    // ONLY scr_stc/scr_sof while preserving both Illumination and CaptureStats.
    let mut items = stats_item(40_000, 400, 30, 1);
    items.extend(illum_item(true));
    let expected_meta = ParsedFrameMetadata {
        illumination: Some(Illumination::Lit),
        capture_stats: Some(FrameCaptureStats {
            exposure_time_100ns: Some(40_000),
            iso_speed: Some(400),
            sensor_framerate_num: Some(30),
            sensor_framerate_den: Some(1),
        }),
    };
    for bit in 11..16u16 {
        let scr_hi = (1u16 << bit) | 500;
        let frame = packet_with_host_and_clocks(
            5_000,
            502,
            0x8d,
            Some(123_456),
            Some(encode_scr(234_567, scr_hi)),
            &items,
        );
        assert_eq!(
            parse_frame_metadata(&frame),
            Some(expected_meta),
            "bit {bit} must not break FrameIllumination or CaptureStats"
        );
        assert_eq!(
            parse_uvc_timing_sample(&frame),
            Some(UvcTimingSample {
                fid: 1,
                pts: Some(123_456),
                host_ns: 5_000,
                host_sof: 502,
                scr_stc: None,
                scr_sof: None,
                scr_reserved_nonzero: true,
            }),
            "bit {bit} must invalidate only SCR fields"
        );
    }

    // Multi-packet advancing-SCR frame where packet 2 has reserved SCR bits set:
    // parse_frame_metadata still passes (#1606), while SCR timing fails closed.
    let item = illum_item(true);
    let mut multi = packet_with_host_and_clocks(
        1_000,
        10,
        0x8c,
        Some(777),
        Some(encode_scr(800, 9)),
        &item[..8],
    );
    multi.extend(packet_with_host_and_clocks(
        2_000,
        11,
        0x8e,
        Some(777),
        Some(encode_scr(900, 0x0800 | 10)),
        &item[8..],
    ));
    assert_eq!(
        parse_frame_metadata(&multi),
        Some(ParsedFrameMetadata {
            illumination: Some(Illumination::Lit),
            capture_stats: None,
        })
    );
    assert_eq!(
        parse_uvc_timing_sample(&multi),
        Some(UvcTimingSample {
            fid: 0,
            pts: Some(777),
            host_ns: 1_000,
            host_sof: 10,
            scr_stc: None,
            scr_sof: None,
            scr_reserved_nonzero: true,
        })
    );
}

#[test]
fn wrap_delta_handles_all_moduli_and_rejects_invalid_inputs() {
    let u32_mod = 1u64 << 32;
    assert_eq!(wrap_delta(0, u32::MAX, u32_mod), Some(1));
    assert_eq!(wrap_delta(u32::MAX, 0, u32_mod), Some(-1));
    assert_eq!(wrap_delta(1u32 << 31, 0, u32_mod), Some(1i64 << 31));
    assert_eq!(wrap_delta(0, 1u32 << 31, u32_mod), Some(-(1i64 << 31)));
    assert_eq!(wrap_delta(u32::MAX, u32::MAX, u32_mod), Some(0));

    // dwClockFrequency (15 MHz) wrap
    assert_eq!(wrap_delta(10, 14_999_990, 15_000_000), Some(20));
    assert_eq!(wrap_delta(14_999_990, 10, 15_000_000), Some(-20));
    assert_eq!(wrap_delta(7_500_000, 0, 15_000_000), Some(7_500_000));
    assert_eq!(wrap_delta(0, 7_500_000, 15_000_000), Some(-7_500_000));

    // 11-bit USB SOF (2048) wrap
    assert_eq!(wrap_delta(5, 2045, 2048), Some(8));
    assert_eq!(wrap_delta(2045, 5, 2048), Some(-8));
    assert_eq!(wrap_delta(1024, 0, 2048), Some(1024));
    assert_eq!(wrap_delta(0, 1024, 2048), Some(-1024));

    // Odd and minimum moduli
    assert_eq!(wrap_delta(1, 4, 5), Some(2));
    assert_eq!(wrap_delta(4, 1, 5), Some(-2));
    assert_eq!(wrap_delta(2, 0, 5), Some(2));
    assert_eq!(wrap_delta(0, 2, 5), Some(-2));
    assert_eq!(wrap_delta(1, 0, 2), Some(1));
    assert_eq!(wrap_delta(0, 1, 2), Some(-1));

    // Out-of-range moduli and values
    assert_eq!(wrap_delta(0, 0, 0), None);
    assert_eq!(wrap_delta(0, 0, 1), None);
    assert_eq!(wrap_delta(0, 0, (1u64 << 32) + 1), None);
    assert_eq!(wrap_delta(2048, 0, 2048), None);
    assert_eq!(wrap_delta(0, 2048, 2048), None);
    assert_eq!(wrap_delta(15_000_000, 10, 15_000_000), None);
}

#[test]
fn clock_telemetry_independent_faq_2_23_dual_wrap_latch_and_unlatch() {
    let clk = 15_000_000u32;
    let mut tel = UvcClockTelemetry::new(clk);

    // Just below 0.9 * clk (13_499_999 -> 100) must NOT latch.
    tel.observe(sample(
        0,
        Some(13_499_999),
        0,
        0,
        Some(13_499_999),
        Some(0),
        false,
    ));
    tel.observe(sample(1, Some(100), 0, 33, Some(100), Some(33), false));
    let snap = tel.snapshot();
    assert_eq!(snap.pts_wrap, None);
    assert_eq!(snap.stc_wrap, None);

    // 0.9 * clk -> 0.1 * clk (exact 1_500_000 is outside [0, 0.1 * clk)) must NOT latch.
    tel.observe(sample(
        0,
        Some(13_500_000),
        0,
        66,
        Some(13_500_000),
        Some(66),
        false,
    ));
    tel.observe(sample(
        1,
        Some(1_500_000),
        0,
        99,
        Some(1_500_000),
        Some(99),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.pts_wrap, None);
    assert_eq!(snap.stc_wrap, None);

    // Latch ONLY stc_wrap (STC wraps 14_850_000 -> 150_000 while PTS stays 14_850_000).
    tel.observe(sample(
        0,
        Some(14_550_000),
        0,
        100,
        Some(14_850_000),
        Some(100),
        false,
    ));
    tel.observe(sample(
        1,
        Some(14_850_000),
        0,
        120,
        Some(150_000),
        Some(120),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.pts_wrap, None, "pts has not wrapped yet");
    assert_eq!(snap.stc_wrap, Some(u64::from(clk)), "stc wrapped at clk");
    // Active modulus uses latched clk when both pts and scr_stc < clk:
    // wrap_delta(150_000, 14_850_000, 15_000_000) = +300_000 ticks = +20_000_000 ns.
    assert_eq!(snap.device_delay_ns, Some(20_000_000));

    // Next frame: PTS wraps 14_850_000 -> 150_000 -> pts_wrap latches too!
    tel.observe(sample(
        0,
        Some(150_000),
        0,
        140,
        Some(450_000),
        Some(140),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.pts_wrap, Some(u64::from(clk)));
    assert_eq!(snap.stc_wrap, Some(u64::from(clk)));
    assert_eq!(snap.device_delay_ns, Some(20_000_000));

    // Later STC >= clk unlatches ONLY stc_wrap; pts_wrap stays latched independently.
    tel.observe(sample(
        1,
        Some(450_000),
        0,
        160,
        Some(15_000_000),
        Some(160),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.pts_wrap, Some(u64::from(clk)));
    assert_eq!(snap.stc_wrap, None);

    // Later PTS >= clk unlatches pts_wrap too.
    tel.observe(sample(
        0,
        Some(15_000_000),
        0,
        180,
        Some(15_300_000),
        Some(180),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.pts_wrap, None);
    assert_eq!(snap.stc_wrap, None);
    assert_eq!(snap.device_delay_ns, Some(20_000_000));

    // clock_frequency_hz < 10 never latches; == 10 latches 9 -> 0.
    let mut small = UvcClockTelemetry::new(9);
    small.observe(sample(0, Some(8), 0, 0, Some(8), Some(0), false));
    small.observe(sample(1, Some(0), 0, 10, Some(0), Some(10), false));
    assert_eq!(small.snapshot().pts_wrap, None);
    assert_eq!(small.snapshot().stc_wrap, None);

    let mut ten = UvcClockTelemetry::new(10);
    ten.observe(sample(0, Some(9), 0, 0, Some(9), Some(0), false));
    ten.observe(sample(1, Some(0), 0, 10, Some(0), Some(10), false));
    assert_eq!(ten.snapshot().pts_wrap, Some(10));
    assert_eq!(ten.snapshot().stc_wrap, Some(10));
}

#[test]
fn clock_telemetry_device_and_transport_delay_bounds() {
    let clk = 15_000_000u32;
    let mut tel = UvcClockTelemetry::new(clk);

    // Exact +500 ms device delay and +500 ms transport delay accepted.
    tel.observe(sample(
        0,
        Some(1_000_000),
        0,
        600,
        Some(1_000_000 + 7_500_000),
        Some(100),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.device_delay_ns, Some(500_000_000));
    assert_eq!(snap.transport_delay_ms, Some(500));

    // +500 ms + 1 tick (+500_000_066 ns) and +501 ms transport rejected.
    tel.observe(sample(
        1,
        Some(1_000_000),
        0,
        601,
        Some(1_000_000 + 7_500_001),
        Some(100),
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.device_delay_ns, None);
    assert_eq!(snap.transport_delay_ms, None);

    // Exact -50 ms device delay and -50 ms transport delay accepted (across 2048 wrap).
    tel.observe(sample(
        0,
        Some(2_000_000),
        0,
        2008,
        Some(2_000_000 - 750_000),
        Some(10), // wrap_delta(2008, 10, 2048) = -50
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.device_delay_ns, Some(-50_000_000));
    assert_eq!(snap.transport_delay_ms, Some(-50));

    // -50 ms - 1 tick and -51 ms transport rejected.
    tel.observe(sample(
        1,
        Some(2_000_000),
        0,
        2007,
        Some(2_000_000 - 750_001),
        Some(10), // wrap_delta(2007, 10, 2048) = -51
        false,
    ));
    let snap = tel.snapshot();
    assert_eq!(snap.device_delay_ns, None);
    assert_eq!(snap.transport_delay_ms, None);

    // Positive transport delay across 2048 SOF boundary.
    tel.observe(sample(0, Some(100), 0, 2, Some(100), Some(2046), false));
    assert_eq!(tel.snapshot().device_delay_ns, Some(0));
    assert_eq!(tel.snapshot().transport_delay_ms, Some(4));

    // Unknown clock frequency (0) keeps device_delay_ns None, transport_delay_ms Some.
    let mut unknown = UvcClockTelemetry::new(0);
    unknown.observe(sample(0, Some(100), 0, 20, Some(200), Some(15), false));
    assert_eq!(unknown.snapshot().device_delay_ns, None);
    assert_eq!(unknown.snapshot().transport_delay_ms, Some(5));
}

#[test]
fn clock_telemetry_faq_2_12_slave_ratio_and_anchor_resets() {
    let clk = 15_000_000u32;

    // Helper: drive steady clock with given ticks_per_ms across `steps` frames.
    let drive = |ticks_per_ms: u32, step_ms: &[u16]| -> UvcClockTelemetrySnapshot {
        let mut tel = UvcClockTelemetry::new(clk);
        let mut stc = 0u32;
        let mut sof = 1900u16; // crosses 2048 boundary during accumulation
        tel.observe(sample(0, Some(stc), 0, sof, Some(stc), Some(sof), false));
        for (idx, &dt) in step_ms.iter().enumerate() {
            stc = stc.wrapping_add(ticks_per_ms.wrapping_mul(u32::from(dt)));
            sof = (sof + dt) & 0x07FF;
            tel.observe(sample(
                ((idx + 1) & 1) as u8,
                Some(stc),
                0,
                sof,
                Some(stc),
                Some(sof),
                false,
            ));
        }
        tel.snapshot()
    };

    // 1999 ms -> still None!
    let mut steps_1999 = vec![100u16; 19];
    steps_1999.push(99);
    let snap_1999 = drive(15_000, &steps_1999);
    assert_eq!(snap_1999.accum_sof_ms, 1999);
    assert_eq!(snap_1999.clock_slave_ratio, None);
    assert!(!snap_1999.clock_slope_out_of_range);

    // 2000 ms at exact 1.00 ratio -> Some(1.0), in range.
    let steps_2000 = vec![100u16; 20];
    let snap_100 = drive(15_000, &steps_2000);
    assert_eq!(snap_100.accum_sof_ms, 2000);
    assert_eq!(snap_100.clock_slave_ratio, Some(1.0));
    assert!(!snap_100.clock_slope_out_of_range);

    // Exact boundary ratios 0.80 and 1.20 are in range.
    let snap_080 = drive(12_000, &steps_2000);
    assert_eq!(snap_080.clock_slave_ratio, Some(0.8));
    assert!(!snap_080.clock_slope_out_of_range);

    let snap_120 = drive(18_000, &steps_2000);
    assert_eq!(snap_120.clock_slave_ratio, Some(1.2));
    assert!(!snap_120.clock_slope_out_of_range);

    // Out-of-range ratios 0.79 (11_850 ticks/ms) and 1.21 (18_150 ticks/ms) flagged!
    let snap_079 = drive(11_850, &steps_2000);
    assert!((snap_079.clock_slave_ratio.unwrap() - 0.79).abs() < 1e-12);
    assert!(snap_079.clock_slope_out_of_range);

    let snap_121 = drive(18_150, &steps_2000);
    assert!((snap_121.clock_slave_ratio.unwrap() - 1.21).abs() < 1e-12);
    assert!(snap_121.clock_slope_out_of_range);

    // Frozen STC (0 ticks/ms) accumulates SOF ms and flags out-of-range ratio 0.0.
    let snap_frozen = drive(0, &steps_2000);
    assert_eq!(snap_frozen.clock_slave_ratio, Some(0.0));
    assert!(snap_frozen.clock_slope_out_of_range);

    // Anchor reset on gap > 500 ms, backward jump, and invalid SCR does not poison ratio.
    let mut tel = UvcClockTelemetry::new(clk);
    let mut stc = 0u32;
    let mut sof = 0u16;
    tel.observe(sample(0, Some(stc), 0, sof, Some(stc), Some(sof), false));
    // 1000 ms clean accumulation (2 steps of 500 ms: 500 ms boundary accepted!)
    for i in 0..2 {
        stc += 500 * 15_000;
        sof = (sof + 500) & 0x07FF;
        tel.observe(sample(
            (i + 1) & 1,
            Some(stc),
            0,
            sof,
            Some(stc),
            Some(sof),
            false,
        ));
    }
    assert_eq!(tel.snapshot().accum_sof_ms, 1000);
    // Gap of 501 ms -> resets anchor (does NOT add 501 ms or huge ticks).
    stc = stc.wrapping_add(1_000_000);
    sof = (sof + 501) & 0x07FF;
    tel.observe(sample(1, Some(stc), 0, sof, Some(stc), Some(sof), false));
    assert_eq!(tel.snapshot().accum_sof_ms, 1000);
    // Backward STC jump -> resets anchor.
    stc = stc.wrapping_sub(50_000);
    sof = (sof + 100) & 0x07FF;
    tel.observe(sample(0, Some(stc), 0, sof, Some(stc), Some(sof), false));
    assert_eq!(tel.snapshot().accum_sof_ms, 1000);
    // Invalid SCR (reserved bits nonzero) -> resets anchor.
    tel.observe(sample(1, Some(stc), 0, sof, None, None, true));
    assert_eq!(tel.snapshot().accum_sof_ms, 1000);
    assert_eq!(tel.snapshot().scr_reserved_nonzero_frames, 1);
    // Re-anchor + 1000 ms clean accumulation reaches 2000 ms with exact ratio 1.0.
    tel.observe(sample(0, Some(stc), 0, sof, Some(stc), Some(sof), false));
    for i in 0..10 {
        stc = stc.wrapping_add(100 * 15_000);
        sof = (sof + 100) & 0x07FF;
        tel.observe(sample(
            ((i + 1) & 1) as u8,
            Some(stc),
            0,
            sof,
            Some(stc),
            Some(sof),
            false,
        ));
    }
    let final_snap = tel.snapshot();
    assert_eq!(final_snap.accum_sof_ms, 2000);
    assert_eq!(final_snap.clock_slave_ratio, Some(1.0));
    assert!(!final_snap.clock_slope_out_of_range);

    // FAQ 2.23 1-second STC wraparound keeps exact FAQ 2.12 ratio = 1.0 across
    // multiple 1-second wraps (22 frames * 100 ms = 2.2 s at 15 MHz).
    let mut wrap_tel = UvcClockTelemetry::new(clk);
    let mut w_stc = 14_000_000u32;
    let mut w_sof = 1950u16;
    wrap_tel.observe(sample(
        0,
        Some(w_stc),
        0,
        w_sof,
        Some(w_stc),
        Some(w_sof),
        false,
    ));
    for i in 1..=22u32 {
        w_stc = (w_stc + 1_500_000) % clk;
        w_sof = (w_sof + 100) & 0x07FF;
        wrap_tel.observe(sample(
            (i & 1) as u8,
            Some(w_stc),
            0,
            w_sof,
            Some(w_stc),
            Some(w_sof),
            false,
        ));
    }
    let wrap_snap = wrap_tel.snapshot();
    assert_eq!(wrap_snap.stc_wrap, Some(u64::from(clk)));
    assert_eq!(wrap_snap.accum_sof_ms, 2200);
    assert_eq!(wrap_snap.clock_slave_ratio, Some(1.0));
    assert!(!wrap_snap.clock_slope_out_of_range);

    // Unknown clock_frequency_hz = 0 never evaluates ratio even at >= 2000 ms.
    let mut zero_clk = UvcClockTelemetry::new(0);
    for i in 0..=20u32 {
        let sof = ((i * 100) & 0x07FF) as u16;
        zero_clk.observe(sample(
            (i & 1) as u8,
            Some(i * 1_500_000),
            0,
            sof,
            Some(i * 1_500_000),
            Some(sof),
            false,
        ));
    }
    assert_eq!(zero_clk.snapshot().accum_sof_ms, 2000);
    assert_eq!(zero_clk.snapshot().clock_slave_ratio, None);
    assert!(!zero_clk.snapshot().clock_slope_out_of_range);

    // Multi-cycle SOF alias guard: five accurate 15 MHz samples spaced 2548 ms
    // apart wrap 11-bit SOF by +500 ms each step, yet host_ns elapsed > 750 ms
    // must discard every wrapped delta instead of falsely flagging ratio ~5.096.
    let mut stalled = UvcClockTelemetry::new(clk);
    let mut s_stc = 1_000_000u32;
    let mut s_sof = 100u16;
    let mut s_ns = 1_000_000_000u64;
    stalled.observe(sample(
        0,
        Some(s_stc),
        s_ns,
        s_sof,
        Some(s_stc),
        Some(s_sof),
        false,
    ));
    for i in 1..=5u32 {
        s_stc = s_stc.wrapping_add(2548 * 15_000);
        s_sof = (s_sof + 2548) & 0x07FF; // wraps to +500 ms mod 2048
        s_ns += 2_548_000_000;
        stalled.observe(sample(
            (i & 1) as u8,
            Some(s_stc),
            s_ns,
            s_sof,
            Some(s_stc),
            Some(s_sof),
            false,
        ));
    }
    let stall_snap = stalled.snapshot();
    assert_eq!(stall_snap.accum_sof_ms, 0);
    assert_eq!(stall_snap.clock_slave_ratio, None);
    assert!(!stall_snap.clock_slope_out_of_range);

    // Exact 2048 ms wrap (d_sof == 0, host_dt == 2048 ms) resets anchor rather
    // than retaining stale pre-stall ticks, and backward host_ns is ignored;
    // a legitimate 500 ms step with 10 ms host jitter (510 ms) still accumulates.
    let mut exact_wrap = UvcClockTelemetry::new(clk);
    exact_wrap.observe(sample(
        0,
        Some(1_000_000),
        10_000_000_000,
        200,
        Some(1_000_000),
        Some(200),
        false,
    ));
    // Exact 2048 ms stall -> d_sof == 0, must reset anchor to new STC/host_ns.
    exact_wrap.observe(sample(
        1,
        Some(1_000_000 + 2048 * 15_000),
        12_048_000_000,
        200,
        Some(1_000_000 + 2048 * 15_000),
        Some(200),
        false,
    ));
    // Backward host_ns -> discarded without accumulating.
    exact_wrap.observe(sample(
        0,
        Some(1_000_000 + 2148 * 15_000),
        11_000_000_000,
        300,
        Some(1_000_000 + 2148 * 15_000),
        Some(300),
        false,
    ));
    assert_eq!(exact_wrap.snapshot().accum_sof_ms, 0);
    // Legitimate 500 ms SOF step with 510 ms host elapsed accumulates cleanly.
    exact_wrap.observe(sample(
        1,
        Some(1_000_000 + 2648 * 15_000),
        11_510_000_000,
        800,
        Some(1_000_000 + 2648 * 15_000),
        Some(800),
        false,
    ));
    assert_eq!(exact_wrap.snapshot().accum_sof_ms, 500);
    assert_eq!(
        exact_wrap.snapshot().accum_stc_ticks,
        i128::from(500 * 15_000)
    );
}

#[test]
fn clock_telemetry_latched_one_second_stc_wrap_keeps_fast_forward_steps() {
    let clk = 15_000_000u32;

    // Latch the FAQ 2.23 one-second STC modulus with a 10 ms step at the
    // driven rate, then take five 400 ms steps (2010 ms of SOF in total).
    let drive = |ticks_per_ms: u32| -> UvcClockTelemetry {
        let mut tel = UvcClockTelemetry::new(clk);
        let mut stc = 14_990_000u32;
        let mut sof = 1900u16;
        let mut ns = 1_000_000_000u64;
        tel.observe(sample(0, None, ns, sof, Some(stc), Some(sof), false));
        for (idx, dt) in [10u16, 400, 400, 400, 400, 400].into_iter().enumerate() {
            stc = (stc + ticks_per_ms * u32::from(dt)) % clk;
            sof = (sof + dt) & 0x07FF;
            ns += u64::from(dt) * 1_000_000;
            tel.observe(sample(
                ((idx + 1) & 1) as u8,
                None,
                ns,
                sof,
                Some(stc),
                Some(sof),
                false,
            ));
        }
        tel
    };

    // A 1.5x clock advances 9_000_000 ticks per 400 ms step, past half the
    // one-second modulus; it is forward progress, not a backward jump.
    let fast = drive(22_500).snapshot();
    assert_eq!(fast.stc_wrap, Some(u64::from(clk)));
    assert_eq!(fast.accum_sof_ms, 2010);
    assert_eq!(fast.accum_stc_ticks, 22_500 * 2010);
    assert_eq!(fast.clock_slave_ratio, Some(1.5));
    assert!(fast.clock_slope_out_of_range);

    let near_limit = drive(28_500).snapshot();
    assert_eq!(near_limit.accum_sof_ms, 2010);
    assert!((near_limit.clock_slave_ratio.unwrap() - 1.9).abs() < 1e-12);
    assert!(near_limit.clock_slope_out_of_range);

    // Nominal and slow clocks read the same as before.
    let nominal = drive(15_000).snapshot();
    assert_eq!(nominal.stc_wrap, Some(u64::from(clk)));
    assert_eq!(nominal.accum_sof_ms, 2010);
    assert_eq!(nominal.clock_slave_ratio, Some(1.0));
    assert!(!nominal.clock_slope_out_of_range);

    let slow = drive(7_500).snapshot();
    assert_eq!(slow.stc_wrap, Some(u64::from(clk)));
    assert_eq!(slow.accum_sof_ms, 2010);
    assert_eq!(slow.clock_slave_ratio, Some(0.5));
    assert!(slow.clock_slope_out_of_range);

    // A small backward STC step under the latched modulus is still rejected.
    let mut glitch = drive(15_000);
    let before = glitch.snapshot();
    let stc = 14_990_000u32.wrapping_add(15_000 * 2010) % clk;
    let sof = (1900 + 2010 + 100) & 0x07FF;
    glitch.observe(sample(
        1,
        None,
        1_000_000_000 + 2110 * 1_000_000,
        sof,
        Some((stc + clk - 50_000) % clk),
        Some(sof),
        false,
    ));
    let after = glitch.snapshot();
    assert_eq!(after.stc_wrap, Some(u64::from(clk)));
    assert_eq!(after.accum_sof_ms, before.accum_sof_ms);
    assert_eq!(after.accum_stc_ticks, before.accum_stc_ticks);

    // A frozen STC over a full 500 ms step is half a modulus either way from
    // nominal; it reads as 0 ticks, not as a 2.0x clock.
    let mut frozen = drive(15_000);
    let sof = (1900 + 2010 + 500) & 0x07FF;
    frozen.observe(sample(
        1,
        None,
        1_000_000_000 + 2510 * 1_000_000,
        sof,
        Some(stc),
        Some(sof),
        false,
    ));
    let frozen = frozen.snapshot();
    assert_eq!(frozen.accum_sof_ms, 2510);
    assert_eq!(frozen.accum_stc_ticks, 15_000 * 2010);
}

#[test]
fn clock_telemetry_fid_alternation_and_same_fid_counts_are_nonfatal() {
    let mut tel = UvcClockTelemetry::new(15_000_000);
    // Sequence of FIDs: 0, 1, 1 (dropped frame), 0, 1, 1, 1 ->
    // 7 frames, 3 alternations (0->1, 1->0, 0->1), 3 same-FIDs (1->1, 1->1, 1->1).
    for (idx, fid) in [0u8, 1, 1, 0, 1, 1, 1].into_iter().enumerate() {
        let stc = (idx as u32) * 500_000;
        let sof = (idx as u16) * 33;
        tel.observe(sample(
            fid,
            Some(stc),
            u64::from(sof) * 1_000_000,
            sof + 2,
            Some(stc + 150_000),
            Some(sof),
            false,
        ));
    }
    let snap = tel.snapshot();
    assert_eq!(snap.frames_observed, 7);
    assert_eq!(snap.fid_alternations, 3);
    assert_eq!(snap.fid_same_count, 3);
    assert_eq!(snap.device_delay_ns, Some(10_000_000));
    assert_eq!(snap.transport_delay_ms, Some(2));
}

#[test]
fn clock_telemetry_clears_wrap_history_on_gaps_preserves_same_sof_and_guards_stc_spikes() {
    let clk = 15_000_000u32;

    // 1) Missing PTS / invalid SCR (SCR[47:43] != 0) clears last_pts/last_stc so
    // a subsequent low value does not falsely latch FAQ 2.23 1-second wrap.
    let mut tel = UvcClockTelemetry::new(clk);
    tel.observe(sample(
        0,
        Some(14_500_000),
        0,
        10,
        Some(14_600_000),
        Some(10),
        false,
    ));
    tel.observe(sample(1, None, 0, 20, None, None, true));
    tel.observe(sample(
        0,
        Some(100_000),
        0,
        30,
        Some(150_000),
        Some(30),
        false,
    ));
    assert_eq!(tel.snapshot().pts_wrap, None);
    assert_eq!(tel.snapshot().stc_wrap, None);

    // 2) Same-SOF consecutive frames (`d_sof == 0`) keep the prior anchor so
    // STC ticks are not dropped when SOF advances on the following frame.
    let mut same_sof = UvcClockTelemetry::new(clk);
    same_sof.observe(sample(0, Some(0), 0, 100, Some(0), Some(100), false));
    same_sof.observe(sample(
        1,
        Some(5_000),
        0,
        100,
        Some(5_000),
        Some(100),
        false,
    ));
    same_sof.observe(sample(
        0,
        Some(150_000),
        0,
        110,
        Some(150_000),
        Some(110),
        false,
    ));
    assert_eq!(same_sof.snapshot().accum_sof_ms, 10);
    assert_eq!(same_sof.snapshot().accum_stc_ticks, 150_000);

    // 3) Single-frame > 10x STC spike does not poison accum_stc_ticks.
    let mut spike = UvcClockTelemetry::new(clk);
    spike.observe(sample(0, Some(0), 0, 0, Some(0), Some(0), false));
    // 10 ms nominal = 150_000 ticks; 5_000_000 ticks (~33x) is rejected as glitch.
    spike.observe(sample(
        1,
        Some(5_000_000),
        0,
        10,
        Some(5_000_000),
        Some(10),
        false,
    ));
    assert_eq!(spike.snapshot().accum_sof_ms, 0);
    assert_eq!(spike.snapshot().accum_stc_ticks, 0);
}
