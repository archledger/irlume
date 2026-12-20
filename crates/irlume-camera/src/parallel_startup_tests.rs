// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

// Software-only unit tests for Track 2A-4: PairStartupOrder eligibility,
// parallel stream activation, automatic one-shot RGB-first fallback,
// process-local blocklist, and strict non-fallback boundaries.

struct ScriptedStartupFixture {
    initial_error: Option<std::io::Error>,
    repeat_timeout_delay: Option<Duration>,
    fail_after_sound: Option<(usize, std::io::Error)>,
    barrier_before_initial_error: Option<std::sync::Arc<std::sync::Barrier>>,
    barrier_after_first: Option<std::sync::Arc<std::sync::Barrier>>,
    sound_delivered: usize,
    next_sequence: u32,
    next_timestamp_us: i64,
    payload: [u8; 1],
}

impl ScriptedStartupFixture {
    fn healthy(_frames: usize) -> Self {
        Self {
            initial_error: None,
            repeat_timeout_delay: None,
            fail_after_sound: None,
            barrier_before_initial_error: None,
            barrier_after_first: None,
            sound_delivered: 0,
            next_sequence: 1,
            next_timestamp_us: 1_000_000,
            payload: [0x80],
        }
    }

    fn silent_timeout(delay: Duration) -> Self {
        Self {
            repeat_timeout_delay: Some(delay),
            ..Self::healthy(0)
        }
    }

    fn fail_immediately(error: std::io::Error) -> Self {
        Self {
            initial_error: Some(error),
            ..Self::healthy(0)
        }
    }

    fn fail_after(sound_frames: usize, error: std::io::Error) -> Self {
        Self {
            fail_after_sound: Some((sound_frames, error)),
            ..Self::healthy(0)
        }
    }

    fn with_first_frame_barrier(mut self, barrier: std::sync::Arc<std::sync::Barrier>) -> Self {
        self.barrier_after_first = Some(barrier);
        self
    }

    fn with_initial_error_barrier(mut self, barrier: std::sync::Arc<std::sync::Barrier>) -> Self {
        self.barrier_before_initial_error = Some(barrier);
        self
    }
}

impl ValidatedStream for ScriptedStartupFixture {
    fn next_validated(
        &mut self,
    ) -> Result<(&[u8], frame_provenance::DequeuedBufferFacts), ValidatedDequeueError> {
        if self.sound_delivered == 1 {
            if let Some(barrier) = self.barrier_after_first.take() {
                barrier.wait();
            }
        }
        if let Some(error) = self.initial_error.take() {
            if let Some(barrier) = self.barrier_before_initial_error.take() {
                barrier.wait();
            }
            return Err(ValidatedDequeueError::Io(error));
        }
        if let Some(delay) = self.repeat_timeout_delay {
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            return Err(ValidatedDequeueError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "synthetic silent pair stream",
            )));
        }
        if let Some((limit, _)) = &self.fail_after_sound {
            if self.sound_delivered >= *limit {
                let (_, error) = self.fail_after_sound.take().unwrap();
                return Err(ValidatedDequeueError::Io(error));
            }
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let micros = self.next_timestamp_us;
        self.next_timestamp_us += 33_333;
        let metadata = v4l::buffer::Metadata {
            bytesused: 1,
            sequence,
            flags: v4l::buffer::Flags::TIMESTAMP_MONOTONIC,
            timestamp: v4l::timestamp::Timestamp::new(micros / 1_000_000, micros % 1_000_000),
            ..v4l::buffer::Metadata::default()
        };
        let layout =
            frame_provenance::PayloadLayout::new(*b"GREY", 1, 1, 1).expect("fixture layout");
        let res = validate_dequeued(&self.payload, &metadata, layout)?;
        self.sound_delivered += 1;
        std::thread::yield_now();
        Ok(res)
    }
}

struct TestPairRateTarget {
    rgb_device: String,
    ir_device: String,
    is_split: bool,
    rgb: TrackedStream<ScriptedStartupFixture>,
    ir: TrackedStream<ScriptedStartupFixture>,
    ir_meta: Option<ir_metadata::IlluminationLog>,
    ir_uvch: Option<ir_metadata::UvchTelemetryLog>,
    progress: Progress,
    privacy_refused: bool,
    recover_calls: usize,
    recover_error: Option<Error>,
    rgb_post_streamon_obs: Vec<u64>,
    concurrent_rgb_hook_obs: Vec<u64>,
}

impl TestPairRateTarget {
    fn new(
        rgb_device: &str,
        ir_device: &str,
        rgb_fixture: ScriptedStartupFixture,
        ir_fixture: ScriptedStartupFixture,
    ) -> Self {
        let rgb = TrackedStream::new(rgb_fixture, role_config(contracts::StreamRole::Rgb))
            .with_rate_amortization(rgb_device);
        let ir = TrackedStream::new(ir_fixture, role_config(contracts::StreamRole::Ir))
            .with_rate_amortization(ir_device);
        Self {
            rgb_device: rgb_device.to_owned(),
            ir_device: ir_device.to_owned(),
            is_split: false,
            rgb,
            ir,
            ir_meta: None,
            ir_uvch: None,
            progress: no_progress(),
            privacy_refused: false,
            recover_calls: 0,
            recover_error: None,
            rgb_post_streamon_obs: Vec::new(),
            concurrent_rgb_hook_obs: Vec::new(),
        }
    }
}

impl PairRateTarget for TestPairRateTarget {
    type RgbStream = ScriptedStartupFixture;
    type IrStream = ScriptedStartupFixture;

    fn rgb_device(&self) -> &str {
        &self.rgb_device
    }

    fn ir_device(&self) -> &str {
        &self.ir_device
    }

    fn is_split_pair(&self) -> bool {
        self.is_split
    }

    fn rgb_progress(&self) -> Progress {
        self.progress.clone()
    }

    fn streams_and_meta(&mut self) -> PairRateStreams<'_, Self::RgbStream, Self::IrStream> {
        (
            &mut self.rgb,
            &mut self.ir,
            &mut self.ir_meta,
            &mut self.ir_uvch,
        )
    }

    fn privacy_refused(&self) -> bool {
        self.privacy_refused
    }

    fn recover_both(&mut self) -> irlume_common::Result<()> {
        self.recover_calls += 1;
        if let Some(error) = self.recover_error.take() {
            return Err(error);
        }
        let _ = self.rgb.take();
        let _ = self.ir.take();
        let mut rgb_rep = Some(ScriptedStartupFixture::healthy(120));
        let mut ir_rep = Some(ScriptedStartupFixture::healthy(120));
        self.rgb
            .install_recovered(&mut rgb_rep)
            .map_err(|e| Error::Hardware(e.to_string()))?;
        self.ir
            .install_recovered(&mut ir_rep)
            .map_err(|e| Error::Hardware(e.to_string()))?;
        Ok(())
    }

    fn on_rgb_post_streamon(&mut self) {
        self.rgb_post_streamon_obs.push(self.rgb.observations);
    }

    fn run_concurrent_pair_rate(&mut self) -> std::io::Result<()> {
        let mut seen = Vec::new();
        let rgb = &mut self.rgb;
        let ir = &mut self.ir;
        let ir_meta = &mut self.ir_meta;
        let mut rgb_hook = |_phase: DequeuePhase, sound_obs: u64| {
            seen.push(sound_obs);
        };
        let res = run_concurrent_pair_rate_with_rgb_hook(rgb, ir, ir_meta, &mut self.ir_uvch, &mut rgb_hook);
        self.concurrent_rgb_hook_obs.extend(seen);
        res
    }
}

fn endpoint(
    usb_devpath: &str,
    vc_interface: u8,
    vc_streaming_interface_count: usize,
) -> UsbStreamEndpointInfo {
    UsbStreamEndpointInfo {
        usb_devpath: usb_devpath.to_owned(),
        vc_interface,
        vc_streaming_interface_count,
    }
}

#[test]
fn resolve_pair_startup_order_truth_table() {
    let dual_vc_rgb = endpoint("/devices/pci/usb1/1-2", 0, 1);
    let dual_vc_ir = endpoint("/devices/pci/usb1/1-2", 2, 1);
    let brio_rgb = endpoint("/devices/pci/usb2/2-2", 0, 2);
    let brio_ir = endpoint("/devices/pci/usb2/2-2", 0, 2);
    let t480_rgb = endpoint("/devices/pci/usb1/1-8", 0, 1);
    let t480_ir = endpoint("/devices/pci/usb1/1-9", 0, 1);
    let shared_single_vs = endpoint("/devices/pci/usb1/1-5", 0, 1);
    let shared_malformed = endpoint("/devices/pci/usb1/1-6", 0, 0);

    // 1. Split pairs NEVER overlap, regardless of env, endpoints, or profile.
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            true,
            Some(true),
            Some(true),
            Some("1"),
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // 2. IRLUME_PARALLEL_STREAM_START=0 is a hard rollback valve.
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            false,
            Some(true),
            Some(true),
            Some("0"),
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&brio_rgb),
            Some(&brio_ir),
            false,
            None,
            None,
            Some(" 0 "),
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // 3. Blocklisted pair always stays RgbBeforeIr, even with env=1 or profile=true.
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            false,
            Some(true),
            Some(true),
            Some("1"),
            true,
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // 4. Explicit env=1 enables ParallelWithRgbFallback on non-split, non-blocklisted pairs.
    assert_eq!(
        resolve_pair_startup_order(
            Some(&shared_single_vs),
            Some(&shared_single_vs),
            false,
            None,
            None,
            Some("1"),
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );
    assert_eq!(
        resolve_pair_startup_order(
            None,
            None,
            false,
            Some(false),
            Some(false),
            Some(" 1 "),
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            false,
            Some(false),
            Some(false),
            Some("1"),
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );

    // 5. Explicit profile opt-out on EITHER RGB or IR vetoes default parallel startup.
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            false,
            Some(false),
            None,
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&t480_rgb),
            Some(&t480_ir),
            false,
            None,
            Some(false),
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&t480_rgb),
            Some(&t480_ir),
            false,
            Some(true),
            Some(false),
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // 6. Default (unprofiled, profile=true, or unrecognized env) chooses ParallelWithRgbFallback
    //    across all three real distinct-streaming-endpoint topologies:
    //    (a) dual-VC composite (ASUS / NexiGo)
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&dual_vc_ir),
            false,
            Some(true),
            None,
            Some("auto"),
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );
    //    (b) single-VC multi-VS composite (Logitech BRIO: VC 0 -> VS [1, 2])
    assert_eq!(
        resolve_pair_startup_order(
            Some(&brio_rgb),
            Some(&brio_ir),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );
    //    (c) distinct physical USB devices (ThinkPad T480 dual USB modules)
    assert_eq!(
        resolve_pair_startup_order(
            Some(&t480_rgb),
            Some(&t480_ir),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::ParallelWithRgbFallback
    );

    // 7. Missing descriptor context, single-VS shared VC, or malformed shared VC stay RgbBeforeIr.
    assert_eq!(
        resolve_pair_startup_order(
            Some(&shared_single_vs),
            Some(&shared_single_vs),
            false,
            Some(true),
            Some(true),
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&shared_malformed),
            Some(&shared_malformed),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            None,
            false,
            Some(true),
            None,
            None,
            false
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            None,
            Some(&dual_vc_ir),
            false,
            Some(true),
            None,
            None,
            false
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // Defensive fail-closed guards: empty usb_devpath and mismatched shared-VC counts.
    let empty_devpath = endpoint("", 0, 1);
    assert_eq!(
        resolve_pair_startup_order(
            Some(&empty_devpath),
            Some(&dual_vc_ir),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    assert_eq!(
        resolve_pair_startup_order(
            Some(&dual_vc_rgb),
            Some(&empty_devpath),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );
    let brio_count_three = endpoint("/devices/pci/usb2/2-2", 0, 3);
    assert_eq!(
        resolve_pair_startup_order(
            Some(&brio_rgb),
            Some(&brio_count_three),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // Unverified/malformed VideoControl topology (vc_streaming_interface_count == 0)
    // on either side must fail closed even for distinct USB devices or distinct VC interfaces.
    let malformed_other_dev = endpoint("/devices/pci/usb1/1-9", 0, 0);
    let malformed_other_vc = endpoint("/devices/pci/usb1/1-2", 2, 0);
    for (rgb_ep, ir_ep) in [
        (&malformed_other_dev, &t480_rgb),
        (&t480_rgb, &malformed_other_dev),
        (&dual_vc_rgb, &malformed_other_vc),
        (&malformed_other_vc, &dual_vc_rgb),
    ] {
        assert!(!has_distinct_streaming_endpoints(Some(rgb_ep), Some(ir_ep)));
        assert_eq!(
            resolve_pair_startup_order(Some(rgb_ep), Some(ir_ep), false, None, None, None, false),
            PairStartupOrder::RgbBeforeIr
        );
    }
}

#[test]
fn usb_stream_endpoint_info_classifies_real_hardware_topologies() {
    let make_ctx = |vid: u16, pid: u16, iface: u8, devpath: &str, descriptors: &[u8]| {
        uvc_descriptor::FdCameraContext {
            identity: uvc_descriptor::CameraIdentity {
                vid,
                pid,
                active_configuration: 1,
                interface_number: iface,
                descriptors: descriptors.to_vec(),
                serial: None,
                usb_devpath: devpath.to_owned(),
            },
            connection: uvc_descriptor::UsbConnectionFacts {
                controller_devpath: "/devices/pci0000:00/0000:00:14.0".into(),
                speed_millimbps: 480_000,
                driver: "uvcvideo".into(),
            },
        }
    };

    // Logitech BRIO: single VC (if=0) owning two VS interfaces [1, 2].
    let brio_desc = include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors");
    let brio_rgb =
        usb_stream_endpoint_info(&make_ctx(0x046d, 0x085e, 0, "/dev/usb2/2-2", brio_desc));
    let brio_ir =
        usb_stream_endpoint_info(&make_ctx(0x046d, 0x085e, 0, "/dev/usb2/2-2", brio_desc));
    assert_eq!(brio_rgb.vc_streaming_interface_count, 2);
    assert!(has_distinct_streaming_endpoints(
        Some(&brio_rgb),
        Some(&brio_ir)
    ));

    // ASUS UX5406SA & NexiGo (both revisions): dual VC (0 and 2) on one USB device.
    for (vid, pid, desc) in [
        (
            0x3277u16,
            0x0059u16,
            include_bytes!("../tests/fixtures/asus-3277-0059.descriptors").as_slice(),
        ),
        (
            0x3443u16,
            0xc803u16,
            include_bytes!("../tests/fixtures/nexigo-3443-c803.descriptors").as_slice(),
        ),
        (
            0x3443u16,
            0x930du16,
            include_bytes!("../tests/fixtures/nexigo-3443-930d.descriptors").as_slice(),
        ),
    ] {
        let rgb = usb_stream_endpoint_info(&make_ctx(vid, pid, 0, "/dev/usb1/1-2", desc));
        let ir = usb_stream_endpoint_info(&make_ctx(vid, pid, 2, "/dev/usb1/1-2", desc));
        assert_eq!(rgb.vc_streaming_interface_count, 1);
        assert_eq!(ir.vc_streaming_interface_count, 1);
        assert!(has_distinct_streaming_endpoints(Some(&rgb), Some(&ir)));
    }

    // ThinkPad T480: two distinct physical USB devices, both on VC interface 0.
    let t480_rgb = usb_stream_endpoint_info(&make_ctx(
        0x5986,
        0x2113,
        0,
        "/dev/usb1/1-8",
        include_bytes!("../tests/fixtures/bison-5986-2113.descriptors"),
    ));
    let t480_ir = usb_stream_endpoint_info(&make_ctx(
        0x5986,
        0x1141,
        0,
        "/dev/usb1/1-9",
        include_bytes!("../tests/fixtures/bison-5986-1141.descriptors"),
    ));
    assert_eq!(t480_rgb.vc_streaming_interface_count, 1);
    assert_eq!(t480_ir.vc_streaming_interface_count, 1);
    assert!(has_distinct_streaming_endpoints(
        Some(&t480_rgb),
        Some(&t480_ir)
    ));

    // Truncated/malformed shared-VC descriptor fails closed (count == 0 -> RgbBeforeIr).
    let truncated = usb_stream_endpoint_info(&make_ctx(
        0x046d,
        0x085e,
        0,
        "/dev/usb2/2-2",
        &brio_desc[..24],
    ));
    assert_eq!(truncated.vc_streaming_interface_count, 0);
    assert!(!has_distinct_streaming_endpoints(
        Some(&truncated),
        Some(&truncated)
    ));
    assert_eq!(
        resolve_pair_startup_order(
            Some(&truncated),
            Some(&truncated),
            false,
            None,
            None,
            None,
            false,
        ),
        PairStartupOrder::RgbBeforeIr
    );

    // Valid active descriptor view whose queried VC interface has no valid VC function
    // fails closed (count == 0 -> RgbBeforeIr).
    let missing_vc =
        usb_stream_endpoint_info(&make_ctx(0x046d, 0x085e, 9, "/dev/usb2/2-2", brio_desc));
    assert_eq!(missing_vc.vc_streaming_interface_count, 0);
    assert!(!has_distinct_streaming_endpoints(
        Some(&missing_vc),
        Some(&missing_vc)
    ));

    // Malformed VC_HEADER listing duplicate baInterfaceNr = [1, 1] fails closed
    // (count == 0 -> RgbBeforeIr) instead of treating two identical entries as two VS endpoints.
    let mut dup_vs_desc = brio_desc.to_vec();
    let mut offset = 0usize;
    let mut patched = false;
    while offset + 2 <= dup_vs_desc.len() {
        let len = usize::from(dup_vs_desc[offset]);
        assert!(len >= 2 && offset + len <= dup_vs_desc.len());
        // CS_INTERFACE (0x24) VC_HEADER (0x01) with bInCollection == 2 and baInterfaceNr == [1, 2].
        if len >= 14
            && dup_vs_desc[offset + 1] == 0x24
            && dup_vs_desc[offset + 2] == 0x01
            && dup_vs_desc[offset + 11] == 2
            && dup_vs_desc[offset + 12] == 1
            && dup_vs_desc[offset + 13] == 2
        {
            dup_vs_desc[offset + 13] = 1;
            patched = true;
            break;
        }
        offset += len;
    }
    assert!(
        patched,
        "expected Logitech BRIO VC_HEADER baInterfaceNr [1, 2]"
    );
    let dup_vs =
        usb_stream_endpoint_info(&make_ctx(0x046d, 0x085e, 0, "/dev/usb2/2-2", &dup_vs_desc));
    assert_eq!(dup_vs.vc_streaming_interface_count, 0);
    assert!(!has_distinct_streaming_endpoints(
        Some(&dup_vs),
        Some(&dup_vs)
    ));
    assert_eq!(
        resolve_pair_startup_order(Some(&dup_vs), Some(&dup_vs), false, None, None, None, false),
        PairStartupOrder::RgbBeforeIr
    );
}

#[test]
fn parallel_startup_recoverable_errors_trigger_oneshot_fallback_and_blocklist() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    type ErrorFactory = fn() -> std::io::Error;
    let cases: [(&str, ErrorFactory); 8] = [
        ("enospc", || std::io::Error::from_raw_os_error(libc::ENOSPC)),
        ("eio", || std::io::Error::from_raw_os_error(libc::EIO)),
        ("ebusy", || std::io::Error::from_raw_os_error(libc::EBUSY)),
        ("epipe", || std::io::Error::from_raw_os_error(libc::EPIPE)),
        ("wrapped_eio", || {
            mmap_capture::start_operation_error_for_test(std::io::Error::from_raw_os_error(
                libc::EIO,
            ))
        }),
        ("wrapped_ebusy", || {
            mmap_capture::start_operation_error_for_test(std::io::Error::from_raw_os_error(
                libc::EBUSY,
            ))
        }),
        ("timed_out", || {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "uvc startup timeout")
        }),
        ("would_block", || {
            std::io::Error::new(std::io::ErrorKind::WouldBlock, "uvc startup would block")
        }),
    ];

    for (tag, make_err) in cases {
        let rgb_node = format!("/dev/video-par-rgb-{tag}");
        let ir_node = format!("/dev/video-par-ir-{tag}");
        assert!(!is_parallel_startup_blocklisted(&rgb_node, &ir_node));

        let mut target = TestPairRateTarget::new(
            &rgb_node,
            &ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(make_err()),
        );
        target
            .rgb
            .enable_probe_retention(RGB_BURST, 2 + AE_WARMUP as u64);
        target.ir.enable_probe_retention(IR_BURST, 1);

        establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
            .unwrap_or_else(|e| panic!("{tag}: fallback should succeed, got {e}"));
        assert_eq!(
            target.recover_calls, 1,
            "{tag}: must execute exactly one recovery + sequential fallback"
        );
        assert!(
            is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            "{tag}: failing pair must be process-blocklisted"
        );
        assert_eq!(
            resolve_pair_startup_order(
                Some(&endpoint("/devices/pci/usb1/1-2", 0, 1)),
                Some(&endpoint("/devices/pci/usb1/1-2", 2, 1)),
                false,
                Some(true),
                None,
                Some("1"),
                is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            ),
            PairStartupOrder::RgbBeforeIr,
            "{tag}: subsequent requests must route straight to RgbBeforeIr"
        );
        assert!(
            target.rgb.retained_probe_timestamps().is_empty()
                && target.ir.retained_probe_timestamps().is_empty(),
            "{tag}: fallback after recovery must leave no stale retained frames"
        );

        rate_amortization::invalidate(&rate_amortization::Key::new(
            &rgb_node,
            contracts::StreamRole::Rgb,
        ));
        rate_amortization::invalidate(&rate_amortization::Key::new(
            &ir_node,
            contracts::StreamRole::Ir,
        ));
    }

    // Error AFTER both streams have observed a sound frame must NOT fall back or blocklist.
    let rgb_post = "/dev/video-par-rgb-postsound";
    let ir_post = "/dev/video-par-ir-postsound";
    let both_delivered_first = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut post_target = TestPairRateTarget::new(
        rgb_post,
        ir_post,
        ScriptedStartupFixture::healthy(120).with_first_frame_barrier(both_delivered_first.clone()),
        ScriptedStartupFixture::fail_after(3, std::io::Error::from_raw_os_error(libc::EIO))
            .with_first_frame_barrier(both_delivered_first),
    );
    // Prime both sides with one sound observation so both have delivered before the fault,
    // using a clean fresh stream that fails on frame 4 after both delivered >= 1 sound frame.
    let result =
        establish_pair_rate_target(&mut post_target, PairStartupOrder::ParallelWithRgbFallback);
    assert!(result.is_err(), "mid-stream EIO after startup must fail");
    assert_eq!(
        post_target.recover_calls, 0,
        "post-startup failure after both streams delivered sound frames must not trigger parallel fallback"
    );
    assert!(
        !is_parallel_startup_blocklisted(rgb_post, ir_post),
        "post-startup failure must not blocklist the pair"
    );

    clear_parallel_startup_blocklist();
}

#[test]
fn parallel_startup_never_falls_back_on_privacy_deadline_cancel_or_lease_error() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    // 1. Privacy refusal (typed PrivacyBoundaryRefusal) propagates with zero fallback and zero blocklist.
    let mut privacy_target = TestPairRateTarget::new(
        "/dev/video-par-priv-rgb",
        "/dev/video-par-priv-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(privacy_boundary_error(
            "hardware privacy switch is ON".to_owned(),
        )),
    );
    privacy_target.privacy_refused = true;
    let err = establish_pair_rate_target(
        &mut privacy_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("privacy refusal must fail");
    assert!(
        matches!(&err, Error::PrivacyShutter(msg) if msg.contains("hardware privacy switch is ON")),
        "expected PrivacyShutter carrying refusal message, got {err:?}"
    );
    assert_eq!(privacy_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-priv-rgb",
        "/dev/video-par-priv-ir"
    ));

    // 1b. PrivacyBoundaryRefusal even when privacy_refused flag is not set on target
    // (or wrapped inside CaptureIoError) must still never fall back.
    let mut wrapped_privacy_target = TestPairRateTarget::new(
        "/dev/video-par-privwrap-rgb",
        "/dev/video-par-privwrap-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(mmap_capture::start_operation_error_for_test(
            privacy_boundary_error("privacy shutter closed during start".to_owned()),
        )),
    );
    let err = establish_pair_rate_target(
        &mut wrapped_privacy_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("wrapped privacy refusal must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("privacy shutter closed during start")),
        "expected CameraUnavailable carrying wrapped privacy text, got {err:?}"
    );
    assert_eq!(wrapped_privacy_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-privwrap-rgb",
        "/dev/video-par-privwrap-ir"
    ));

    // 2. DeadlineExpired (wraps ErrorKind::TimedOut!) MUST NEVER trigger fallback.
    let mut expired_target = TestPairRateTarget::new(
        "/dev/video-par-exp-rgb",
        "/dev/video-par-exp-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    let past = std::time::Instant::now() - Duration::from_millis(10);
    expired_target.ir.control =
        CaptureControl::with_progress(no_progress()).with_deadline(Some(past));
    let err = establish_pair_rate_target(
        &mut expired_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("expired deadline must fail");
    assert!(matches!(err, Error::DeadlineExpired), "got {err:?}");
    assert_eq!(expired_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-exp-rgb",
        "/dev/video-par-exp-ir"
    ));

    // 2b. CaptureExpired wrapped inside CaptureIoError (source kind TimedOut)
    // MUST STILL NEVER trigger fallback.
    let expired_io = CaptureControl::with_progress(no_progress())
        .with_deadline(Some(past))
        .check_io()
        .expect_err("past deadline must produce CaptureExpired");
    let mut wrapped_expired_target = TestPairRateTarget::new(
        "/dev/video-par-expwrap-rgb",
        "/dev/video-par-expwrap-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(mmap_capture::start_operation_error_for_test(
            expired_io,
        )),
    );
    let err = establish_pair_rate_target(
        &mut wrapped_expired_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("wrapped CaptureExpired must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("authentication window expired")),
        "expected wrapped CaptureExpired failure, got {err:?}"
    );
    assert_eq!(wrapped_expired_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-expwrap-rgb",
        "/dev/video-par-expwrap-ir"
    ));

    // 3. Cancelled (Preempted) MUST NEVER trigger fallback.
    let mut cancelled_target = TestPairRateTarget::new(
        "/dev/video-par-cancel-rgb",
        "/dev/video-par-cancel-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    cancelled_target.ir.control = CaptureControl::new(no_progress(), std::sync::Arc::new(|| true));
    let err = establish_pair_rate_target(
        &mut cancelled_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("cancelled capture must fail");
    assert!(matches!(err, Error::Preempted(_)), "got {err:?}");
    assert_eq!(cancelled_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-cancel-rgb",
        "/dev/video-par-cancel-ir"
    ));

    // 4. CameraLeaseError MUST NEVER trigger fallback.
    let mut lease_target = TestPairRateTarget::new(
        "/dev/video-par-lease-rgb",
        "/dev/video-par-lease-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::other(
            lease::CameraLeaseError::Stale,
        )),
    );
    let err =
        establish_pair_rate_target(&mut lease_target, PairStartupOrder::ParallelWithRgbFallback)
            .expect_err("CameraLeaseError must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("camera lifecycle reference is stale")),
        "expected CameraUnavailable carrying CameraLeaseError::Stale, got {err:?}"
    );
    assert_eq!(lease_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-lease-rgb",
        "/dev/video-par-lease-ir"
    ));

    // 5. UnconfirmedShutdown MUST NEVER trigger fallback.
    let mut shutdown_target = TestPairRateTarget::new(
        "/dev/video-par-shut-rgb",
        "/dev/video-par-shut-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(capture_shutdown::fault_for_test()),
    );
    let err = establish_pair_rate_target(
        &mut shutdown_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("UnconfirmedShutdown must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("stream stop was not confirmed")),
        "expected CameraUnavailable carrying UnconfirmedShutdown, got {err:?}"
    );
    assert_eq!(shutdown_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-shut-rgb",
        "/dev/video-par-shut-ir"
    ));

    // 6. StreamBoundaryRefusal MUST NEVER trigger fallback.
    let mut boundary_target = TestPairRateTarget::new(
        "/dev/video-par-bound-rgb",
        "/dev/video-par-bound-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::other(StreamBoundaryRefusal(
            Error::Hardware("format snapshot drifted at first dequeue".to_owned()),
        ))),
    );
    let err = establish_pair_rate_target(
        &mut boundary_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("StreamBoundaryRefusal must fail");
    assert!(
        matches!(&err, Error::CameraUnavailable(msg) if msg.contains("format snapshot drifted at first dequeue")),
        "expected CameraUnavailable carrying StreamBoundaryRefusal, got {err:?}"
    );
    assert_eq!(boundary_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-bound-rgb",
        "/dev/video-par-bound-ir"
    ));

    clear_parallel_startup_blocklist();
}

#[test]
fn parallel_startup_companion_non_recoverable_wins_and_recovery_refusal_does_not_blocklist() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    // 1. Primary (RGB) hits recoverable ENOSPC while secondary (IR) simultaneously
    // hits non-recoverable CameraLeaseError::Stale or UnconfirmedShutdown: the
    // non-recoverable companion error MUST win, preventing fallback and blocklist.
    type NonRecCase = (&'static str, fn() -> std::io::Error, &'static str);
    let companion_cases: [NonRecCase; 3] = [
        (
            "lease",
            || std::io::Error::other(lease::CameraLeaseError::Stale),
            "camera lifecycle reference is stale",
        ),
        (
            "shutdown",
            capture_shutdown::fault_for_test,
            "stream stop was not confirmed",
        ),
        (
            "boundary",
            || {
                std::io::Error::other(StreamBoundaryRefusal(Error::Hardware(
                    "frozen format drift".to_owned(),
                )))
            },
            "frozen format drift",
        ),
    ];

    for (tag, make_secondary_err, expected_fragment) in companion_cases {
        let rgb_node = format!("/dev/video-par-comp-rgb-{tag}");
        let ir_node = format!("/dev/video-par-comp-ir-{tag}");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut target = TestPairRateTarget::new(
            &rgb_node,
            &ir_node,
            ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(
                libc::ENOSPC,
            ))
            .with_initial_error_barrier(barrier.clone()),
            ScriptedStartupFixture::fail_immediately(make_secondary_err())
                .with_initial_error_barrier(barrier),
        );
        let err =
            establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
                .expect_err("companion non-recoverable error must fail");
        assert!(
            matches!(&err, Error::CameraUnavailable(msg) if msg.contains(expected_fragment)),
            "{tag}: expected companion non-recoverable error ({expected_fragment}), got {err:?}"
        );
        assert_eq!(
            target.recover_calls, 0,
            "{tag}: companion non-recoverable error must prevent parallel fallback"
        );
        assert!(
            !is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            "{tag}: companion non-recoverable error must not blocklist the pair"
        );
    }

    // 2. If recover_both() fails (e.g. deadline expired or lease became stale
    // during recovery), the pair MUST NOT be permanently blocklisted.
    let rgb_rec = "/dev/video-par-recfail-rgb";
    let ir_rec = "/dev/video-par-recfail-ir";
    let mut rec_fail_target = TestPairRateTarget::new(
        rgb_rec,
        ir_rec,
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(libc::ENOSPC)),
    );
    rec_fail_target.recover_error = Some(Error::DeadlineExpired);
    let err = establish_pair_rate_target(
        &mut rec_fail_target,
        PairStartupOrder::ParallelWithRgbFallback,
    )
    .expect_err("recovery failure must propagate");
    assert!(matches!(err, Error::DeadlineExpired), "got {err:?}");
    assert_eq!(rec_fail_target.recover_calls, 1);
    assert!(
        !is_parallel_startup_blocklisted(rgb_rec, ir_rec),
        "failed recover_both() must not permanently blocklist the pair"
    );

    clear_parallel_startup_blocklist();
}

#[test]
fn explicit_parallel_order_still_honors_split_and_env_zero_guards() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    clear_parallel_startup_blocklist();

    // 1. Even when the caller passes ParallelWithRgbFallback explicitly,
    // IRLUME_PARALLEL_STREAM_START=0 forces RgbBeforeIr: RGB runs
    // start_rgb_before_ir first (no parallel fallback or blocklisting).
    {
        let _parallel = crate::testenv::EnvGuard::set("IRLUME_PARALLEL_STREAM_START", "0");
        let rgb_node = "/dev/video-par-env0-rgb";
        let ir_node = "/dev/video-par-env0-ir";
        let mut target = TestPairRateTarget::new(
            rgb_node,
            ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(
                libc::ENOSPC,
            )),
        );
        let err =
            establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
                .expect_err("RgbBeforeIr path must propagate IR ENOSPC without parallel fallback");
        assert!(
            matches!(&err, Error::CameraUnavailable(_)),
            "expected CameraUnavailable, got {err:?}"
        );
        assert_eq!(
            target.recover_calls, 0,
            "IRLUME_PARALLEL_STREAM_START=0 must force RgbBeforeIr and skip parallel fallback"
        );
        assert!(
            !is_parallel_startup_blocklisted(rgb_node, ir_node),
            "IRLUME_PARALLEL_STREAM_START=0 must never blocklist the pair"
        );
    }

    // 2. ADR-0032 split pairs MUST ALSO clamp explicit ParallelWithRgbFallback
    // back to RgbBeforeIr even when IRLUME_PARALLEL_STREAM_START=1.
    {
        let _parallel = crate::testenv::EnvGuard::set("IRLUME_PARALLEL_STREAM_START", "1");
        let rgb_node = "/dev/video-par-split-rgb";
        let ir_node = "/dev/video-par-split-ir";
        let mut split_target = TestPairRateTarget::new(
            rgb_node,
            ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(
                libc::ENOSPC,
            )),
        );
        split_target.is_split = true;
        let err = establish_pair_rate_target(
            &mut split_target,
            PairStartupOrder::ParallelWithRgbFallback,
        )
        .expect_err("split pair must force RgbBeforeIr without parallel fallback");
        assert!(
            matches!(&err, Error::CameraUnavailable(_)),
            "expected CameraUnavailable, got {err:?}"
        );
        assert_eq!(
            split_target.recover_calls, 0,
            "split pair must never attempt parallel fallback"
        );
        assert!(
            !is_parallel_startup_blocklisted(rgb_node, ir_node),
            "split pair must never enter the parallel blocklist"
        );
    }

    clear_parallel_startup_blocklist();
}

#[test]
fn establish_pair_rate_invokes_post_streamon_rgb_roi_hooks_on_serial_and_parallel_paths() {
    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _retain = crate::testenv::EnvGuard::unset("IRLUME_RETAINED_PROBE_BURST");
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    // 1. RGB-first startup fires on_rgb_post_streamon right after frame 1.
    let mut serial = TestPairRateTarget::new(
        "/dev/video-rgb-roi-serial-rgb",
        "/dev/video-rgb-roi-serial-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    establish_pair_rate_target(&mut serial, PairStartupOrder::RgbBeforeIr)
        .expect("serial pair startup should succeed");
    assert_eq!(
        serial.rgb_post_streamon_obs,
        vec![1],
        "RGB-first startup must invoke on_rgb_post_streamon right after first RGB dequeue"
    );

    // 2. Parallel startup fires rgb_hook on concurrent dequeues (first dequeue runs after STREAMON).
    let mut parallel = TestPairRateTarget::new(
        "/dev/video-rgb-roi-par-rgb",
        "/dev/video-rgb-roi-par-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    parallel.rgb.enable_probe_retention(RGB_BURST, 2);
    establish_pair_rate_target(&mut parallel, PairStartupOrder::ParallelWithRgbFallback)
        .expect("parallel pair startup should succeed");
    assert!(
        parallel.rgb_post_streamon_obs.is_empty(),
        "parallel startup skips start_rgb_before_ir"
    );
    assert!(
        !parallel.concurrent_rgb_hook_obs.is_empty(),
        "parallel startup must invoke rgb dequeue hook after STREAMON"
    );
    assert_eq!(
        parallel.concurrent_rgb_hook_obs[0], 1,
        "sound first RGB dequeue must report exact sound_observations == 1"
    );
    assert!(
        !parallel.rgb.retained_probe_timestamps().is_empty(),
        "retained frames should exist before simulating ROI reset invalidation"
    );
    // Simulating stale-ROI reset invalidation clears retained frames and raises
    // retention floor monotonically (floor - 1 rejected, floor accepted).
    let floor = parallel.rgb.sound_observations.saturating_add(3);
    parallel
        .rgb
        .update_probe_retention_min_sound_observation(floor);
    assert!(
        parallel.rgb.retained_probe_timestamps().is_empty(),
        "update_probe_retention_min_sound_observation must discard pre-reset retained frames"
    );
    // Two more frames leave sound_observations == floor - 1 (must NOT be retained).
    for _ in 0..2 {
        parallel
            .rgb
            .next_discarded_tracking_parks_inner(&mut 0, true)
            .expect("post-reset discard below floor should succeed");
    }
    assert!(
        parallel.rgb.retained_probe_timestamps().is_empty(),
        "frames strictly below updated min_sound_observation must not be retained"
    );
    // Next frame reaches sound_observations == floor (MUST be retained).
    parallel
        .rgb
        .next_discarded_tracking_parks_inner(&mut 0, true)
        .expect("post-reset discard at floor should succeed");
    assert_eq!(
        parallel.rgb.retained_probe_timestamps().len(),
        1,
        "frame at updated min_sound_observation must be retained"
    );

    // 3. Parallel-to-RGB-first fallback invokes on_rgb_post_streamon after recovery.
    let mut fallback = TestPairRateTarget::new(
        "/dev/video-rgb-roi-fallback-rgb",
        "/dev/video-rgb-roi-fallback-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(libc::ENOSPC)),
    );
    establish_pair_rate_target(&mut fallback, PairStartupOrder::ParallelWithRgbFallback)
        .expect("parallel fallback to RGB-first should recover cleanly");
    assert_eq!(fallback.recover_calls, 1);
    assert_eq!(
        fallback.rgb_post_streamon_obs.len(),
        1,
        "RGB-first fallback must invoke on_rgb_post_streamon once after fallback priming"
    );

    clear_parallel_startup_blocklist();
}

#[test]
fn paired_rate_establishment_drains_uvch_telemetry_fallback() {
    let _env = crate::testenv::env_lock();
    let _parallel = crate::testenv::EnvGuard::set("IRLUME_PARALLEL_STREAM_START", "0");
    clear_parallel_startup_blocklist();

    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let mut target = TestPairRateTarget::new(
        "/dev/video-uvch-pair-rgb",
        "/dev/video-uvch-pair-ir",
        ScriptedStartupFixture::healthy(120),
        ScriptedStartupFixture::healthy(120),
    );
    target.ir_uvch = Some(ir_metadata::UvchTelemetryLog::test_sentinel(events.clone()));

    establish_pair_rate_target(&mut target, PairStartupOrder::RgbBeforeIr)
        .expect("paired rate establishment succeeds");

    let drains = events
        .lock()
        .unwrap()
        .iter()
        .filter(|&&e| e == "uvch-drain")
        .count();
    assert!(
        drains >= rate_gate::RATE_WINDOW_CAPACITY,
        "paired rate establishment must drain UVCH telemetry across frames, got {drains}"
    );
}

#[test]
fn parallel_startup_never_falls_back_or_blocklists_on_first_frame_timeout() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let _lock = crate::testenv::env_lock();
    let _amort = crate::testenv::EnvGuard::unset("IRLUME_RATE_AMORTIZATION");
    let _parallel = crate::testenv::EnvGuard::unset("IRLUME_PARALLEL_STREAM_START");
    clear_parallel_startup_blocklist();

    // 1. Direct and wrapped FirstFrameTimedOut markers classify as non-recoverable.
    let direct = capture_control::first_frame_timed_out_io();
    let wrapped =
        mmap_capture::start_operation_error_for_test(capture_control::first_frame_timed_out_io());
    assert!(is_non_recoverable_pair_boundary_error(&direct));
    assert!(!is_recoverable_parallel_startup_error(&direct));
    assert!(is_non_recoverable_pair_boundary_error(&wrapped));
    assert!(!is_recoverable_parallel_startup_error(&wrapped));

    for (tag, err_io) in [("direct", direct), ("wrapped", wrapped)] {
        let rgb_node = format!("/dev/video-par-ff-rgb-{tag}");
        let ir_node = format!("/dev/video-par-ff-ir-{tag}");
        let mut target = TestPairRateTarget::new(
            &rgb_node,
            &ir_node,
            ScriptedStartupFixture::healthy(120),
            ScriptedStartupFixture::fail_immediately(err_io),
        );
        let err =
            establish_pair_rate_target(&mut target, PairStartupOrder::ParallelWithRgbFallback)
                .expect_err("first-frame timeout must fail");
        assert!(
            matches!(err, Error::StartupTimedOut(_)),
            "{tag}: expected StartupTimedOut, got {err:?}"
        );
        assert_eq!(
            target.recover_calls, 0,
            "{tag}: first-frame timeout must not trigger recover_both()"
        );
        assert!(
            !is_parallel_startup_blocklisted(&rgb_node, &ir_node),
            "{tag}: first-frame timeout must not poison blocklist_parallel_startup"
        );
    }

    // 2. Live auth-scoped first-frame watchdog on a silent IR stream expires cleanly
    // without recover_both() or blocklisting, emitting watchdog heartbeats.
    let rgb_live = "/dev/video-par-ff-live-rgb";
    let ir_live = "/dev/video-par-ff-live-ir";
    let heartbeats = std::sync::Arc::new(AtomicUsize::new(0));
    let mark = heartbeats.clone();
    let control = CaptureControl::with_progress(std::sync::Arc::new(move || {
        mark.fetch_add(1, Ordering::SeqCst);
    }))
    .with_deadline(Some(Instant::now() + Duration::from_secs(10)))
    .with_first_frame_timeout(Some(Duration::from_millis(50)));
    let mut live_target = TestPairRateTarget::new(
        rgb_live,
        ir_live,
        ScriptedStartupFixture::healthy(200),
        ScriptedStartupFixture::silent_timeout(Duration::from_millis(25)),
    );
    live_target.rgb.control = control.clone();
    live_target.ir.control = control;
    let err =
        establish_pair_rate_target(&mut live_target, PairStartupOrder::ParallelWithRgbFallback)
            .expect_err("silent IR stream under first-frame watchdog must fail");
    assert!(
        matches!(err, Error::StartupTimedOut(_)),
        "expected StartupTimedOut, got {err:?}"
    );
    assert_eq!(live_target.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(rgb_live, ir_live));
    assert!(
        heartbeats.load(Ordering::SeqCst) >= 1,
        "silent paired startup must emit at least one watchdog progress heartbeat"
    );

    // 3. Companion precedence: FirstFrameTimedOut beats recoverable ENOSPC,
    // and DeadlineExpired beats FirstFrameTimedOut.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut vs_enospc = TestPairRateTarget::new(
        "/dev/video-par-ff-enospc-rgb",
        "/dev/video-par-ff-enospc-ir",
        ScriptedStartupFixture::fail_immediately(std::io::Error::from_raw_os_error(libc::ENOSPC))
            .with_initial_error_barrier(barrier.clone()),
        ScriptedStartupFixture::fail_immediately(capture_control::first_frame_timed_out_io())
            .with_initial_error_barrier(barrier),
    );
    let err = establish_pair_rate_target(&mut vs_enospc, PairStartupOrder::ParallelWithRgbFallback)
        .expect_err("companion first-frame timeout must win over ENOSPC");
    assert!(matches!(err, Error::StartupTimedOut(_)), "got {err:?}");
    assert_eq!(vs_enospc.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-ff-enospc-rgb",
        "/dev/video-par-ff-enospc-ir"
    ));

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut vs_expired = TestPairRateTarget::new(
        "/dev/video-par-ff-exp-rgb",
        "/dev/video-par-ff-exp-ir",
        ScriptedStartupFixture::fail_immediately(capture_control::first_frame_timed_out_io())
            .with_initial_error_barrier(barrier.clone()),
        ScriptedStartupFixture::fail_immediately(capture_control::expired_io())
            .with_initial_error_barrier(barrier),
    );
    let err =
        establish_pair_rate_target(&mut vs_expired, PairStartupOrder::ParallelWithRgbFallback)
            .expect_err("companion DeadlineExpired must beat FirstFrameTimedOut");
    assert!(matches!(err, Error::DeadlineExpired), "got {err:?}");
    assert_eq!(vs_expired.recover_calls, 0);
    assert!(!is_parallel_startup_blocklisted(
        "/dev/video-par-ff-exp-rgb",
        "/dev/video-par-ff-exp-ir"
    ));

    // Any other non-recoverable pair boundary error (such as shutdown fault or
    // stale lease) must also beat FirstFrameTimedOut.
    for (tag, make_companion_err, expected_fragment) in [
        (
            "shutdown",
            capture_shutdown::fault_for_test as fn() -> std::io::Error,
            "stream stop was not confirmed",
        ),
        (
            "lease",
            || std::io::Error::other(lease::CameraLeaseError::Stale),
            "camera lifecycle reference is stale",
        ),
    ] {
        let rgb_node = format!("/dev/video-par-ff-nr-rgb-{tag}");
        let ir_node = format!("/dev/video-par-ff-nr-ir-{tag}");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut vs_nonrec = TestPairRateTarget::new(
            &rgb_node,
            &ir_node,
            ScriptedStartupFixture::fail_immediately(capture_control::first_frame_timed_out_io())
                .with_initial_error_barrier(barrier.clone()),
            ScriptedStartupFixture::fail_immediately(make_companion_err())
                .with_initial_error_barrier(barrier),
        );
        let err =
            establish_pair_rate_target(&mut vs_nonrec, PairStartupOrder::ParallelWithRgbFallback)
                .expect_err("companion non-recoverable boundary must beat FirstFrameTimedOut");
        assert!(
            matches!(&err, Error::CameraUnavailable(msg) if msg.contains(expected_fragment)),
            "{tag}: expected companion {expected_fragment}, got {err:?}"
        );
        assert_eq!(vs_nonrec.recover_calls, 0);
        assert!(!is_parallel_startup_blocklisted(&rgb_node, &ir_node));
    }

    clear_parallel_startup_blocklist();
}
