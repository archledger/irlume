#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The bounded RGB and luma Motion-JPEG (`V4L2_PIX_FMT_MJPEG`) decoders
//! (ADR-0045).
//!
//! Camera payloads arrive from external USB hardware into the privileged
//! daemon. Arbitrary byte strings must decode cleanly or fail closed without
//! panicking, hanging, or over-allocating, and every successful decode must
//! return exactly `width * height * 3` RGB8 bytes (`mjpg_to_rgb`) or
//! `width * height` 8-bit luma bytes (`mjpg_to_luma`) deterministically.

use irlume_camera::mjpg::{mjpg_to_luma, mjpg_to_rgb};
use libfuzzer_sys::fuzz_target;

fn check_rgb_and_luma(payload: &[u8], w: u32, h: u32, label: &str) {
    let rgb_first = mjpg_to_rgb(payload, w, h);
    let rgb_second = mjpg_to_rgb(payload, w, h);
    assert_eq!(
        rgb_first, rgb_second,
        "{label} RGB decode must be deterministic"
    );
    if let Ok(rgb) = rgb_first {
        assert_eq!(
            rgb.len(),
            (w as usize) * (h as usize) * 3,
            "successful {label} RGB decode must match negotiated RGB8 byte length"
        );
    }

    let luma_first = mjpg_to_luma(payload, w, h);
    let luma_second = mjpg_to_luma(payload, w, h);
    assert_eq!(
        luma_first, luma_second,
        "{label} luma decode must be deterministic"
    );
    if let Ok(luma) = luma_first {
        assert_eq!(
            luma.len(),
            (w as usize) * (h as usize),
            "successful {label} luma decode must match negotiated 8-bit luma byte length"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    // Keep fuzzed decode dimensions modest so libFuzzer spends its 45s budget
    // exploring marker/Huffman/MCU edge cases rather than allocating 25 MiB
    // buffers on random noise, while still testing out-of-bounds dimensions.
    let (w_dyn, h_dyn) = if data.len() >= 2 {
        (u32::from(data[0]) % 65, u32::from(data[1]) % 65)
    } else {
        (8, 8)
    };

    for (w, h) in [(8u32, 8u32), (32, 32), (w_dyn, h_dyn)] {
        check_rgb_and_luma(data, w, h, "MJPEG");
    }

    if data.len() > 2 {
        let payload = &data[2..];
        check_rgb_and_luma(payload, w_dyn, h_dyn, "prefixed MJPEG");
    }
});
