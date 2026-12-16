#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The bounded RGB Motion-JPEG (`V4L2_PIX_FMT_MJPEG`) decoder (ADR-0045).
//!
//! Camera payloads arrive from external USB hardware into the privileged
//! daemon. Arbitrary byte strings must decode cleanly or fail closed without
//! panicking, hanging, or over-allocating, and every successful decode must
//! return exactly `width * height * 3` RGB8 bytes deterministically.

use irlume_camera::mjpg::mjpg_to_rgb;
use libfuzzer_sys::fuzz_target;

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
        let first = mjpg_to_rgb(data, w, h);
        let second = mjpg_to_rgb(data, w, h);
        assert_eq!(first, second, "MJPEG decoding must be deterministic");
        if let Ok(rgb) = first {
            assert_eq!(
                rgb.len(),
                (w as usize) * (h as usize) * 3,
                "successful MJPEG decode must match negotiated RGB8 byte length"
            );
        }
    }

    if data.len() > 2 {
        let payload = &data[2..];
        let first = mjpg_to_rgb(payload, w_dyn, h_dyn);
        let second = mjpg_to_rgb(payload, w_dyn, h_dyn);
        assert_eq!(
            first, second,
            "prefixed MJPEG decoding must be deterministic"
        );
        if let Ok(rgb) = first {
            assert_eq!(
                rgb.len(),
                (w_dyn as usize) * (h_dyn as usize) * 3,
                "successful prefixed MJPEG decode must match negotiated RGB8 byte length"
            );
        }
    }
});
