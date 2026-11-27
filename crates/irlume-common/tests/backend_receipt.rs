// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::backend_receipt::Receipt;

#[test]
fn backend_receipt_is_a_closed_versioned_digest_contract() {
    let good = format!(
        r#"{{"version":1,"daemon_sha256":"{}","service_sha256":"{}","socket_sha256":"{}","ort_drop_in_sha256":"{}"}}"#,
        "12".repeat(32),
        "ab".repeat(32),
        "34".repeat(32),
        "56".repeat(32)
    );
    let receipt = Receipt::decode(good.as_bytes()).unwrap();
    assert_eq!(receipt.daemon_sha256(), "12".repeat(32));
    for invalid in [
        good.replace(r#""version":1"#, r#""version":2"#),
        good.replace(&"ab".repeat(32), &"AB".repeat(32)),
        good.replace(&"34".repeat(32), "1234"),
        good.replace(r#""version":1"#, r#""version":1,"version":1"#),
        good.replace(r#""version":1"#, r#""version":1,"optional_payload":true"#),
    ] {
        assert!(Receipt::decode(invalid.as_bytes()).is_err(), "{invalid}");
    }
}

#[test]
fn backend_receipt_is_an_object_not_a_positional_array() {
    let array = format!(
        r#"[1,"{}","{}","{}","{}"]"#,
        "12".repeat(32),
        "ab".repeat(32),
        "34".repeat(32),
        "56".repeat(32)
    );
    assert!(
        Receipt::decode(array.as_bytes()).is_err(),
        "a positional array must not decode as a receipt"
    );
}
