// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;

#[test]
fn auth_backend_privileged_commands_refuse_an_ordinary_user() {
    let sb = Sandbox::new("backend-user");
    if !is_root() {
        for args in [
            &["preflight", "litert"][..],
            &["set", "litert", "--yes"],
            &["set", "hybrid", "--yes"],
        ] {
            let output = run(
                &mut sb.cmd(&[&["auth", "backend"][..], args].concat()),
                "unprivileged backend command",
            );
            assert_eq!(output.0, 1, "{args:?}: {output:?}");
            assert!(
                output.1.is_empty() && output.2.contains("requires root"),
                "{output:?}"
            );
        }
    }
}

#[test]
fn auth_backend_requires_explicit_acknowledgement_before_admission() {
    let sb = Sandbox::new("backend-ack");
    for target in ["litert", "hybrid"] {
        let output = run(
            &mut sb.isolated_root_cmd(&["auth", "backend", "set", target], &[]),
            "backend acknowledgement",
        );
        assert_eq!(output.0, 2, "{output:?}");
        assert!(output.2.contains("every account"), "{output:?}");
        assert!(output.2.contains("password"), "{output:?}");
        assert!(
            output
                .2
                .contains(&format!("sudo irlume auth backend set {target} --yes")),
            "{output:?}"
        );
        assert!(!output.2.contains("/usr/bin/busctl"), "{output:?}");
    }
}

#[test]
fn auth_backend_usage_errors_and_passive_status_are_distinct() {
    let sb = Sandbox::new("backend-usage");
    for args in [
        &[][..],
        &["status", "--yes"],
        &["preflight", "hybrid"],
        &["preflight", "litert", "--yes"],
        &["set", "unknown", "--yes"],
        &["set", "litert", "--yes", "--yes"],
        &["set", "hybrid", "yes"],
    ] {
        let output = run(
            &mut sb.cmd(&[&["auth", "backend"][..], args].concat()),
            "invalid backend command",
        );
        assert_eq!(output.0, 2, "{args:?}: {output:?}");
        assert!(
            output.1.is_empty() && output.2.contains("usage: irlume auth backend"),
            "{output:?}"
        );
    }
    let output = run(
        &mut sb.isolated_root_cmd(&["auth", "backend", "status"], &[]),
        "passive backend status",
    );
    assert_eq!(output.0, 0, "{output:?}");
    // The record is read through a trusted walk from `/` (ADR-0043 §1), and this
    // sandbox shows the host's root. An ordinary user's namespace shows that as
    // owned by "nobody", so there the default cannot be established; only tests
    // run as real root see it root-owned. Either way the line must be exact.
    let owner = run(
        &mut support::isolated_root_command(
            &sb.root,
            "/bin/sh",
            &["-c", "test -O / && echo root-owned || echo other"],
            &[],
            &[],
            &[],
        ),
        "owner of the sandbox root",
    );
    let configured = if owner.1.trim() == "root-owned" {
        "Configured: Hybrid"
    } else {
        "Configured: unconfirmed"
    };
    assert!(
        output.1.lines().any(|line| line.starts_with(configured)),
        "{owner:?} {output:?}"
    );
    let active = output
        .1
        .lines()
        .find(|line| line.starts_with("Active:"))
        .unwrap();
    for word in [
        "not reporting",
        "absent",
        "starting",
        "older build",
        "unsupported install",
    ] {
        assert!(active.contains(word), "{active}");
    }
    assert!(
        !active.contains("ready") && output.2.is_empty(),
        "{output:?}"
    );
}
