// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Admission: the stock capture is admitted, and each refusal of the list
//! names the property that failed.

use super::backend_systemd::admit::{SERVICE_UNIT, SOCKET_UNIT};
use super::backend_systemd::capture::{capture, create};
use super::backend_systemd::{admission_for_status, Systemd, Unperformed, BUS, MANAGER};
use super::scripted::{arch_capable, Phase, Scripted, ARCH_262, BOOKWORM_252};
use irlume_common::backend::Backend;
use irlume_common::backend_activation::{ActivationOps as _, PlatformReason};
use irlume_common::backend_platform::{PackageManager, PlatformFamily, Release, ARCH, DEBIAN_12};
use serde_json::{json, Value};

type Mutation = Box<dyn FnOnce(&mut Scripted)>;
type UnitMutation = Box<dyn FnMut(&mut Scripted, &'static str)>;
type RefusalCase<N, M> = (N, M, &'static str, PlatformReason);

/// A reply as `busctl --json=short` prints it.
fn typed(signature: &str, data: Value) -> Value {
    json!({"type": signature, "data": data})
}

fn service(
    interface: &'static str,
    property: &'static str,
    value: Value,
) -> impl FnOnce(&mut Scripted) {
    move |host: &mut Scripted| {
        host.script
            .replaced
            .insert((SERVICE_UNIT, interface, property), value);
    }
}

fn socket(
    interface: &'static str,
    property: &'static str,
    value: Value,
) -> impl FnOnce(&mut Scripted) {
    move |host: &mut Scripted| {
        host.script
            .replaced
            .insert((SOCKET_UNIT, interface, property), value);
    }
}

/// The same replacement on both units.
fn both(
    interface: &'static str,
    property: &'static str,
    value: Value,
) -> impl FnOnce(&mut Scripted) {
    move |host: &mut Scripted| {
        for unit in [SERVICE_UNIT, SOCKET_UNIT] {
            host.script
                .replaced
                .insert((unit, interface, property), value.clone());
        }
    }
}

/// A command row the stock service does not have.
fn row(path: &str, argv: &[&str], flags: &[&str]) -> Value {
    typed(
        "a(sasasttttuii)",
        json!([[path, argv, flags, 0, 0, 0, 0, 0, 0, 0]]),
    )
}

fn admit(host: Scripted) -> (Result<(), PlatformReason>, Systemd<Scripted>) {
    let mut adapter = Systemd::new(host, Backend::LiteRt);
    (adapter.supported_platform(), adapter)
}

/// Admit a host a test has prepared, and return what refused: the property,
/// what was seen, and the typed reason.
fn refused_with(
    name: &str,
    prepare: impl FnOnce(&mut Scripted),
) -> (String, String, PlatformReason) {
    let mut host = Scripted::running();
    prepare(&mut host);
    let (outcome, adapter) = admit(host);
    let reason = outcome.expect_err(name);
    let (property, detail) = adapter
        .report()
        .refusal
        .clone()
        .expect("a refusal names its property");
    (property, detail, reason)
}

#[test]
fn the_stock_capture_is_admitted_in_both_states_and_admitted_twice_around_the_locks() {
    for phase in [Phase::Running, Phase::Stopped] {
        let mut host = Scripted::at(phase);
        host.script.status.clear();
        let (outcome, mut adapter) = admit(host);
        outcome.expect("the stock layout is admitted");
        adapter.prepare().expect("admitted under package locks");
        let report = adapter.report();
        assert_eq!(report.package_locks, Some(2));
        let admitted = report.admitted.as_ref().expect("admission recorded");
        // The checker's environment is the eight stock assignments as the
        // unit gave them.
        assert_eq!(
            admitted.stock_environment,
            DEBIAN_12
                .stock_exec_env()
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect::<Vec<_>>()
        );
        // systemd 252 has no `Socket.Service`: not available, not a guess.
        assert_eq!(admitted.socket_service, None);
        assert_eq!(admitted.manager_version, "252.39-1~deb12u2");
        assert!(report.refusal.is_none(), "{report:?}");

        let host = &adapter.host;
        // Admission, the package locks, admission again: the locks are held
        // before the second read of every property.
        assert!(host.before("installed", "package-locks"));
        let locked = host
            .log
            .iter()
            .position(|line| line == "package-locks")
            .unwrap();
        assert!(host.log[locked + 1..]
            .iter()
            .any(|line| line == "named:/usr/lib/systemd/system/irlumed.service.d/10-ort.conf"));
        assert_eq!(
            host.log
                .iter()
                .filter(|line| line.contains("installed"))
                .count(),
            2,
            "{:?}",
            host.log
        );
        // Every property was read through the fixed arguments, and the two
        // units were bound to the packaged files by inode.
        assert!(host.log.iter().any(|line| line.contains(
            "run:Busctl --system --auto-start=no --json=short get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/irlumed_2eservice org.freedesktop.systemd1.Service ExecStartEx"
        )));
        assert!(host.asked("named:/lib/systemd/system/irlumed.service"));
        assert!(host.asked("named:/lib/systemd/system/irlumed.socket"));
        assert!(host.asked("run:Dpkg --print-architecture"));
        assert!(host.asked("call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s lightdm.service"));
        assert!(host.asked("GetUnit s display-manager.service"));
        assert!(host.asked("Manager ListJobs"));
        // Admission reads; it acts on nothing.
        assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
        assert!(!host.asked("check"));
        assert!(!host.asked("lease:"));
    }
}

#[test]
fn name_arrays_are_compared_as_sets() {
    // The eight stock assignments in another order, with two documented
    // settings added, are the same unit.
    let mut host = Scripted::running();
    let mut environment: Vec<String> = DEBIAN_12
        .stock_exec_env()
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    environment.extend(["IRLUME_LOG=debug", "IRLUME_TCTI=device:/dev/tpmrm0"].map(String::from));
    environment.reverse();
    service(
        "Unit",
        "Wants",
        typed("as", json!(["tmp.mount", "irlumed.socket"])),
    )(&mut host);
    let list = typed(
        "as",
        Value::Array(
            environment
                .iter()
                .map(|e| Value::String(e.clone()))
                .collect(),
        ),
    );
    service("Service", "Environment", list)(&mut host);
    let (outcome, _) = admit(host);
    outcome.expect("order is not a change");
}

#[test]
fn bookworm_socket_service_absence_requires_the_exact_diagnostic_and_typed_socket() {
    const ABSENT: &str = "Failed to get property Service on interface org.freedesktop.systemd1.Socket: Unknown interface org.freedesktop.systemd1.Socket or property Service.\n";
    let mut host = Scripted::running();
    host.script.socket_service_error = Some(ABSENT);
    let (result, adapter) = admit(host);
    result.expect("stock systemd 252 has no Socket.Service");
    assert_eq!(
        adapter.report().admitted.as_ref().unwrap().socket_service,
        None
    );
    assert!(adapter.host.before("Socket Accept", "Socket Service"));

    for error in [
        "Unknown property.\n",
        "Failed to get property Service on interface org.freedesktop.systemd1.Socket: Unknown interface org.freedesktop.systemd1.Socket or property Service.\nAdditional diagnostic\n",
        "Failed to get property Service on interface org.freedesktop.systemd1.Socket: Access denied\n",
        "Failed to get property Service on interface org.freedesktop.systemd1.Socket: Transport endpoint is not connected\n",
        "Failed to get property Service on interface org.freedesktop.systemd1.Socket: Unknown interface org.freedesktop.systemd1.Socket or property Listen.\n",
    ] {
        let (property, _, reason) = refused_with(error, |host| host.script.socket_service_error = Some(error));
        assert_eq!((property.as_str(), reason), ("Socket.Service", PlatformReason::Unverified));
    }

    let (property, _, _) = refused_with("no typed sibling", |host| {
        host.script.socket_service_error = Some(ABSENT);
        host.script.raw.insert(
            (SOCKET_UNIT, "Socket", "Accept"),
            r#"{"type":"s","data":"false"}"#,
        );
    });
    assert_eq!(property, "Socket.Accept");

    let (property, _, reason) = refused_with("timed out", |host| {
        host.script.socket_service_timeout = true
    });
    assert_eq!(
        (property.as_str(), reason),
        ("Socket.Service", PlatformReason::Busy)
    );
    let (property, _, reason) = refused_with(
        "malformed success",
        socket("Socket", "Service", typed("b", json!(true))),
    );
    assert_eq!(
        (property.as_str(), reason),
        ("Socket.Service", PlatformReason::Unverified)
    );

    let mut host = Scripted::running();
    socket("Socket", "Service", typed("s", json!(SERVICE_UNIT)))(&mut host);
    let (outcome, adapter) = admit(host);
    outcome.unwrap();
    assert_eq!(
        adapter
            .report()
            .admitted
            .as_ref()
            .unwrap()
            .socket_service
            .as_deref(),
        Some(SERVICE_UNIT)
    );
}

/// Each of `names` is a mount unit the manager loaded from a unit file, as
/// a host whose layout has that path on its own mount does.
fn mounted(host: &mut Scripted, names: &[&'static str]) {
    for name in names.iter().filter(|name| name.ends_with(".mount")) {
        host.script
            .mounts
            .insert(name, ("loaded", "/run/systemd/generator/mount"));
    }
}

#[test]
fn stock_requires_allows_mount_ancestors_but_not_unrelated_units() {
    let mut host = Scripted::running();
    let mounts = vec![
        "-.mount",
        "var.mount",
        "var-tmp.mount",
        "sysinit.target",
        "system.slice",
    ];
    service("Unit", "Requires", typed("as", json!(mounts)))(&mut host);
    socket(
        "Unit",
        "Requires",
        typed(
            "as",
            json!(["-.mount", "run.mount", "sysinit.target", "system.slice"]),
        ),
    )(&mut host);
    admit(host)
        .0
        .expect("stock paths can be on separate mounts");
    for extra in ["var-lib.mount", "run.mount", "home.mount", "x.service"] {
        let mut requires = mounts.clone();
        requires.push(extra);
        let (property, _, reason) = refused_with(
            extra,
            service("Unit", "Requires", typed("as", json!(requires))),
        );
        assert_eq!(
            (property.as_str(), reason),
            ("Unit.Requires", PlatformReason::Unsupported)
        );
    }
}

/// Under systemd 262 the mount units in the service's `Unit.Wants` follow
/// the host's layout of `/tmp` and `/var/tmp`, so any mount of a parent
/// directory of those paths, the root's `-.mount` included, is admitted
/// and every other mount is not. In the capable layout each admitted layout
/// is admitted for Plasma Login; the standard base reads past the edges and
/// refuses at its environment.
#[test]
fn the_262_service_wants_follow_the_mount_layout_of_its_temporary_directories() {
    let wants = |names: &[&str]| service("Unit", "Wants", typed("as", json!(names)));
    let refusal = |name: &str, prepare: Box<dyn FnOnce(&mut Scripted)>| {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        prepare(&mut host);
        let (outcome, adapter) = admit(host);
        let reason = outcome.expect_err(name);
        assert_eq!(reason, PlatformReason::Unsupported, "{name}");
        adapter.report().refusal.clone().expect("named").0
    };
    for (name, names) in [
        ("/tmp on /", &["-.mount", "irlumed.socket"][..]),
        (
            "/tmp as tmpfs",
            &["-.mount", "irlumed.socket", "tmp.mount"][..],
        ),
        (
            "a separate /var",
            &["-.mount", "irlumed.socket", "tmp.mount", "var.mount"][..],
        ),
        (
            "a separate /var/tmp",
            &["-.mount", "irlumed.socket", "tmp.mount", "var-tmp.mount"][..],
        ),
    ] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        mounted(&mut host, names);
        wants(names)(&mut host);
        let (outcome, adapter) = admit(host);
        outcome
            .unwrap_or_else(|reason| panic!("{name}: {reason:?} {:?}", adapter.report().refusal));
        assert_eq!(
            adapter.report().admitted.as_ref().unwrap().row,
            "arch-plasmalogin",
            "{name}"
        );
    }
    for (name, names) in [
        ("/tmp on /", &["-.mount", "irlumed.socket"][..]),
        (
            "/tmp as tmpfs",
            &["-.mount", "irlumed.socket", "tmp.mount"][..],
        ),
        (
            "a separate /var",
            &["-.mount", "irlumed.socket", "tmp.mount", "var.mount"][..],
        ),
        (
            "a separate /var/tmp",
            &["-.mount", "irlumed.socket", "tmp.mount", "var-tmp.mount"][..],
        ),
    ] {
        assert_eq!(
            refusal(
                name,
                Box::new(move |host: &mut Scripted| {
                    mounted(host, names);
                    wants(names)(host);
                })
            ),
            "Service.Environment",
            "{name}"
        );
    }
    for (name, names) in [
        (
            "home.mount",
            &["-.mount", "home.mount", "irlumed.socket", "tmp.mount"][..],
        ),
        (
            "a mount below a temporary directory",
            &["-.mount", "irlumed.socket", "tmp-x.mount", "tmp.mount"][..],
        ),
        (
            "a duplicate mount",
            &["-.mount", "-.mount", "irlumed.socket", "tmp.mount"][..],
        ),
        (
            "a duplicate socket",
            &["-.mount", "irlumed.socket", "irlumed.socket", "tmp.mount"][..],
        ),
        ("no irlumed.socket", &["-.mount", "tmp.mount"][..]),
        (
            "another unit",
            &["-.mount", "irlumed.socket", "tmp.mount", "x.service"][..],
        ),
    ] {
        assert_eq!(
            refusal(
                name,
                Box::new(move |host: &mut Scripted| {
                    mounted(host, names);
                    wants(names)(host);
                })
            ),
            "Unit.Wants",
            "{name}"
        );
    }
}

/// The two Arch rows on their capture, each in the capable layout.
fn arch_rows() -> [(&'static str, Scripted); 2] {
    let mut plasma = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut plasma);
    [
        ("arch-plasmalogin", plasma),
        ("arch-lightdm", arch_lightdm()),
    ]
}

/// systemd 262 orders both units after `-.mount` but adds the `Requires`
/// edge only when that mount has a unit file (`fragment_path`, in
/// `unit_add_mount_dependencies` of v262.2's `src/core/unit.c`). A root
/// mounted from the kernel's `root=` with no `/etc/fstab` line, as on
/// Arch's cloud image, has none. These are the edges read from both units
/// there, in an offline guest: both rows are admitted with and without it.
#[test]
fn the_262_requires_admit_the_root_mount_with_or_without_its_unit_file() {
    for (name, requires) in [
        (
            "root in /etc/fstab",
            &["-.mount", "sysinit.target", "system.slice"][..],
        ),
        ("root from root=", &["sysinit.target", "system.slice"][..]),
    ] {
        for (row, mut host) in arch_rows() {
            both("Unit", "Requires", typed("as", json!(requires)))(&mut host);
            let (outcome, adapter) = admit(host);
            outcome.unwrap_or_else(|reason| {
                panic!("{name}, {row}: {reason:?} {:?}", adapter.report().refusal)
            });
            assert_eq!(
                adapter.report().admitted.as_ref().unwrap().row,
                row,
                "{name}"
            );
        }
    }
}

/// Only the root mount became optional: every non-mount requirement stays
/// required, and a duplicate, an unrelated mount or another unit is still
/// refused, on both Arch rows and on either unit.
#[test]
fn the_262_requires_still_refuse_a_missing_requirement_or_an_extra_edge() {
    for (name, requires) in [
        ("no sysinit.target", &["-.mount", "system.slice"][..]),
        ("no system.slice", &["sysinit.target"][..]),
        ("nothing", &[][..]),
        (
            "a duplicate root",
            &["-.mount", "-.mount", "sysinit.target", "system.slice"][..],
        ),
        (
            "a duplicate target",
            &["sysinit.target", "sysinit.target", "system.slice"][..],
        ),
        (
            "an unrelated mount",
            &["home.mount", "sysinit.target", "system.slice"][..],
        ),
        (
            "another unit",
            &["sysinit.target", "system.slice", "x.service"][..],
        ),
    ] {
        for unit in [SERVICE_UNIT, SOCKET_UNIT] {
            for (row, mut host) in arch_rows() {
                host.script
                    .replaced
                    .insert((unit, "Unit", "Requires"), typed("as", json!(requires)));
                let (outcome, adapter) = admit(host);
                assert_eq!(
                    outcome,
                    Err(PlatformReason::Unsupported),
                    "{name}, {unit}, {row}"
                );
                assert_eq!(
                    adapter.report().refusal.clone().expect("named").0,
                    "Unit.Requires",
                    "{name}, {unit}, {row}"
                );
            }
        }
    }
}

/// Debian 12's systemd 252 row keeps `-.mount` required.
#[test]
fn the_252_requires_keep_the_root_mount_required() {
    let (property, _, reason) = refused_with(
        "root from root=",
        both(
            "Unit",
            "Requires",
            typed("as", json!(["sysinit.target", "system.slice"])),
        ),
    );
    assert_eq!(
        (property.as_str(), reason),
        ("Unit.Requires", PlatformReason::Unsupported)
    );
}

/// Debian's systemd 252 has no mount-derived `Wants`: its stock list is
/// compared exactly, so an extra `-.mount` is refused.
#[test]
fn the_252_service_wants_are_compared_exactly() {
    for names in [
        &["-.mount", "irlumed.socket", "tmp.mount"][..],
        &["irlumed.socket"][..],
        &["irlumed.socket", "tmp.mount", "var-tmp.mount"][..],
    ] {
        let (property, _, reason) = refused_with(
            &names.join(" "),
            service("Unit", "Wants", typed("as", json!(names))),
        );
        assert_eq!(
            (property.as_str(), reason),
            ("Unit.Wants", PlatformReason::Unsupported),
            "{names:?}"
        );
    }
}

/// systemd derives a `Wants` or `Requires` edge to the mount of a path's
/// parent only from a mount unit it has loaded from a unit file: v252's and
/// v262.2's `unit_add_mount_dependencies` (`src/core/unit.c`) and
/// `mount_add_mount_dependencies` (`src/core/mount.c`) add `After` for any
/// loaded mount and the pulling edge only `if (m->fragment_path)`. Whether
/// the mount is active does not enter. A drop-in can name the same mount
/// unit, so a mount edge is admitted only where the manager's own topology
/// would derive it; then the edge is the stock unit's, whoever also named
/// it.
#[test]
fn a_mount_edge_is_admitted_only_where_the_manager_derives_it() {
    let topologies: [(&str, Option<(&'static str, &'static str)>); 4] = [
        ("not loaded", None),
        ("not found", Some(("not-found", ""))),
        ("masked", Some(("masked", "/etc/systemd/system/var.mount"))),
        ("without a unit file", Some(("loaded", ""))),
    ];
    for (name, topology) in topologies {
        let place = move |host: &mut Scripted| {
            if let Some(found) = topology {
                host.script.mounts.insert("var.mount", found);
            }
        };
        // systemd 262: a `Wants` edge for /var/tmp on a host whose /var is
        // on the root.
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        place(&mut host);
        service(
            "Unit",
            "Wants",
            typed(
                "as",
                json!(["-.mount", "irlumed.socket", "tmp.mount", "var.mount"]),
            ),
        )(&mut host);
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Err(PlatformReason::Unsupported), "{name}");
        let (property, detail) = adapter.report().refusal.clone().expect("named");
        assert_eq!(property, "Unit.Wants", "{name}");
        assert!(detail.contains("var.mount"), "{name}: {detail}");

        // systemd 252 keeps the comparison by name its capture and guest
        // qualification pinned (#1472): the same edge in `Requires` is
        // admitted there without asking the manager about the mount.
        let mut host = Scripted::running();
        place(&mut host);
        service(
            "Unit",
            "Requires",
            typed(
                "as",
                json!(["-.mount", "sysinit.target", "system.slice", "var.mount"]),
            ),
        )(&mut host);
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Ok(()), "{name}");
        assert!(!adapter.host.asked("GetUnit s var.mount"), "{name}");
    }

    // The captures' own mount edges are held to the same rule: a tmpfs
    // `/tmp` with no unit file gets no `Wants` edge from systemd.
    for (row, mut host) in arch_rows() {
        host.script.mounts.insert("tmp.mount", ("loaded", ""));
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Err(PlatformReason::Unsupported), "{row}");
        assert_eq!(
            adapter.report().refusal.clone().expect("named").0,
            "Unit.Wants",
            "{row}"
        );
    }
}

/// A root mounted from `root=` with no `/etc/fstab` line has no unit file:
/// systemd 262 then gives neither unit a pulling edge to `-.mount`, and
/// that layout is admitted on both Arch rows. A `-.mount` edge on that
/// host is not systemd's, on either unit.
#[test]
fn the_262_root_mount_edges_follow_whether_the_root_has_a_unit_file() {
    let root_from_kernel = |host: &mut Scripted| {
        host.script.mounts.insert("-.mount", ("loaded", ""));
        service(
            "Unit",
            "Wants",
            typed("as", json!(["irlumed.socket", "tmp.mount"])),
        )(host);
        both(
            "Unit",
            "Requires",
            typed("as", json!(["sysinit.target", "system.slice"])),
        )(host);
    };
    for (row, mut host) in arch_rows() {
        root_from_kernel(&mut host);
        let (outcome, adapter) = admit(host);
        outcome.unwrap_or_else(|reason| panic!("{row}: {reason:?} {:?}", adapter.report().refusal));
        assert_eq!(adapter.report().admitted.as_ref().unwrap().row, row);
    }
    // `-.mount` is passed after `--`, which busctl needs to read it as an
    // argument (checked on Arch's systemd 262.2), and only to that call.
    let mut host = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut host);
    let (outcome, adapter) = admit(host);
    assert_eq!(outcome, Ok(()));
    assert!(adapter.host.asked(
        "run:Busctl --system --auto-start=no --json=short -- call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s -.mount"
    ));
    let mut debian = Scripted::running();
    debian.observe_running_lightdm();
    debian.script.lightdm_mounts = [Ok(vec![((1, 2), 3)]), Ok(vec![((1, 2), 3)])].into();
    let (outcome, adapter) = admit(debian);
    assert_eq!(outcome, Ok(()));
    assert!(!adapter.host.asked(" -- "), "{:?}", adapter.host.log);
    for (unit, property, edges) in [
        (
            SERVICE_UNIT,
            "Wants",
            json!(["-.mount", "irlumed.socket", "tmp.mount"]),
        ),
        (
            SERVICE_UNIT,
            "Requires",
            json!(["-.mount", "sysinit.target", "system.slice"]),
        ),
        (
            SOCKET_UNIT,
            "Requires",
            json!(["-.mount", "sysinit.target", "system.slice"]),
        ),
    ] {
        for (row, mut host) in arch_rows() {
            root_from_kernel(&mut host);
            host.script
                .replaced
                .insert((unit, "Unit", property), typed("as", edges.clone()));
            let (outcome, adapter) = admit(host);
            assert_eq!(
                outcome,
                Err(PlatformReason::Unsupported),
                "{unit} {property} {row}"
            );
            let (named, detail) = adapter.report().refusal.clone().expect("named");
            assert_eq!(named, format!("Unit.{property}"), "{unit} {row}");
            assert!(detail.contains("-.mount"), "{detail}");
        }
    }
}

/// The mount unit is read like irlumed's own: an object naming another
/// unit is not it, and a property the manager does not answer leaves the
/// edge unverified.
#[test]
fn a_mount_edge_the_manager_cannot_show_is_refused() {
    let wants = |host: &mut Scripted| {
        arch_capable(host);
        mounted(host, &["var.mount"]);
        service(
            "Unit",
            "Wants",
            typed(
                "as",
                json!(["-.mount", "irlumed.socket", "tmp.mount", "var.mount"]),
            ),
        )(host);
    };
    for (name, prepare, expected) in [
        (
            "another unit's object",
            Box::new(|host: &mut Scripted| {
                host.script.mount_ids.insert("var.mount", "var-tmp.mount");
            }) as Mutation,
            PlatformReason::Unsupported,
        ),
        (
            "no FragmentPath",
            Box::new(|host: &mut Scripted| {
                host.script
                    .mount_missing
                    .insert(("var.mount", "FragmentPath"));
            }),
            PlatformReason::Unverified,
        ),
        (
            "no LoadState",
            Box::new(|host: &mut Scripted| {
                host.script.mount_missing.insert(("var.mount", "LoadState"));
            }),
            PlatformReason::Unverified,
        ),
        (
            "a GetUnit failure other than not loaded",
            Box::new(|host: &mut Scripted| {
                host.script
                    .get_unit_errors
                    .insert("var.mount", "Call failed: Connection timed out\n");
            }),
            PlatformReason::Unverified,
        ),
    ] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        wants(&mut host);
        prepare(&mut host);
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Err(expected), "{name}");
        assert_eq!(
            adapter.report().refusal.clone().expect("named").0,
            "Unit.Wants",
            "{name}"
        );
    }
}

#[test]
fn effective_units_cannot_start_stop_or_trigger_another_service() {
    for (unit, property, value) in [
        (
            SERVICE_UNIT,
            "Wants",
            json!(["tmp.mount", "irlumed.socket", "x.service"]),
        ),
        (
            SERVICE_UNIT,
            "Conflicts",
            json!(["lightdm.service", "shutdown.target"]),
        ),
        (
            SERVICE_UNIT,
            "RequiresMountsFor",
            json!(["/var/tmp", "/etc/irlume", "/mnt/other"]),
        ),
        (SOCKET_UNIT, "OnFailure", json!(["x.service"])),
        (SOCKET_UNIT, "Triggers", json!(["x.service"])),
    ] {
        let name = format!("{unit} {property}");
        let (found, _, reason) = refused_with(&name, |host| {
            host.script
                .replaced
                .insert((unit, "Unit", property), typed("as", value));
        });
        assert_eq!(found, format!("Unit.{property}"), "{name}");
        assert_eq!(reason, PlatformReason::Unsupported, "{name}");
    }
}

/// One `Condition*=` or `Assert*=` row, as `Unit.Conditions` and
/// `Unit.Asserts` print it.
fn condition(kind: &str) -> Value {
    typed(
        "a(sbbsi)",
        json!([[kind, false, false, "/etc/irlume/skip", 0]]),
    )
}

#[test]
fn a_condition_or_an_assert_on_either_unit_refuses() {
    for (unit, property, kind) in [
        (SERVICE_UNIT, "Conditions", "ConditionPathExists"),
        (SOCKET_UNIT, "Conditions", "ConditionPathExists"),
        (SERVICE_UNIT, "Asserts", "AssertPathExists"),
        (SOCKET_UNIT, "Asserts", "AssertPathExists"),
    ] {
        let name = format!("{unit} {property}");
        let (found, detail, reason) = refused_with(&name, |host| {
            host.script
                .replaced
                .insert((unit, "Unit", property), condition(kind));
        });
        assert_eq!(found, format!("Unit.{property}"), "{name}: {detail}");
        assert_eq!(reason, PlatformReason::Unsupported, "{name}: {detail}");
    }
}

#[test]
fn a_condition_or_an_assert_that_appears_after_admission_is_a_changed_unit() {
    use irlume_common::backend_activation::{
        ActivationError, RecheckReason, UnitsAfterFailedResume,
    };
    for (unit, property, kind) in [
        (SERVICE_UNIT, "Conditions", "ConditionPathExists"),
        (SOCKET_UNIT, "Asserts", "AssertPathExists"),
    ] {
        let name = format!("{unit} {property}");
        let mut host = Scripted::running();
        host.script.confirm = Some(4242);
        host.script.daemon_pids.insert(4242);
        // Admitted with empty lists while running; the entry is there once
        // the units are stopped, at the recheck before the commit.
        host.script
            .stopped
            .insert((unit, "Unit", property), condition(kind));
        let mut adapter = Systemd::new(host, Backend::LiteRt);
        let outcome = adapter.change(true);
        // The resume reads the entry again too, so nothing is started and
        // both units are proven stopped.
        assert!(
            matches!(
                &outcome,
                Err(ActivationError::ResumeFailed {
                    refused,
                    units: UnitsAfterFailedResume::Stopped,
                    ..
                }) if matches!(**refused, ActivationError::Recheck(RecheckReason::UnitsChanged))
            ),
            "{name}: {outcome:?}"
        );
        assert!(adapter.host.published.is_empty(), "{name}");
        assert!(adapter.host.started_units().is_empty(), "{name}");
        let (found, _) = adapter.report().refusal.clone().expect("named");
        assert_eq!(found, format!("Unit.{property}"), "{name}");
    }
}

#[test]
fn a_reverse_edge_that_carries_a_stop_outward_refuses() {
    for property in [
        "ConsistsOf",
        "RequiredBy",
        "BoundBy",
        "RequisiteOf",
        "PropagatesStopTo",
    ] {
        for unit in [SERVICE_UNIT, SOCKET_UNIT] {
            let name = format!("{unit} {property}");
            let (found, detail, reason) = refused_with(&name, |host| {
                host.script
                    .replaced
                    .insert((unit, "Unit", property), typed("as", json!(["x.service"])));
            });
            assert_eq!(found, format!("Unit.{property}"), "{name}: {detail}");
            assert_eq!(reason, PlatformReason::Unsupported, "{name}: {detail}");
        }
    }
}

#[test]
fn a_display_manager_object_that_is_not_loaded_is_refused() {
    let (property, _, reason) = refused_with("LightDM LoadState", |host| {
        host.script.lightdm_load_state = Some("not-found");
    });
    assert_eq!(property, "lightdm.service");
    assert_eq!(reason, PlatformReason::Unsupported);
}

#[test]
fn a_major_without_a_fixture_is_refused_naming_the_version() {
    let (property, detail, reason) = refused_with("an unadmitted major", |host| {
        host.script
            .manager
            .insert("Version", typed("s", json!("263.1-1")));
    });
    assert_eq!(
        (reason, property.as_str(), detail.as_str()),
        (PlatformReason::Unsupported, "Manager.Version", "263.1-1")
    );
    // Another release of an admitted major is the same major.
    let mut host = Scripted::running();
    host.script
        .manager
        .insert("Version", typed("s", json!("252.40-1~deb12u3")));
    let (outcome, adapter) = admit(host);
    outcome.expect("a later 252 release is admitted");
    assert_eq!(
        adapter.report().admitted.as_ref().unwrap().manager_version,
        "252.40-1~deb12u3"
    );
}

#[test]
fn an_unlisted_display_manager_is_refused_by_unit() {
    let (property, detail, reason) = refused_with("SDDM", |host| {
        host.script.alias_unit = Some("sddm.service");
    });
    assert_eq!(
        (reason, property.as_str()),
        (PlatformReason::Unsupported, "display-manager.service")
    );
    assert!(detail.contains("sddm.service"), "{detail}");
    assert!(detail.contains("lightdm.service"), "{detail}");
}

#[test]
fn the_admitted_row_is_named() {
    let (outcome, adapter) = admit(Scripted::running());
    outcome.expect("the stock layout is admitted");
    assert_eq!(
        adapter.report().admitted.as_ref().unwrap().row,
        "debian-12-lightdm"
    );
}

/// The Debian identity and its systemd 252 major, with no display-manager
/// row.
static WITHOUT_ROWS: PlatformFamily = PlatformFamily {
    id: "debian-12-without-rows",
    os_id: "debian",
    release: Release::Version("12"),
    systemd: DEBIAN_12.systemd,
    units: DEBIAN_12.units,
    package_manager: PackageManager::Dpkg,
    display_managers: &[],
    isa_baseline: "x86-64",
    symbol_floor: DEBIAN_12.symbol_floor,
    host_libraries: DEBIAN_12.host_libraries,
};

#[test]
fn a_recognized_family_without_rows_is_refused_by_admission() {
    let (outcome, adapter) = admit(Scripted::on(BOOKWORM_252, &WITHOUT_ROWS));
    let reason = outcome.expect_err("a family without rows admits nothing");
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(
        (reason, property.as_str(), detail.as_str()),
        (
            PlatformReason::Unsupported,
            "display-manager.service",
            "no admitted display-manager row for this family: debian-12-without-rows"
        )
    );
    assert!(adapter.report().admitted.is_none());

    let (outcome, adapter) = admit(Scripted::on(BOOKWORM_252, &ARCH));
    let reason = outcome.expect_err("Arch admits no systemd 252");
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(
        (reason, property.as_str(), detail.as_str()),
        (
            PlatformReason::Unsupported,
            "Manager.Version",
            "252.39-1~deb12u2"
        )
    );
    assert!(adapter.report().admitted.is_none());
}

#[test]
fn an_untrusted_drop_in_directory_refuses_even_when_the_unit_is_otherwise_stock() {
    // A drop-in at a path outside the three unit roots.
    let (property, detail, reason) = refused_with("outside unit roots", |host| {
        both(
            "Unit",
            "DropInPaths",
            typed(
                "as",
                json!(["/run/systemd/system/irlumed.service.d/10-ort.conf"]),
            ),
        )(host);
    });
    assert_eq!(property, "Unit.DropInPaths");
    assert_eq!(reason, PlatformReason::Unsupported);
    assert!(detail.contains("/etc, /usr/lib or /lib"), "{detail}");
}

#[test]
fn every_admission_refusal_names_its_property() {
    use PlatformReason::{Busy, Unsupported, Unverified};
    let manager = |property: &'static str, value: Value| {
        move |host: &mut Scripted| {
            host.script.manager.insert(property, value);
        }
    };
    let cases: Vec<RefusalCase<&str, Mutation>> = vec![
        // The platform.
        (
            "manager version",
            Box::new(manager("Version", typed("s", json!("253.3-1")))),
            "Manager.Version",
            Unsupported,
        ),
        (
            "manager version prefix",
            Box::new(manager("Version", typed("s", json!("25")))),
            "Manager.Version",
            Unsupported,
        ),
        (
            "manager architecture",
            Box::new(manager("Architecture", typed("s", json!("arm64")))),
            "Manager.Architecture",
            Unsupported,
        ),
        (
            "dpkg architecture",
            Box::new(|host| host.script.architecture = Some("arm64")),
            "dpkg --print-architecture",
            Unsupported,
        ),
        (
            "dpkg fails",
            Box::new(|host| host.script.architecture = None),
            "dpkg --print-architecture",
            Unsupported,
        ),
        (
            "an os-release that names no family",
            Box::new(|host| host.family_error = Some(std::io::ErrorKind::Unsupported)),
            "os-release",
            Unsupported,
        ),
        (
            "an os-release that does not parse",
            Box::new(|host| host.family_error = Some(std::io::ErrorKind::InvalidData)),
            "os-release",
            Unverified,
        ),
        (
            "a job is queued",
            Box::new(|host| {
                host.script.manager.insert(
                    "ListJobs",
                    typed(
                        "a(usssoo)",
                        json!([[[
                            7,
                            "x.service",
                            "start",
                            "waiting",
                            "/org/freedesktop/systemd1/job/7",
                            "/org/freedesktop/systemd1/unit/x_2eservice"
                        ]]]),
                    ),
                );
            }),
            "Manager.ListJobs",
            Busy,
        ),
        (
            "a job count",
            Box::new(manager("NJobs", typed("u", json!(1)))),
            "Manager.NJobs",
            Busy,
        ),
        (
            "manager version with another type",
            Box::new(|host| {
                host.script
                    .manager
                    .insert("Version", typed("u", json!(252)));
            }),
            "Manager.Version",
            Unverified,
        ),
        (
            "a missing tool",
            Box::new(|host| {
                host.script.tools_missing.insert("busctl");
            }),
            "/usr/bin/busctl",
            Unsupported,
        ),
        (
            "a tool elsewhere",
            Box::new(|host| {
                host.script.tool_elsewhere.insert("busctl");
            }),
            "/usr/bin/busctl",
            Unsupported,
        ),
        // The display manager.
        (
            "lightdm not loaded",
            Box::new(|host| {
                host.script.unloaded.insert("lightdm.service");
            }),
            "display-manager.service",
            Unsupported,
        ),
        (
            "alias not loaded",
            Box::new(|host| {
                host.script.unloaded.insert("display-manager.service");
            }),
            "display-manager.service",
            Unsupported,
        ),
        (
            "alias elsewhere",
            Box::new(|host| host.script.alias_elsewhere = true),
            "display-manager.service",
            Unsupported,
        ),
        // The receipt.
        (
            "receipt invalid",
            Box::new(|host| host.installed = Some(("receipt", std::io::ErrorKind::InvalidData))),
            "receipt",
            Unverified,
        ),
        (
            "receipt absent",
            Box::new(|host| host.script.no_receipt = true),
            "receipt",
            Unverified,
        ),
        (
            "another platform",
            Box::new(|host| host.installed = Some(("os-release", std::io::ErrorKind::Unsupported))),
            "receipt",
            Unsupported,
        ),
        // The state.
        (
            "unpaired",
            Box::new(|host| {
                host.phase.insert(SERVICE_UNIT, Phase::Stopped);
            }),
            "Unit.ActiveState",
            Unsupported,
        ),
        (
            "failed",
            Box::new(service("Unit", "ActiveState", typed("s", json!("failed")))),
            "Unit.ActiveState",
            Unsupported,
        ),
        // The service.
        (
            "two commands",
            Box::new(service(
                "Service",
                "ExecStartEx",
                json!({"type":"a(sasasttttuii)","data":[["/usr/bin/irlumed",["/usr/bin/irlumed"],[],0,0,0,0,0,0,0],["/bin/true",["/bin/true"],[],0,0,0,0,0,0,0]]}),
            )),
            "Service.ExecStartEx",
            Unsupported,
        ),
        (
            "an argument",
            Box::new(service(
                "Service",
                "ExecStartEx",
                row("/usr/bin/irlumed", &["/usr/bin/irlumed", "--verbose"], &[]),
            )),
            "Service.ExecStartEx",
            Unsupported,
        ),
        (
            "another image",
            Box::new(service(
                "Service",
                "ExecStartEx",
                row("/usr/local/bin/irlumed", &["/usr/local/bin/irlumed"], &[]),
            )),
            "Service.ExecStartEx",
            Unsupported,
        ),
        (
            "a command flag",
            Box::new(service(
                "Service",
                "ExecStartEx",
                row(
                    "/usr/bin/irlumed",
                    &["/usr/bin/irlumed"],
                    &["ignore-errors"],
                ),
            )),
            "Service.ExecStartEx",
            Unsupported,
        ),
        (
            "no command",
            Box::new(service(
                "Service",
                "ExecStartEx",
                typed("a(sasasttttuii)", json!([])),
            )),
            "Service.ExecStartEx",
            Unsupported,
        ),
        (
            "an environment file",
            Box::new(service(
                "Service",
                "EnvironmentFiles",
                typed("a(sb)", json!([["/etc/default/irlume", false]])),
            )),
            "Service.EnvironmentFiles",
            Unsupported,
        ),
        (
            "pass environment",
            Box::new(service(
                "Service",
                "PassEnvironment",
                typed("as", json!(["HOME"])),
            )),
            "Service.PassEnvironment",
            Unsupported,
        ),
        (
            "unset environment",
            Box::new(service(
                "Service",
                "UnsetEnvironment",
                typed("as", json!(["IRLUME_MODEL"])),
            )),
            "Service.UnsetEnvironment",
            Unsupported,
        ),
        (
            "a user",
            Box::new(service("Service", "User", typed("s", json!("irlume")))),
            "Service.User",
            Unsupported,
        ),
        (
            "a group",
            Box::new(service("Service", "Group", typed("s", json!("irlume")))),
            "Service.Group",
            Unsupported,
        ),
        (
            "a working directory",
            Box::new(service(
                "Service",
                "WorkingDirectory",
                typed("s", json!("/")),
            )),
            "Service.WorkingDirectory",
            Unsupported,
        ),
        (
            "a root directory",
            Box::new(service(
                "Service",
                "RootDirectory",
                typed("s", json!("/srv/chroot")),
            )),
            "Service.RootDirectory",
            Unsupported,
        ),
        (
            "a root image",
            Box::new(service(
                "Service",
                "RootImage",
                typed("s", json!("/srv/root.img")),
            )),
            "Service.RootImage",
            Unsupported,
        ),
        (
            "a dynamic user",
            Box::new(service("Service", "DynamicUser", typed("b", json!(true)))),
            "Service.DynamicUser",
            Unsupported,
        ),
        (
            "another configuration directory",
            Box::new(service(
                "Service",
                "ConfigurationDirectory",
                typed("as", json!(["other"])),
            )),
            "Service.ConfigurationDirectory",
            Unsupported,
        ),
        (
            "a configuration directory mode",
            Box::new(service(
                "Service",
                "ConfigurationDirectoryMode",
                typed("u", json!(420)),
            )),
            "Service.ConfigurationDirectoryMode",
            Unsupported,
        ),
        (
            "a runtime directory",
            Box::new(service(
                "Service",
                "RuntimeDirectory",
                typed("as", json!(["irlume"])),
            )),
            "Service.RuntimeDirectory",
            Unsupported,
        ),
        (
            "a state directory",
            Box::new(service(
                "Service",
                "StateDirectory",
                typed("as", json!(["irlume"])),
            )),
            "Service.StateDirectory",
            Unsupported,
        ),
        (
            "a cache directory",
            Box::new(service(
                "Service",
                "CacheDirectory",
                typed("as", json!(["irlume"])),
            )),
            "Service.CacheDirectory",
            Unsupported,
        ),
        (
            "a logs directory",
            Box::new(service(
                "Service",
                "LogsDirectory",
                typed("as", json!(["irlume"])),
            )),
            "Service.LogsDirectory",
            Unsupported,
        ),
        (
            "no private tmp",
            Box::new(service("Service", "PrivateTmp", typed("b", json!(false)))),
            "Service.PrivateTmp",
            Unsupported,
        ),
        (
            "private mounts",
            Box::new(service("Service", "PrivateMounts", typed("b", json!(true)))),
            "Service.PrivateMounts",
            Unsupported,
        ),
        (
            "a bind path",
            Box::new(service(
                "Service",
                "BindPaths",
                typed("a(ssbt)", json!([["/a", "/b", false, 0]])),
            )),
            "Service.BindPaths",
            Unsupported,
        ),
        (
            "a read-only bind path",
            Box::new(service(
                "Service",
                "BindReadOnlyPaths",
                typed("a(ssbt)", json!([["/a", "/b", false, 0]])),
            )),
            "Service.BindReadOnlyPaths",
            Unsupported,
        ),
        (
            "a writable path",
            Box::new(service(
                "Service",
                "ReadWritePaths",
                typed("as", json!(["/srv"])),
            )),
            "Service.ReadWritePaths",
            Unsupported,
        ),
        (
            "a read-only path",
            Box::new(service(
                "Service",
                "ReadOnlyPaths",
                typed("as", json!(["/srv"])),
            )),
            "Service.ReadOnlyPaths",
            Unsupported,
        ),
        (
            "an inaccessible path",
            Box::new(service(
                "Service",
                "InaccessiblePaths",
                typed("as", json!(["/srv"])),
            )),
            "Service.InaccessiblePaths",
            Unsupported,
        ),
        (
            "another type",
            Box::new(service("Service", "Type", typed("s", json!("notify")))),
            "Service.Type",
            Unsupported,
        ),
        (
            "another restart",
            Box::new(service("Service", "Restart", typed("s", json!("always")))),
            "Service.Restart",
            Unsupported,
        ),
        (
            "another notify access",
            Box::new(service(
                "Service",
                "NotifyAccess",
                typed("s", json!("none")),
            )),
            "Service.NotifyAccess",
            Unsupported,
        ),
        // The environment: keys, never values.
        (
            "a stock key missing",
            Box::new(service(
                "Service",
                "Environment",
                typed(
                    "as",
                    json!(DEBIAN_12
                        .stock_exec_env()
                        .iter()
                        .skip(1)
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()),
                ),
            )),
            "Service.Environment",
            Unsupported,
        ),
        (
            "a stock key twice",
            Box::new(service(
                "Service",
                "Environment",
                typed(
                    "as",
                    json!(DEBIAN_12
                        .stock_exec_env()
                        .iter()
                        .chain(DEBIAN_12.stock_exec_env().iter().take(1))
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()),
                ),
            )),
            "Service.Environment",
            Unsupported,
        ),
        (
            "a stock key with another value",
            Box::new(service(
                "Service",
                "Environment",
                typed(
                    "as",
                    json!(DEBIAN_12
                        .stock_exec_env()
                        .iter()
                        .map(|(k, v)| if *k == "IRLUME_SOCKET" {
                            format!("{k}=/run/other.sock")
                        } else {
                            format!("{k}={v}")
                        })
                        .collect::<Vec<_>>()),
                ),
            )),
            "Service.Environment",
            Unsupported,
        ),
        (
            "an entry without an equals sign",
            Box::new(service(
                "Service",
                "Environment",
                typed("as", json!(["IRLUME_MODEL"])),
            )),
            "Service.Environment",
            Unsupported,
        ),
        // The socket.
        (
            "another listener",
            Box::new(socket(
                "Socket",
                "Listen",
                typed("a(ss)", json!([["Stream", "/run/other.sock"]])),
            )),
            "Socket.Listen",
            Unsupported,
        ),
        (
            "a datagram listener",
            Box::new(socket(
                "Socket",
                "Listen",
                typed("a(ss)", json!([["Datagram", "/run/irlume.sock"]])),
            )),
            "Socket.Listen",
            Unsupported,
        ),
        (
            "accept",
            Box::new(socket("Socket", "Accept", typed("b", json!(true)))),
            "Socket.Accept",
            Unsupported,
        ),
        (
            "remove on stop",
            Box::new(socket("Socket", "RemoveOnStop", typed("b", json!(true)))),
            "Socket.RemoveOnStop",
            Unsupported,
        ),
        (
            "another socket mode",
            Box::new(socket("Socket", "SocketMode", typed("u", json!(420)))),
            "Socket.SocketMode",
            Unsupported,
        ),
        (
            "another socket service",
            Box::new(socket(
                "Socket",
                "Service",
                typed("s", json!("other.service")),
            )),
            "Socket.Service",
            Unsupported,
        ),
    ];
    // Every other `Exec*Ex` list, alone.
    let mut others: Vec<RefusalCase<String, Mutation>> = Vec::new();
    for property in [
        "Service.ExecConditionEx",
        "Service.ExecStartPreEx",
        "Service.ExecStartPostEx",
        "Service.ExecReloadEx",
        "Service.ExecStopEx",
        "Service.ExecStopPostEx",
    ] {
        let value = typed(
            "a(sasasttttuii)",
            json!([["/bin/true", ["/bin/true"], [], 0, 0, 0, 0, 0, 0, 0]]),
        );
        others.push((
            format!("{property} has a row"),
            Box::new(move |host: &mut Scripted| {
                let (interface, name) = property.split_once('.').expect("interface and property");
                assert_eq!(interface, "Service");
                host.script
                    .replaced
                    .insert((SERVICE_UNIT, "Service", name), value.clone());
            }),
            property,
            Unsupported,
        ));
    }
    for property in [
        "Socket.ExecStartPre",
        "Socket.ExecStartPost",
        "Socket.ExecStopPre",
        "Socket.ExecStopPost",
    ] {
        let value = typed(
            "a(sasbttttuii)",
            json!([["/bin/true", ["/bin/true"], false, 0, 0, 0, 0, 0, 0, 0]]),
        );
        others.push((
            format!("{property} has a row"),
            Box::new(move |host: &mut Scripted| {
                let name = property.split_once('.').expect("interface and property").1;
                host.script
                    .replaced
                    .insert((SOCKET_UNIT, "Socket", name), value.clone());
            }),
            property,
            Unsupported,
        ));
    }
    // The environment extras, each refused by key and never by value.
    let mut extras = Vec::new();
    for (key, value) in [
        ("IRLUME_PAD_VIT", "SENSITIVE-VALUE-ONE"),
        ("IRLUME_MODEL", "/etc/irlume/custom.onnx"),
        ("IRLUME_IR_ADAPTER", "SENSITIVE-VALUE-TWO"),
        ("IRLUME_TFLITE_LIB", "/tmp/runtime"),
        ("IRLUME_CONFIG_DIR", "/fixture"),
        ("LD_PRELOAD", "SENSITIVE-VALUE-THREE.so"),
        ("LD_LIBRARY_PATH", "/SENSITIVE-VALUE-FOUR"),
        ("GLIBC_TUNABLES", "glibc.mallocSENSITIVE-VALUE-FIVE"),
        ("PATH", "/SENSITIVE-VALUE-SIX"),
    ] {
        extras.push((
            format!("an extra {key}"),
            Box::new(move |host: &mut Scripted| {
                let mut entries: Vec<String> = DEBIAN_12
                    .stock_exec_env()
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                entries.push(format!("{key}={value}"));
                service("Service", "Environment", typed("as", json!(entries)))(host);
            }),
            key,
        ));
    }
    for (name, prepare, property, reason) in cases {
        let (found, detail, found_reason) = refused_with(name, prepare);
        assert_eq!(found, property, "{name}: {detail}");
        assert_eq!(found_reason, reason, "{name}: {detail}");
    }
    for (name, prepare, property, reason) in others {
        let (found, detail, found_reason) = refused_with(&name, prepare);
        assert_eq!(found, property, "{name}: {detail}");
        assert_eq!(found_reason, reason, "{name}: {detail}");
    }
    for (name, prepare, key) in extras {
        let (found, detail, _reason) = refused_with(&name, prepare);
        assert_eq!(found, "Service.Environment", "{name}: {detail}");
        assert!(detail.contains(&format!("key {key}")), "{name}: {detail}");
        assert!(!detail.contains("SENSITIVE-VALUE"), "{name}: {detail}");
        assert!(
            !detail.contains("/etc/irlume/custom.onnx")
                && !detail.contains("/tmp/runtime")
                && !detail.contains("/fixture"),
            "{name}: a value reached the refusal: {detail}"
        );
    }
}

#[test]
fn each_unit_is_checked_on_its_own() {
    use PlatformReason::{Busy, Unsupported, Unverified};
    let cases: Vec<RefusalCase<&str, UnitMutation>> = vec![
        (
            "not found",
            Box::new(|host, unit| {
                host.script
                    .replaced
                    .insert((unit, "Unit", "LoadState"), typed("s", json!("not-found")));
            }),
            "Unit.LoadState",
            Unsupported,
        ),
        (
            "masked",
            Box::new(|host, unit| {
                host.script
                    .replaced
                    .insert((unit, "Unit", "LoadState"), typed("s", json!("masked")));
                host.script
                    .replaced
                    .insert((unit, "Unit", "UnitFileState"), typed("s", json!("masked")));
            }),
            "Unit.LoadState",
            Unsupported,
        ),
        (
            "transient",
            Box::new(|host, unit| {
                host.script
                    .replaced
                    .insert((unit, "Unit", "Transient"), typed("b", json!(true)));
            }),
            "Unit.Transient",
            Unsupported,
        ),
        (
            "reload needed",
            Box::new(|host, unit| {
                host.script
                    .replaced
                    .insert((unit, "Unit", "NeedDaemonReload"), typed("b", json!(true)));
            }),
            "Unit.NeedDaemonReload",
            Busy,
        ),
        (
            "a job",
            Box::new(|host, unit| {
                host.script.replaced.insert(
                    (unit, "Unit", "Job"),
                    typed("(uo)", json!([5, "/org/freedesktop/systemd1/job/5"])),
                );
            }),
            "Unit.Job",
            Busy,
        ),
        (
            "fragment elsewhere",
            Box::new(|host, unit| {
                host.script.replaced.insert(
                    (unit, "Unit", "FragmentPath"),
                    typed("s", json!(format!("/etc/systemd/system/{unit}"))),
                );
            }),
            "Unit.FragmentPath",
            Unverified,
        ),
        (
            "another file at the fragment",
            Box::new(|host, unit| {
                host.script.foreign_file.insert(if unit == SERVICE_UNIT {
                    "service"
                } else {
                    "socket"
                });
            }),
            "Unit.FragmentPath",
            Unverified,
        ),
        (
            "drop-in in the wrong unit's directory",
            Box::new(|host, unit| {
                let other = if unit == SERVICE_UNIT {
                    SOCKET_UNIT
                } else {
                    SERVICE_UNIT
                };
                host.script.replaced.insert(
                    (unit, "Unit", "DropInPaths"),
                    typed(
                        "as",
                        json!([format!("/etc/systemd/system/{other}.d/10-x.conf")]),
                    ),
                );
            }),
            "Unit.DropInPaths",
            Unverified,
        ),
        (
            "an untrusted drop-in",
            Box::new(|host, unit| {
                host.script.replaced.insert(
                    (unit, "Unit", "DropInPaths"),
                    typed(
                        "as",
                        json!([format!("/etc/systemd/system/{unit}.d/50-untrusted.conf")]),
                    ),
                );
            }),
            "Unit.DropInPaths",
            Unverified,
        ),
        (
            "a missing property",
            Box::new(|host, unit| {
                host.script.missing.insert((unit, "Unit", "Transient"));
            }),
            "Unit.Transient",
            Unverified,
        ),
        (
            "a wrong signature",
            Box::new(|host, unit| {
                host.script
                    .replaced
                    .insert((unit, "Unit", "Transient"), typed("s", json!("false")));
            }),
            "Unit.Transient",
            Unverified,
        ),
        (
            "a wrong shape",
            Box::new(|host, unit| {
                host.script
                    .replaced
                    .insert((unit, "Unit", "Job"), typed("(uo)", json!(["/"])));
            }),
            "Unit.Job",
            Unverified,
        ),
        (
            "a reply that is not one document",
            Box::new(|host, unit| {
                host.script.raw.insert(
                    (unit, "Unit", "Transient"),
                    "{\"type\":\"b\"} {\"type\":\"b\"}",
                );
            }),
            "Unit.Transient",
            Unverified,
        ),
        (
            "a reply that is not an object",
            Box::new(|host, unit| {
                host.script
                    .raw
                    .insert((unit, "Unit", "Transient"), "[true]");
            }),
            "Unit.Transient",
            Unverified,
        ),
        (
            "not loaded",
            Box::new(|host, unit| {
                host.script.unloaded.insert(unit);
            }),
            "Unit.LoadState",
            Unsupported,
        ),
    ];
    for (name, mut prepare, property, reason) in cases {
        for unit in [SERVICE_UNIT, SOCKET_UNIT] {
            let mut host = Scripted::running();
            prepare(&mut host, unit);
            let (outcome, adapter) = admit(host);
            let found_reason = outcome.expect_err(name);
            let (found, detail) = adapter.report().refusal.clone().expect(name);
            assert_eq!(found, property, "{name} on {unit}: {detail}");
            assert_eq!(found_reason, reason, "{name} on {unit}: {detail}");
            if name == "masked" {
                assert!(
                    detail.contains(&format!("{unit} is masked: unmask irlumed first")),
                    "{detail}"
                );
            }
        }
    }
}

/// Every leaf `captured` holds under `path` is the published one at the same
/// place, apart from the properties `except` names (`Interface.Property`).
fn agrees(captured: &Value, published: &Value, path: &str, except: &[&str]) {
    match captured.as_object() {
        Some(fields) => {
            for (key, value) in fields {
                let at = format!("{path}/{key}");
                if except
                    .iter()
                    .any(|skip| at.ends_with(&format!("/{}", skip.replace('.', "/"))))
                {
                    continue;
                }
                agrees(value, &published[key], &at, except);
            }
        }
        None => assert_eq!(captured, published, "{path}"),
    }
}

/// The Arch fixture was written by this capture, so replaying it gives back
/// every property it holds and no other: a property the adapter stops
/// reading, or the capture stops recording, is missing. The capture's label
/// and the files' inode numbers belong to the host that captured it. The
/// bookworm fixture predates the capture and holds properties the adapter
/// never reads, so it is compared one way only.
#[test]
fn capturing_the_replayed_arch_host_reproduces_its_fixture_both_ways() {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    let published = host.fixture.clone();
    let captured = capture(&mut host, "replay").expect("both units run");
    let host_specific = ["capture.label", "target_device_inode"];
    agrees(&captured, &published, "", &host_specific);
    agrees(&published, &captured, "", &host_specific);
}

#[test]
fn capturing_the_replayed_bookworm_host_reproduces_its_fixture() {
    let mut host = Scripted::running();
    let published = host.fixture.clone();
    let captured = capture(&mut host, "replay").expect("both units run");

    for key in [
        "RUNNING",
        "manager",
        "loaded_aliases",
        "display_manager",
        "package_architecture",
    ] {
        agrees(&captured[key], &published[key], key, &[]);
    }
    assert_eq!(
        captured["authentication_socket"]["bound_RUNNING"],
        published["authentication_socket"]["bound_RUNNING"]
    );
    assert_eq!(captured["display_manager"]["unit"], "lightdm.service");

    // Every property the replay was asked for is in the capture: as a value,
    // or as one the manager did not have.
    let mut asked = 0;
    let get = format!("get-property {BUS} ");
    for line in host.log.iter().filter_map(|line| line.split_once(&get)) {
        let fields: Vec<&str> = line.1.split(' ').collect();
        let (object, interface, property) = (fields[0], fields[1], fields[2]);
        let interface = interface.strip_prefix(&format!("{BUS}.")).unwrap();
        let held = if object == MANAGER {
            !captured["manager"][property].is_null()
        } else {
            let Some(unit) = [SERVICE_UNIT, SOCKET_UNIT]
                .into_iter()
                .find(|unit| published["RUNNING"][unit]["object_path"] == object)
            else {
                // The display manager's object, which the capture keeps as
                // `display_manager`.
                assert_eq!(object, published["display_manager"]["object"], "{line:?}");
                continue;
            };
            let running = &captured["RUNNING"][unit];
            !running[interface][property].is_null()
                || running["not_available"][interface]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|name| name == property))
        };
        assert!(
            held,
            "{object} {interface}.{property} is not in the capture"
        );
        asked += 1;
    }
    assert!(asked > 100, "the replay was asked for {asked} properties");

    // The derived stopped state is the published one, apart from the exit
    // the stopped daemon's row records.
    agrees(
        &captured["STOPPED"],
        &published["STOPPED"],
        "STOPPED",
        &["Service.ExecStartEx"],
    );
    for unit in [SERVICE_UNIT, SOCKET_UNIT] {
        assert_eq!(
            captured["STOPPED"][unit]["Unit"]["ActiveState"]["data"],
            "inactive"
        );
    }
    // The diagnostic the adapter matches for the missing property is kept as
    // the manager printed it.
    assert_eq!(
        captured["stderr"][SOCKET_UNIT]["Socket.Service"],
        std::str::from_utf8(DEBIAN_12.systemd[0].socket_service_absent).unwrap()
    );

    // The daemon's pid and an exec row's times and pid are removed; the
    // command and its exit stay.
    let mut host = Scripted::running();
    host.script.running.insert(
        (SERVICE_UNIT, "Service", "MainPID"),
        typed("u", json!(4242)),
    );
    host.script.running.insert(
        (SERVICE_UNIT, "Service", "ExecStartEx"),
        typed(
            "a(sasasttttuii)",
            json!([[
                "/usr/bin/irlumed",
                ["/usr/bin/irlumed"],
                [],
                11,
                12,
                13,
                14,
                4242,
                0,
                0
            ]]),
        ),
    );
    let captured = capture(&mut host, "replay").expect("both units run");
    let service = &captured["RUNNING"][SERVICE_UNIT]["Service"];
    assert_eq!(service["MainPID"], typed("u", json!(0)));
    assert_eq!(
        service["ExecStartEx"],
        published["RUNNING"][SERVICE_UNIT]["Service"]["ExecStartEx"]
    );

    // A host whose service is not running is not captured, and nothing is
    // started to make it run.
    let mut host = Scripted::listening();
    let refused = capture(&mut host, "replay").expect_err("the service is stopped");
    assert!(refused.contains(SERVICE_UNIT), "{refused}");
    assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
}

/// A stock key assigned twice, even with its stock value, is refused by the
/// capture as admission refuses it, naming the key: a fixture that repeats
/// it would replay as a refusal no host produced as captured.
#[test]
fn a_capture_refuses_a_stock_key_assigned_twice() {
    let mut host = Scripted::running();
    let stock = host.fixture["RUNNING"][SERVICE_UNIT]["Service"]["Environment"].clone();
    let mut entries = stock["data"].as_array().unwrap().clone();
    let repeated = entries
        .iter()
        .find(|entry| entry.as_str().unwrap().starts_with("IRLUME_SOCKET="))
        .unwrap()
        .clone();
    entries.push(repeated);
    host.script.replaced.insert(
        (SERVICE_UNIT, "Service", "Environment"),
        typed("as", json!(entries)),
    );
    let refused = capture(&mut host, "replay").expect_err("a repeated stock key");
    assert_eq!(
        refused,
        "Service.Environment: the stock key IRLUME_SOCKET appears more than once"
    );
}

#[test]
fn a_capture_writes_no_sensitive_value() {
    let mut host = Scripted::running();
    let stock = host.fixture["RUNNING"][SERVICE_UNIT]["Service"]["Environment"].clone();
    let mut entries = stock["data"].as_array().unwrap().clone();
    entries.push(json!("FOO=bar"));
    entries.push(json!("API_TOKEN=s3cr3t-value"));
    host.script.replaced.insert(
        (SERVICE_UNIT, "Service", "Environment"),
        typed("as", json!(entries)),
    );
    host.script.stderr.insert(
        (SERVICE_UNIT, "Service", "Type"),
        "token=s3cr3t-value at /var/opt/example-admin\n",
    );
    let captured = capture(&mut host, "replay").expect("admission ignores both entries");
    let text = serde_json::to_string_pretty(&captured).unwrap();
    for secret in ["FOO", "API_TOKEN", "s3cr3t-value", "example-admin"] {
        assert!(!text.contains(secret), "{secret} reached the fixture");
    }
    assert!(text.contains("<stderr not recorded>"), "{text}");
    assert_eq!(
        captured["RUNNING"][SERVICE_UNIT]["Service"]["Environment"],
        stock
    );
    assert_eq!(
        captured["STOPPED"][SERVICE_UNIT]["Service"]["Environment"],
        stock
    );

    // A key the payload reads, with a value it does not have in the stock
    // unit, is refused as admission refuses it: by its key alone.
    let mut host = Scripted::running();
    let mut entries = stock["data"].as_array().unwrap().clone();
    entries.push(json!(
        "IRLUME_CONFIG_DIR=/var/opt/example-admin/secret-config"
    ));
    host.script.replaced.insert(
        (SERVICE_UNIT, "Service", "Environment"),
        typed("as", json!(entries)),
    );
    let refused = capture(&mut host, "replay").expect_err("a payload-relevant key");
    assert!(refused.contains("IRLUME_CONFIG_DIR"), "{refused}");
    for secret in ["example-admin", "secret-config"] {
        assert!(!refused.contains(secret), "{refused}");
    }
}

#[test]
fn a_capture_is_written_to_a_new_file_of_mode_0644() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut host = Scripted::running();
    let captured = capture(&mut host, "replay").expect("both units run");
    let output = host.dir.join("capture.json");
    create(&output, &captured).expect("a new file");
    let written = std::fs::metadata(&output).unwrap();
    assert_eq!(written.permissions().mode() & 0o7777, 0o644);
    let read: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(read, captured);
    // An existing path is refused and left as it was.
    let refused = create(&output, &json!({})).expect_err("the file exists");
    assert!(refused.contains("capture.json"), "{refused}");
    assert_eq!(std::fs::read(&output).unwrap().len() as u64, written.len());
}

/// `capture` of the replayed host with `prepare` applied fails, and the
/// error names `property` and holds none of `values`.
fn capture_refuses(
    name: &str,
    family: &'static PlatformFamily,
    prepare: impl FnOnce(&mut Scripted),
    property: &str,
    values: &[&str],
) {
    let mut host = Scripted::on(BOOKWORM_252, family);
    prepare(&mut host);
    let Err(refused) = capture(&mut host, "replay") else {
        panic!("{name}: captured");
    };
    assert!(refused.contains(property), "{name}: {refused}");
    for value in values {
        assert!(!refused.contains(value), "{name}: {value} in {refused}");
    }
}

#[test]
fn a_capture_refuses_a_drop_in_other_than_the_stock_one_by_property_alone() {
    use irlume_common::backend_receipt::DROP_IN_PATH;
    let admin = "/etc/systemd/system/irlumed.service.d/example-admin.conf";
    let path = |paths: &[&str]| typed("as", json!(paths));
    let secrets = ["/etc/systemd", "example-admin", ".conf", "10-ort"];
    capture_refuses(
        "an administrator's drop-in beside the stock one",
        &DEBIAN_12,
        service("Unit", "DropInPaths", path(&[DROP_IN_PATH, admin])),
        "Unit.DropInPaths",
        &secrets,
    );
    capture_refuses(
        "an administrator's drop-in alone",
        &DEBIAN_12,
        service("Unit", "DropInPaths", path(&[admin])),
        "Unit.DropInPaths",
        &secrets,
    );
    // The alias form is not what systemd reports, so it is not the stock one.
    capture_refuses(
        "the stock drop-in through /lib",
        &DEBIAN_12,
        service(
            "Unit",
            "DropInPaths",
            path(&["/lib/systemd/system/irlumed.service.d/10-ort.conf"]),
        ),
        "Unit.DropInPaths",
        &secrets,
    );
    capture_refuses(
        "a drop-in on the socket",
        &DEBIAN_12,
        socket(
            "Unit",
            "DropInPaths",
            path(&["/etc/systemd/system/irlumed.socket.d/example-admin.conf"]),
        ),
        "Unit.DropInPaths",
        &secrets,
    );
    // The stock drop-in is the service's; the socket has none.
    capture_refuses(
        "the service's drop-in on the socket",
        &DEBIAN_12,
        socket("Unit", "DropInPaths", path(&[DROP_IN_PATH])),
        "Unit.DropInPaths",
        &secrets,
    );
    // A service without the vendor drop-in, as a base without one has it,
    // is captured.
    let mut host = Scripted::running();
    service("Unit", "DropInPaths", path(&[]))(&mut host);
    let captured = capture(&mut host, "replay").expect("no drop-in at all");
    assert_eq!(
        captured["RUNNING"][SERVICE_UNIT]["Unit"]["DropInPaths"],
        path(&[])
    );
}

/// A `ConfigurationDirectory` other than the stock one is refused by the
/// capture as admission refuses it, by its property alone.
#[test]
fn a_capture_refuses_a_non_stock_configuration_directory() {
    capture_refuses(
        "an administrator's configuration directory",
        &DEBIAN_12,
        service(
            "Service",
            "ConfigurationDirectory",
            typed("as", json!(["customer-project"])),
        ),
        "Service.ConfigurationDirectory",
        &["customer-project"],
    );
}

#[test]
fn a_capture_refuses_an_environment_file_by_property_alone() {
    capture_refuses(
        "an EnvironmentFile",
        &DEBIAN_12,
        service(
            "Service",
            "EnvironmentFiles",
            typed("a(sb)", json!([["/etc/example-admin/secret.env", true]])),
        ),
        "Service.EnvironmentFiles",
        &["example-admin", "secret.env"],
    );
}

/// Every service property admission requires empty is refused by the
/// capture when it is not, by property alone: the capture reads admission's
/// own table, so the two cannot drift.
#[test]
fn a_capture_refuses_what_admission_requires_empty_by_property_alone() {
    let secret = "/var/opt/example-admin/secret";
    let text = || typed("s", json!(secret));
    let names = || typed("as", json!([secret]));
    let binds = || typed("a(ssbt)", json!([[secret, secret, false, 0]]));
    let cases: [(&'static str, Value); 16] = [
        ("User", typed("s", json!("example-admin"))),
        ("Group", typed("s", json!("example-admin"))),
        ("WorkingDirectory", text()),
        ("RootDirectory", text()),
        ("RootImage", text()),
        ("BindPaths", binds()),
        ("BindReadOnlyPaths", binds()),
        ("ReadWritePaths", names()),
        ("ReadOnlyPaths", names()),
        ("InaccessiblePaths", names()),
        (
            "PassEnvironment",
            typed("as", json!(["EXAMPLE_ADMIN_SECRET"])),
        ),
        (
            "UnsetEnvironment",
            typed("as", json!(["EXAMPLE_ADMIN_SECRET"])),
        ),
        ("RuntimeDirectory", typed("as", json!(["example-admin"]))),
        ("StateDirectory", typed("as", json!(["example-admin"]))),
        ("CacheDirectory", typed("as", json!(["example-admin"]))),
        ("LogsDirectory", typed("as", json!(["example-admin"]))),
    ];
    for (property, value) in cases {
        capture_refuses(
            property,
            &DEBIAN_12,
            service("Service", property, value),
            &format!("Service.{property}"),
            &["example-admin", "EXAMPLE_ADMIN", "secret"],
        );
    }
}

/// A unit loaded from anywhere but the packaged file, or its `/lib` alias,
/// is not captured, and the refusal names the property alone. The Debian
/// replay loads both units through `/lib`, the Arch capture through
/// `/usr/lib`, and both are captured.
#[test]
fn a_capture_refuses_a_unit_file_other_than_the_packaged_one_by_property_alone() {
    for (unit, path) in [
        (SERVICE_UNIT, "/etc/systemd/system/irlumed.service"),
        (SOCKET_UNIT, "/etc/systemd/system/irlumed.socket"),
    ] {
        capture_refuses(
            &format!("{unit} from /etc"),
            &DEBIAN_12,
            |host: &mut Scripted| {
                // The administrator's copy is a trusted file, as root's own
                // override in /etc is, so the snapshot resolves it.
                host.script.local_drop_ins.insert(path);
                host.script
                    .replaced
                    .insert((unit, "Unit", "FragmentPath"), typed("s", json!(path)));
            },
            "Unit.FragmentPath",
            &["/etc/systemd", path],
        );
    }
    let mut host = Scripted::running();
    let captured = capture(&mut host, "replay").expect("the /lib alias");
    assert_eq!(
        captured["RUNNING"][SERVICE_UNIT]["Unit"]["FragmentPath"]["data"],
        "/lib/systemd/system/irlumed.service"
    );
    let mut host = Scripted::on(ARCH_262, &ARCH);
    let captured = capture(&mut host, "replay").expect("the packaged path");
    assert_eq!(
        captured["RUNNING"][SOCKET_UNIT]["Unit"]["FragmentPath"]["data"],
        "/usr/lib/systemd/system/irlumed.socket"
    );
}

/// The adapter never reads `Unit.SourcePath`, so the capture never writes
/// it, whatever the manager would answer: the published Debian fixture has
/// it, the capture of the same host does not.
#[test]
fn a_capture_never_records_the_source_path() {
    let mut host = Scripted::running();
    for unit in [SERVICE_UNIT, SOCKET_UNIT] {
        host.script.replaced.insert(
            (unit, "Unit", "SourcePath"),
            typed("s", json!("/var/opt/example-admin/generator")),
        );
        assert!(!host.fixture["RUNNING"][unit]["Unit"]["SourcePath"].is_null());
    }
    let captured = capture(&mut host, "replay").expect("both units run");
    for unit in [SERVICE_UNIT, SOCKET_UNIT] {
        assert!(
            captured["RUNNING"][unit]["Unit"]["SourcePath"].is_null(),
            "{unit}"
        );
    }
    assert!(!host.asked("SourcePath"), "{:?}", host.log);
    let text = serde_json::to_string(&captured).unwrap();
    assert!(!text.contains("example-admin"), "{text}");
}

#[test]
fn a_capture_refuses_a_command_other_than_the_stock_one_by_property_alone() {
    capture_refuses(
        "another argv for the stock daemon",
        &DEBIAN_12,
        service(
            "Service",
            "ExecStartEx",
            row(
                "/usr/bin/irlumed",
                &["/usr/bin/irlumed", "--config", "/etc/example-admin/token"],
                &[],
            ),
        ),
        "Service.ExecStartEx",
        &["example-admin", "--config", "token"],
    );
    capture_refuses(
        "the stock command with a flag",
        &DEBIAN_12,
        service(
            "Service",
            "ExecStartEx",
            row(
                "/usr/bin/irlumed",
                &["/usr/bin/irlumed"],
                &["ignore-failure"],
            ),
        ),
        "Service.ExecStartEx",
        &["ignore-failure"],
    );
    capture_refuses(
        "a command before the start",
        &DEBIAN_12,
        service(
            "Service",
            "ExecStartPreEx",
            row("/opt/example-admin/hook", &["/opt/example-admin/hook"], &[]),
        ),
        "Service.ExecStartPreEx",
        &["example-admin", "hook"],
    );
    capture_refuses(
        "a command on the socket",
        &DEBIAN_12,
        socket(
            "Socket",
            "ExecStartPre",
            typed(
                "a(sasbttttuii)",
                json!([[
                    "/opt/example-admin/hook",
                    ["/opt/example-admin/hook"],
                    false,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0
                ]]),
            ),
        ),
        "Socket.ExecStartPre",
        &["example-admin", "hook"],
    );
}

#[test]
fn a_capture_refuses_a_condition_or_an_assert_by_property_alone() {
    for (unit, property) in [
        (SERVICE_UNIT, "Conditions"),
        (SOCKET_UNIT, "Conditions"),
        (SERVICE_UNIT, "Asserts"),
        (SOCKET_UNIT, "Asserts"),
    ] {
        capture_refuses(
            &format!("{unit} {property}"),
            &DEBIAN_12,
            |host: &mut Scripted| {
                host.script
                    .replaced
                    .insert((unit, "Unit", property), condition("ConditionPathExists"));
            },
            &format!("Unit.{property}"),
            &["/etc/irlume/skip", "ConditionPathExists"],
        );
    }
}

/// The Debian 12 capture on a family with pacman's queries, which reaches
/// the `DBPath` branch with a systemd major the family has.
pub(super) static PACMAN_252: PlatformFamily = PlatformFamily {
    id: "pacman-252",
    os_id: "debian",
    release: Release::Version("12"),
    systemd: DEBIAN_12.systemd,
    units: DEBIAN_12.units,
    package_manager: PackageManager::Pacman,
    display_managers: DEBIAN_12.display_managers,
    isa_baseline: "x86-64",
    symbol_floor: DEBIAN_12.symbol_floor,
    host_libraries: DEBIAN_12.host_libraries,
};

#[test]
fn a_capture_on_pacman_records_the_dbpath_reply_or_fails_naming_the_query() {
    let mut host = Scripted::on(BOOKWORM_252, &PACMAN_252);
    let captured = capture(&mut host, "replay").expect("DBPath answered");
    assert_eq!(captured["package_db_dir"], "/var/lib/pacman");
    assert_eq!(captured["package_db_dir_reply"], "/var/lib/pacman/\n");

    capture_refuses(
        "a failed DBPath query",
        &PACMAN_252,
        |host: &mut Scripted| host.script.dbpath.push_back(None),
        "pacman-conf DBPath",
        &["error parsing", "/etc/pacman.conf"],
    );
    capture_refuses(
        "a DBPath reply that names no absolute directory",
        &PACMAN_252,
        |host: &mut Scripted| host.script.dbpath.push_back(Some("example-admin/db")),
        "pacman-conf DBPath",
        &["example-admin"],
    );
}

/// The captured Arch host in the capable layout is admitted for LiteRT on
/// its Plasma Login row. Until Task 13 admission reads no PAM field, so
/// the shared-stack row is admitted without a PAM check on this branch.
#[test]
fn the_arch_capture_is_admitted_for_plasma_login_in_the_capable_layout() {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut host);
    let (outcome, adapter) = admit(host);
    outcome.unwrap_or_else(|reason| panic!("{reason:?}: {:?}", adapter.report().refusal));
    let admitted = adapter.report().admitted.as_ref().expect("admitted");
    assert_eq!(admitted.row, "arch-plasmalogin");
    assert_eq!(admitted.manager_version, "262.2-1-arch");
    // Both host libraries were read for the floor.
    for library in ARCH.host_libraries {
        assert!(
            adapter.host.asked(&format!("library:{library}")),
            "{library}: {:?}",
            adapter.host.log
        );
    }
}

/// The host's own libraries must reach the family's floor: a host below it
/// refuses naming the library, what it defines and the floor; one that
/// reaches it exactly, or the measured archhost, is admitted.
#[test]
fn an_arch_host_below_the_floor_is_refused() {
    let [libc, libstdcxx] = ARCH.host_libraries;
    let floor = |library: &'static str, definitions: &'static [&'static str]| {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script
            .libraries
            .insert(library, Ok(definitions.to_vec()));
        let (outcome, adapter) = admit(host);
        (outcome, adapter.report().refusal.clone())
    };
    let (outcome, refusal) = floor(
        libstdcxx,
        &[
            "GLIBCXX_3.4",
            "GLIBCXX_3.4.29",
            "CXXABI_1.3.17",
            "CXXABI_TM_1",
        ],
    );
    assert_eq!(outcome, Err(PlatformReason::Unsupported));
    let (property, detail) = refusal.expect("named");
    assert_eq!(property, "symbol floor");
    assert!(detail.contains("GLIBCXX_3.4.29"), "{detail}");
    assert!(detail.contains("3.4.30"), "{detail}");
    assert!(detail.contains(libstdcxx), "{detail}");

    let (outcome, refusal) = floor(libc, &["GLIBC_2.2.5", "GLIBC_2.33", "GLIBC_PRIVATE"]);
    assert_eq!(outcome, Err(PlatformReason::Unsupported));
    let (property, detail) = refusal.expect("named");
    assert_eq!(property, "symbol floor");
    assert!(detail.contains("GLIBC_2.33"), "{detail}");
    assert!(detail.contains("GLIBC_2.34"), "{detail}");

    for (name, glibc, libstdcxx_definitions) in [
        (
            "the floor exactly",
            &["GLIBC_2.34"][..],
            &["GLIBCXX_3.4.30", "CXXABI_1.3.8"][..],
        ),
        (
            "archhost as measured",
            &["GLIBC_2.43", "GLIBC_2.44", "GLIBC_PRIVATE"][..],
            &[
                "GLIBCXX_3.4.9",
                "GLIBCXX_3.4.36",
                "CXXABI_1.3.17",
                "CXXABI_TM_1",
            ][..],
        ),
    ] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script.libraries.insert(libc, Ok(glibc.to_vec()));
        host.script
            .libraries
            .insert(libstdcxx, Ok(libstdcxx_definitions.to_vec()));
        let (outcome, adapter) = admit(host);
        outcome
            .unwrap_or_else(|reason| panic!("{name}: {reason:?} {:?}", adapter.report().refusal));
    }
}

/// A library that cannot be read is refused by preflight and is a check
/// status did not perform when the caller lacks permission; any other
/// failure refuses in both.
#[test]
fn an_unreadable_host_library_refuses_preflight_and_is_unperformed_for_status() {
    let [_, libstdcxx] = ARCH.host_libraries;
    let unreadable = |kind| {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script.libraries.insert(libstdcxx, Err(kind));
        host
    };
    let (outcome, adapter) = admit(unreadable(std::io::ErrorKind::PermissionDenied));
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(property, "symbol floor");
    assert!(detail.contains(libstdcxx), "{detail}");

    let mut host = unreadable(std::io::ErrorKind::PermissionDenied);
    let status = admission_for_status(&mut host).expect("the other checks admit");
    assert_eq!(status.admitted.row, "arch-plasmalogin");
    assert_eq!(
        status.unperformed,
        [Unperformed {
            check: "symbol floor",
            file: libstdcxx.into(),
        }]
    );

    let mut host = unreadable(std::io::ErrorKind::InvalidData);
    let refusal = admission_for_status(&mut host).expect_err("an untrusted library");
    assert_eq!(
        (refusal.reason, refusal.property.as_str()),
        (PlatformReason::Unverified, "symbol floor")
    );
}

/// The Debian 12 floor is checked too: a bookworm host whose libstdc++
/// stops below `CXXABI_1.3.13` is refused, and Hybrid reads no library.
#[test]
fn a_debian_host_below_its_floor_is_refused_and_hybrid_reads_no_library() {
    let [_, libstdcxx] = DEBIAN_12.host_libraries;
    let mut host = Scripted::running();
    host.script
        .libraries
        .insert(libstdcxx, Ok(vec!["GLIBCXX_3.4.30", "CXXABI_1.3.12"]));
    let (outcome, adapter) = admit(host);
    assert_eq!(outcome, Err(PlatformReason::Unsupported));
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(property, "symbol floor");
    assert!(detail.contains("CXXABI_1.3.12"), "{detail}");
    assert!(detail.contains("1.3.13"), "{detail}");

    let mut adapter = Systemd::new(Scripted::running(), Backend::Hybrid);
    adapter.supported_platform().expect("Hybrid is admitted");
    assert!(!adapter.host.asked("library:"), "{:?}", adapter.host.log);
}

#[test]
fn arch_admits_262_only() {
    for version in ["262.2-1-arch", "262.9-1-arch"] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script
            .manager
            .insert("Version", typed("s", json!(version)));
        let (outcome, adapter) = admit(host);
        outcome.unwrap_or_else(|reason| {
            panic!("{version}: {reason:?} {:?}", adapter.report().refusal)
        });
        assert_eq!(
            adapter.report().admitted.as_ref().unwrap().manager_version,
            version
        );
    }
    for version in ["261.3-1-arch", "263.1-1-arch"] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script
            .manager
            .insert("Version", typed("s", json!(version)));
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Err(PlatformReason::Unsupported), "{version}");
        let (property, detail) = adapter.report().refusal.clone().expect("named");
        assert_eq!(
            (property.as_str(), detail.as_str()),
            ("Manager.Version", version)
        );
    }
}

/// The LightDM row is not a live capture: the alias is rewritten here to
/// a loaded `lightdm.service` object on the captured Arch host.
#[test]
fn arch_lightdm_resolves_through_the_alias() {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut host);
    host.script.alias_unit = Some("lightdm.service");
    let (outcome, adapter) = admit(host);
    outcome.unwrap_or_else(|reason| panic!("{reason:?}: {:?}", adapter.report().refusal));
    assert_eq!(
        adapter.report().admitted.as_ref().unwrap().row,
        "arch-lightdm"
    );
}

#[test]
fn an_unlisted_alias_on_arch_is_refused_by_unit() {
    for unit in ["sddm.service", "gdm.service"] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script.alias_unit = Some(unit);
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Err(PlatformReason::Unsupported), "{unit}");
        let (property, detail) = adapter.report().refusal.clone().expect("named");
        assert_eq!(property, "display-manager.service", "{unit}");
        for named in [unit, "plasmalogin.service", "lightdm.service"] {
            assert!(detail.contains(named), "{unit}: {detail}");
        }
    }
}

/// pacman's lock lives where `DBPath` says: a query that fails, or a reply
/// that is not one absolute directory, refuses before any lock is taken.
#[test]
fn an_arch_dbpath_that_cannot_be_read_refuses() {
    for reply in [None, Some("var/lib/pacman/")] {
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script.dbpath.push_back(reply);
        let mut adapter = Systemd::new(host, Backend::LiteRt);
        let outcome = adapter.supported_platform();
        assert_eq!(outcome, Err(PlatformReason::Unverified), "{reply:?}");
        let (property, _) = adapter.report().refusal.clone().expect("named");
        assert_eq!(property, "pacman-conf DBPath", "{reply:?}");
        assert!(
            !adapter.host.asked("package-locks"),
            "{:?}",
            adapter.host.log
        );

        // The whole switch refuses the same way and touches nothing.
        let mut host = Scripted::on(ARCH_262, &ARCH);
        arch_capable(&mut host);
        host.script.dbpath.push_back(reply);
        let mut adapter = Systemd::new(host, Backend::LiteRt);
        let outcome = adapter.change(true);
        assert!(outcome.is_err(), "{reply:?}: {outcome:?}");
        let (property, _) = adapter.report().refusal.clone().expect("named");
        assert_eq!(property, "pacman-conf DBPath", "{reply:?}");
        let host = &adapter.host;
        assert!(!host.asked("package-locks"), "{:?}", host.log);
        assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
        assert!(host.published.is_empty());
    }
}

/// Every property up to the service environment parses from the 262
/// capture, and the standard base, which sets no `ORT_DYLIB_PATH` in the
/// unit, is not admitted for LiteRT.
#[test]
fn the_262_capture_reads_every_property_cleanly() {
    let host = Scripted::on(ARCH_262, &ARCH);
    assert_eq!(host.fixture["package_architecture"], "x86_64");
    let (outcome, adapter) = admit(host);
    let reason = outcome.expect_err("the standard base is not the LiteRT base");
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(
        (reason, property.as_str(), detail.as_str()),
        (
            PlatformReason::Unsupported,
            "Service.Environment",
            "the stock key ORT_DYLIB_PATH is missing"
        )
    );
    assert!(adapter.report().admitted.is_none());
}

#[test]
fn the_262_absence_diagnostic_is_the_252_text() {
    let host = Scripted::on(ARCH_262, &ARCH);
    assert_eq!(host.fixture["package_architecture"], "x86_64");
    let recorded = host.fixture["stderr"][SOCKET_UNIT]["Socket.Service"]
        .as_str()
        .expect("the capture recorded the Socket.Service diagnostic");
    assert_eq!(
        recorded.as_bytes(),
        DEBIAN_12.systemd[0].socket_service_absent
    );
}

/// Status refuses what preflight refuses: an Arch host on a systemd major
/// the family has no fixture for is not admitted, although its
/// Plasma Login row matches the captured display manager, and status runs
/// no `systemctl`.
#[test]
fn an_unadmitted_major_on_arch_is_not_admitted_for_status() {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    host.script
        .manager
        .insert("Version", typed("s", json!("263.1-1-arch")));
    assert_eq!(
        host.fixture["display_manager"]["unit"],
        "plasmalogin.service"
    );
    assert!(ARCH.row("plasmalogin.service").is_some());
    let refusal = admission_for_status(&mut host).expect_err("263 has no fixture");
    assert_eq!(
        (
            refusal.reason,
            refusal.property.as_str(),
            refusal.detail.as_str()
        ),
        (
            PlatformReason::Unsupported,
            "Manager.Version",
            "263.1-1-arch"
        )
    );
    assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
}

/// Status never asks for the package manager's lock, so a held one is not
/// observed there: the admitted Debian 12 capture stays admitted, nothing
/// is acted on and nothing is written.
#[test]
fn status_admission_does_not_observe_a_held_package_lock() {
    let mut host = Scripted::running();
    host.package_locks = Some(Err(irlume_common::backend::PackageLockError::Busy {
        path: "/var/lib/dpkg/lock-frontend".into(),
    }));
    let status = admission_for_status(&mut host).expect("the stock capture is admitted");
    assert_eq!(status.admitted.row, "debian-12-lightdm");
    assert!(status.unperformed.is_empty(), "{:?}", status.unperformed);
    assert!(!host.asked("package-locks"), "{:?}", host.log);
    assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
    assert!(!host.asked("lease:"), "{:?}", host.log);
    assert!(
        !host.asked("publish:") && !host.asked("remove"),
        "{:?}",
        host.log
    );
    assert!(host.published.is_empty());
    assert!(!host.asked("check"), "{:?}", host.log);
}

/// An input the caller cannot read is a check status did not perform, named
/// with its file, and never a refusal; preflight, run by root, refuses it.
/// An absent file is no permission question and refuses in both.
#[test]
fn status_skips_an_unreadable_input_and_names_it() {
    let unreadable = |kind| {
        let mut host = Scripted::running();
        host.script.named_errors.insert("/usr/bin/irlumed", kind);
        host
    };

    let mut host = unreadable(std::io::ErrorKind::PermissionDenied);
    let status = admission_for_status(&mut host).expect("the other checks admit");
    assert_eq!(status.admitted.row, "debian-12-lightdm");
    assert_eq!(
        status.unperformed,
        [Unperformed {
            check: "daemon executable",
            file: "/usr/bin/irlumed".into(),
        }]
    );
    assert!(host.asked("named:/usr/bin/irlumed"), "{:?}", host.log);

    let (outcome, adapter) = admit(unreadable(std::io::ErrorKind::PermissionDenied));
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    let (_, detail) = adapter.report().refusal.clone().expect("named");
    assert!(detail.contains("/usr/bin/irlumed"), "{detail}");

    let mut host = unreadable(std::io::ErrorKind::NotFound);
    let refusal = admission_for_status(&mut host).expect_err("an absent daemon");
    assert_eq!(refusal.reason, PlatformReason::Unverified);
    assert!(refusal.detail.contains("/usr/bin/irlumed"), "{refusal:?}");
    let (outcome, adapter) = admit(unreadable(std::io::ErrorKind::NotFound));
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    let (_, detail) = adapter.report().refusal.clone().expect("named");
    assert!(detail.contains("/usr/bin/irlumed"), "{detail}");
}

/// The daemon at its path is the one the receipt verified: a file that
/// replaced it between the two reads is refused in both modes, naming the
/// path, and never skipped as unreadable.
#[test]
fn admission_refuses_a_daemon_other_than_the_one_the_receipt_verified() {
    let replaced = || {
        let mut host = Scripted::running();
        host.script.foreign_file.insert("daemon");
        host
    };

    let mut host = replaced();
    let refusal = admission_for_status(&mut host).expect_err("another daemon");
    assert_eq!(
        (refusal.reason, refusal.property.as_str()),
        (PlatformReason::Unverified, "daemon"),
        "{refusal:?}"
    );
    assert!(refusal.detail.contains("/usr/bin/irlumed"), "{refusal:?}");

    let (outcome, adapter) = admit(replaced());
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(property, "daemon", "{detail}");
    assert!(detail.contains("/usr/bin/irlumed"), "{detail}");
}

/// A queued job on the Debian 12 capture refuses the status admission as
/// busy, naming the manager's job count: a moment, which status shows as
/// an unconfirmed tier, never as a platform verdict.
#[test]
fn status_admission_reports_a_queued_job_as_busy() {
    let mut host = Scripted::running();
    host.script.manager.insert("NJobs", typed("u", json!(1)));
    let refusal = admission_for_status(&mut host).expect_err("a job is queued");
    assert_eq!(
        (
            refusal.reason,
            refusal.property.as_str(),
            refusal.detail.as_str()
        ),
        (PlatformReason::Busy, "Manager.NJobs", "1")
    );
    assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
}

/// Both units running is a runtime state, not a property of the platform:
/// a service that is stopped, activating or failed while the socket runs
/// leaves the status admission naming the row, and preflight, run by root,
/// still refuses the same script as unpaired.
#[test]
fn status_admission_does_not_require_the_units_paired() {
    type Prepare = fn(&mut Scripted);
    let unpaired: [(&str, Prepare); 3] = [
        ("stopped", |host| {
            host.phase.insert(SERVICE_UNIT, Phase::Stopped);
        }),
        ("activating", |host| {
            service("Unit", "ActiveState", typed("s", json!("activating")))(host);
        }),
        ("failed", |host| {
            service("Unit", "ActiveState", typed("s", json!("failed")))(host);
        }),
    ];
    for (name, prepare) in &unpaired {
        let mut host = Scripted::running();
        prepare(&mut host);
        let status =
            admission_for_status(&mut host).unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"));
        assert_eq!(status.admitted.row, "debian-12-lightdm", "{name}");
        assert!(!host.asked("run:Systemctl"), "{name}: {:?}", host.log);

        let mut host = Scripted::running();
        prepare(&mut host);
        let (outcome, adapter) = admit(host);
        assert_eq!(outcome, Err(PlatformReason::Unsupported), "{name}");
        let (property, _) = adapter.report().refusal.clone().expect("named");
        assert_eq!(property, "Unit.ActiveState", "{name}");
    }
}

/// A family with no display-manager row is refused by status before the
/// manager is asked anything: the Debian 12 capture on a family without
/// rows runs no tool at all. Every family of the table has a row.
#[test]
fn status_refuses_a_family_without_a_display_manager_row_before_any_read() {
    for family in irlume_common::backend_platform::FAMILIES {
        assert!(!family.display_managers.is_empty(), "{}", family.id);
    }
    assert_eq!(
        ARCH.display_managers
            .iter()
            .map(|row| row.unit)
            .collect::<Vec<_>>(),
        ["plasmalogin.service", "lightdm.service"]
    );
    let mut host = Scripted::on(BOOKWORM_252, &WITHOUT_ROWS);
    let refusal = admission_for_status(&mut host).expect_err("no row");
    assert_eq!(
        (
            refusal.reason,
            refusal.property.as_str(),
            refusal.detail.as_str()
        ),
        (
            PlatformReason::Unsupported,
            "display-manager.service",
            "no admitted display-manager row for this family: debian-12-without-rows"
        )
    );
    assert!(
        !host.log.iter().any(|line| line.starts_with("run:")),
        "{:?}",
        host.log
    );
    // Preflight, which reads everything, refuses the same host too.
    let (outcome, _) = admit(Scripted::on(BOOKWORM_252, &WITHOUT_ROWS));
    assert!(outcome.is_err(), "{outcome:?}");
}

/// The daemon's identity is part of the fixture the replay binds, so a
/// capture whose daemon lookup fails writes nothing and names the path.
#[test]
fn a_capture_fails_when_the_daemon_lookup_fails() {
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::InvalidData,
    ] {
        let mut host = Scripted::running();
        host.script.named_errors.insert("/usr/bin/irlumed", kind);
        let refused = capture(&mut host, "replay").expect_err("no daemon identity");
        assert!(
            refused.starts_with("/usr/bin/irlumed: "),
            "{kind:?}: {refused}"
        );
        assert!(host.asked("named:/usr/bin/irlumed"), "{:?}", host.log);
    }
}

/// The merged-`/usr` form of a `/lib` path the manager printed may be
/// absent, as on a host where `/lib` is not the alias: that lookup is
/// skipped and the printed path stays canonical. Any other failure of it
/// fails the capture, naming the path.
#[test]
fn a_capture_skips_an_absent_alias_and_fails_on_any_other_alias_error() {
    const ALIAS: &str = "/usr/lib/systemd/system/irlumed.service";
    let mut host = Scripted::running();
    host.script
        .named_errors
        .insert(ALIAS, std::io::ErrorKind::NotFound);
    let captured = capture(&mut host, "replay").expect("an absent alias");
    assert!(captured["files"][ALIAS].is_null(), "{}", captured["files"]);
    assert_eq!(
        captured["files"]["/lib/systemd/system/irlumed.service"]["canonical"],
        "/lib/systemd/system/irlumed.service"
    );

    for kind in [
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::InvalidData,
    ] {
        let mut host = Scripted::running();
        host.script.named_errors.insert(ALIAS, kind);
        let refused = capture(&mut host, "replay").expect_err("an unreadable alias");
        assert!(
            refused.starts_with(&format!("{ALIAS}: ")),
            "{kind:?}: {refused}"
        );
    }
}

// ---- Task 13: PAM ------------------------------------------------------------

use super::backend_systemd::pam::{ShippedFile, Wiring};
use super::scripted::{arch_lightdm, PAM_DIGEST};

/// The Arch capture in the capable layout, Plasma Login its display manager.
fn plasma_login() -> Scripted {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut host);
    host
}

/// A refusal of status admission and of preflight on hosts `make` builds.
fn refused_both(make: impl Fn() -> Scripted) -> [(PlatformReason, String, String); 2] {
    let mut host = make();
    let status = admission_for_status(&mut host).expect_err("status refuses");
    let (outcome, adapter) = admit(make());
    let reason = outcome.expect_err("preflight refuses");
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    [
        (status.reason, status.property, status.detail),
        (reason, property, detail),
    ]
}

#[test]
fn a_shared_stack_that_is_not_the_recipe_is_refused_naming_the_command() {
    let command =
        "not the stack irlume writes for this login screen: run sudo irlume login enable --apply";
    let other = |file: &str, check| {
        let mut host = plasma_login();
        host.script.pam.insert(
            "plasmalogin",
            Ok(Wiring::Other {
                file: file.into(),
                check,
            }),
        );
        host
    };
    for check in ["package record", "no package record"] {
        for (reason, property, detail) in refused_both(|| other("/etc/pam.d/system-login", check)) {
            assert_eq!(reason, PlatformReason::Unsupported);
            assert_eq!(property, "/etc/pam.d/plasmalogin");
            assert!(detail.contains(&format!("/etc/pam.d/system-login: {check}")));
            assert!(detail.contains("resolve the package mismatch"), "{detail}");
            assert!(!detail.contains("login enable --apply"), "{detail}");
        }
    }
    for (reason, property, detail) in
        refused_both(|| other("/etc/pam.d/plasmalogin", "irlume's lines"))
    {
        assert_eq!(reason, PlatformReason::Unsupported);
        assert_eq!(property, "/etc/pam.d/plasmalogin");
        assert!(detail.contains(command), "{detail}");
    }
    let absent = || {
        let mut host = plasma_login();
        host.script.pam.insert("plasmalogin", Ok(Wiring::Absent));
        host
    };
    for (reason, property, detail) in refused_both(absent) {
        assert_eq!(reason, PlatformReason::Unsupported);
        assert_eq!(property, "/etc/pam.d/plasmalogin");
        assert!(detail.contains(command), "{detail}");
    }
    // A nested stack that cannot be verified is an error of the check.
    let error = || {
        let mut host = plasma_login();
        host.script.pam.insert(
            "plasmalogin",
            Err((std::io::ErrorKind::InvalidData, "/etc/pam.d/system-login")),
        );
        host
    };
    for (reason, property, detail) in refused_both(error) {
        assert_eq!(reason, PlatformReason::Unverified);
        assert_eq!(property, "/etc/pam.d/plasmalogin");
        assert!(detail.contains("/etc/pam.d/system-login"), "{detail}");
    }
    // Hybrid recovery reads no PAM.
    let mut adapter = Systemd::new(
        other("/etc/pam.d/system-login", "package record"),
        Backend::Hybrid,
    );
    adapter.supported_platform().expect("Hybrid is admitted");
    assert!(!adapter.host.asked("pam"), "{:?}", adapter.host.log);
}

#[test]
fn a_prepared_lightdm_view_does_not_admit_an_unverified_running_invocation() {
    for make in [Scripted::running as fn() -> Scripted, arch_lightdm] {
        let running = || {
            let mut host = make();
            host.observe_running_lightdm();
            host
        };
        for (reason, property, detail) in refused_both(running) {
            assert_eq!(reason, PlatformReason::Unverified);
            assert_eq!(property, "lightdm.service");
            assert!(detail.contains("restart LightDM"), "{detail}");
            assert!(!detail.contains("lightdm-prestart"), "{detail}");
        }
    }
}

#[test]
fn active_lightdm_requires_stable_mounts_and_invocation() {
    for make in [Scripted::running as fn() -> Scripted, arch_lightdm] {
        let running = || {
            let mut host = make();
            host.observe_running_lightdm();
            host.script.lightdm_mounts = [Ok(vec![((1, 2), 3)]), Ok(vec![((1, 2), 3)])].into();
            host
        };
        admission_for_status(&mut running()).expect("the current mounts match");
        assert_eq!(admit(running()).0, Ok(()));

        let restarted = || {
            let mut host = running();
            host.script.lightdm_invocations = [1, 2].into();
            host
        };
        for (reason, property, detail) in refused_both(restarted) {
            assert_eq!(reason, PlatformReason::Unverified);
            assert_eq!(property, "lightdm.service");
            assert!(detail.contains("changed state or invocation"), "{detail}");
        }

        let remounted = || {
            let mut host = running();
            host.script.lightdm_mounts[1] = Ok(vec![((1, 2), 4)]);
            host
        };
        for (reason, property, detail) in refused_both(remounted) {
            assert_eq!(reason, PlatformReason::Unverified);
            assert_eq!(property, "lightdm.service");
            assert!(detail.contains("mounts changed"), "{detail}");
        }
    }
}

const LOADED_SERVICES: &str = "/run/irlume-lightdm-managed/lightdm-pam-services.json";

/// LightDM running with stable mounts, on Debian 12 or Arch.
fn running_lightdm(make: fn() -> Scripted) -> Scripted {
    let mut host = make();
    host.observe_running_lightdm();
    host.script.lightdm_mounts = [Ok(vec![((1, 2), 3)]), Ok(vec![((1, 2), 3)])].into();
    host
}

/// The running invocation's commit hook records the PAM services the
/// configuration it loaded names. An active LightDM is admitted on LiteRT
/// only when that record names this very launch and the view protects every
/// service in it; otherwise the remedy is a restart, which prepares the
/// view for the configuration the new launch loads and records it.
#[test]
fn an_active_lightdm_is_admitted_only_with_proof_of_the_services_it_loaded() {
    let defaults = ["lightdm", "lightdm-autologin", "lightdm-greeter"];
    for make in [Scripted::running as fn() -> Scripted, arch_lightdm] {
        let mut host = running_lightdm(make);
        admission_for_status(&mut host).expect("the launch's services are covered");
        assert!(host.asked("lightdm-services"));
        assert_eq!(admit(running_lightdm(make)).0, Ok(()));

        let record = |text: String| {
            move || {
                let mut host = running_lightdm(make);
                host.script.loaded_services = Some(Ok(text.clone()));
                host
            }
        };
        let restart = [
            ("no record", {
                let missing = move || {
                    let mut host = running_lightdm(make);
                    host.script.loaded_services = Some(Err(std::io::ErrorKind::NotFound));
                    host
                };
                Box::new(missing) as Box<dyn Fn() -> Scripted>
            }),
            (
                "an older record",
                Box::new(record(
                    Scripted::loaded_services_record(1, 42, 123_456, &defaults)
                        .replace("\"schema\":2", "\"schema\":1"),
                )),
            ),
            (
                "the remote-server receipt alone",
                Box::new(record(
                    json!({"schema": 1, "unit": "lightdm.service", "invocation_id": "01".repeat(16)})
                        .to_string(),
                )),
            ),
            (
                "another invocation",
                Box::new(record(Scripted::loaded_services_record(
                    2, 42, 123_456, &defaults,
                ))),
            ),
            (
                "another main process",
                Box::new(record(Scripted::loaded_services_record(
                    1, 43, 123_456, &defaults,
                ))),
            ),
            (
                "another start",
                Box::new(record(Scripted::loaded_services_record(
                    1, 42, 123_457, &defaults,
                ))),
            ),
            (
                "a service the view omits",
                Box::new(record(Scripted::loaded_services_record(
                    1,
                    42,
                    123_456,
                    &["custom-login", "lightdm-autologin", "lightdm-greeter"],
                ))),
            ),
        ];
        for (name, make_case) in &restart {
            for (reason, property, detail) in refused_both(make_case) {
                assert_eq!(reason, PlatformReason::Unsupported, "{name}");
                assert_eq!(property, LOADED_SERVICES, "{name}");
                assert!(detail.contains("restart LightDM"), "{name}: {detail}");
            }
        }
        let (_, _, detail) = refused_both(&restart[6].1)[1].clone();
        assert!(detail.contains("custom-login"), "{detail}");
        let long_service = "a".repeat(128);
        let launch = record(Scripted::loaded_services_record(
            1,
            42,
            123_456,
            &[&long_service, "lightdm-autologin", "lightdm-greeter"],
        ));
        for (reason, property, detail) in refused_both(launch) {
            assert_eq!(reason, PlatformReason::Unsupported);
            assert_eq!(property, LOADED_SERVICES);
            assert!(detail.contains("restart LightDM"), "{detail}");
            assert!(detail.contains(&long_service), "{detail}");
        }
        // Evidence that does not appear after a restart is the hook's to
        // explain: the refusal names where it logs.
        for case in &restart[..6] {
            let (_, _, detail) = refused_both(&case.1)[1].clone();
            assert!(
                detail.contains("journalctl -u lightdm.service"),
                "{}: {detail}",
                case.0
            );
        }

        // A view that protects more than the launch loaded still covers it.
        let mut host = running_lightdm(make);
        host.script.view_services = Some(vec![
            "custom-login",
            "lightdm",
            "lightdm-autologin",
            "lightdm-greeter",
        ]);
        assert_eq!(admit(host).0, Ok(()));

        // A record that cannot be read is unverified, not stale.
        let unreadable = || {
            let mut host = running_lightdm(make);
            host.script.loaded_services = Some(Err(std::io::ErrorKind::InvalidData));
            host
        };
        for (reason, property, _) in refused_both(unreadable) {
            assert_eq!(reason, PlatformReason::Unverified);
            assert_eq!(property, LOADED_SERVICES);
        }
    }
}

/// A launch whose configuration turns a remote seat server on needs the
/// blocked view, which keeps face login out of every stack a remote seat can
/// reach; a blocked view is also valid with both servers off.
#[test]
fn a_launch_with_a_remote_server_on_needs_the_blocked_view() {
    let defaults = ["lightdm", "lightdm-autologin", "lightdm-greeter"];
    for make in [Scripted::running as fn() -> Scripted, arch_lightdm] {
        for (xdmcp, vnc) in [(true, false), (false, true)] {
            let remote = move |blocked: bool| {
                let mut host = running_lightdm(make);
                host.script.loaded_services = Some(Ok(Scripted::loaded_services_remote(
                    1, 42, 123_456, &defaults, xdmcp, vnc,
                )));
                host.script.view_blocked = blocked;
                host
            };
            for (reason, property, detail) in refused_both(|| remote(false)) {
                assert_eq!(reason, PlatformReason::Unsupported);
                assert_eq!(property, LOADED_SERVICES);
                assert!(detail.contains("remote"), "{detail}");
                assert!(detail.contains("restart LightDM"), "{detail}");
            }
            assert_eq!(admit(remote(true)).0, Ok(()));
        }
        let mut blocked_off = running_lightdm(make);
        blocked_off.script.view_blocked = true;
        assert_eq!(admit(blocked_off).0, Ok(()));
    }
}

/// Only a reader without root meets a record it may not open as a check it
/// could not make; for root, and in preflight, the denial is unverified.
#[test]
fn a_denied_services_record_is_unperformed_only_without_root() {
    let denied = |root: bool| {
        let mut host = running_lightdm(Scripted::running);
        host.script.root = root;
        host.script.loaded_services = Some(Err(std::io::ErrorKind::PermissionDenied));
        host
    };
    let status = admission_for_status(&mut denied(false)).expect("other checks admit");
    assert_eq!(
        status.unperformed,
        [Unperformed {
            check: "running LightDM loaded PAM services",
            file: LOADED_SERVICES.into(),
        }]
    );
    let refused = admission_for_status(&mut denied(true)).expect_err("root can read it");
    assert_eq!(
        (refused.reason, refused.property.as_str()),
        (PlatformReason::Unverified, LOADED_SERVICES)
    );
    let (outcome, adapter) = admit(denied(true));
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    assert_eq!(adapter.report().refusal.clone().unwrap().0, LOADED_SERVICES);
}

/// A positively stopped LightDM is admitted on its prepared view, but only
/// when its loaded unit is one whose next launch can record what it loads:
/// stock D-Bus settings, a plain stock executable, and both managed-start
/// hooks with their required environment.
/// These are the manager's loaded unit, read without starting anything; a
/// running launch is judged by its own record instead.
#[test]
fn a_stopped_lightdm_whose_launch_could_never_be_proved_is_refused() {
    let row = |row: &str, value| {
        typed(
            "a(sasasttttuii)",
            json!([[row, value, [], 0, 0, 0, 0, 0, 0, 0]]),
        )
    };
    for (make, lightdm) in [
        (Scripted::running as fn() -> Scripted, "/usr/sbin/lightdm"),
        (arch_lightdm, "/usr/bin/lightdm"),
    ] {
        let mut stock = make();
        let (outcome, adapter) = admit({
            stock.script.loaded_services = Some(Err(std::io::ErrorKind::NotFound));
            stock
        });
        assert_eq!(outcome, Ok(()));
        assert!(adapter
            .host
            .asked("lightdm_2eservice org.freedesktop.systemd1.Service Type"));

        for (name, property, value) in [
            ("Type=simple", "Type", typed("s", json!("simple"))),
            (
                "another bus name",
                "BusName",
                typed("s", json!("org.example.DisplayManager")),
            ),
            (
                "invocation ID removed",
                "UnsetEnvironment",
                typed("as", json!(["INVOCATION_ID"])),
            ),
            (
                "main PID removed",
                "UnsetEnvironment",
                typed("as", json!(["MAINPID"])),
            ),
            (
                "arguments",
                "ExecStartEx",
                row(lightdm, json!([lightdm, "-c", "/etc/other.conf"])),
            ),
            (
                "another executable",
                "ExecStartEx",
                row("/opt/lightdm", json!(["/opt/lightdm"])),
            ),
            (
                "no commit hook",
                "ExecStartPostEx",
                typed("a(sasasttttuii)", json!([])),
            ),
            (
                "commit hook without ignore-failure",
                "ExecStartPostEx",
                row(
                    "/usr/bin/irlume",
                    json!([
                        "/usr/bin/irlume",
                        "login",
                        "lightdm-managed-commit",
                        "lightdm.service"
                    ]),
                ),
            ),
            (
                "no prepare hook",
                "ExecStartPreEx",
                row(
                    "/usr/bin/irlume",
                    json!(["/usr/bin/irlume", "login", "lightdm-view-check"]),
                ),
            ),
        ] {
            let stopped = || {
                let mut host = make();
                host.script
                    .replaced
                    .insert(("lightdm.service", "Service", property), value.clone());
                host
            };
            for (reason, refused, detail) in refused_both(stopped) {
                assert_eq!(reason, PlatformReason::Unsupported, "{name}");
                assert_eq!(refused, "lightdm.service", "{name}");
                assert!(detail.contains("record"), "{name}: {detail}");
            }
            // Hybrid reads no LightDM state.
            let mut hybrid = Systemd::new(stopped(), Backend::Hybrid);
            hybrid.supported_platform().expect("Hybrid is independent");

            // A running launch is judged by its own record.
            let mut running = running_lightdm(make);
            running
                .script
                .replaced
                .insert(("lightdm.service", "Service", property), value.clone());
            assert_eq!(admit(running).0, Ok(()), "{name}");
        }
    }
}

/// The proof describes a running launch only: a positively stopped
/// LightDM is admitted on its prepared view as before, and Hybrid, which
/// reads no LightDM state, never asks.
#[test]
fn a_stopped_lightdm_and_hybrid_need_no_proof_of_loaded_services() {
    for make in [Scripted::running as fn() -> Scripted, arch_lightdm] {
        let mut stopped = make();
        stopped.script.loaded_services = Some(Err(std::io::ErrorKind::NotFound));
        let (outcome, adapter) = admit(stopped);
        assert_eq!(outcome, Ok(()));
        assert!(!adapter.host.asked("lightdm-services"));

        let mut running = running_lightdm(make);
        running.script.loaded_services = Some(Err(std::io::ErrorKind::NotFound));
        let mut hybrid = Systemd::new(running, Backend::Hybrid);
        hybrid.supported_platform().expect("Hybrid is independent");
        assert!(!hybrid.host.asked("lightdm-services"));
    }
}

/// Without root the view's policy is not readable, so which services it
/// covers cannot be compared: status names that check as not performed.
/// The record's binding to the launch is public and still decides.
#[test]
fn status_without_root_names_the_service_coverage_it_could_not_compare() {
    let unprivileged = |loaded: Option<Result<String, std::io::ErrorKind>>| {
        let mut host = running_lightdm(Scripted::running);
        host.script.root = false;
        host.script.pam_view = Some((
            "/run/irlume-lightdm/policy.json",
            std::io::ErrorKind::PermissionDenied,
        ));
        host.script.loaded_services = loaded;
        host
    };
    let status = admission_for_status(&mut unprivileged(None)).expect("other checks admit");
    assert_eq!(
        status.unperformed,
        [
            Unperformed {
                check: "LightDM private view",
                file: "/run/irlume-lightdm/policy.json".into(),
            },
            Unperformed {
                check: "running LightDM PAM service coverage",
                file: "/run/irlume-lightdm/policy.json".into(),
            },
        ]
    );
    let refused = admission_for_status(&mut unprivileged(Some(Ok(
        Scripted::loaded_services_record(2, 42, 123_456, &["lightdm"]),
    ))))
    .expect_err("another launch's record refuses whoever reads it");
    assert_eq!(refused.property, LOADED_SERVICES);
}

#[test]
fn lightdm_mounts_status_names_a_permission_denial_but_preflight_refuses() {
    let unreadable = || {
        let mut host = Scripted::running();
        host.observe_running_lightdm();
        host.script.lightdm_mounts = [Err(std::io::ErrorKind::PermissionDenied)].into();
        host
    };
    let mut unprivileged = unreadable();
    unprivileged.script.root = false;
    let status = admission_for_status(&mut unprivileged).expect("other checks admit");
    assert_eq!(
        status.unperformed,
        [Unperformed {
            check: "running LightDM PAM mounts",
            file: "/proc/42/root".into(),
        }]
    );
    assert_eq!(admit(unreadable()).0, Err(PlatformReason::Unverified));
}

#[test]
fn lightdm_in_transition_is_not_admitted_as_stopped() {
    for active in ["activating", "deactivating", "reloading"] {
        let transition = || {
            let mut host = Scripted::running();
            host.script.replaced.insert(
                ("lightdm.service", "Unit", "ActiveState"),
                typed("s", json!(active)),
            );
            host
        };
        for (reason, property, _) in refused_both(transition) {
            assert_eq!(reason, PlatformReason::Unverified, "{active}");
            assert_eq!(property, "lightdm.service", "{active}");
        }
        let mut hybrid = Systemd::new(transition(), Backend::Hybrid);
        hybrid
            .supported_platform()
            .expect("Hybrid recovery is independent");
        assert!(!hybrid.host.asked("lightdm-mounts"));
    }
}

#[test]
fn the_lightdm_rows_check_only_the_view_file() {
    let prepare = "LightDM's private PAM view is not prepared: run sudo irlume login lightdm-prestart lightdm.service, or restart LightDM, which runs it first";
    for (row, make) in [
        ("debian-12-lightdm", Scripted::running as fn() -> Scripted),
        ("arch-lightdm", arch_lightdm),
    ] {
        let mut host = make();
        let status =
            admission_for_status(&mut host).unwrap_or_else(|refusal| panic!("{row}: {refusal:?}"));
        assert_eq!(status.admitted.row, row);
        assert_eq!(
            host.log.iter().filter(|line| *line == "pam-view").count(),
            1,
            "{row}: {:?}",
            host.log
        );
        assert!(
            !host.log.iter().any(|line| line.starts_with("pam:")),
            "{row}: {:?}",
            host.log
        );
        let greeter = "/run/irlume-lightdm/pam.d/lightdm-greeter";
        let not_prepared = || {
            let mut host = make();
            host.script.pam_view = Some((greeter, std::io::ErrorKind::NotFound));
            host
        };
        for (reason, property, detail) in refused_both(not_prepared) {
            assert_eq!(reason, PlatformReason::Unsupported, "{row}");
            assert_eq!(property, greeter, "{row}");
            assert_eq!(detail, prepare, "{row}");
        }
        let untrusted = || {
            let mut host = make();
            host.script.pam_view = Some((greeter, std::io::ErrorKind::InvalidData));
            host
        };
        for (reason, property, _) in refused_both(untrusted) {
            assert_eq!(reason, PlatformReason::Unverified, "{row}");
            assert_eq!(property, greeter, "{row}");
        }
    }
}

/// The ExecStartPre rows the packaged drop-in gives LightDM's unit.
fn view_check_rows(flags: &[&str]) -> Value {
    typed(
        "a(sasasttttuii)",
        json!([
            [
                "/usr/bin/irlume",
                ["/usr/bin/irlume", "login", "lightdm-view-check"],
                flags,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ],
            [
                "/usr/bin/irlume",
                [
                    "/usr/bin/irlume",
                    "login",
                    "lightdm-managed-prepare",
                    "lightdm.service"
                ],
                ["ignore-failure"],
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]
        ]),
    )
}

#[test]
fn the_lightdm_unit_must_carry_the_packaged_drop_in() {
    let mut host = Scripted::running();
    admission_for_status(&mut host).expect("the packaged drop-in is admitted");
    let (outcome, adapter) = admit(Scripted::running());
    outcome.unwrap_or_else(|reason| panic!("{reason:?}: {:?}", adapter.report().refusal));

    let unit = "lightdm.service";
    type Case = (&'static str, Box<dyn Fn(&mut Scripted)>);
    let cases: Vec<Case> = vec![
        (
            "a second drop-in",
            Box::new(|host| {
                host.script.replaced.insert(
                    ("lightdm.service", "Unit", "DropInPaths"),
                    typed(
                        "as",
                        json!([
                            "/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf",
                            "/etc/systemd/system/lightdm.service.d/90-local.conf"
                        ]),
                    ),
                );
            }),
        ),
        (
            "the view bind missing",
            Box::new(|host| {
                host.script.replaced.insert(
                    ("lightdm.service", "Service", "BindReadOnlyPaths"),
                    typed(
                        "a(ssbt)",
                        json!([
                            ["/etc/pam.d", "/run/irlume-lightdm-source/etc", false, 16384],
                            [
                                "/usr/lib/pam.d",
                                "/run/irlume-lightdm-source/vendor",
                                true,
                                16384
                            ],
                            ["/run/irlume-lightdm", "/run/irlume-lightdm", false, 16384]
                        ]),
                    ),
                );
            }),
        ),
        (
            "the view check missing",
            Box::new(|host| {
                host.script.replaced.insert(
                    ("lightdm.service", "Service", "ExecStartPreEx"),
                    typed("a(sasasttttuii)", json!([])),
                );
            }),
        ),
        (
            "the view check ignoring failure",
            Box::new(|host| {
                host.script.replaced.insert(
                    ("lightdm.service", "Service", "ExecStartPreEx"),
                    view_check_rows(&["ignore-failure"]),
                );
            }),
        ),
        (
            "the drop-in failing its package record",
            Box::new(|host| {
                host.script.drop_in = ShippedFile::Differs;
            }),
        ),
    ];
    for (case, prepare) in cases {
        let make = || {
            let mut host = Scripted::running();
            prepare(&mut host);
            host
        };
        for (reason, property, detail) in refused_both(make) {
            assert_eq!(reason, PlatformReason::Unsupported, "{case}");
            assert_eq!(property, unit, "{case}");
            assert!(
                detail.starts_with("LightDM's unit is not the one irlume's package configures: "),
                "{case}: {detail}"
            );
        }
    }
}

#[test]
fn the_status_tier_takes_its_digest_from_the_admission_read() {
    let digest = "d".repeat(64);
    let mut host = plasma_login();
    host.script.pam.insert(
        "plasmalogin",
        Ok(Wiring::Recipe {
            digest: digest.clone(),
        }),
    );
    let status = admission_for_status(&mut host).expect("admitted");
    assert_eq!(
        status.admitted.pam_stack_sha256.as_deref(),
        Some(digest.as_str())
    );
    assert_eq!(
        host.log
            .iter()
            .filter(|line| *line == "pam:plasmalogin")
            .count(),
        1,
        "{:?}",
        host.log
    );
    // The default answer carries the scripted digest.
    let mut host = plasma_login();
    let status = admission_for_status(&mut host).expect("admitted");
    assert_eq!(
        status.admitted.pam_stack_sha256.as_deref(),
        Some(PAM_DIGEST)
    );

    let mut host = arch_lightdm();
    let status = admission_for_status(&mut host).expect("admitted");
    assert_eq!(status.admitted.pam_stack_sha256, None);
    assert!(
        !host.log.iter().any(|line| line.starts_with("pam:")),
        "{:?}",
        host.log
    );
}

/// A call-log contract: the Scripted host has no daemon request or device
/// open to record, so this pins that admission adds none of its calls.
#[test]
fn status_and_preflight_make_no_daemon_connection() {
    let stopped = || {
        let mut host = plasma_login();
        host.phase = std::collections::BTreeMap::from([
            (SERVICE_UNIT, Phase::Stopped),
            (SOCKET_UNIT, Phase::Stopped),
        ]);
        host
    };
    let mut host = stopped();
    admission_for_status(&mut host).expect("admitted");
    let (outcome, adapter) = admit(stopped());
    outcome.unwrap_or_else(|reason| panic!("{reason:?}: {:?}", adapter.report().refusal));
    for (mode, log) in [("status", &host.log), ("preflight", &adapter.host.log)] {
        for line in log.iter().filter(|line| line.starts_with("run:")) {
            assert!(
                line.starts_with("run:Busctl ") || line.starts_with("run:PacmanConf "),
                "{mode}: {line}"
            );
        }
        assert!(
            !log.iter().any(|line| line == "status" || line == "check"),
            "{mode}: {log:?}"
        );
    }
}

#[test]
fn status_admits_a_lightdm_row_whose_view_is_root_only() {
    let policy = "/run/irlume-lightdm/policy.json";
    let root_only = || {
        let mut host = Scripted::running();
        host.script.pam_view = Some((policy, std::io::ErrorKind::PermissionDenied));
        host
    };
    let mut host = root_only();
    let status = admission_for_status(&mut host).expect("the other checks admit");
    assert_eq!(status.admitted.row, "debian-12-lightdm");
    assert_eq!(
        status.unperformed,
        [Unperformed {
            check: "LightDM private view",
            file: policy.into(),
        }]
    );
    let (outcome, adapter) = admit(root_only());
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    let (property, _) = adapter.report().refusal.clone().expect("named");
    assert_eq!(property, policy);
}

#[test]
fn an_unreadable_method_file_is_unperformed_under_status() {
    let method = "/etc/irlume/method";
    let with = |kind| {
        move || {
            let mut host = plasma_login();
            host.script.pam.insert("plasmalogin", Err((kind, method)));
            host
        }
    };
    let mut host = with(std::io::ErrorKind::PermissionDenied)();
    let status = admission_for_status(&mut host).expect("the other checks admit");
    assert_eq!(status.admitted.row, "arch-plasmalogin");
    assert_eq!(status.admitted.pam_stack_sha256, None);
    assert_eq!(
        status.unperformed,
        [Unperformed {
            check: "installed method",
            file: method.into(),
        }]
    );
    let (outcome, adapter) = admit(with(std::io::ErrorKind::PermissionDenied)());
    assert_eq!(outcome, Err(PlatformReason::Unverified));
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(property, method);
    assert!(detail.contains(method), "{detail}");
    for (reason, property, _) in refused_both(with(std::io::ErrorKind::InvalidData)) {
        assert_eq!(reason, PlatformReason::Unverified);
        assert_eq!(property, method);
    }
    // The tier status prints is the admitted one, never "not admitted": the
    // skipped check leaves no stack identity, which no record can qualify.
    assert_eq!(
        irlume_common::backend_platform::installed_tier(
            status.admitted.row,
            status.admitted.pam_stack_sha256.as_deref()
        ),
        irlume_common::backend_platform::Tier::Admitted
    );
}

/// A private-view row's capture keeps the verified stock launch settings
/// and the parts the packaged drop-in configures. An unsupported launch
/// is refused without recording administrator-supplied values.
#[test]
fn a_capture_records_lightdm_s_unit_only_as_the_drop_in_configures_it() {
    let mut host = Scripted::running();
    let captured = capture(&mut host, "replay").expect("both units run");
    let unit = &captured["display_manager_unit"];
    assert_eq!(
        unit["Unit"]["Requires"]["data"],
        json!(["irlume-lightdm-prepare.service"])
    );
    assert_eq!(
        unit["Unit"]["After"]["data"],
        json!(["irlume-lightdm-prepare.service"])
    );
    assert_eq!(
        unit["Service"]["ExecStartPreEx"]["data"],
        json!([
            [
                "/usr/bin/irlume",
                ["/usr/bin/irlume", "login", "lightdm-view-check"],
                [],
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ],
            [
                "/usr/bin/irlume",
                [
                    "/usr/bin/irlume",
                    "login",
                    "lightdm-managed-prepare",
                    "lightdm.service"
                ],
                ["ignore-failure"],
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]
        ])
    );
    assert_eq!(
        unit["Unit"]["DropInPaths"]["data"],
        json!(["/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf"])
    );
    assert!(unit["Service"]["BindReadOnlyPaths"].is_object());
    assert!(unit["Service"]["ExecPaths"].is_object());
    assert_eq!(unit["Service"]["Type"]["data"], json!("dbus"));
    assert_eq!(
        unit["Service"]["BusName"]["data"],
        json!("org.freedesktop.DisplayManager")
    );
    assert_eq!(
        unit["Service"]["ExecStartEx"]["data"][0][1],
        json!(["/usr/sbin/lightdm"])
    );
    assert_eq!(
        unit["Service"]["ExecStartPostEx"]["data"][0][1],
        json!([
            "/usr/bin/irlume",
            "login",
            "lightdm-managed-commit",
            "lightdm.service"
        ])
    );
    // The record replays as an admitted unit.
    let mut replay = Scripted::running();
    replay.fixture["display_manager_unit"] = unit.clone();
    admission_for_status(&mut replay).expect("the recorded unit is admitted");

    let mut host = Scripted::running();
    host.script.replaced.insert(
        ("lightdm.service", "Unit", "DropInPaths"),
        typed(
            "as",
            json!([
                "/etc/systemd/system/lightdm.service.d/90-customer-secret.conf",
                "/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf"
            ]),
        ),
    );
    let refused = capture(&mut host, "replay").expect_err("another drop-in");
    assert!(refused.contains("lightdm.service"), "{refused}");
    assert!(refused.contains("Unit.DropInPaths"), "{refused}");
    assert!(!refused.contains("customer-secret"), "{refused}");

    let mut host = Scripted::running();
    let lightdm = "/usr/sbin/lightdm";
    host.script.replaced.insert(
        ("lightdm.service", "Service", "ExecStartEx"),
        typed(
            "a(sasasttttuii)",
            json!([[lightdm, [lightdm, "--debug"], [], 0, 0, 0, 0, 0, 0, 0]]),
        ),
    );
    let refused = capture(&mut host, "replay").expect_err("non-stock start command");
    assert!(refused.contains("lightdm.service"), "{refused}");
    assert!(!refused.contains("--debug"), "{refused}");
}

/// The view's refusal names the remedy for what is missing: only a file of
/// the generated view asks for the prestart. A packaged module that is not
/// there asks for the package, and a package record that cannot be read is
/// unverified, naming the record.
#[test]
fn a_view_refusal_names_the_prestart_only_for_the_generated_view() {
    for (row, make, module) in [
        (
            "debian-12-lightdm",
            Scripted::running as fn() -> Scripted,
            "/usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so",
        ),
        (
            "arch-lightdm",
            arch_lightdm,
            "/usr/lib/security/pam_irlume_view.so",
        ),
    ] {
        let absent = || {
            let mut host = make();
            host.script.pam_view = Some((module, std::io::ErrorKind::NotFound));
            host
        };
        for (reason, property, detail) in refused_both(absent) {
            assert_eq!(reason, PlatformReason::Unsupported, "{row}");
            assert_eq!(property, module, "{row}");
            assert!(!detail.contains("lightdm-prestart"), "{row}: {detail}");
            assert!(detail.contains("reinstall"), "{row}: {detail}");
        }
        let unread_record = || {
            let mut host = make();
            host.script.pam_view = Some((module, std::io::ErrorKind::NotFound));
            host.script.pam_view_record = true;
            host
        };
        for (reason, property, detail) in refused_both(unread_record) {
            assert_eq!(reason, PlatformReason::Unverified, "{row}");
            assert_eq!(property, module, "{row}");
            assert!(detail.contains("package record"), "{row}: {detail}");
            assert!(!detail.contains("lightdm-prestart"), "{row}: {detail}");
        }
    }
}

/// A drop-in no package owns and one whose bytes differ from its record
/// are both refused naming LightDM's unit, each saying which it is.
#[test]
fn a_drop_in_no_package_owns_is_named_apart_from_one_that_differs() {
    let drop_in = "/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf";
    for (state, says, never) in [
        (
            ShippedFile::Unowned,
            format!("no package owns {drop_in}"),
            "does not match",
        ),
        (
            ShippedFile::Differs,
            format!("{drop_in} does not match its package record"),
            "no package owns",
        ),
    ] {
        let make = || {
            let mut host = Scripted::running();
            host.script.drop_in = state;
            host
        };
        for (reason, property, detail) in refused_both(make) {
            assert_eq!(reason, PlatformReason::Unsupported, "{state:?}");
            assert_eq!(property, "lightdm.service", "{state:?}");
            assert!(detail.contains(&says), "{state:?}: {detail}");
            assert!(!detail.contains(never), "{state:?}: {detail}");
        }
    }
}

/// The PAM half of admission looks the admitted row up in the family's
/// table; a row that is not there is a broken invariant, refused, never a
/// row that needs no PAM check.
#[test]
fn an_admitted_row_missing_from_the_table_is_refused() {
    use super::backend_systemd::admitted_pam_row;
    assert_eq!(
        admitted_pam_row(&ARCH, "arch-plasmalogin").map(|row| row.id),
        Ok("arch-plasmalogin")
    );
    for missing in ["debian-12-lightdm", ""] {
        let refusal = admitted_pam_row(&ARCH, missing).expect_err(missing);
        assert_eq!(refusal.reason, PlatformReason::Unverified, "{missing:?}");
        assert_eq!(refusal.property, "display-manager.service", "{missing:?}");
    }
}

/// An Arch stack file whose owning package's mtree cannot be used (absent,
/// or without the file's digest) is a package record that cannot be
/// verified: refused `Unverified` under the service's name in both modes,
/// never "not the recipe" and never skipped under status.
#[test]
fn an_owner_without_a_usable_mtree_is_unverified() {
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::InvalidData,
    ] {
        let make = move || {
            let mut host = plasma_login();
            host.script
                .pam
                .insert("plasmalogin", Err((kind, "/etc/pam.d/system-login")));
            host
        };
        for (reason, property, detail) in refused_both(make) {
            assert_eq!(reason, PlatformReason::Unverified, "{kind:?}");
            assert_eq!(property, "/etc/pam.d/plasmalogin", "{kind:?}");
            assert!(
                detail.contains("/etc/pam.d/system-login"),
                "{kind:?}: {detail}"
            );
            assert!(!detail.contains("enable --apply"), "{kind:?}: {detail}");
        }
    }
}
