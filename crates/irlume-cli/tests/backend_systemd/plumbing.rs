// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! What does not depend on a manager: typed replies, the kernel's table of
//! sockets, the merged-`/usr` alias, the execution of a descriptor, and what
//! the checker's own words mean.

use super::backend_systemd::typed::{reply, Typed};
use super::backend_systemd::{
    checker_reason, exec_descriptor, library_target, socket_bound, through_alias, STOCK_PATH,
};
use irlume_common::backend_activation::PreflightReason;
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn property(printed: &str, signature: &str) -> Result<Typed, String> {
    reply(printed.as_bytes())
        .and_then(|reply| reply.property(signature))
        .map_err(|shape| shape.to_string())
}

fn output(printed: &str, signature: &str) -> Result<Typed, String> {
    reply(printed.as_bytes())
        .and_then(|reply| reply.output(signature))
        .map_err(|shape| shape.to_string())
}

#[test]
fn typed_replies_decode_exactly_what_the_contract_names() {
    use Typed::{Bool, Int, List, Text, Uint};
    assert_eq!(
        property(r#"{"type":"s","data":"loaded"}"#, "s"),
        Ok(Text("loaded".to_owned()))
    );
    assert_eq!(
        property(r#"{"type":"b","data":false}"#, "b"),
        Ok(Bool(false))
    );
    assert_eq!(property(r#"{"type":"u","data":438}"#, "u"), Ok(Uint(438)));
    assert_eq!(
        property(r#"{"type":"t","data":4294967296}"#, "t"),
        Ok(Uint(4294967296))
    );
    assert_eq!(property(r#"{"type":"i","data":-15}"#, "i"), Ok(Int(-15)));
    assert_eq!(
        property(r#"{"type":"as","data":["b","a"]}"#, "as"),
        Ok(List(vec![Text("b".to_owned()), Text("a".to_owned())]))
    );
    // What the adapter narrows a reply to.
    assert_eq!(
        property(r#"{"type":"(uo)","data":[0,"/"]}"#, "(uo)")
            .unwrap()
            .job(),
        Ok(None)
    );
    assert_eq!(
        property(
            r#"{"type":"(uo)","data":[5,"/org/freedesktop/systemd1/job/5"]}"#,
            "(uo)"
        )
        .unwrap()
        .job(),
        Ok(Some((5, "/org/freedesktop/systemd1/job/5".to_owned())))
    );
    for refused in [
        r#"{"type":"(uo)","data":[0,"/org/freedesktop/systemd1/job/5"]}"#,
        r#"{"type":"(uo)","data":[5,"/"]}"#,
        r#"{"type":"(uo)","data":[4294967296,"/x"]}"#,
        r#"{"type":"(uo)","data":[5]}"#,
    ] {
        let job = property(refused, "(uo)").and_then(|job| {
            job.job()
                .map_err(|shape| format!("either the reply or the job is refused: {shape}"))
        });
        assert!(job.is_err(), "{refused}");
    }
    let rows = property(
        r#"{"type":"a(sasasttttuii)","data":[["/usr/bin/irlumed",["/usr/bin/irlumed"],[],1795790094475297,358772241,0,0,2139,0,0]]}"#,
        "a(sasasttttuii)",
    )
    .unwrap()
    .exec_rows()
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].path, "/usr/bin/irlumed");
    assert_eq!(rows[0].argv, ["/usr/bin/irlumed"]);
    assert!(rows[0].flags.is_empty());
    assert!(property(
        r#"{"type":"a(sasasttttuii)","data":[["/x"]]}"#,
        "a(sasasttttuii)"
    )
    .is_err());
    assert_eq!(
        property(
            r#"{"type":"a(ss)","data":[["Stream","/run/irlume.sock"]]}"#,
            "a(ss)"
        )
        .unwrap()
        .pairs(),
        Ok(vec![("Stream".to_owned(), "/run/irlume.sock".to_owned())])
    );
    assert_eq!(
        property(r#"{"type":"a(sb)","data":[["/etc/x",true]]}"#, "a(sb)")
            .unwrap()
            .flagged(),
        Ok(vec![("/etc/x".to_owned(), true)])
    );
    assert_eq!(
        property(
            r#"{"type":"a(ssbt)","data":[["/a","/b",false,4294967296]]}"#,
            "a(ssbt)"
        )
        .unwrap()
        .binds(),
        Ok(vec![super::backend_systemd::admit::Bind {
            source: "/a".to_owned(),
            destination: "/b".to_owned(),
            ignore: false,
            flags: 4294967296,
        }])
    );
    assert_eq!(
        property(
            r#"{"type":"a(sasbttttuii)","data":[["/bin/true",["/bin/true"],false,0,0,0,0,0,0,0]]}"#,
            "a(sasbttttuii)"
        )
        .unwrap()
        .socket_exec_rows(),
        Ok(vec![super::backend_systemd::admit::ExecRow {
            path: "/bin/true".to_owned(),
            argv: vec!["/bin/true".to_owned()],
            flags: Vec::new()
        }])
    );
    // A method reply carries its argument in an array of the outputs.
    assert_eq!(
        output(
            r#"{"type":"o","data":["/org/freedesktop/systemd1/unit/irlumed_2eservice"]}"#,
            "o"
        ),
        Ok(Text(
            "/org/freedesktop/systemd1/unit/irlumed_2eservice".to_owned()
        ))
    );
    assert_eq!(
        output(r#"{"type":"a(usssoo)","data":[[]]}"#, "a(usssoo)")
            .unwrap()
            .job_rows(),
        Ok(Vec::new())
    );
    assert!(output(r#"{"type":"o","data":["/a","/b"]}"#, "o").is_err());
    assert!(output(
        r#"{"type":"a(usssoo)","data":[[[1,"start"]]]}"#,
        "a(usssoo)"
    )
    .is_err());

    // Nothing else is accepted.
    for refused in [
        r#"{"type":"s","data":"x","extra":1}"#,
        r#"{"type":"s","data":"x"} {"type":"s","data":"y"}"#,
        r#"["x"]"#,
        r#"{"data":"x"}"#,
        r#"{"type":"s"}"#,
        "",
        "not json",
    ] {
        assert!(reply(refused.as_bytes()).is_err(), "{refused:?}");
    }
    for (printed, signature) in [
        (r#"{"type":"s","data":"x"}"#, "u"),
        (r#"{"type":"u","data":"x"}"#, "u"),
        (r#"{"type":"u","data":-1}"#, "u"),
        (r#"{"type":"u","data":4294967296}"#, "u"),
        (r#"{"type":"i","data":2147483648}"#, "i"),
        (r#"{"type":"t","data":-1}"#, "t"),
        (r#"{"type":"t","data":1.5}"#, "t"),
        (r#"{"type":"b","data":"false"}"#, "b"),
        (r#"{"type":"as","data":"a"}"#, "as"),
        (r#"{"type":"as","data":[1]}"#, "as"),
        (r#"{"type":"(uo)","data":"/"}"#, "(uo)"),
        (r#"{"type":"a(usssoo)","data":[[1,"start"]]}"#, "a(usssoo)"),
        (
            r#"{"type":"a(usssoo)","data":[[1,"unit","start","waiting","/j","/u","/extra"]]}"#,
            "a(usssoo)",
        ),
        (r#"{"type":"d","data":1}"#, "d"),
        (r#"{"type":"a(s","data":[]}"#, "a(s"),
        (r#"{"type":"","data":[]}"#, ""),
        (r#"{"type":"s","data":"x"}"#, "ss"),
    ] {
        assert!(
            property(printed, signature).is_err(),
            "{printed} as {signature}"
        );
    }
    // Decoding a value widens nothing.
    assert!(Typed::Text("x".to_owned()).texts().is_err());
    assert!(Typed::Bool(true).texts().is_err());
    assert!(Typed::Uint(1).texts().is_err());
    assert!(Typed::Text("x".to_owned()).job().is_err());
    assert!(Typed::List(vec![]).texts().is_ok());
    assert!(Typed::List(vec![]).job_rows().is_ok());
}

#[test]
fn the_kernel_socket_table_says_what_is_bound() {
    let table = "Num       RefCount Protocol Flags    Type St Inode Path\n\
                 0000000000000000: 00000002 00000000 00010000 0001 01 33880 /run/dbus/system_bus_socket\n\
                 0000000000000001: 00000003 00000000 00000000 0001 03 40043 /run/irlume.sock\n";
    assert!(socket_bound(table, "/run/irlume.sock"));
    assert!(socket_bound(table, "/run/dbus/system_bus_socket"));
    assert!(!socket_bound(table, "/run/irlume.sock.other"));
    assert!(!socket_bound(table, "/run/irlume.soc"));
    let idle = "Num       RefCount Protocol Flags    Type St Inode Path\n\
                0000000000000000: 00000002 00000000 00010000 0001 01 33880 /run/dbus/system_bus_socket\n";
    assert!(!socket_bound(idle, "/run/irlume.sock"));
    assert!(!socket_bound(
        "Num       RefCount Protocol Flags    Type St Inode Path\n",
        "/run/irlume.sock"
    ));
    assert!(!socket_bound("", "/run/irlume.sock"));
    // A path the stock package never uses.
    assert!(!socket_bound(table, ""));
}

#[test]
fn a_manager_path_follows_only_the_merged_usr_alias() {
    let through = |path: &str, merged: bool| {
        through_alias(path, merged)
            .map(|path| path.display().to_string())
            .map_err(|error| error.to_string())
    };
    assert_eq!(
        through("/lib/systemd/system/irlumed.service", true),
        Ok("/usr/lib/systemd/system/irlumed.service".to_owned())
    );
    assert_eq!(
        through("/lib/systemd/system/irlumed.service", false),
        Ok("/lib/systemd/system/irlumed.service".to_owned())
    );
    assert_eq!(
        through("/etc/systemd/system/x", true),
        Ok("/etc/systemd/system/x".to_owned())
    );
    // Not an alias of anything else: `/lib64` is left alone.
    assert_eq!(through("/lib64/x", true), Ok("/lib64/x".to_owned()));
    assert_eq!(through("/lib", true), Ok("/lib".to_owned()));
    assert!(through("lib/systemd/x", true).is_err());
    assert!(through("/lib/../etc/x", true).is_err());
    assert!(through("", true).is_err());
}

#[test]
fn the_checker_runs_the_descriptor_that_was_verified_with_the_given_environment() {
    let deadline = || Instant::now() + Duration::from_secs(20);
    let environment = |entries: &[(&str, &str)]| {
        entries
            .iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value)))
            .collect::<Vec<_>>()
    };

    // The environment is exactly the one given, in its order, and the
    // arguments arrive as they were passed.
    let env = File::open("/usr/bin/env").unwrap();
    let run = exec_descriptor(
        &env,
        &[],
        &environment(&[("PATH", STOCK_PATH), ("IRLUME_SOCKET", "/run/irlume.sock")]),
        deadline(),
    )
    .unwrap();
    assert!(run.status.success(), "{run:?}");
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        format!("PATH={STOCK_PATH}\nIRLUME_SOCKET=/run/irlume.sock\n"),
        "nothing of this process's environment reaches the child"
    );

    // The descriptor, not the name: what was renamed over the path does not run.
    let dir = private_dir();
    let probe = dir.join("probe");
    std::fs::copy("/usr/bin/true", &probe).unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let opened = File::open(&probe).unwrap();
    let replacement = dir.join("replacement");
    std::fs::copy("/usr/bin/false", &replacement).unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&replacement, &probe).unwrap();
    let run = exec_descriptor(&opened, &[], &environment(&[]), deadline()).unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "the verified image ran, not the replacement"
    );
    drop(opened);
    let run = exec_descriptor(
        &File::open(&probe).unwrap(),
        &[],
        &environment(&[]),
        deadline(),
    )
    .unwrap();
    assert_eq!(
        run.status.code(),
        Some(1),
        "the path now names the other image"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // A script is not an image that can be executed from a descriptor.
    let dir = private_dir();
    std::fs::write(dir.join("script"), "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(dir.join("script"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let script = File::open(dir.join("script")).unwrap();
    assert!(exec_descriptor(&script, &[], &environment(&[]), deadline()).is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // A failed execution is reported by its status and what it printed.
    let printf = File::open("/usr/bin/printf").unwrap();
    let run = exec_descriptor(
        &printf,
        &["%s", "an argument"],
        &environment(&[]),
        deadline(),
    )
    .unwrap();
    assert_eq!(String::from_utf8_lossy(&run.stdout), "an argument");
    let false_image = File::open("/usr/bin/false").unwrap();
    let run = exec_descriptor(&false_image, &[], &environment(&[]), deadline()).unwrap();
    assert_eq!(run.status.code(), Some(1));
}

fn private_dir() -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    let mut template = std::env::temp_dir()
        .join("irlume-backend-descriptor-XXXXXX")
        .into_os_string()
        .into_vec();
    template.push(0);
    // SAFETY: mkdtemp receives a writable, NUL-terminated template.
    let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
    assert!(!made.is_null(), "{}", std::io::Error::last_os_error());
    PathBuf::from(std::ffi::OsString::from_vec(
        template[..template.len() - 1].to_vec(),
    ))
}

/// A host library's path is the file itself, or a symlink followed once to
/// a plain name in its own directory, as Arch's `libstdc++.so.6` is. Any
/// other target is refused before anything is opened.
#[test]
fn a_host_library_symlink_is_followed_once_within_its_directory() {
    use std::os::unix::fs::symlink;
    let dir = private_dir();
    std::fs::write(dir.join("libstdc++.so.6.0.36"), b"").unwrap();
    std::fs::write(dir.join("libc.so.6"), b"").unwrap();
    symlink("libstdc++.so.6.0.36", dir.join("libstdc++.so.6")).unwrap();
    assert_eq!(
        library_target(&dir.join("libstdc++.so.6")).unwrap(),
        dir.join("libstdc++.so.6.0.36")
    );
    assert_eq!(
        library_target(&dir.join("libc.so.6")).unwrap(),
        dir.join("libc.so.6")
    );
    for (name, target) in [
        ("up", "../libc.so.6"),
        ("absolute", "/usr/lib/libc.so.6"),
        ("below", "sub/libc.so.6"),
        ("dot", "./libc.so.6"),
        ("trailing-slash", "libc.so.6/"),
        ("trailing-dot", "libc.so.6/."),
    ] {
        symlink(target, dir.join(name)).unwrap();
        let error = library_target(&dir.join(name)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{target}");
    }
    assert_eq!(
        library_target(&dir.join("absent")).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_checker_s_own_words_name_its_typed_reason() {
    use PreflightReason::{Failed, Incompatible, InvalidPayload, Unavailable};
    for (line, code, reason) in [
        (
            "irlumed: policy: this irlumed build has no LiteRT backend",
            Some(1),
            Unavailable,
        ),
        (
            "irlumed: policy: LiteRT is incompatible with IRLUME_IR_ADAPTER",
            Some(1),
            Incompatible,
        ),
        (
            "irlumed: policy: LiteRT is incompatible with RGB or IR PAD disabled",
            Some(1),
            Incompatible,
        ),
        (
            "irlumed: policy: LiteRT payload is not a root-owned direct path",
            Some(1),
            InvalidPayload,
        ),
        (
            "irlumed: policy: LiteRT payload application ABI mismatch",
            Some(1),
            InvalidPayload,
        ),
        (
            "irlumed: policy: LiteRT runtime digest mismatch",
            Some(1),
            InvalidPayload,
        ),
        (
            "irlumed: policy: LiteRT face_detection_yunet_2023mar_float32.tflite: digest mismatch",
            Some(1),
            InvalidPayload,
        ),
        (
            "irlumed: io: LiteRT runtime: No such file or directory (os error 2)",
            Some(1),
            InvalidPayload,
        ),
        (
            "irlumed: policy: LiteRT models did not load",
            Some(1),
            Failed,
        ),
        ("", Some(1), Failed),
        ("", None, InvalidPayload),
    ] {
        assert_eq!(checker_reason(code, line), reason, "{line:?}");
    }
}

/// pacman reads its configuration with `src/common/ini.c`: lines are
/// trimmed, a `#` first is a comment, `[name]` opens a section and a key is
/// what precedes the first `=`.
#[test]
fn an_include_in_pacman_options_is_found_as_pacman_reads_it() {
    use super::backend_systemd::admit::options_include;
    let stock = "[options]\nHoldPkg = pacman glibc\n#Include = /etc/x\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n";
    assert!(
        !options_include(stock),
        "a repository's Include is not one in [options]"
    );
    for text in [
        "[options]\nInclude = /etc/pacman.d/options.conf\n",
        "[options]\n  Include=/etc/x  \n",
        "[core]\nServer = x\n[options]\nInclude = /etc/x\n",
    ] {
        assert!(options_include(text), "{text:?}");
    }
    assert!(!options_include("[options]\nIncludes = /etc/x\n"));
}

#[test]
fn the_architecture_refusal_names_the_family_query() {
    use super::backend_systemd::admit::architecture_property;
    use irlume_common::backend_platform::PackageManager;
    for manager in [PackageManager::Dpkg, PackageManager::Pacman] {
        let (command, args, _) = manager.architecture_query();
        assert_eq!(
            architecture_property(manager),
            format!("{} {}", command.basename(), args.join(" "))
        );
    }
}
