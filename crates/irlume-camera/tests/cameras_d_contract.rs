// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

#![forbid(unsafe_code)]

use irlume_camera::profiles::{load_dir, summarize_profiles_dir, DEFAULT_PROFILES_DIR};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve repository root")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}-{:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("create temp cameras.d");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn shipped_cameras_d_directory_loads_cleanly_with_zero_ignored_profiles() {
    let cameras_d = repo_root().join("cameras.d");
    let dir_meta = std::fs::symlink_metadata(&cameras_d).expect("stat repo cameras.d");
    assert!(
        dir_meta.is_dir(),
        "repository cameras.d must be a real directory at {}",
        cameras_d.display()
    );

    let readme_path = cameras_d.join("README.md");
    let readme_meta = std::fs::symlink_metadata(&readme_path).expect("stat cameras.d/README.md");
    assert!(
        readme_meta.is_file(),
        "cameras.d/README.md must be a regular non-symlink file"
    );

    let mut toml_count = 0usize;
    for entry in std::fs::read_dir(&cameras_d).expect("read repo cameras.d") {
        let entry = entry.expect("cameras.d dir entry");
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).expect("stat cameras.d entry");
        let file_name = entry
            .file_name()
            .into_string()
            .expect("cameras.d entry name must be UTF-8");
        if file_name == "README.md" {
            assert!(
                meta.is_file(),
                "cameras.d/README.md must be a regular non-symlink file"
            );
            continue;
        }
        assert!(
            file_name.ends_with(".toml") && file_name == file_name.to_ascii_lowercase(),
            "unexpected non-profile entry in cameras.d: {file_name}"
        );
        assert!(
            meta.is_file(),
            "cameras.d profile {file_name} must be a regular non-symlink file"
        );
        toml_count += 1;
    }

    let loaded = load_dir(&cameras_d).expect("load repo cameras.d through profiles::load_dir");
    assert!(
        loaded.ignored.is_empty(),
        "cameras.d contains rejected or ignored profiles: {:?}",
        loaded.ignored
    );
    assert_eq!(
        loaded.profiles.len(),
        toml_count,
        "every cameras.d/*.toml profile must load cleanly"
    );

    let summary = summarize_profiles_dir(&cameras_d, None, true);
    assert_eq!(
        summary.load_error, None,
        "cameras.d summary reported load error"
    );
    assert!(
        summary.ignored.is_empty(),
        "cameras.d summary reported ignored entries: {:?}",
        summary.ignored
    );
    assert_eq!(summary.total_loaded(), toml_count);
}

#[test]
fn shipped_apparmor_profiles_grant_strictly_readonly_cameras_d_access() {
    let root = repo_root();
    let expected_dir_rule = format!("{DEFAULT_PROFILES_DIR}/ r,");
    let expected_toml_rule = format!("{DEFAULT_PROFILES_DIR}/*.toml r,");

    for rel in [
        "packaging/apparmor/usr.bin.irlumed",
        "packaging/apparmor/usr.local.bin.irlumed",
    ] {
        let path = root.join(rel);
        let text = std::fs::read_to_string(&path).expect("read AppArmor profile");
        let mut matched_rules = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let path_token = line.split_whitespace().next().unwrap_or("");
            assert!(
                !matches!(
                    path_token,
                    "/usr/share/irlume/**"
                        | "/usr/share/irlume/*"
                        | "/usr/share/irlume/**/"
                        | "/usr/share/irlume/*/"
                ) && !path_token.starts_with("/usr/share/irlume/**/")
                    && !path_token.starts_with("/usr/share/irlume/*/"),
                "{rel} grants overly broad /usr/share/irlume wildcard rule `{line}`"
            );
            if line.contains("cameras.d") {
                matched_rules.push(line.to_owned());
            }
        }
        assert_eq!(
            matched_rules.len(),
            2,
            "{rel} must contain exactly two cameras.d rules without duplicates; found {matched_rules:?}"
        );
        assert!(
            matched_rules.iter().any(|rule| rule == &expected_dir_rule),
            "{rel} missing required read-only rule `{expected_dir_rule}`; found {matched_rules:?}"
        );
        assert!(
            matched_rules.iter().any(|rule| rule == &expected_toml_rule),
            "{rel} missing required read-only rule `{expected_toml_rule}`; found {matched_rules:?}"
        );
        for rule in &matched_rules {
            assert!(
                rule == &expected_dir_rule || rule == &expected_toml_rule,
                "{rel} has unexpected cameras.d AppArmor rule `{rule}` (must be strictly read-only)"
            );
        }
    }
}

#[test]
fn non_toml_readme_beside_valid_profile_does_not_confuse_loader() {
    let readme = repo_root().join("cameras.d/README.md");
    let readme_bytes = std::fs::read(&readme).expect("read cameras.d/README.md");

    let temp_dir = TempDirGuard::new("irlume-cameras-d-contract");
    std::fs::write(temp_dir.path().join("README.md"), readme_bytes).expect("write README.md");
    let profile_path = temp_dir.path().join("04f2-b6bf.toml");
    std::fs::write(
        &profile_path,
        format!(
            "schema_version = 2\n\
             [identity]\n\
             vid = \"04f2\"\n\
             pid = \"b6bf\"\n\
             model = \"Synthetic Test Camera\"\n\
             [evidence]\n\
             measured_at_unix = 1789495789\n\
             method = \"irlume camera-tune --emit-record\"\n\
             artifact_sha256 = \"{}\"\n\
             [capture]\n\
             preferred_rgb_format = \"MJPG\"\n\
             preferred_rgb_bus_speed = \"usb2\"\n",
            "a".repeat(64)
        ),
    )
    .expect("write synthetic profile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 synthetic profile");
    }

    let loaded = load_dir(temp_dir.path()).expect("load mixed cameras.d directory");
    assert_eq!(loaded.profiles.len(), 1);
    assert!(
        loaded.ignored.is_empty(),
        "README.md must be ignored silently without producing a refusal: {:?}",
        loaded.ignored
    );
}

#[test]
fn schema_v3_contract_validates_preferred_rgb_blc_evidence_gating_and_future_v4() {
    use irlume_camera::profiles::{
        resolve_capture_preferences, summarize_profiles_dir_with_controls, PreferredRgbBlc,
        SelectedRgbBlcProfilePreference, SelectedRgbIdentity, PROFILE_SCHEMA_VERSION_V3,
    };

    let temp_dir = TempDirGuard::new("irlume-cameras-d-v3-contract");
    let valid_sha = "a".repeat(64);
    let write_0644 = |name: &str, body: &str| {
        let p = temp_dir.path().join(name);
        std::fs::write(&p, body).expect("write synthetic profile");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 0644");
        }
    };

    // Valid schema v3 profile with preferred_rgb_blc = "zero" and valid evidence.
    write_0644(
        "5986-2113.toml",
        &format!(
            "schema_version = 3\n\
             [identity]\n\
             vid = \"5986\"\n\
             pid = \"2113\"\n\
             model = \"Synthetic V3 Zero\"\n\
             [evidence]\n\
             measured_at_unix = 1789495789\n\
             method = \"irlume camera-tune --emit-record\"\n\
             artifact_sha256 = \"{valid_sha}\"\n\
             [capture]\n\
             preferred_rgb_blc = \"zero\"\n"
        ),
    );
    // Valid schema v3 profile with preferred_rgb_blc = "keep".
    write_0644(
        "1234-5678.toml",
        &format!(
            "schema_version = 3\n\
             [identity]\n\
             vid = \"1234\"\n\
             pid = \"5678\"\n\
             model = \"Synthetic V3 Keep\"\n\
             [evidence]\n\
             measured_at_unix = 1789495789\n\
             method = \"irlume camera-tune --emit-record\"\n\
             artifact_sha256 = \"{valid_sha}\"\n\
             [capture]\n\
             preferred_rgb_blc = \"keep\"\n"
        ),
    );
    // Schema v2 profile attempting preferred_rgb_blc must be rejected as malformed.
    write_0644(
        "2222-3333.toml",
        &format!(
            "schema_version = 2\n\
             [identity]\n\
             vid = \"2222\"\n\
             pid = \"3333\"\n\
             model = \"Invalid V2 BLC\"\n\
             [evidence]\n\
             measured_at_unix = 1789495789\n\
             method = \"irlume camera-tune --emit-record\"\n\
             artifact_sha256 = \"{valid_sha}\"\n\
             [capture]\n\
             preferred_rgb_blc = \"boost\"\n"
        ),
    );
    // Schema v3 profile with invalid evidence digest must be rejected as malformed.
    write_0644(
        "4444-5555.toml",
        "schema_version = 3\n\
         [identity]\n\
         vid = \"4444\"\n\
         pid = \"5555\"\n\
         model = \"Invalid V3 Digest\"\n\
         [evidence]\n\
         measured_at_unix = 1789495789\n\
         method = \"irlume camera-tune --emit-record\"\n\
         artifact_sha256 = \"short\"\n\
         [capture]\n\
         preferred_rgb_blc = \"zero\"\n",
    );
    // Future schema v4 profile carrying unknown fields must be ignored cleanly as future data.
    write_0644(
        "6666-7777.toml",
        &format!(
            "schema_version = 4\n\
             future_flag = true\n\
             [identity]\n\
             vid = \"6666\"\n\
             pid = \"7777\"\n\
             model = \"Future V4 Camera\"\n\
             [evidence]\n\
             measured_at_unix = 1789495789\n\
             method = \"irlume camera-tune --emit-record\"\n\
             artifact_sha256 = \"{valid_sha}\"\n\
             [capture]\n\
             preferred_rgb_blc = \"future_mode\"\n"
        ),
    );

    let loaded = load_dir(temp_dir.path()).expect("load v3 contract dir");
    assert_eq!(loaded.profiles.len(), 2);
    assert_eq!(loaded.ignored.len(), 3);
    assert!(loaded
        .ignored
        .iter()
        .any(|i| i.path.ends_with("6666-7777.toml") && i.future_schema));
    assert!(loaded
        .ignored
        .iter()
        .any(|i| i.path.ends_with("2222-3333.toml") && !i.future_schema));
    assert!(loaded
        .ignored
        .iter()
        .any(|i| i.path.ends_with("4444-5555.toml") && !i.future_schema));

    let p_zero = loaded
        .profiles
        .iter()
        .find(|p| p.identity.vid == "5986")
        .expect("5986:2113 loaded");
    assert_eq!(p_zero.schema_version, PROFILE_SCHEMA_VERSION_V3);
    assert_eq!(
        p_zero.preferred_rgb_blc(),
        Some(irlume_common::RgbBlcPolicy::Zero)
    );
    assert_eq!(
        resolve_capture_preferences(&loaded.profiles, 0x5986, 0x2113, 480_000).preferred_rgb_blc(),
        Some(irlume_common::RgbBlcPolicy::Zero)
    );

    let sel = SelectedRgbIdentity {
        vid: 0x5986,
        pid: 0x2113,
        speed_millimbps: 480_000,
        brio_concurrent_quirk: false,
    };
    let summary_on = summarize_profiles_dir_with_controls(temp_dir.path(), Some(sel), true, true);
    assert_eq!(summary_on.v3_count, 2);
    assert_eq!(summary_on.malformed_ignored_count(), 2);
    assert_eq!(
        summary_on.selected_rgb_blc,
        Some(SelectedRgbBlcProfilePreference::Active {
            vid: "5986".into(),
            pid: "2113".into(),
            policy: PreferredRgbBlc::Zero,
        })
    );
    let summary_off = summarize_profiles_dir_with_controls(temp_dir.path(), Some(sel), true, false);
    assert_eq!(
        summary_off.selected_rgb_blc,
        Some(SelectedRgbBlcProfilePreference::SuppressedByRollbackValve {
            vid: "5986".into(),
            pid: "2113".into(),
            policy: PreferredRgbBlc::Zero,
        })
    );
}
