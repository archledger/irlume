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
