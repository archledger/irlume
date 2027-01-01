// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! LightDM's configuration loader input closure as one digest, and the
//! remote-server policy those exact bytes give.
//!
//! The order and filters follow LightDM 1.32's `configuration.c` (shared
//! research record artifacts/irlume/2026-10-03-lightdm-managed-start): the
//! `lightdm/lightdm.conf.d` directory of each system data directory, in
//! reverse preference order, then of each system configuration directory,
//! also reversed, then `CONFIG_DIR/lightdm.conf.d`, then
//! `CONFIG_DIR/lightdm.conf`. Within a directory names sort by byte value and
//! every name ending in the case-sensitive suffix `.conf` is a candidate,
//! including the name `.conf`. Later assignments override earlier ones, and a
//! remote server is on only for the exact value `true`.
//!
//! The digest covers membership and absence as well as bytes, so two reads
//! with equal digests saw the same configuration. Anything this module cannot
//! read the way LightDM would (a candidate that is not a bounded regular
//! file, a line outside the strict key-file grammar, an unsupported
//! environment) is an error: the caller then records nothing rather than a
//! guess.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::Metadata;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::super::super::autologin::assignments;
use super::super::evidence;

/// Every candidate is a few kilobytes; anything near this is not one.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Bound on directory entries read across the whole closure.
const MAX_ENTRIES: usize = 4096;

/// Where LightDM looks, for one environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Profile {
    data_dirs: Vec<PathBuf>,
    config_dirs: Vec<PathBuf>,
    config_dir: PathBuf,
}

/// The configuration one read observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observed {
    /// Sixty-four lowercase hex digits over the whole input closure.
    pub(crate) digest: String,
    /// Sixty-four lowercase hex digits over every input's identity and
    /// change times. Compared only for equality between two reads of one
    /// launch, so a clock step cannot matter; a write that restored the same
    /// bytes still changes it.
    pub(crate) stability: String,
    pub(crate) xdmcp_enabled: bool,
    pub(crate) vnc_enabled: bool,
    /// The PAM services LightDM resolves from these bytes, or `None` when
    /// one is not a plain name the private view can hold.
    pub(crate) pam_services: Option<BTreeSet<String>>,
}

/// The seat keys naming PAM services, with the value LightDM gives each in
/// `[Seat:*]` when no file sets it (`lightdm.c`, 1.26 and 1.33).
const PAM_KEYS: [(&str, &str); 3] = [
    ("pam-service", "lightdm"),
    ("pam-autologin-service", "lightdm-autologin"),
    ("pam-greeter-service", "lightdm-greeter"),
];

impl Profile {
    /// GLib's default system directories and the distribution builds'
    /// `CONFIG_DIR`.
    pub(crate) fn standard() -> Self {
        Profile {
            data_dirs: vec!["/usr/local/share".into(), "/usr/share".into()],
            config_dirs: vec!["/etc/xdg".into()],
            config_dir: "/etc/lightdm".into(),
        }
    }

    /// The profile LightDM uses with these `XDG_DATA_DIRS` and
    /// `XDG_CONFIG_DIRS` values, or `None` when they name anything other
    /// than GLib's defaults. GLib uses its defaults for an unset or empty
    /// variable.
    pub(crate) fn from_environment(data: Option<&OsStr>, config: Option<&OsStr>) -> Option<Self> {
        let standard = Self::standard();
        (defaults(data, &standard.data_dirs) && defaults(config, &standard.config_dirs))
            .then_some(standard)
    }

    /// The directories LightDM reads, in load order, under `root`.
    fn directories(&self, root: &Path) -> Vec<PathBuf> {
        let suffix = Path::new("lightdm/lightdm.conf.d");
        self.data_dirs
            .iter()
            .rev()
            .chain(self.config_dirs.iter().rev())
            .map(|dir| under(root, &dir.join(suffix)))
            .chain(std::iter::once(under(
                root,
                &self.config_dir.join("lightdm.conf.d"),
            )))
            .collect()
    }

    fn main_file(&self, root: &Path) -> PathBuf {
        under(root, &self.config_dir.join("lightdm.conf"))
    }
}

fn under(root: &Path, absolute: &Path) -> PathBuf {
    root.join(absolute.strip_prefix("/").unwrap_or(absolute))
}

/// Whether a search-path variable leaves GLib on `default`: unset, empty, or
/// the same absolute directories in the same order, trailing slashes aside.
fn defaults(value: Option<&OsStr>, default: &[PathBuf]) -> bool {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return true;
    };
    let Some(text) = value.to_str() else {
        return false;
    };
    let entries: Vec<&str> = text.split(':').collect();
    entries.len() == default.len()
        && entries.iter().zip(default).all(|(entry, dir)| {
            let trimmed = entry.trim_end_matches('/');
            entry.starts_with('/') && Path::new(trimmed) == dir.as_path()
        })
}

/// Read LightDM's whole input closure under `root` for `profile`. With
/// `public`, every input must also be readable by any user, so an
/// unprivileged reader computes the same digest as root.
pub(crate) fn observe(root: &Path, profile: &Profile, public: bool) -> Result<Observed, String> {
    let mut digest = Sha256::new();
    digest.update(b"irlume-lightdm-loader-v1\n");
    let mut stability = Sha256::new();
    let mut loaded = Vec::new();
    let mut entries = 0;
    let named = profile.directories(Path::new("/"));
    for (dir, name) in profile.directories(root).iter().zip(&named) {
        match std::fs::metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                digest.update(format!("dir\t{}\tmissing\n", name.display()));
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", name.display())),
            Ok(meta) if !meta.is_dir() => {
                return Err(format!("{}: not a directory", name.display()));
            }
            Ok(meta) => stability.update(format!("dir\t{}\t{}\n", name.display(), identity(&meta))),
        }
        if public {
            readable_by_anyone(dir, true).map_err(|e| format!("{}: {e}", name.display()))?;
        }
        let mut candidates = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", name.display()))? {
            entries += 1;
            if entries > MAX_ENTRIES {
                return Err("too many LightDM configuration entries".into());
            }
            let file = entry
                .map_err(|e| format!("{}: {e}", name.display()))?
                .file_name();
            if file.as_bytes().ends_with(b".conf") {
                candidates.push(file);
            }
        }
        // strcmp order: byte by byte, as LightDM sorts.
        candidates.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        digest.update(format!(
            "dir\t{}\tpresent\t{}\n",
            name.display(),
            candidates.len()
        ));
        for file in candidates {
            let text = file
                .to_str()
                .filter(|text| !text.chars().any(char::is_control))
                .ok_or_else(|| format!("{}: unsupported file name", name.display()))?;
            let path = dir.join(text);
            let (bytes, meta) = read_candidate(&path, public)
                .map_err(|e| format!("{}/{text}: {e}", name.display()))?
                .ok_or_else(|| format!("{}/{text}: disappeared while reading", name.display()))?;
            digest.update(format!("file\t{text}\t{}\n", fingerprint(&bytes)));
            stability.update(format!("file\t{text}\t{}\n", identity(&meta)));
            loaded.push((name.join(text), bytes));
        }
    }
    let main_name = profile.main_file(Path::new("/"));
    match read_candidate(&profile.main_file(root), public)
        .map_err(|e| format!("{}: {e}", main_name.display()))?
    {
        None => {
            digest.update(format!("main\t{}\tmissing\n", main_name.display()));
            stability.update(b"main\tmissing\n");
        }
        Some((bytes, meta)) => {
            digest.update(format!(
                "main\t{}\t{}\n",
                main_name.display(),
                fingerprint(&bytes)
            ));
            stability.update(format!("main\t{}\n", identity(&meta)));
            loaded.push((main_name, bytes));
        }
    }
    let (mut xdmcp_enabled, mut vnc_enabled) = (false, false);
    // Each seat section's PAM keys as LightDM resolves them, file by file.
    let mut seats: BTreeMap<(String, &str), String> = BTreeMap::new();
    let mut unaligned = false;
    for (path, bytes) in &loaded {
        let text =
            std::str::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
        let parsed = assignments(text).map_err(|e| format!("{}: {e}", path.display()))?;
        let untrimmed = untrimmed_values(text);
        unaligned |= untrimmed.len() != parsed.len();
        // GLib (2.74.6, 2.90.2) merges a repeated group into its first
        // occurrence and keeps a key's last value (`g_key_file_add_group`,
        // `g_hash_table_replace`). This file's PAM keys, by original group.
        let mut groups: BTreeMap<String, BTreeMap<&str, String>> = BTreeMap::new();
        for ((group, key, value), untrimmed) in parsed.into_iter().zip(untrimmed) {
            if group == "SeatDefaults" || group.starts_with("Seat:") {
                // LightDM reads these with `g_key_file_get_string`, which
                // keeps trailing whitespace: the value as GLib stored it.
                if let Some((key, _)) = PAM_KEYS.iter().find(|(name, _)| *name == key) {
                    groups
                        .entry(group)
                        .or_default()
                        .insert(key, untrimmed.to_owned());
                }
                continue;
            }
            // LightDM reads the cached value with trailing whitespace removed
            // and accepts only the exact text "true".
            let slot = match (group.as_str(), key.as_str()) {
                ("XDMCPServer", "enabled") => &mut xdmcp_enabled,
                ("VNCServer", "enabled") => &mut vnc_enabled,
                _ => continue,
            };
            *slot = value == "true";
        }
        // LightDM 1.26 and 1.33 copy the file's groups in first-occurrence
        // order, `[SeatDefaults]` onto `[Seat:*]` (`config_load_from_file`),
        // so a later group in that order wins. A header fixes a group's
        // place even with no keys under it.
        for group in group_headers(text) {
            let Some(keys) = groups.remove(group) else {
                continue;
            };
            let section = if group == "SeatDefaults" {
                "Seat:*"
            } else {
                group
            };
            for (key, value) in keys {
                seats.insert((section.to_owned(), key), value);
            }
        }
        // A group the headers do not place cannot be ordered: unknown.
        unaligned |= !groups.is_empty();
    }
    // Every seat starts from `[Seat:*]`, defaults included, then takes the
    // sections whose glob it matches; any seat may match one, so all count.
    for (key, default) in PAM_KEYS {
        seats
            .entry(("Seat:*".to_owned(), key))
            .or_insert_with(|| default.to_owned());
    }
    let pam_services = seats
        .into_values()
        .map(|name| {
            crate::backend_systemd::loaded_services::pam_service_name(&name).then_some(name)
        })
        .collect::<Option<_>>()
        .filter(|_| !unaligned);
    Ok(Observed {
        digest: hex(&digest.finalize()),
        stability: hex(&stability.finalize()),
        xdmcp_enabled,
        vnc_enabled,
        pam_services,
    })
}

/// Group names from headers, including those without assignments.
fn group_headers(text: &str) -> impl Iterator<Item = &str> {
    text.split_inclusive('\n').filter_map(|raw| {
        let line = match raw.strip_suffix('\n') {
            Some(line) => line.strip_suffix('\r').unwrap_or(line),
            None => raw,
        };
        line.trim_matches([' ', '\t'])
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
    })
}

/// Each assignment's value as GLib stores it, in the order [`assignments`]
/// returns them: whitespace after `=` skipped and trailing whitespace kept
/// (`g_key_file_parse_key_value_pair`, GLib 2.74.6 and 2.90.2). Only a text
/// [`assignments`] accepted is read, so every other line is blank, a
/// comment or a group header.
fn untrimmed_values(text: &str) -> Vec<&str> {
    text.split_inclusive('\n')
        .filter_map(|raw| {
            let line = match raw.strip_suffix('\n') {
                Some(line) => line.strip_suffix('\r').unwrap_or(line),
                None => raw,
            };
            let line = line.trim_start_matches([' ', '\t']);
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                return None;
            }
            line.split_once('=')
                .map(|(_, value)| value.trim_start_matches([' ', '\t']))
        })
        .collect()
}

/// The bytes of one candidate, following symlinks as LightDM does, or `None`
/// when nothing is there. Pins via `O_PATH` -> `fstat` -> `/proc/self/fd/<fd>`
/// (shared with `evidence.rs`) so non-regular files (FIFOs/devices) are never
/// opened, and checks that the descriptor read still matches the public path.
fn read_candidate(path: &Path, public: bool) -> Result<Option<(Vec<u8>, Metadata)>, String> {
    let Some((bytes, opened)) = evidence::read_bytes_with_metadata(path, MAX_FILE_BYTES)? else {
        return Ok(None);
    };
    if public {
        if opened.mode() & 0o004 != 0o004 {
            return Err("not readable by others".into());
        }
        let checked = readable_by_anyone(path, false)?;
        if (checked.dev(), checked.ino()) != (opened.dev(), opened.ino()) {
            return Err("changed while being read".into());
        }
    }
    Ok(Some((bytes, opened)))
}

/// Device, inode, size and both change times in nanoseconds.
fn identity(meta: &Metadata) -> String {
    format!(
        "{}\t{}\t{}\t{}.{:09}\t{}.{:09}",
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec()
    )
}

/// Whether a user with no special rights could read `path` the same way:
/// every directory on the way, through any symlink, grants others search,
/// and the object itself grants others read (and search for a directory).
fn readable_by_anyone(path: &Path, directory: bool) -> Result<Metadata, String> {
    if path.as_os_str().is_empty() {
        return Err("empty configuration path".into());
    }
    // Keep the kernel's final-component semantics (including a trailing '/').
    let final_meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    let mode = final_meta.mode();
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    let mut remaining: std::collections::VecDeque<_> = absolute
        .components()
        .map(|component| component.as_os_str().to_os_string())
        .collect();
    let mut resolved = PathBuf::from("/");
    let mut symlinks = 0;
    while let Some(component) = remaining.pop_front() {
        if component.as_bytes() == b"/" {
            resolved = PathBuf::from("/");
            continue;
        }
        let parent = std::fs::metadata(&resolved).map_err(|e| e.to_string())?;
        if !parent.is_dir() || parent.mode() & 0o001 == 0 {
            return Err(format!(
                "{} is not searchable by others",
                resolved.display()
            ));
        }
        if component.as_bytes() == b"." {
            continue;
        }
        if component.as_bytes() == b".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(component);
        if std::fs::symlink_metadata(&next)
            .map_err(|e| e.to_string())?
            .file_type()
            .is_symlink()
        {
            // Linux permits at most 40 link resolutions per pathname. Expand
            // each target here, before dropping any permission-bearing prefix.
            symlinks += 1;
            if symlinks > 40 {
                return Err("too many symlinks in configuration path".into());
            }
            let target = std::fs::read_link(&next).map_err(|e| e.to_string())?;
            for part in target.components().rev() {
                remaining.push_front(part.as_os_str().to_os_string());
            }
        } else {
            resolved = next;
        }
    }
    let wanted = if directory { 0o005 } else { 0o004 };
    if mode & wanted != wanted {
        return Err("not readable by others".into());
    }
    Ok(final_meta)
}

fn fingerprint(bytes: &[u8]) -> String {
    format!("{}\t{}", hex(&Sha256::digest(bytes)), bytes.len())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Tree(PathBuf);

    impl Tree {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "irlume-lightdm-loader-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            // 0o755 outright: a public read walks the fixture root as well.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            Tree(path)
        }

        /// Creates `relative` and every directory above it at 0o755 rather
        /// than the ambient umask's default: `readable_by_anyone` needs
        /// others-search on every fixture component, whatever umask the
        /// tests run under.
        fn dir(&self, relative: impl AsRef<Path>) -> PathBuf {
            let mut path = self.0.clone();
            for component in relative.as_ref().components() {
                path.push(component.as_os_str());
                match std::fs::create_dir(&path) {
                    Ok(()) => {
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                            .unwrap()
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("{}: {e}", path.display()),
                }
            }
            path
        }

        fn put(&self, relative: &str, text: &str) -> PathBuf {
            let path = self.0.join(relative);
            self.dir(Path::new(relative).parent().unwrap());
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            path
        }

        fn observe(&self) -> Result<Observed, String> {
            observe(&self.0, &Profile::standard(), false)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const XDMCP_ON: &str = "[XDMCPServer]\nenabled=true\n";
    const XDMCP_OFF: &str = "[XDMCPServer]\nenabled=false\n";

    #[test]
    fn the_standard_profile_reads_layers_in_lightdm_order() {
        let root = Path::new("/r");
        assert_eq!(
            Profile::standard().directories(root),
            vec![
                PathBuf::from("/r/usr/share/lightdm/lightdm.conf.d"),
                PathBuf::from("/r/usr/local/share/lightdm/lightdm.conf.d"),
                PathBuf::from("/r/etc/xdg/lightdm/lightdm.conf.d"),
                PathBuf::from("/r/etc/lightdm/lightdm.conf.d"),
            ]
        );
        assert_eq!(
            Profile::standard().main_file(root),
            PathBuf::from("/r/etc/lightdm/lightdm.conf")
        );
    }

    #[test]
    fn only_glib_default_environments_are_supported() {
        let standard = Some(Profile::standard());
        for (data, config) in [
            (None, None),
            (Some(""), Some("")),
            (Some("/usr/local/share/:/usr/share/"), Some("/etc/xdg")),
            (Some("/usr/local/share:/usr/share"), Some("/etc/xdg/")),
        ] {
            assert_eq!(
                Profile::from_environment(data.map(OsStr::new), config.map(OsStr::new)),
                standard,
                "{data:?} {config:?}"
            );
        }
        for (data, config) in [
            (Some("/opt/share:/usr/share"), None),
            (Some("/usr/share:/usr/local/share"), None),
            (None, Some("/etc/xdg:/opt/xdg")),
            (Some("relative:/usr/share"), None),
        ] {
            assert_eq!(
                Profile::from_environment(data.map(OsStr::new), config.map(OsStr::new)),
                None,
                "{data:?} {config:?}"
            );
        }
    }

    #[test]
    fn an_empty_closure_is_off_and_has_a_stable_digest() {
        let a = Tree::new("empty-a");
        let b = Tree::new("empty-b");
        let seen = a.observe().expect("observed");
        assert!(!seen.xdmcp_enabled && !seen.vnc_enabled);
        assert_eq!(seen.digest.len(), 64);
        assert!(seen
            .digest
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(
            seen,
            b.observe().unwrap(),
            "the digest names paths, not the root"
        );
    }

    #[test]
    fn later_layers_and_the_main_file_override_earlier_assignments() {
        let tree = Tree::new("override");
        tree.put("usr/share/lightdm/lightdm.conf.d/50-vendor.conf", XDMCP_ON);
        assert!(tree.observe().unwrap().xdmcp_enabled);
        tree.put("etc/lightdm/lightdm.conf.d/10-admin.conf", XDMCP_OFF);
        assert!(!tree.observe().unwrap().xdmcp_enabled);
        tree.put("etc/lightdm/lightdm.conf", XDMCP_ON);
        assert!(tree.observe().unwrap().xdmcp_enabled);
        tree.put("etc/lightdm/lightdm.conf", "[VNCServer]\nenabled=true\n");
        let seen = tree.observe().unwrap();
        assert!(!seen.xdmcp_enabled && seen.vnc_enabled);
    }

    fn services(seen: &Observed) -> Vec<&str> {
        seen.pam_services
            .as_ref()
            .expect("every PAM service a plain name")
            .iter()
            .map(String::as_str)
            .collect()
    }

    /// LightDM 1.26 and 1.33 fold `[SeatDefaults]` into `[Seat:*]`, keep
    /// the last value of each key, give `[Seat:*]` its three PAM services
    /// when unset (`lightdm.c`, after loading), and give a seat the values of
    /// `[Seat:*]` and then of each `[Seat:<glob>]` matching it
    /// (`get_config_sections`). Any seat may match a glob section, so the
    /// services are `[Seat:*]`'s and every other seat section's.
    #[test]
    fn the_pam_services_are_the_ones_lightdm_resolves_from_the_loaded_bytes() {
        let tree = Tree::new("pam-services");
        assert_eq!(
            services(&tree.observe().unwrap()),
            ["lightdm", "lightdm-autologin", "lightdm-greeter"]
        );
        tree.put(
            "usr/share/lightdm/lightdm.conf.d/01_debian.conf",
            "[Seat:*]\ngreeter-session=lightdm-greeter\npam-service=vendor-login\n",
        );
        assert_eq!(
            services(&tree.observe().unwrap()),
            ["lightdm-autologin", "lightdm-greeter", "vendor-login"]
        );
        tree.put(
            "etc/lightdm/lightdm.conf",
            "[SeatDefaults]\npam-service=custom-login\n",
        );
        assert_eq!(
            services(&tree.observe().unwrap()),
            ["custom-login", "lightdm-autologin", "lightdm-greeter"]
        );
        tree.put(
            "etc/lightdm/lightdm.conf.d/50-seat.conf",
            "[Seat:seat1]\npam-greeter-service=seat1-greeter\n",
        );
        assert_eq!(
            services(&tree.observe().unwrap()),
            [
                "custom-login",
                "lightdm-autologin",
                "lightdm-greeter",
                "seat1-greeter"
            ]
        );
        // A value no plain service name: the set is unknown, not partial,
        // and the remote-server facts stand.
        tree.put(
            "etc/lightdm/lightdm.conf.d/60-odd.conf",
            "[Seat:*]\npam-autologin-service=Odd Name\n[XDMCPServer]\nenabled=true\n",
        );
        let seen = tree.observe().unwrap();
        assert_eq!(seen.pam_services, None);
        assert!(seen.xdmcp_enabled);
    }

    /// GLib 2.74.6 and 2.90.2 skip whitespace after `=` but keep a value's
    /// trailing whitespace (`g_key_file_parse_key_value_pair`), and LightDM
    /// reads a PAM service with `g_key_file_get_string`, which keeps it too.
    /// A service named with trailing whitespace is then not the name a
    /// trimmed reading gives: the set is unknown. Booleans differ: LightDM's
    /// `config_get_boolean` chomps the value first.
    #[test]
    fn a_pam_service_with_trailing_whitespace_is_not_trimmed_into_another_name() {
        let tree = Tree::new("pam-raw");
        for trailing in [
            "lightdm-custom \n",
            "lightdm-custom\t\n",
            "lightdm-custom \r\n",
        ] {
            tree.put(
                "etc/lightdm/lightdm.conf",
                &format!("[Seat:*]\npam-service={trailing}"),
            );
            assert_eq!(tree.observe().unwrap().pam_services, None, "{trailing:?}");
        }
        // Leading whitespace is GLib's to skip, and a later clean value
        // replaces an earlier one.
        tree.put(
            "etc/lightdm/lightdm.conf",
            "[Seat:*]\npam-service =  \tlightdm-custom\n",
        );
        assert_eq!(
            services(&tree.observe().unwrap()),
            ["lightdm-autologin", "lightdm-custom", "lightdm-greeter"]
        );
        tree.put(
            "usr/share/lightdm/lightdm.conf.d/50-vendor.conf",
            "[Seat:*]\npam-service=lightdm-custom \n",
        );
        assert_eq!(
            services(&tree.observe().unwrap()),
            ["lightdm-autologin", "lightdm-custom", "lightdm-greeter"]
        );
        tree.put(
            "etc/lightdm/lightdm.conf",
            "[XDMCPServer]\nenabled=true \t\n",
        );
        assert!(tree.observe().unwrap().xdmcp_enabled);
    }

    fn sorted(mut names: [&'static str; 3]) -> [&'static str; 3] {
        names.sort_unstable();
        names
    }

    /// GLib 2.74.6 and 2.90.2 merge a repeated group into its first
    /// occurrence, which its header fixes even with no keys under it, and
    /// keep a key's last value (`g_key_file_add_group`,
    /// `g_hash_table_replace`). LightDM 1.26 and 1.33 then copy a file's
    /// groups in that order, `[SeatDefaults]` onto `[Seat:*]`
    /// (`config_load_from_file`), so the later group in that order wins.
    #[test]
    fn repeated_seat_groups_merge_before_seat_defaults_is_folded() {
        let tree = Tree::new("pam-groups");
        for (text, expected) in [
            (
                "[Seat:*]\npam-service=lightdm-a\n[SeatDefaults]\npam-service=lightdm-b\n\
                 [Seat:*]\npam-service=lightdm-c\n",
                "lightdm-b",
            ),
            (
                "[Seat:*]\n[SeatDefaults]\npam-service=lightdm-b\n[Seat:*]\npam-service=lightdm-c\n",
                "lightdm-b",
            ),
            (
                "[SeatDefaults]\npam-service=lightdm-b\n[Seat:*]\npam-service=lightdm-c\n",
                "lightdm-c",
            ),
            (
                "[SeatDefaults]\npam-service=lightdm-b\n[Seat:*]\npam-service=lightdm-c\n\
                 [SeatDefaults]\npam-service=lightdm-d\n",
                "lightdm-c",
            ),
            (
                "[Seat:*]\npam-service=lightdm-a\npam-service=lightdm-c\n",
                "lightdm-c",
            ),
        ] {
            tree.put("etc/lightdm/lightdm.conf", text);
            assert_eq!(
                services(&tree.observe().unwrap()),
                sorted([expected, "lightdm-autologin", "lightdm-greeter"]),
                "{text:?}"
            );
        }
    }

    /// Files still apply in LightDM's load order, each after its own groups
    /// merge: a later file wins whichever alias it uses.
    #[test]
    fn a_later_file_wins_over_either_seat_alias() {
        for (vendor, main, expected) in [
            (
                "[SeatDefaults]\npam-service=lightdm-b\n",
                "[Seat:*]\npam-service=lightdm-c\n",
                "lightdm-c",
            ),
            (
                "[Seat:*]\npam-service=lightdm-c\n",
                "[SeatDefaults]\npam-service=lightdm-b\n",
                "lightdm-b",
            ),
        ] {
            let tree = Tree::new("pam-files");
            tree.put("usr/share/lightdm/lightdm.conf.d/50-vendor.conf", vendor);
            tree.put("etc/lightdm/lightdm.conf", main);
            assert_eq!(
                services(&tree.observe().unwrap()),
                sorted([expected, "lightdm-autologin", "lightdm-greeter"]),
                "{vendor:?} {main:?}"
            );
        }
    }

    /// Within a merged group only the value LightDM keeps counts: an earlier
    /// trailing blank another value replaces is gone, a last one is not.
    #[test]
    fn a_merged_group_keeps_only_its_last_raw_value() {
        let tree = Tree::new("pam-merged-raw");
        tree.put(
            "etc/lightdm/lightdm.conf",
            "[Seat:*]\npam-service=lightdm-a \n[SeatDefaults]\n[Seat:*]\npam-service=lightdm-c\n",
        );
        assert_eq!(
            services(&tree.observe().unwrap()),
            ["lightdm-autologin", "lightdm-c", "lightdm-greeter"]
        );
        tree.put(
            "etc/lightdm/lightdm.conf",
            "[Seat:*]\npam-service=lightdm-a\n[SeatDefaults]\n[Seat:*]\npam-service=lightdm-c \n",
        );
        assert_eq!(tree.observe().unwrap().pam_services, None);
    }

    #[test]
    fn names_sort_by_byte_and_the_last_assignment_wins() {
        let tree = Tree::new("sort");
        // Byte order puts "Z" before "a": a.conf is read last.
        tree.put("etc/lightdm/lightdm.conf.d/a.conf", XDMCP_OFF);
        tree.put("etc/lightdm/lightdm.conf.d/Z.conf", XDMCP_ON);
        assert!(!tree.observe().unwrap().xdmcp_enabled);
    }

    #[test]
    fn the_conf_suffix_is_case_sensitive_and_includes_the_bare_name() {
        let tree = Tree::new("suffix");
        tree.put("etc/lightdm/lightdm.conf.d/remote.CONF", XDMCP_ON);
        tree.put("etc/lightdm/lightdm.conf.d/remote.conf.bak", XDMCP_ON);
        assert!(!tree.observe().unwrap().xdmcp_enabled);
        tree.put("etc/lightdm/lightdm.conf.d/.conf", XDMCP_ON);
        assert!(
            tree.observe().unwrap().xdmcp_enabled,
            "LightDM loads a file named .conf"
        );
    }

    #[test]
    fn only_the_exact_value_true_turns_a_server_on() {
        let tree = Tree::new("boolean");
        for (value, on) in [
            ("true", true),
            ("true  ", true),
            ("TRUE", false),
            ("1", false),
            ("yes", false),
            ("on", false),
        ] {
            tree.put(
                "etc/lightdm/lightdm.conf",
                &format!("[XDMCPServer]\nenabled={value}\n"),
            );
            assert_eq!(tree.observe().unwrap().xdmcp_enabled, on, "{value:?}");
        }
    }

    #[test]
    fn content_membership_and_absence_each_change_the_digest() {
        let tree = Tree::new("digest");
        let empty = tree.observe().unwrap().digest;
        tree.put("etc/lightdm/lightdm.conf", "[LightDM]\n");
        let main = tree.observe().unwrap().digest;
        assert_ne!(empty, main, "a main file appearing");
        tree.put("etc/lightdm/lightdm.conf", "[LightDM]\n\n");
        let edited = tree.observe().unwrap().digest;
        assert_ne!(main, edited, "a byte change");
        tree.dir("etc/xdg/lightdm/lightdm.conf.d");
        let directory = tree.observe().unwrap().digest;
        assert_ne!(edited, directory, "an empty directory appearing");
        tree.put("etc/xdg/lightdm/lightdm.conf.d/00.conf", "");
        let member = tree.observe().unwrap().digest;
        assert_ne!(directory, member, "an empty candidate appearing");
        tree.put("etc/xdg/lightdm/lightdm.conf.d/notes.txt", "");
        assert_eq!(
            member,
            tree.observe().unwrap().digest,
            "a non-candidate name is not read"
        );
    }

    #[test]
    fn a_rewrite_of_the_same_bytes_changes_stability_but_not_the_digest() {
        let tree = Tree::new("stability");
        let main = tree.put("etc/lightdm/lightdm.conf", XDMCP_OFF);
        let before = tree.observe().unwrap();
        assert_eq!(before, tree.observe().unwrap(), "two quiet reads agree");
        std::fs::File::options()
            .write(true)
            .open(&main)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(9))
            .unwrap();
        let after = tree.observe().unwrap();
        assert_eq!(before.digest, after.digest);
        assert_ne!(before.stability, after.stability);
    }

    #[test]
    fn symlinked_candidates_are_followed_like_lightdm() {
        let tree = Tree::new("symlink");
        let target = tree.put("elsewhere/remote.ini", XDMCP_ON);
        tree.dir("etc/lightdm/lightdm.conf.d");
        symlink(
            &target,
            tree.0.join("etc/lightdm/lightdm.conf.d/remote.conf"),
        )
        .unwrap();
        let before = tree.observe().unwrap();
        assert!(before.xdmcp_enabled);
        std::fs::write(&target, XDMCP_OFF).unwrap();
        let after = tree.observe().unwrap();
        assert!(!after.xdmcp_enabled);
        assert_ne!(
            before.digest, after.digest,
            "the target's bytes are covered"
        );
    }

    #[test]
    fn inputs_lightdm_would_not_read_plainly_are_refused() {
        let tree = Tree::new("refuse");
        assert!(tree.observe().is_ok(), "the empty closure is readable");
        tree.dir("etc/lightdm/lightdm.conf.d/dir.conf");
        assert!(
            tree.observe().is_err(),
            "a directory named like a candidate"
        );
        std::fs::remove_dir(tree.0.join("etc/lightdm/lightdm.conf.d/dir.conf")).unwrap();
        tree.put("etc/lightdm/lightdm.conf.d/bad.conf", "enabled=true\n");
        assert!(tree.observe().is_err(), "an assignment before any group");
        tree.put(
            "etc/lightdm/lightdm.conf.d/bad.conf",
            "[XDMCPServer]\nenabled[de]=true\n",
        );
        assert!(tree.observe().is_err(), "a key outside the strict grammar");
        std::fs::remove_file(tree.0.join("etc/lightdm/lightdm.conf.d/bad.conf")).unwrap();
        assert!(
            tree.observe().is_ok(),
            "the closure reads again once cleaned"
        );
        tree.put(
            "etc/lightdm/lightdm.conf.d/big.conf",
            &"#".repeat(MAX_FILE_BYTES as usize + 1),
        );
        assert!(tree.observe().is_err(), "an unbounded candidate");
        std::fs::remove_file(tree.0.join("etc/lightdm/lightdm.conf.d/big.conf")).unwrap();
        // A layer path that is a file, not a directory.
        std::fs::remove_dir_all(tree.0.join("etc/lightdm/lightdm.conf.d")).ok();
        std::fs::write(tree.0.join("etc/lightdm/lightdm.conf.d"), "").unwrap();
        assert!(tree.observe().is_err(), "a layer that is not a directory");
    }

    #[test]
    fn a_public_read_requires_every_input_to_be_world_readable() {
        let tree = Tree::new("public");
        let main = tree.put("etc/lightdm/lightdm.conf", XDMCP_OFF);
        assert!(observe(&tree.0, &Profile::standard(), true).is_ok());
        std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(observe(&tree.0, &Profile::standard(), true).is_err());
        assert!(observe(&tree.0, &Profile::standard(), false).is_ok());
        std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o644)).unwrap();
        let dir = tree.dir("etc/lightdm/lightdm.conf.d");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(observe(&tree.0, &Profile::standard(), true).is_err());
    }

    #[test]
    fn public_reads_reject_private_intermediate_file_links() {
        let tree = Tree::new("private-file-link");
        let target = tree.put("public/remote.ini", XDMCP_ON);
        let hidden = tree.dir("hidden");
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&target, hidden.join("hop")).unwrap();
        tree.dir("etc/lightdm");
        symlink(hidden.join("hop"), tree.0.join("etc/lightdm/lightdm.conf")).unwrap();

        assert!(
            tree.observe().unwrap().xdmcp_enabled,
            "owner can read the fixture"
        );
        assert!(
            observe(&tree.0, &Profile::standard(), true).is_err(),
            "a public target does not make a private intermediate directory searchable"
        );
    }

    #[test]
    fn public_reads_reject_private_intermediate_directory_links() {
        let tree = Tree::new("private-directory-link");
        tree.put("public/remote.conf", XDMCP_ON);
        let hidden = tree.dir("hidden");
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink("../public", hidden.join("hop")).unwrap();
        tree.dir("etc/lightdm");
        symlink(
            hidden.join("hop"),
            tree.0.join("etc/lightdm/lightdm.conf.d"),
        )
        .unwrap();

        assert!(
            tree.observe().unwrap().xdmcp_enabled,
            "owner can read the fixture"
        );
        assert!(
            observe(&tree.0, &Profile::standard(), true).is_err(),
            "the directory probe must include every intermediate link's search permissions"
        );
    }

    #[test]
    fn public_reads_preserve_search_checks_before_parent_components() {
        let tree = Tree::new("private-parent-component");
        tree.put("public/remote.ini", XDMCP_ON);
        let hidden = tree.dir("hidden");
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o700)).unwrap();
        tree.dir("etc/lightdm");
        symlink(
            tree.0.join("hidden/../public/remote.ini"),
            tree.0.join("etc/lightdm/lightdm.conf"),
        )
        .unwrap();

        assert!(
            tree.observe().unwrap().xdmcp_enabled,
            "owner can traverse the fixture"
        );
        assert!(
            observe(&tree.0, &Profile::standard(), true).is_err(),
            "parent components do not bypass search permission on the directory being left"
        );
    }

    #[test]
    fn public_reads_accept_searchable_indirect_links() {
        let tree = Tree::new("public-link-chain");
        let target = tree.put("public/remote.ini", XDMCP_ON);
        tree.dir("links");
        symlink("../public/remote.ini", tree.0.join("links/relative")).unwrap();
        symlink(tree.0.join("links/relative"), tree.0.join("links/absolute")).unwrap();
        tree.dir("etc/lightdm");
        symlink(
            tree.0.join("links/absolute"),
            tree.0.join("etc/lightdm/lightdm.conf"),
        )
        .unwrap();

        let direct = tree.observe().unwrap();
        let public = observe(&tree.0, &Profile::standard(), true).unwrap();
        assert!(public.xdmcp_enabled);
        assert_eq!(public, direct);
        assert_eq!(std::fs::read_to_string(target).unwrap(), XDMCP_ON);
    }

    #[test]
    fn public_reads_accept_searchable_indirect_directory_links() {
        let tree = Tree::new("public-directory-chain");
        tree.put("public/remote.conf", XDMCP_ON);
        tree.dir("links");
        symlink("../public", tree.0.join("links/directory")).unwrap();
        tree.dir("etc/lightdm");
        symlink(
            tree.0.join("links/directory"),
            tree.0.join("etc/lightdm/lightdm.conf.d"),
        )
        .unwrap();
        let public = observe(&tree.0, &Profile::standard(), true).unwrap();
        assert!(public.xdmcp_enabled);
        assert_eq!(public, tree.observe().unwrap());
    }

    #[test]
    fn public_path_checks_keep_link_limits_and_final_object_permissions() {
        let tree = Tree::new("public-path-boundaries");
        let target = tree.put("target.ini", XDMCP_OFF);
        let mut previous = target.clone();
        for count in 1..=41 {
            let link = tree.0.join(format!("link-{count}"));
            symlink(&previous, &link).unwrap();
            assert_eq!(
                readable_by_anyone(&link, false).is_ok(),
                count <= 40,
                "a chain with {count} links"
            );
            previous = link;
        }
        symlink("cycle-b", tree.0.join("cycle-a")).unwrap();
        symlink("cycle-a", tree.0.join("cycle-b")).unwrap();
        symlink("missing", tree.0.join("broken")).unwrap();
        for name in ["cycle-a", "broken", "missing", "target.ini/"] {
            assert!(
                readable_by_anyone(&tree.0.join(name), false).is_err(),
                "{name}"
            );
        }
        assert!(readable_by_anyone(Path::new(""), false).is_err());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(readable_by_anyone(&target, false).is_err());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(readable_by_anyone(&target, false).is_ok());
    }

    #[test]
    fn public_path_checks_preserve_non_utf8_link_targets() {
        use std::os::unix::ffi::OsStringExt as _;
        let tree = Tree::new("public-non-utf8-target");
        let directory = tree.dir(std::ffi::OsString::from_vec(b"public-\xff".to_vec()));
        let target = directory.join("remote.ini");
        std::fs::write(&target, XDMCP_OFF).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = tree.0.join("public-link");
        symlink(&target, &link).unwrap();
        assert!(readable_by_anyone(&link, false).is_ok());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(readable_by_anyone(&link, false).is_err());
    }

    #[test]
    fn fifo_candidate_is_refused_without_blocking() {
        let tree = Tree::new("fifo-candidate");
        let dir = tree.dir("etc/lightdm/lightdm.conf.d");
        let fifo = dir.join("50-fifo.conf");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in our scratch directory.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
        assert!(tree.observe().is_err());
        assert!(observe(&tree.0, &Profile::standard(), true).is_err());
    }
}
