// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The platform families the LiteRT backend package is built for, as data.
//!
//! One table holds what the platform gate, the payload contract, the systemd
//! adapter and the package locks read about a family: its os-release
//! identity, the systemd majors whose behavior has a fixture, its stock unit
//! bytes, its package manager, its display-manager rows, its ISA baseline and
//! its symbol floor.
//!
//! Identifying a host and admitting it are two steps. [`installed_family`]
//! only identifies: it names the family whose os-release identity matches,
//! whether or not that family has an admitted systemd major or
//! display-manager row. Admission is a later check that refuses a family
//! with no row for the running display manager or no fixture for the
//! running systemd major.

use crate::backend_receipt::{trusted_open, Receipt, OS_RELEASE_PATH, RECEIPT_PATH};
use crate::platform::SystemCommand;
use std::io::{self, Read as _};
use std::path::Path;

/// Largest os-release file read; a longer one is malformed.
const MAX_OS_RELEASE: u64 = 8192;

/// A family's release in os-release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    /// `VERSION_ID` present once and equal to this.
    Version(&'static str),
    /// A rolling release: `VERSION_ID` absent.
    Rolling,
}

/// The package manager that installs the family's packages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageManager {
    /// Debian's `dpkg`.
    Dpkg,
    /// Arch's `pacman`.
    Pacman,
}

impl PackageManager {
    /// How a refusal names the manager's package-database locks.
    #[must_use]
    pub fn lock_label(self) -> &'static str {
        match self {
            Self::Dpkg => "dpkg locks",
            Self::Pacman => "pacman lock",
        }
    }

    /// The tool and arguments that print the architecture the manager
    /// installs packages for, and the answer an x86-64 host gives.
    #[must_use]
    pub fn architecture_query(self) -> (SystemCommand, &'static [&'static str], &'static str) {
        match self {
            Self::Dpkg => (SystemCommand::Dpkg, &["--print-architecture"], "amd64"),
            Self::Pacman => (SystemCommand::PacmanConf, &["Architecture"], "x86_64"),
        }
    }

    /// The tool and arguments that print the manager's database directory,
    /// where its lock lives; `None` when the lock paths are fixed.
    #[must_use]
    pub fn database_query(self) -> Option<(SystemCommand, &'static [&'static str])> {
        match self {
            Self::Dpkg => None,
            Self::Pacman => Some((SystemCommand::PacmanConf, &["DBPath"])),
        }
    }
}

/// How a display manager's PAM services are wired for face login.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PamWiring {
    /// LightDM's private PAM view, which never rewrites a shared host stack.
    LightDmPrivateView,
    /// The greeter authenticates through a shared host stack.
    SharedStack {
        /// The PAM service name of that stack.
        service: &'static str,
    },
}

/// The exact bytes of the family's stock units, which a receipt's digests
/// must name, and the runtime path its drop-in sets.
#[derive(Debug)]
pub struct StockUnits {
    /// `irlumed.service`.
    pub service: &'static [u8],
    /// `irlumed.socket`.
    pub socket: &'static [u8],
    /// The vendor drop-in `irlumed.service.d/10-ort.conf`.
    pub ort_drop_in: &'static [u8],
    /// The `ORT_DYLIB_PATH` the drop-in sets.
    pub ort_dylib_path: &'static str,
}

/// The loaded-unit values the systemd adapter compares with the stock units.
#[derive(Debug)]
pub struct StockUnitValues {
    /// The service's `Unit.Wants`, without the mount units
    /// [`service_wants_mounts`](Self::service_wants_mounts) allows.
    pub service_wants: &'static [&'static str],
    /// The paths whose mounts systemd adds to the service's `Unit.Wants`
    /// as the host lays them out: the mount unit of any of their parent
    /// directories, `-.mount` for `/` included, may be there and no other.
    pub service_wants_mounts: &'static [&'static str],
    /// The service's `Unit.RequiresMountsFor`.
    pub service_mounts: &'static [&'static str],
    /// The units every loaded unit's `Unit.Requires` must include.
    pub base_requires: &'static [&'static str],
    /// `Unit.Conflicts` of each unit.
    pub conflicts: &'static [&'static str],
    /// `Service.Type`.
    pub service_type: &'static str,
    /// `Service.Restart`.
    pub restart: &'static str,
    /// `Service.NotifyAccess`.
    pub notify_access: &'static str,
    /// `Service.ConfigurationDirectory`.
    pub configuration_directory: &'static [&'static str],
    /// `Service.ConfigurationDirectoryMode`.
    pub configuration_directory_mode: u32,
}

/// The v1 stock unit values, as the packaged `irlumed.service` and
/// `irlumed.socket` load under systemd 252.
pub const STOCK_V1: StockUnitValues = StockUnitValues {
    service_wants: &["irlumed.socket", "tmp.mount"],
    service_wants_mounts: &[],
    service_mounts: &["/etc/irlume", "/var/tmp"],
    base_requires: &["-.mount", "sysinit.target", "system.slice"],
    conflicts: &["shutdown.target"],
    service_type: "simple",
    restart: "on-failure",
    notify_access: "main",
    configuration_directory: &["irlume"],
    configuration_directory_mode: 0o755,
};

/// The v1 stock unit values as systemd 262 loads the same unit bytes, read
/// on Arch (`backend-arch-262.json`); only the two mount edges differ from
/// [`STOCK_V1`].
///
/// The stock `irlumed.service` sets no `Wants=` or `RequiresMountsFor=` line
/// of its own. `ConfigurationDirectory=irlume` implies the mount
/// requirement for `/etc/irlume`, and `PrivateTmp=yes` adds the mounts for
/// `/tmp` and `/var/tmp`. systemd 256 added `WantsMountsFor=` and, per its
/// NEWS (the "CHANGES WITH 256" section of
/// <https://github.com/systemd/systemd/blob/v256/NEWS>), now uses it "where
/// mounts were added as dependencies for other settings (...,
/// PrivateTmp=yes, ...)". So `/var/tmp` leaves `RequiresMountsFor`, and the
/// mount units of `/tmp` and `/var/tmp` are both in `Wants`: on the captured host
/// `/tmp` is a tmpfs (`tmp.mount`) and `/var/tmp` is a directory on the root
/// filesystem (`-.mount`), as `findmnt /tmp` and `findmnt -T /var/tmp` show.
/// Which mount units those are depends on the host's layout:
/// `unit_add_mount_dependencies` in systemd's `src/core/unit.c` (v256 to
/// v262) adds the loaded mount unit of every prefix of each path, `/`
/// included. So `Wants` holds `irlumed.socket` and any of those mounts,
/// which [`StockUnitValues::service_wants_mounts`] names by path.
/// Under systemd 252 on Debian 12 the published capture has
/// `RequiresMountsFor` `/var/tmp`, `/etc/irlume` and `Wants`
/// `irlumed.socket`, `tmp.mount`.
///
/// The values were first read from the loaded unit with the capture's own
/// read-only `busctl get-property` reads, because the capture compares the
/// unit with this table and could not run before it; the fixture confirms
/// them.
pub const STOCK_262: StockUnitValues = StockUnitValues {
    service_wants: &["irlumed.socket"],
    service_wants_mounts: &["/tmp", "/var/tmp"],
    service_mounts: &["/etc/irlume"],
    base_requires: STOCK_V1.base_requires,
    conflicts: STOCK_V1.conflicts,
    service_type: STOCK_V1.service_type,
    restart: STOCK_V1.restart,
    notify_access: STOCK_V1.notify_access,
    configuration_directory: STOCK_V1.configuration_directory,
    configuration_directory_mode: STOCK_V1.configuration_directory_mode,
};

/// A systemd major whose manager behavior a captured fixture pins.
#[derive(Debug)]
pub struct SystemdMajor {
    /// The major, as [`systemd_major`] reads it from `Manager.Version`.
    pub major: u32,
    /// The capture under `crates/irlume-cli/tests/fixtures`.
    pub fixture: &'static str,
    /// What `systemctl show` prints for a socket's `Service` property this
    /// major does not have.
    pub socket_service_absent: &'static [u8],
    /// The stock unit values this major loads.
    pub stock: &'static StockUnitValues,
}

/// A display manager admitted on a family.
#[derive(Debug)]
pub struct DisplayManagerRow {
    /// Unique across every family.
    pub id: &'static str,
    /// The display manager's systemd unit.
    pub unit: &'static str,
    /// How its PAM services are wired.
    pub pam: PamWiring,
}

/// Highest `GLIBC_`, `GLIBCXX_` and `CXXABI_` versions, as dotted numbers.
///
/// As a family's floor, it is the highest version a payload runtime may
/// require on that family and the least a host of the family must provide.
/// Every reading uses one rule: the highest version per library in
/// `readelf -V` output, compared as dotted numbers. For a runtime that is
/// its version needs (`.gnu.version_r`); for a host it is the version
/// definitions (`.gnu.version_d`) of its installed `libc.so.6` and
/// `libstdc++.so.6`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SymbolFloor {
    /// Highest `GLIBC_` version.
    pub glibc: &'static str,
    /// Highest `GLIBCXX_` version.
    pub glibcxx: &'static str,
    /// Highest `CXXABI_` version.
    pub cxxabi: &'static str,
}

/// The pinned payload runtime's own needs, by the rule of [`SymbolFloor`]:
/// it needs `GLIBC_2.34`, `GLIBCXX_3.4.30` and `CXXABI_1.3.8`.
pub const PINNED_RUNTIME_NEEDS: SymbolFloor = SymbolFloor {
    glibc: "2.34",
    glibcxx: "3.4.30",
    cxxabi: "1.3.8",
};

/// One platform family: an os-release identity and what the backend
/// package admits on it.
#[derive(Debug)]
pub struct PlatformFamily {
    /// Unique family id.
    pub id: &'static str,
    /// os-release `ID`.
    pub os_id: &'static str,
    /// os-release `VERSION_ID`, or its absence.
    pub release: Release,
    /// The admitted systemd majors.
    pub systemd: &'static [SystemdMajor],
    /// The stock unit bytes.
    pub units: &'static StockUnits,
    /// The package manager.
    pub package_manager: PackageManager,
    /// The admitted display managers.
    pub display_managers: &'static [DisplayManagerRow],
    /// The x86-64 ISA level the family's packages are built for.
    pub isa_baseline: &'static str,
    /// See [`SymbolFloor`].
    pub symbol_floor: SymbolFloor,
}

/// The model paths and socket of the stock service environment, the same
/// on every family; [`PlatformFamily::stock_exec_env`] adds the runtime.
const STOCK_MODEL_AND_SOCKET_ENV: [(&str, &str); 7] = [
    (
        "IRLUME_DET_MODEL",
        "/usr/share/irlume/models/face_detection_yunet_2023mar.onnx",
    ),
    ("IRLUME_MODEL", "/usr/share/irlume/models/glintr100.onnx"),
    (
        "IRLUME_MESH_MODEL",
        "/usr/share/irlume/models/face_landmarks_detector.tflite",
    ),
    (
        "IRLUME_BLAZE_MODEL",
        "/usr/share/irlume/models/blaze_face_short_range.onnx",
    ),
    (
        "IRLUME_VIT_PAD_MODEL",
        "/usr/share/irlume/models/liveness_vit.onnx",
    ),
    ("IRLUME_PAD_IR_MODEL", "/usr/share/irlume/models/flir.onnx"),
    ("IRLUME_SOCKET", "/run/irlume.sock"),
];

impl PlatformFamily {
    /// The admitted major `manager_version` names, if any.
    #[must_use]
    pub fn major(&self, manager_version: &str) -> Option<&SystemdMajor> {
        let major = systemd_major(manager_version)?;
        self.systemd.iter().find(|entry| entry.major == major)
    }

    /// The admitted display-manager row for `unit`, if any.
    #[must_use]
    pub fn row(&self, unit: &str) -> Option<&DisplayManagerRow> {
        self.display_managers.iter().find(|row| row.unit == unit)
    }

    /// The exact model paths, socket and runtime override of the family's
    /// stock service, the runtime last.
    #[must_use]
    pub fn stock_exec_env(&self) -> [(&'static str, &'static str); 8] {
        let [det, model, mesh, blaze, vit, pad_ir, socket] = STOCK_MODEL_AND_SOCKET_ENV;
        [
            det,
            model,
            mesh,
            blaze,
            vit,
            pad_ir,
            socket,
            ("ORT_DYLIB_PATH", self.units.ort_dylib_path),
        ]
    }
}

const STOCK_SERVICE: &[u8] = include_bytes!("../../../packaging/systemd/irlumed.service");
const STOCK_SOCKET: &[u8] = include_bytes!("../../../packaging/systemd/irlumed.socket");

/// Debian 12 (bookworm) on amd64.
pub static DEBIAN_12: PlatformFamily = PlatformFamily {
    id: "debian-12",
    os_id: "debian",
    release: Release::Version("12"),
    systemd: &[SystemdMajor {
        major: 252,
        fixture: "backend-bookworm-252.json",
        socket_service_absent: b"Failed to get property Service on interface org.freedesktop.systemd1.Socket: Unknown interface org.freedesktop.systemd1.Socket or property Service.\n",
        stock: &STOCK_V1,
    }],
    units: &StockUnits {
        service: STOCK_SERVICE,
        socket: STOCK_SOCKET,
        ort_drop_in: include_bytes!("../../../packaging/debian/10-ort.conf"),
        ort_dylib_path: "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
    },
    package_manager: PackageManager::Dpkg,
    display_managers: &[DisplayManagerRow {
        id: "debian-12-lightdm",
        unit: "lightdm.service",
        pam: PamWiring::LightDmPrivateView,
    }],
    isa_baseline: "x86-64",
    // Sources: Debian bookworm's `libc6` 2.36-9+deb12u14, whose `libc.so.6`
    // defines `GLIBC_2.36` as its highest GLIBC_ version (read with
    // `readelf -V` on the package's binary), and `libstdc++6`
    // 12.2.0-14+deb12u1, built from gcc-12, whose libstdc++ version script
    // (`libstdc++-v3/config/abi/pre/gnu.ver` at the `releases/gcc-12` branch
    // of GCC's source) defines up to `GLIBCXX_3.4.30` and `CXXABI_1.3.13`.
    symbol_floor: SymbolFloor {
        glibc: "2.36",
        glibcxx: "3.4.30",
        cxxabi: "1.3.13",
    },
};

/// Arch Linux on x86-64: the identity and its systemd 262 major, with no
/// display-manager row yet, so admission refuses every Arch host.
pub static ARCH: PlatformFamily = PlatformFamily {
    id: "arch",
    os_id: "arch",
    release: Release::Rolling,
    systemd: &[SystemdMajor {
        major: 262,
        fixture: "backend-arch-262.json",
        // Read on an Arch host running systemd 262.2-1-arch on 2026-12-01
        // (`busctl get-property` of a socket's `Service`, read-only): the
        // same bytes as the 252 diagnostic.
        socket_service_absent: b"Failed to get property Service on interface org.freedesktop.systemd1.Socket: Unknown interface org.freedesktop.systemd1.Socket or property Service.\n",
        stock: &STOCK_262,
    }],
    units: &StockUnits {
        service: STOCK_SERVICE,
        socket: STOCK_SOCKET,
        ort_drop_in: include_bytes!("../../../packaging/arch/10-ort.conf"),
        ort_dylib_path: "/usr/lib/libonnxruntime.so",
    },
    package_manager: PackageManager::Pacman,
    display_managers: &[],
    isa_baseline: "x86-64",
    // The floor is the least a host of the family must provide and the most
    // a payload runtime may require, so an older Arch install stays eligible
    // and the boundary does not move when one machine is upgraded.
    symbol_floor: PINNED_RUNTIME_NEEDS,
};

/// Every known family.
pub static FAMILIES: &[&PlatformFamily] = &[&DEBIAN_12, &ARCH];

/// The major of a systemd version: its leading ASCII digits, which must be
/// followed by the end, `.`, `-` or `~`.
#[must_use]
pub fn systemd_major(version: &str) -> Option<u32> {
    let end = version
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(version.len());
    let (digits, rest) = version.split_at(end);
    if digits.is_empty() || !matches!(rest.chars().next(), None | Some('.' | '-' | '~')) {
        return None;
    }
    digits.parse().ok()
}

/// The family whose os-release identity `text` names: `ID` once and equal
/// to its `os_id`, and `VERSION_ID` once and equal to its release, or absent
/// for a rolling release. A value may be double-quoted. A malformed file
/// names no family.
#[must_use]
pub fn family_for_os_release(text: &str) -> Option<&'static PlatformFamily> {
    let identity = os_release_identity(text).ok()?;
    match_family(&identity)
}

/// Identify the host's family from its os-release; this never checks
/// admission.
///
/// # Errors
/// `Unsupported` for a well-formed os-release that names no known family,
/// or a machine that is not x86-64. The error of the trusted open or the
/// read, or `InvalidData` for a malformed file (over 8192 bytes, a repeated
/// or missing `ID`, a repeated `VERSION_ID`, a line that does not parse),
/// when the host cannot be identified; these are never `Unsupported`.
pub fn installed_family() -> io::Result<&'static PlatformFamily> {
    identify(|| {
        let mut text = String::new();
        trusted_open(Path::new(OS_RELEASE_PATH))?
            .take(MAX_OS_RELEASE + 1)
            .read_to_string(&mut text)?;
        Ok(text)
    })
}

/// [`installed_family`] over the os-release text `read` returns.
fn identify(read: impl FnOnce() -> io::Result<String>) -> io::Result<&'static PlatformFamily> {
    let text = read()?;
    let identity = os_release_identity(&text)
        .map_err(|()| io::Error::new(io::ErrorKind::InvalidData, "malformed os-release"))?;
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(unknown_family());
    }
    match_family(&identity).ok_or_else(unknown_family)
}

/// An os-release's `ID` and `VERSION_ID`, each with one layer of double
/// quotes removed.
struct Identity<'a> {
    id: &'a str,
    version_id: Option<&'a str>,
}

fn os_release_identity(text: &str) -> Result<Identity<'_>, ()> {
    if text.len() as u64 > MAX_OS_RELEASE {
        return Err(());
    }
    let mut id = None;
    let mut version_id = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once('=').ok_or(())?;
        let slot = match name {
            "ID" => &mut id,
            "VERSION_ID" => &mut version_id,
            _ => continue,
        };
        if slot.replace(unquoted(value)).is_some() {
            return Err(());
        }
    }
    Ok(Identity {
        id: id.ok_or(())?,
        version_id,
    })
}

fn unquoted(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn match_family(identity: &Identity<'_>) -> Option<&'static PlatformFamily> {
    FAMILIES.iter().copied().find(|family| {
        family.os_id == identity.id
            && match family.release {
                Release::Version(version) => identity.version_id == Some(version),
                Release::Rolling => identity.version_id.is_none(),
            }
    })
}

/// The qualification records the base package installs: which admitted
/// rows were live-qualified, and for which build and PAM stack.
pub const QUALIFICATION_PATH: &str = "/usr/share/irlume/backend-qualification-v1.json";

/// The checksums the LiteRT payload package installs.
const PAYLOAD_SUMS_PATH: &str = "/usr/share/doc/irlume-litert-backend/SHA256SUMS";

/// Largest qualification file read; a longer one is no qualification.
const MAX_QUALIFICATION: usize = 65536;
/// Largest receipt or payload checksum file read for the tier.
const MAX_TIER_INPUT: u64 = 65536;

/// What a display-manager row has shown on this system. A row holds
/// admission only; qualification is an overlay from [`QUALIFICATION_PATH`]
/// and a label, never a permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    /// Admitted by the table, and not live-qualified for this exact build
    /// and PAM stack.
    Admitted,
    /// A qualification record names this row, this build and this stack.
    Qualified,
}

/// The qualification file, version 1.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QualificationRecords {
    version: u8,
    records: Vec<QualificationRecord>,
}

/// One qualified row: the build and the PAM stack it was qualified with.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QualificationRecord {
    row: String,
    date: String,
    daemon_sha256: String,
    receipt_sha256: String,
    payload_sha256sums_sha256: String,
    pam_stack_sha256: String,
}

/// The records of a qualification file, or `None` for one that is not the
/// exact v1 schema: over the size bound, not an object, a record that is
/// not an object, an unknown field, another version, a date not of the form
/// `YYYY-MM-DD` or a digest that is not 64 lowercase hex digits.
fn qualification_records(bytes: &[u8]) -> Option<Vec<QualificationRecord>> {
    if bytes.len() > MAX_QUALIFICATION {
        return None;
    }
    // The struct decoder also accepts positional arrays; v1 is objects only.
    let shape: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let objects = shape.as_object().is_some_and(|top| {
        top.get("records")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|records| records.iter().all(serde_json::Value::is_object))
    });
    if !objects {
        return None;
    }
    let parsed: QualificationRecords = serde_json::from_slice(bytes).ok()?;
    let digest = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let date = |value: &str| {
        value.len() == 10
            && value.bytes().enumerate().all(|(index, b)| match index {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            })
    };
    let valid = parsed.version == 1
        && parsed.records.iter().all(|record| {
            date(&record.date)
                && [
                    &record.daemon_sha256,
                    &record.receipt_sha256,
                    &record.payload_sha256sums_sha256,
                    &record.pam_stack_sha256,
                ]
                .into_iter()
                .all(|value| digest(value))
        });
    valid.then_some(parsed.records)
}

/// The tier `records`, the bytes of a qualification file, give `row` for
/// this build and PAM stack. `Qualified` only when one record names `row`
/// and its daemon, receipt, payload checksum and PAM stack digests all equal
/// the ones given. A row with no stack identity (`None`, as a LightDM
/// private-view row has) and a file that is not the exact v1 schema are
/// `Admitted`.
#[must_use]
pub fn tier_from_records(
    records: &[u8],
    row: &str,
    daemon_sha256: &str,
    receipt_sha256: &str,
    payload_sums_sha256: &str,
    pam_stack_sha256: Option<&str>,
) -> Tier {
    let Some(stack) = pam_stack_sha256 else {
        return Tier::Admitted;
    };
    let Some(records) = qualification_records(records) else {
        return Tier::Admitted;
    };
    let qualified = records.iter().any(|record| {
        record.row == row
            && record.daemon_sha256 == daemon_sha256
            && record.receipt_sha256 == receipt_sha256
            && record.payload_sha256sums_sha256 == payload_sums_sha256
            && record.pam_stack_sha256 == stack
    });
    if qualified {
        Tier::Qualified
    } else {
        Tier::Admitted
    }
}

/// The tier of the admitted `row` on this host, from the installed
/// qualification file, receipt and payload checksums, each opened through
/// [`trusted_open`]. A LightDM private-view row stays `Admitted`: LightDM
/// runs a private view of the PAM directory, so a digest of the host's
/// stack would not describe the stack it runs. Any file that is absent,
/// untrusted, unreadable or malformed is `Admitted`.
#[must_use]
pub fn installed_tier(row: &str, pam_stack_sha256: Option<&str>) -> Tier {
    let private_view = FAMILIES
        .iter()
        .flat_map(|family| family.display_managers)
        .any(|entry| entry.id == row && entry.pam == PamWiring::LightDmPrivateView);
    let stack = if private_view { None } else { pam_stack_sha256 };
    if stack.is_none() {
        return Tier::Admitted;
    }
    let read = |path: &str, bound: u64| -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        trusted_open(Path::new(path))?
            .take(bound + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > bound {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized"));
        }
        Ok(bytes)
    };
    let inputs = (|| -> io::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        Ok((
            read(QUALIFICATION_PATH, MAX_QUALIFICATION as u64)?,
            read(RECEIPT_PATH, MAX_TIER_INPUT)?,
            read(PAYLOAD_SUMS_PATH, MAX_TIER_INPUT)?,
        ))
    })();
    let Ok((records, receipt, sums)) = inputs else {
        return Tier::Admitted;
    };
    let Ok(decoded) = Receipt::decode(&receipt) else {
        return Tier::Admitted;
    };
    tier_from_records(
        &records,
        row,
        decoded.daemon_sha256(),
        &crate::sha256_hex(&receipt),
        &crate::sha256_hex(&sums),
        stack,
    )
}

/// The refusal for a host of no known family, naming every family.
fn unknown_family() -> io::Error {
    let known: Vec<String> = FAMILIES
        .iter()
        .map(|family| match family.release {
            Release::Version(version) => format!("{} {version}", family.os_id),
            Release::Rolling => family.os_id.to_owned(),
        })
        .collect();
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "backend package requires a known distribution: {}",
            known.join(", ")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn os_release_selects_a_family_by_id_and_release_only() {
        assert_eq!(
            family_for_os_release("ID=debian\nVERSION_ID=\"12\"\n").map(|family| family.id),
            Some("debian-12")
        );
        for release in [
            "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"12\"\n",
            "ID=debian\nVERSION_ID=\"13\"\n",
            "ID=debian\nID=debian\nVERSION_ID=\"12\"\n",
            "ID=debian\nVERSION_ID=\"12\" \"13\"\n",
        ] {
            assert!(family_for_os_release(release).is_none(), "{release:?}");
        }
    }

    /// The version strings are the `systemd` package versions in each
    /// distribution's package database on 2026-11-30: Debian bookworm, Arch
    /// `core`, Fedora 44 and Ubuntu 24.04 `noble-updates`. `263~rc1-7.fc46`
    /// is a synthetic pre-release in Fedora's form. The running value is
    /// `Manager.Version` on `org.freedesktop.systemd1`.
    #[test]
    fn systemd_major_reads_the_leading_number() {
        for (version, major) in [
            ("252.39-1~deb12u2", 252),
            ("262.2-1-arch", 262),
            ("259.10-1.fc44", 259),
            ("255.4-1ubuntu8.19", 255),
            ("263~rc1-7.fc46", 263),
            ("262", 262),
        ] {
            assert_eq!(systemd_major(version), Some(major), "{version}");
        }
        for version in ["", "v262", "252x"] {
            assert_eq!(systemd_major(version), None, "{version:?}");
        }
    }

    #[test]
    fn every_major_names_a_fixture_that_exists() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../irlume-cli/tests/fixtures");
        for family in FAMILIES {
            for major in family.systemd {
                let path = fixtures.join(major.fixture);
                assert!(path.is_file(), "{}: {}", family.id, path.display());
            }
        }
    }

    /// Source: this repository's `packaging/` files and the v1 stock
    /// environment, the eight pairs `backend_receipt.rs` held as
    /// `STOCK_EXEC_ENV` before the environment became per family.
    #[test]
    fn the_debian_family_keeps_the_v1_stock_bytes() {
        assert_eq!(
            DEBIAN_12.units.ort_drop_in,
            b"[Service]\nEnvironment=\"ORT_DYLIB_PATH=/opt/irlume/onnxruntime/lib/libonnxruntime.so\"\n"
        );
        assert_eq!(
            DEBIAN_12.stock_exec_env(),
            [
                (
                    "IRLUME_DET_MODEL",
                    "/usr/share/irlume/models/face_detection_yunet_2023mar.onnx",
                ),
                ("IRLUME_MODEL", "/usr/share/irlume/models/glintr100.onnx"),
                (
                    "IRLUME_MESH_MODEL",
                    "/usr/share/irlume/models/face_landmarks_detector.tflite",
                ),
                (
                    "IRLUME_BLAZE_MODEL",
                    "/usr/share/irlume/models/blaze_face_short_range.onnx",
                ),
                (
                    "IRLUME_VIT_PAD_MODEL",
                    "/usr/share/irlume/models/liveness_vit.onnx",
                ),
                ("IRLUME_PAD_IR_MODEL", "/usr/share/irlume/models/flir.onnx"),
                ("IRLUME_SOCKET", "/run/irlume.sock"),
                (
                    "ORT_DYLIB_PATH",
                    "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
                ),
            ]
        );
    }

    #[test]
    fn rows_are_unique_within_and_across_families() {
        let mut identities = Vec::new();
        let mut row_ids = Vec::new();
        for family in FAMILIES {
            let identity = (family.os_id, family.release);
            assert!(
                !identities.contains(&identity),
                "{} shares its os-release identity",
                family.id
            );
            identities.push(identity);
            let mut units = Vec::new();
            for row in family.display_managers {
                assert!(!row_ids.contains(&row.id), "row {} repeats", row.id);
                row_ids.push(row.id);
                assert!(
                    !units.contains(&row.unit),
                    "{}: unit {} repeats",
                    family.id,
                    row.unit
                );
                units.push(row.unit);
            }
        }
    }

    #[test]
    fn os_release_of_arch_selects_the_arch_family_only() {
        assert_eq!(
            family_for_os_release("ID=arch\nBUILD_ID=rolling\n").map(|family| family.id),
            Some("arch")
        );
        for release in [
            "ID=endeavouros\nID_LIKE=arch\n",
            "ID=manjaro\nID_LIKE=arch\nVERSION_ID=26.0\n",
            "ID=arch\nVERSION_ID=1\n",
            "ID=arch\nID=arch\n",
        ] {
            assert!(family_for_os_release(release).is_none(), "{release:?}");
        }
    }

    #[test]
    fn the_arch_family_ships_its_own_ort_drop_in() {
        assert_eq!(
            ARCH.units.ort_drop_in,
            include_bytes!("../../../packaging/arch/10-ort.conf")
        );
        assert!(std::str::from_utf8(ARCH.units.ort_drop_in)
            .unwrap()
            .contains("ORT_DYLIB_PATH=/usr/lib/libonnxruntime.so"));
        assert_eq!(ARCH.units.service, DEBIAN_12.units.service);
    }

    /// `packaging/litert-symbol-floors.json` is the copy the Python checker
    /// reads; the two cannot drift.
    #[test]
    fn every_symbol_floor_covers_the_pinned_runtime() {
        let at_least = |floor: &str, need: &str| {
            let parse = |text: &str| -> Vec<u32> {
                text.split('.')
                    .map(|part| part.parse().expect("a dotted version"))
                    .collect()
            };
            parse(floor) >= parse(need)
        };
        let data: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../packaging/litert-symbol-floors.json"
        ))
        .unwrap();
        let entries = data.as_object().unwrap();
        assert_eq!(entries.len(), FAMILIES.len());
        for family in FAMILIES {
            let floor = family.symbol_floor;
            for (name, value, need) in [
                ("glibc", floor.glibc, PINNED_RUNTIME_NEEDS.glibc),
                ("glibcxx", floor.glibcxx, PINNED_RUNTIME_NEEDS.glibcxx),
                ("cxxabi", floor.cxxabi, PINNED_RUNTIME_NEEDS.cxxabi),
            ] {
                assert!(at_least(value, need), "{} {name}", family.id);
            }
            let entry = entries[family.id].as_object().unwrap();
            assert_eq!(entry.len(), 3, "{}", family.id);
            assert_eq!(entry["glibc"], floor.glibc, "{}", family.id);
            assert_eq!(entry["glibcxx"], floor.glibcxx, "{}", family.id);
            assert_eq!(entry["cxxabi"], floor.cxxabi, "{}", family.id);
        }
    }

    /// Only a well-formed file that names no family is `Unsupported`; a file
    /// that cannot be read or does not parse is another error, so a caller
    /// can tell "not one of ours" from "could not tell".
    #[test]
    fn os_release_errors_are_not_unknown_identities() {
        let unreadable = identify(|| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
        assert_eq!(
            unreadable.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let oversized = format!("ID=arch\n#{}\n", "x".repeat(MAX_OS_RELEASE as usize));
        for malformed in [
            oversized.as_str(),
            "ID=debian\nID=debian\nVERSION_ID=\"12\"\n",
            "NAME=Debian\nVERSION_ID=\"12\"\n",
            "ID=debian\nVERSION_ID=\"12\"\nVERSION_ID=\"12\"\n",
            "ID=debian\nthis line does not parse\n",
        ] {
            let text = malformed.to_owned();
            let error = identify(move || Ok(text)).unwrap_err();
            assert_ne!(error.kind(), io::ErrorKind::Unsupported, "{malformed:?}");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{malformed:?}");
        }
        let unknown = identify(|| Ok("ID=fedora\nVERSION_ID=44\n".to_owned()));
        assert_eq!(unknown.unwrap_err().kind(), io::ErrorKind::Unsupported);
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            let found = identify(|| Ok("ID=arch\n".to_owned())).unwrap();
            assert_eq!(found.id, "arch");
        }
    }

    #[test]
    fn each_package_manager_is_asked_its_own_architecture_and_database() {
        use crate::platform::SystemCommand;
        assert_eq!(
            PackageManager::Dpkg.architecture_query(),
            (SystemCommand::Dpkg, &["--print-architecture"][..], "amd64")
        );
        assert_eq!(
            PackageManager::Pacman.architecture_query(),
            (SystemCommand::PacmanConf, &["Architecture"][..], "x86_64")
        );
        assert_eq!(PackageManager::Dpkg.database_query(), None);
        assert_eq!(
            PackageManager::Pacman.database_query(),
            Some((SystemCommand::PacmanConf, &["DBPath"][..]))
        );
        assert_eq!(PackageManager::Dpkg.lock_label(), "dpkg locks");
        assert_eq!(PackageManager::Pacman.lock_label(), "pacman lock");
    }

    #[test]
    fn the_arch_identity_admits_nothing_yet() {
        let major = ARCH.major("262.2-1-arch").expect("the 262 capture");
        assert_eq!(major.fixture, "backend-arch-262.json");
        assert_eq!(
            major.socket_service_absent,
            DEBIAN_12.systemd[0].socket_service_absent
        );
        assert_eq!(major.stock.service_wants, STOCK_262.service_wants);
        assert_eq!(major.stock.service_wants, ["irlumed.socket"]);
        assert_eq!(major.stock.service_wants_mounts, ["/tmp", "/var/tmp"]);
        assert!(DEBIAN_12.systemd[0].stock.service_wants_mounts.is_empty());
        assert_eq!(major.stock.service_mounts, STOCK_262.service_mounts);
        assert_eq!(ARCH.systemd.len(), 1);
        // No row, so admission on Arch refuses at the row check.
        assert!(ARCH.display_managers.is_empty());
        assert!(ARCH.row("plasmalogin.service").is_none());
        let unknown = unknown_family();
        assert_eq!(unknown.kind(), io::ErrorKind::Unsupported);
        let message = unknown.to_string();
        assert!(message.contains("debian 12"), "{message}");
        assert!(message.contains("arch"), "{message}");
    }

    const DAEMON: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const RECEIPT: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const SUMS: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const STACK: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    const OTHER: &str = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";

    /// One record as the qualification file holds it.
    fn record(
        row: &str,
        daemon: &str,
        receipt: &str,
        sums: &str,
        stack: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "row": row,
            "date": "2026-12-01",
            "daemon_sha256": daemon,
            "receipt_sha256": receipt,
            "payload_sha256sums_sha256": sums,
            "pam_stack_sha256": stack,
        })
    }

    fn file(records: &[serde_json::Value]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"version": 1, "records": records})).unwrap()
    }

    fn tier(records: &[u8], stack: Option<&str>) -> Tier {
        tier_from_records(records, "probe-row", DAEMON, RECEIPT, SUMS, stack)
    }

    #[test]
    fn a_matching_record_qualifies_the_row() {
        let matching = record("probe-row", DAEMON, RECEIPT, SUMS, STACK);
        assert_eq!(
            tier(&file(&[matching.clone()]), Some(STACK)),
            Tier::Qualified
        );
        // One record among others is enough.
        let other = record("another-row", DAEMON, RECEIPT, SUMS, STACK);
        assert_eq!(
            tier(&file(&[other, matching]), Some(STACK)),
            Tier::Qualified
        );
    }

    #[test]
    fn a_record_for_another_build_leaves_the_tier_admitted() {
        for changed in [
            record("probe-row", OTHER, RECEIPT, SUMS, STACK),
            record("probe-row", DAEMON, OTHER, SUMS, STACK),
            record("probe-row", DAEMON, RECEIPT, OTHER, STACK),
            record("another-row", DAEMON, RECEIPT, SUMS, STACK),
        ] {
            assert_eq!(
                tier(&file(&[changed.clone()]), Some(STACK)),
                Tier::Admitted,
                "{changed}"
            );
        }
    }

    #[test]
    fn a_record_for_another_pam_stack_leaves_the_tier_admitted() {
        let records = file(&[record("probe-row", DAEMON, RECEIPT, SUMS, STACK)]);
        assert_eq!(tier(&records, Some(OTHER)), Tier::Admitted);
        // No stack identity, as for a private-view row, is never qualified.
        assert_eq!(tier(&records, None), Tier::Admitted);
    }

    #[test]
    fn an_untrusted_or_malformed_record_is_no_qualification() {
        let good = record("probe-row", DAEMON, RECEIPT, SUMS, STACK);
        let mut unknown = good.clone();
        unknown["note"] = serde_json::json!("extra");
        let mut oversized = file(&[good.clone()]);
        oversized.resize(65537, b' ');
        let positional = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "records": [["probe-row", "2026-12-01", DAEMON, RECEIPT, SUMS, STACK]],
        }))
        .unwrap();
        for (name, bytes) in [
            ("an array", b"[]".to_vec()),
            ("an unknown field in a record", file(&[unknown])),
            (
                "an unknown top-level field",
                serde_json::to_vec(&serde_json::json!({
                    "version": 1, "records": [good.clone()], "extra": true,
                }))
                .unwrap(),
            ),
            (
                "version 2",
                serde_json::to_vec(&serde_json::json!({"version": 2, "records": [good.clone()]}))
                    .unwrap(),
            ),
            ("65537 bytes", oversized),
            ("a positional record", positional),
        ] {
            assert_eq!(tier(&bytes, Some(STACK)), Tier::Admitted, "{name}");
        }
        // Uppercase hex is refused even where every value agrees.
        let upper = OTHER.to_ascii_uppercase();
        for (daemon, stack) in [(upper.as_str(), STACK), (DAEMON, upper.as_str())] {
            let bytes = file(&[record("probe-row", daemon, RECEIPT, SUMS, stack)]);
            assert_eq!(
                tier_from_records(&bytes, "probe-row", daemon, RECEIPT, SUMS, Some(stack)),
                Tier::Admitted,
                "uppercase hex"
            );
        }
        // The same file at the bound is read.
        let mut at_bound = file(&[good]);
        at_bound.resize(65536, b' ');
        assert_eq!(tier(&at_bound, Some(STACK)), Tier::Qualified);
    }
}
