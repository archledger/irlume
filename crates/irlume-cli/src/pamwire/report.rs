// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! What irlume tells the user about a machine's wiring: the `login status`
//! report, the per-surface facts the machine API serialises, and the warning
//! that a released password has nothing downstream to unlock a wallet with.
//!
//! Read-only. Nothing here writes a PAM file, which is why it is safe for the
//! human report and `login status --json` to derive from one pass over the same
//! facts and merely word them differently.

use super::*;

/// Short label from an /etc/pam.d path (e.g. "/etc/pam.d/gdm-password" → "gdm-password").
pub(super) fn label_of(etc: &str) -> String {
    service_name(etc).to_string()
}

/// Whether a present PAM surface could be read cleanly as UTF-8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SurfaceReadState {
    /// Cleanly read as UTF-8, or observed absent.
    Readable,
    /// Present and readable as raw bytes, but contains invalid UTF-8 (for
    /// example Latin-1 comments). Inspected lossily for authentication
    /// [`wiring_mode`] so reseal-only stacks stay unwired, while fail-closed
    /// uninstall checks still scan raw bytes via `bytes_have_module`.
    NonUtf8,
    /// Present on disk (or dangling override symlink) but could not be read.
    Unreadable,
}

/// One PAM surface irlume knows how to wire, as facts rather than a rendered
/// row. The human report prints these and `login status --json` serializes
/// them, so a single pass feeds both and the two cannot disagree about what is
/// wired; they can only differ in how they word it.
pub(crate) struct SurfaceFact {
    /// The PAM service name (`plasmalogin`, `kde`, `sudo`, …). Stable public id.
    pub(crate) id: &'static str,
    pub(crate) role: &'static str,
    /// The /etc path, for the human report only. Machine output publishes the
    /// service name instead, in keeping with the no-paths rule.
    pub(crate) path: &'static str,
    /// Whether this service exists here at all: a real /etc file, or a vendor
    /// copy an /etc override would be materialized from.
    pub(crate) present: bool,
    /// The contents were read cleanly as UTF-8, or the surface was observed absent.
    readable: bool,
    /// Detailed read outcome for human and machine status reporting.
    pub(crate) read_state: SurfaceReadState,
    pub(crate) wired: bool,
    /// How face fires here when wired: `face-first`, `on-demand`, `keyring`
    /// (the fingerprint keyring-unlock line, which is not a face factor) or
    /// `verify` (the plain sudo/polkit stanza). `None` when not wired.
    pub(crate) mode: Option<&'static str>,
}

pub(super) fn surface_fact(
    etc: &'static str,
    vendor: Option<&'static str>,
    role: &'static str,
) -> SurfaceFact {
    surface_fact_from_sources(etc, role, etc, vendor)
}

/// Keep the reported service identity separate from borrowed filesystem paths.
pub(super) fn surface_fact_from_sources(
    etc: &'static str,
    role: &'static str,
    source: &str,
    vendor: Option<&str>,
) -> SurfaceFact {
    // service_present names the /etc write destination even for vendor-only
    // services. Reporting must instead read the effective source. An existing
    // but unreadable override must not fall through to the vendor's contents.
    let raw = read_surface_source(source).or_else(|| {
        let resolved = vendor.map(super::resolve_vendor_path);
        resolved.as_deref().and_then(read_surface_source)
    });
    match raw {
        None => surface_fact_from(etc, role, false, ""),
        Some(Ok(bytes)) => match String::from_utf8(bytes) {
            Ok(text) => surface_fact_from(etc, role, true, &text),
            Err(err) => {
                let bytes = err.into_bytes();
                let lossy = String::from_utf8_lossy(&bytes);
                let mode = wiring_mode(role, &lossy);
                let wired = mode.is_some();
                SurfaceFact {
                    id: service_name(etc),
                    role,
                    path: etc,
                    present: true,
                    readable: false,
                    read_state: SurfaceReadState::NonUtf8,
                    wired,
                    mode,
                }
            }
        },
        Some(Err(_)) => SurfaceFact {
            id: service_name(etc),
            role,
            path: etc,
            present: true,
            readable: false,
            read_state: SurfaceReadState::Unreadable,
            wired: false,
            mode: None,
        },
    }
}

fn read_surface_source(path: &str) -> Option<std::io::Result<Vec<u8>>> {
    // Bounded O_PATH / O_NONBLOCK read preserves dangling overrides, FIFOs, and
    // oversized files as unreadable entries rather than hanging or advertising
    // a vendor file's different policy.
    match files::read_pam_bytes_bounded(Path::new(path)) {
        Ok(Some(bytes)) => Some(Ok(bytes)),
        Ok(None) => None,
        Err(error) => Some(Err(error)),
    }
}

/// Testable core of [`surface_fact`]: the fact for the service at `etc`
/// whose stack was read as `content` (empty when observed absent).
fn surface_fact_from(
    etc: &'static str,
    role: &'static str,
    present: bool,
    content: &str,
) -> SurfaceFact {
    let mode = wiring_mode(role, content);
    // A login stack with only irlume's reseal lines (`remote_seats`) hands a
    // keyring token over and authenticates nothing, so it is not wired.
    let wired = mode.is_some();
    SurfaceFact {
        id: service_name(etc),
        role,
        path: etc,
        present,
        readable: true,
        read_state: SurfaceReadState::Readable,
        wired,
        mode,
    }
}

/// Whether any login surface among `facts` is wired: a greeter, the
/// fingerprint-keyring service or the lock screen. sudo and polkit alone do
/// not make the login screen work, so they do not count.
fn any_login_wired(facts: &[SurfaceFact]) -> bool {
    facts
        .iter()
        .any(|f| f.wired && f.role != ROLE_SUDO && f.role != ROLE_POLKIT)
}

/// Whether face or fingerprint login is wired on any login surface, read
/// from each stack's authentication mode as `login status` reads it. A
/// greeter holding only irlume's reseal lines (a LightDM serving remote
/// login screens, `remote_seats`) is not wired, although the module is in
/// its stack. For reporting (the TUI); reconcile keeps [`login_wired`],
/// module presence, as its rule for what is irlume's to maintain.
pub(crate) fn login_wired_by_mode() -> bool {
    any_login_wired(&surface_facts())
}

/// Whether a login or lock surface has an observed face-authentication rule.
/// Keyring delivery and password resealing do not authenticate a face.
/// `None` means a surface could not be inspected and no other surface proved it.
pub(crate) fn face_login_wired_by_mode() -> Option<bool> {
    any_face_login_wired(&surface_facts())
}

fn any_face_login_wired(facts: &[SurfaceFact]) -> Option<bool> {
    let is_login = |fact: &SurfaceFact| matches!(fact.role, ROLE_LOGIN | ROLE_LOGIN_FP | ROLE_LOCK);
    if facts.iter().any(|fact| {
        fact.readable
            && fact.present
            && fact.wired
            && is_login(fact)
            && matches!(fact.mode, Some("face-first" | "on-demand" | "verify"))
    }) {
        Some(true)
    } else if facts.iter().any(|fact| is_login(fact) && !fact.readable) {
        None
    } else {
        Some(false)
    }
}

/// Whether a surface fact proves face authentication is wired on a cleanly
/// readable UTF-8 stack. Keyring-only lines (fingerprint wallet handoff),
/// reseal-only lines, and lossy non-UTF-8 reads never count as confirmed face
/// wiring (R2-DIAG-BUG-004).
fn is_readable_face_wired(fact: &SurfaceFact) -> bool {
    fact.read_state == SurfaceReadState::Readable
        && fact.present
        && fact.wired
        && matches!(fact.mode, Some("face-first" | "on-demand" | "verify"))
}

/// Active login greeter wiring resolved from one [`LoginManagerFact`] and one
/// [`SurfaceFact`] slice, keeping unreadable/non-UTF-8 stacks, unrecognized
/// display managers, and absent managers distinct from confirmed unwired stacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ActiveLoginWiring {
    /// Active greeter stack is cleanly readable UTF-8 with an active face rule.
    Wired { service: String, mode: &'static str },
    /// Active greeter stack is cleanly readable UTF-8 (or confirmed absent)
    /// without a face rule (unwired, reseal-only, or fingerprint keyring-only).
    NotWired {
        service: String,
        present: bool,
        mode: Option<&'static str>,
    },
    /// Active greeter exists on disk (or dangling override) but could not be
    /// read cleanly as UTF-8. Never suggest `--apply` or reconcile on uncertainty.
    Unreadable {
        service: String,
        read_state: SurfaceReadState,
    },
    /// Active display manager was identified, but irlume has no wiring recipe.
    UnrecognizedManager { dm: String },
    /// No active display manager could be identified. Reports greeter and lock
    /// surfaces separately so an unrelated lock or keyring-only line never
    /// passes active-greeter wiring.
    NoActiveManager {
        any_greeter_face_wired: Option<bool>,
        any_lock_face_wired: Option<bool>,
    },
}

/// Resolved lock-screen surface summary from one [`SurfaceFact`] slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LockSurfaceState {
    pub(crate) id: String,
    pub(crate) present: bool,
    pub(crate) read_state: SurfaceReadState,
    pub(crate) mode: Option<&'static str>,
}

/// Shared active-surface decision consumed by `irlume setup` (step 6 + final
/// summary), `irlume doctor`, and `irlume login status` (R2-DIAG-BUG-004,
/// R2-DIAG-BUG-005, R2-DIAG-IMP-003).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActiveSurfaceDecision {
    pub(crate) active_dm: Option<String>,
    pub(crate) active_greeter: ActiveLoginWiring,
    pub(crate) lock_surface: Option<LockSurfaceState>,
    pub(crate) remote_seat_blocked: Option<(String, String)>,
    pub(crate) nixos: bool,
    pub(crate) rgb_only_tier: bool,
    pub(crate) face_disabled_method: bool,
    /// Whether `sudo irlume login enable --apply` is applicable for this host
    /// and active surface state. False on NixOS, remote-seat exclusion,
    /// unrecognized display manager, or unreadable/non-UTF-8 active stacks.
    pub(crate) apply_permitted: bool,
    /// True only when COSMIC is the active login manager (or active wired
    /// surface when no manager is identified); never inferred from a dormant
    /// `cosmic-greeter` file beside another active display manager.
    pub(crate) active_is_cosmic: bool,
}

/// Plain trigger explanation for a surface role and wiring mode (R2-DIAG-IMP-003).
pub(crate) fn trigger_hint_for_surface(
    service_id: &str,
    role: &str,
    mode: Option<&str>,
) -> &'static str {
    match mode {
        Some("on-demand") if service_id == "cosmic-greeter" => {
            "COSMIC on-demand -> type hidden `yes` (typing your password uses password sign-in)"
        }
        Some("on-demand") => {
            "on-demand -> leave the password empty and press Enter (typing a password never starts the camera)"
        }
        Some("face-first") => {
            "face-first -> scans automatically at the prompt (typing your password uses password sign-in)"
        }
        Some("keyring") => "keyring-only (fingerprint wallet unlock; no face rule)",
        Some("verify") if role == ROLE_LOCK => "lock verify -> face verification at unlock prompt",
        Some("verify") => "verify -> type hidden `yes` (unless hands-free is enabled)",
        _ => "no face rule (password sign-in)",
    }
}

/// Resolve the active login surface wiring from one [`LoginManagerFact`] and
/// one [`SurfaceFact`] slice (R2-DIAG-BUG-004).
pub(crate) fn active_login_wiring(
    manager: &LoginManagerFact,
    facts: &[SurfaceFact],
) -> ActiveLoginWiring {
    match manager.name.as_deref() {
        Some(dm) if !manager.recognized => {
            ActiveLoginWiring::UnrecognizedManager { dm: dm.to_owned() }
        }
        Some(_) => {
            let Some(&primary) = manager.services.first() else {
                return ActiveLoginWiring::UnrecognizedManager {
                    dm: manager.name.clone().unwrap_or_default(),
                };
            };
            if let Some(fact) = facts
                .iter()
                .find(|f| f.role == ROLE_LOGIN && f.id == primary)
            {
                return match fact.read_state {
                    SurfaceReadState::Unreadable | SurfaceReadState::NonUtf8 => {
                        ActiveLoginWiring::Unreadable {
                            service: primary.to_owned(),
                            read_state: fact.read_state,
                        }
                    }
                    SurfaceReadState::Readable if is_readable_face_wired(fact) => {
                        ActiveLoginWiring::Wired {
                            service: primary.to_owned(),
                            mode: fact.mode.unwrap_or("verify"),
                        }
                    }
                    SurfaceReadState::Readable => ActiveLoginWiring::NotWired {
                        service: primary.to_owned(),
                        present: fact.present,
                        mode: fact.mode,
                    },
                };
            }
            ActiveLoginWiring::NotWired {
                service: primary.to_owned(),
                present: false,
                mode: None,
            }
        }
        None => {
            let eval_role = |role: &str| {
                if facts
                    .iter()
                    .any(|f| f.role == role && is_readable_face_wired(f))
                {
                    Some(true)
                } else if facts
                    .iter()
                    .any(|f| f.role == role && f.read_state != SurfaceReadState::Readable)
                {
                    None
                } else {
                    Some(false)
                }
            };
            ActiveLoginWiring::NoActiveManager {
                any_greeter_face_wired: eval_role(ROLE_LOGIN),
                any_lock_face_wired: eval_role(ROLE_LOCK),
            }
        }
    }
}

/// Compute the shared active-surface decision from one observation pass.
pub(crate) fn active_surface_decision(
    nixos: bool,
    manager: &LoginManagerFact,
    facts: &[SurfaceFact],
    remote_seat_blocked: Option<(String, String)>,
    rgb_only_tier: bool,
    face_disabled_method: bool,
) -> ActiveSurfaceDecision {
    let active_greeter = active_login_wiring(manager, facts);
    let lock_surface = facts
        .iter()
        .find(|f| f.role == ROLE_LOCK)
        .map(|f| LockSurfaceState {
            id: f.id.to_owned(),
            present: f.present,
            read_state: f.read_state,
            mode: f.mode,
        });
    let lock_unreadable = lock_surface
        .as_ref()
        .is_some_and(|l| l.read_state != SurfaceReadState::Readable);
    let greeter_uncertain = matches!(
        active_greeter,
        ActiveLoginWiring::UnrecognizedManager { .. }
            | ActiveLoginWiring::Unreadable { .. }
            | ActiveLoginWiring::NoActiveManager {
                any_greeter_face_wired: None,
                ..
            }
    );
    let apply_permitted = !(nixos
        || remote_seat_blocked.is_some()
        || greeter_uncertain
        || (rgb_only_tier && lock_unreadable));
    let active_is_cosmic = match manager.name.as_deref() {
        Some(dm) => {
            dm.eq_ignore_ascii_case("cosmic-greeter")
                || manager.services.contains(&"cosmic-greeter")
        }
        None => facts
            .iter()
            .any(|f| f.id == "cosmic-greeter" && is_readable_face_wired(f)),
    };
    ActiveSurfaceDecision {
        active_dm: manager.name.clone(),
        active_greeter,
        lock_surface,
        remote_seat_blocked,
        nixos,
        rgb_only_tier,
        face_disabled_method,
        apply_permitted,
        active_is_cosmic,
    }
}

/// Testable core for doctor's `login-wiring` check: resolves `primary` from
/// `facts` (falling back to any readable face-wired greeter when `primary` is
/// `None`).
#[cfg(test)]
fn active_login_wired_from_facts(primary: Option<&str>, facts: &[SurfaceFact]) -> bool {
    let manager = match primary {
        Some(name) if name != "(unknown)" => LoginManagerFact {
            name: Some(name.to_owned()),
            recognized: true,
            services: vec![match name {
                "sddm" => "sddm",
                "gdm-password" => "gdm-password",
                "lightdm" => "lightdm",
                "plasmalogin" => "plasmalogin",
                "cosmic-greeter" => "cosmic-greeter",
                "greetd" => "greetd",
                _ => "sddm",
            }],
        },
        _ => LoginManagerFact {
            name: None,
            recognized: false,
            services: Vec::new(),
        },
    };
    matches!(
        active_login_wiring(&manager, facts),
        ActiveLoginWiring::Wired { .. }
            | ActiveLoginWiring::NoActiveManager {
                any_greeter_face_wired: Some(true),
                ..
            }
    )
}

/// Name HOW face fires on a wired service, from its content. Pure: the same
/// decision feeds the human report, `login status --json`, and the TUI.
/// `verify` is the plain consent line (sudo, polkit, and the Omarchy lock,
/// whose polkit-recipe line carries no `unseal`); a keyring-only line is the
/// fingerprint unlock rather than face at all, and locks never carry one.
pub(super) fn wiring_mode(role: &str, content: &str) -> Option<&'static str> {
    let (mut unseal, mut on_demand_only, mut keyring, mut verify) = (false, true, false, false);
    for rule in content.lines().filter_map(irlume_rule) {
        if rule.phase != "auth" {
            continue;
        }
        // Match the auth handler's order: keyring is a landing marker, and
        // reseal only stashes the password, even with other mode arguments.
        if rule.args.contains(&"keyring") {
            keyring = true;
        } else if rule.args.contains(&"reseal") {
            continue;
        } else if rule.args.contains(&"unseal") {
            unseal = true;
            // Match pam_irlume's active_probe predicate (`unseal && !wait &&
            // !facefirst`): every unseal rule without `facefirst` or `wait`
            // runs the interactive on-demand probe (even without an explicit
            // `ondemand` token, e.g. `unseal defer_wallet`).
            on_demand_only &= !rule.args.contains(&"facefirst") && !rule.args.contains(&"wait");
        } else {
            verify = true;
        }
    }
    if unseal {
        if role == ROLE_SUDO || role == ROLE_POLKIT {
            Some("verify")
        } else if on_demand_only {
            Some("on-demand")
        } else {
            Some("face-first")
        }
    } else if verify && matches!(role, ROLE_LOCK | ROLE_SUDO | ROLE_POLKIT) {
        // A separate keyring landing marker does not replace face verification.
        Some("verify")
    } else if keyring {
        Some("keyring")
    } else {
        verify.then_some("verify")
    }
}

/// Every surface irlume can wire, present or not, in the order the human report
/// prints them. Absent services are kept in the list with `present: false`: a
/// consumer must be able to read an id it knows and cannot find as "this engine
/// does not wire that service" rather than as "not wired here".
pub(crate) fn surface_facts() -> Vec<SurfaceFact> {
    surface_facts_with(
        irlume_common::platform::omarchy_present(),
        std::path::Path::new("/etc/pam.d/cinnamon-screensaver").exists(),
    )
}

/// Testable core of [`surface_facts`]: the lock row follows the SAME dynamic
/// lock surface the wiring uses, so what `login status` reports can never
/// drift from what `login enable` wires (#584/#585 made the lock surface
/// environment-aware; the report had kept the static KDE row, which is why
/// no desktop ever saw its lock listed).
fn surface_facts_with(omarchy: bool, cinnamon: bool) -> Vec<SurfaceFact> {
    let mut out: Vec<SurfaceFact> = GREETERS
        .iter()
        .map(|s| surface_fact(s.etc, s.vendor, ROLE_LOGIN))
        .chain(
            FP_GREETERS
                .iter()
                .map(|s| surface_fact(s.etc, s.vendor, ROLE_LOGIN_FP)),
        )
        .collect();
    let (lock_svc, _) = lock_surface_for(omarchy, cinnamon);
    out.push(surface_fact(lock_svc.etc, lock_svc.vendor, ROLE_LOCK));
    out.push(surface_fact(SUDO.etc, SUDO.vendor, ROLE_SUDO));
    out.push(surface_fact(POLKIT.etc, POLKIT.vendor, ROLE_POLKIT));
    out
}

/// Print a warning for every wired greeter that releases the login password
/// with nothing downstream to open the wallet. Advisory only: it never changes
/// a stack and never fails a command, because a missing wallet module is the
/// user's package/desktop choice, not a broken irlume wiring.
/// One wired greeter whose released password nothing turns into an open
/// wallet: either a module read it with no session half (`auth_only`), or no
/// keyring module reads it at all (`auth_only: None`).
#[derive(Clone, Copy)]
pub(crate) struct HandoffWarning {
    /// The `/etc/pam.d` path of the affected greeter.
    pub(crate) service: &'static str,
    /// The module holding only the auth half, when one does.
    pub(crate) auth_only: Option<&'static str>,
}

/// The keyring hand-off findings as DATA, shared by the printed report below
/// and the TUI's PAM screen. Reads each greeter's effective source through the
/// bounded nonblocking reader so a FIFO or special file never hangs `login
/// status` or `doctor`, and vendor-only services are observed consistently.
pub(crate) fn keyring_handoff_warnings() -> Vec<HandoffWarning> {
    GREETERS
        .iter()
        .filter_map(|s| keyring_handoff_warning_from_sources(s.etc, s.etc, s.vendor))
        .collect()
}

fn keyring_handoff_warning_from_sources(
    service_etc: &'static str,
    etc: &str,
    vendor: Option<&str>,
) -> Option<HandoffWarning> {
    let resolved = vendor.map(super::resolve_vendor_path);
    let bytes = read_surface_source(etc)
        .or_else(|| resolved.as_deref().and_then(read_surface_source))?
        .ok()?;
    let content = String::from_utf8(bytes).ok()?;
    if !content_has_module(&content) {
        return None;
    }
    let handoff = keyring_handoff(&content, service_name(service_etc))?;
    // A single complete module is enough: the wallet opens. Only when none
    // is complete does the stack need explaining.
    if handoff.complete.is_some() {
        return None;
    }
    Some(HandoffWarning {
        service: service_etc,
        auth_only: handoff.auth_only.first().copied(),
    })
}

pub(super) fn report_keyring_handoff() {
    for w in keyring_handoff_warnings() {
        match w.auth_only {
            Some(m) => println!(
                "  ⚠ {}: {m} reads the released password but has no session line, so the\n     \
                 wallet daemon is never started with the key. Your wallet will still prompt.",
                w.service
            ),
            None => println!(
                "  ⚠ {}: a face or fingerprint login releases your login password, but no\n     \
                 keyring module reads it afterwards, so KWallet/the login keyring will\n     \
                 still prompt. Install kwallet-pam (KDE), or gnome-keyring or pam_oo7\n     \
                 (GNOME); if it is already installed, its auth line must sit BELOW the\n     \
                 pam_irlume line.",
                w.service
            ),
        }
    }
}

/// The active login manager and the PAM services it consults.
pub(crate) struct LoginManagerFact {
    /// `None` when no login manager could be found at all: a headless host. A
    /// greeter that registers no `display-manager.service` is still found when
    /// it is one of [`WANTS_ONLY_DMS`]. Not the same as "no face login".
    pub(crate) name: Option<String>,
    /// Whether irlume can wire face login here. False covers both a login
    /// manager it has no mapping for and one whose mapped service it has no
    /// recipe for; either way `login enable` cannot target it.
    pub(crate) recognized: bool,
    /// The greeter service, plus the separate fingerprint service on the login
    /// managers that have one (GDM). Empty when unrecognized.
    pub(crate) services: Vec<&'static str>,
}

pub(crate) fn login_manager_fact() -> LoginManagerFact {
    let Some(dm) = active_display_manager() else {
        return LoginManagerFact {
            name: None,
            recognized: false,
            services: Vec::new(),
        };
    };
    let (greeter, fp) = dm_pam_services(&dm);
    // Named is not the same as wirable, so a service irlume cannot write must
    // not be published as one it consults.
    let recognized = dm_wirable(&dm);
    LoginManagerFact {
        name: Some(dm),
        recognized,
        services: if recognized {
            std::iter::once(greeter).chain(fp).collect()
        } else {
            Vec::new()
        },
    }
}

/// Structured wiring status returned to the TUI from a single `surface_facts`
/// pass: `(label, present, wired)` rows plus each row's observed PAM wiring
/// mode (`face-first`, `on-demand`, `keyring`, `verify`, or `None`) and read
/// state so callers never collapse unreadable stacks into "not wired".
pub(crate) struct TuiStatusReport {
    pub(crate) rows: Vec<(String, bool, bool)>,
    pub(crate) modes: Vec<Option<&'static str>>,
    pub(crate) read_states: Vec<SurfaceReadState>,
}

fn status_report_from_facts(facts: &[SurfaceFact]) -> TuiStatusReport {
    let rows = status_rows(facts);
    let modes = facts.iter().map(|f| f.mode).collect();
    let read_states = facts.iter().map(|f| f.read_state).collect();
    TuiStatusReport {
        rows,
        modes,
        read_states,
    }
}

/// Structured wiring status for the TUI: `(label, present, wired)` per
/// service alongside each surface's observed PAM wiring mode (`face-first`,
/// `on-demand`, `keyring`, `verify`, or `None`) and read state. Derived from
/// one pass over the same surface facts `status()` prints, lock surface
/// included (the same dynamic chooser the wiring uses, #587's lesson), so a
/// greeter holding only irlume's reseal lines reads not wired in both.
pub(crate) fn status_report_with_modes() -> TuiStatusReport {
    let facts = surface_facts_with(
        irlume_common::platform::omarchy_present(),
        std::path::Path::new("/etc/pam.d/cinnamon-screensaver").exists(),
    );
    status_report_from_facts(&facts)
}

/// Testable core of [`status_report_with_modes`], so the TUI row test can pin
/// the KDE fallback without reading the host filesystem (the live call reads
/// `/usr/share/omarchy` and `/etc/pam.d/cinnamon-screensaver`, which
/// would fail the exact-label assertion on an Omarchy or Cinnamon box,
/// including the self-hosted hardware-suite runner).
#[cfg(test)]
pub(super) fn status_report_for(omarchy: bool, cinnamon: bool) -> Vec<(String, bool, bool)> {
    status_rows(&surface_facts_with(omarchy, cinnamon))
}

/// The TUI's `(label, present, wired)` rows for `facts`, in their order.
fn status_rows(facts: &[SurfaceFact]) -> Vec<(String, bool, bool)> {
    facts
        .iter()
        .map(|f| {
            let label = if f.role == ROLE_POLKIT {
                "polkit (apps)".to_string()
            } else {
                label_of(f.path)
            };
            (label, f.present, f.wired)
        })
        .collect()
}

/// The line `status` prints when the stock Omarchy lock lane is yielded to
/// the dedicated face lane (#607). Without it, the stock row's "not wired"
/// reads as broken rather than deliberate. Pure so the wording is pinned.
pub(super) fn yield_notice_for(omarchy: bool, face_lane_present: bool) -> Option<String> {
    (omarchy && face_lane_present).then(|| {
        format!(
            "  omarchy: face-on-lock is yielded to the dedicated lane ({})",
            super::OMARCHY_FACE_LANE
        )
    })
}

/// Active greeter and lock trigger summary lines for `irlume login status` and
/// human `irlume doctor` (R2-DIAG-IMP-003).
pub(crate) fn active_surface_trigger_lines(decision: &ActiveSurfaceDecision) -> Vec<String> {
    let mut lines = Vec::new();
    match &decision.active_greeter {
        ActiveLoginWiring::Wired { service, mode } => {
            lines.push(format!(
                "  active login surface: {service} ({})",
                trigger_hint_for_surface(service, ROLE_LOGIN, Some(mode))
            ));
        }
        ActiveLoginWiring::NotWired {
            service,
            present,
            mode,
        } => {
            if let Some((dm, why)) = &decision.remote_seat_blocked {
                lines.push(format!(
                    "  active login surface: {service} (excluded on {dm}: {why}; password sign-in only)"
                ));
            } else if *mode == Some("keyring") {
                lines.push(format!(
                    "  active login surface: {service} ({})",
                    trigger_hint_for_surface(service, ROLE_LOGIN, *mode)
                ));
            } else if !present {
                lines.push(format!(
                    "  active login surface: {service} (PAM file absent; password sign-in)"
                ));
            } else {
                lines.push(format!(
                    "  active login surface: {service} (not wired; password sign-in)"
                ));
            }
        }
        ActiveLoginWiring::Unreadable {
            service,
            read_state,
        } => {
            let reason = match read_state {
                SurfaceReadState::Unreadable => "unreadable",
                SurfaceReadState::NonUtf8 => "non-UTF-8",
                SurfaceReadState::Readable => "readable",
            };
            lines.push(format!(
                "  active login surface: {service} ({reason}; cannot verify wiring or trigger)"
            ));
        }
        ActiveLoginWiring::UnrecognizedManager { dm } => {
            lines.push(format!(
                "  active login surface: {dm} (no PAM wiring recipe; password sign-in only)"
            ));
        }
        ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired,
            ..
        } => {
            let summary = match any_greeter_face_wired {
                Some(true) => "not identified (a greeter stack is wired)",
                Some(false) => "not identified (no wired greeter found)",
                None => "not identified (at least one greeter stack is unreadable)",
            };
            lines.push(format!("  active login surface: {summary}"));
        }
    }
    if let Some(lock) = &decision.lock_surface {
        if lock.present {
            let lock_state = match lock.read_state {
                SurfaceReadState::Unreadable => "unreadable (cannot verify wiring)".to_owned(),
                SurfaceReadState::NonUtf8 => "non-UTF-8 (cannot verify cleanly)".to_owned(),
                SurfaceReadState::Readable => {
                    trigger_hint_for_surface(&lock.id, ROLE_LOCK, lock.mode).to_owned()
                }
            };
            lines.push(format!("  lock surface: {} ({lock_state})", lock.id));
        }
    }
    if decision.face_disabled_method {
        lines.push("  auth method note: face unlock is currently disabled by policy (fingerprint/password only)".into());
    } else if decision.rgb_only_tier {
        lines.push("  sensor tier note: RGB-only tier applies to eligible live-session lock screens only; cold login uses password (or fingerprint if configured)".into());
    }
    lines
}

/// Human-readable status label for one row of `irlume login status`.
fn status_label(fact: &SurfaceFact) -> &'static str {
    match fact.read_state {
        SurfaceReadState::Unreadable => "⚠ unreadable (cannot verify wiring)",
        SurfaceReadState::NonUtf8 => match (fact.wired, fact.mode) {
            (true, Some("on-demand")) => "⚠ wired (non-UTF-8; face on-demand)",
            (true, Some("face-first")) => "⚠ wired (non-UTF-8; face-first)",
            (true, _) => "⚠ wired (non-UTF-8)",
            (false, _) => "⚠ unreadable (non-UTF-8; cannot verify cleanly)",
        },
        SurfaceReadState::Readable => match (fact.role, fact.mode) {
            (ROLE_SUDO, Some(_)) => "● wired (sudo)",
            (ROLE_SUDO, None) => "○ not wired (sudo)",
            (ROLE_POLKIT, Some(_)) => "● wired (polkit app prompts)",
            (ROLE_POLKIT, None) => "○ not wired (polkit app prompts)",
            (_, None) => "○ not wired",
            (_, Some("on-demand")) => "● wired (face on-demand)",
            (_, Some("face-first")) => "● wired (face-first)",
            (_, Some("verify")) => "● wired (face verify)",
            (_, Some("keyring")) => "● wired (keyring-only; no face rule)",
            (_, Some(_)) => "● wired",
        },
    }
}

pub(super) fn status() -> ExitCode {
    println!("[login] wiring status (face auth in PAM):");
    let manager = login_manager_fact();
    if let Some(dm) = manager.name.as_deref() {
        let (greeter, fp) = dm_pam_services(dm);
        match fp {
            Some(fp) => println!("  active login manager: {dm}  (uses {greeter} + {fp})"),
            None => println!("  active login manager: {dm}  (uses {greeter})"),
        }
    }
    let facts = surface_facts();
    let tui_view = status_report_from_facts(&facts);
    let mut ondemand_hints = std::collections::BTreeSet::new();
    for f in &facts {
        if !f.present {
            continue;
        }
        if matches!(
            (f.read_state, f.wired, f.mode),
            (SurfaceReadState::Readable, _, Some("on-demand"))
                | (SurfaceReadState::NonUtf8, true, Some("on-demand"))
        ) && !matches!(f.role, ROLE_SUDO | ROLE_POLKIT)
        {
            ondemand_hints.insert(ondemand_hint(f.path));
        }
        println!("  {:<34} {}", f.path, status_label(f));
    }
    for hint in ondemand_hints {
        println!("  on-demand: {hint}");
    }
    let decision = active_surface_decision(
        crate::nixos::host_is_nixos(),
        &manager,
        &facts,
        active_dm_face_blocked(),
        false,
        irlume_core::policy::method().face_disabled(),
    );
    for line in active_surface_trigger_lines(&decision) {
        println!("{line}");
    }
    // #607: say WHY the stock Omarchy lock row shows not wired when the
    // dedicated lane owns face-on-lock.
    if let Some(line) = yield_notice_for(
        irlume_common::platform::omarchy_present(),
        std::path::Path::new(super::OMARCHY_FACE_LANE).exists(),
    ) {
        println!("{line}");
    }
    // An irlume-created override that is out of step with its vendor copy, or
    // kept with an administrator's lines: the same facts doctor's
    // `login-overrides` check reports.
    for line in override_notes(&override_reports()) {
        println!("{line}");
    }
    // A greeter can be correctly wired and still leave the wallet locked, so
    // this is reported next to the wiring rather than left to `doctor`: it is
    // the difference between "face logs me in" and "face logs me in AND my
    // wallet is open", which is what the keyring path exists for.
    report_keyring_handoff();
    println!(
        "[login] SELinux module: {}",
        match selinux_module_state() {
            SelinuxModuleState::NotPresent => "not applicable (SELinux not enabled)",
            SelinuxModuleState::Loaded => "loaded",
            SelinuxModuleState::NotLoaded => "not loaded",
            SelinuxModuleState::NeedsRoot => "unknown (run as root to check)",
            SelinuxModuleState::Unknown => "unknown (semodule query failed)",
        }
    );
    let any_unreadable = tui_view
        .read_states
        .iter()
        .any(|state| *state != SurfaceReadState::Readable);
    // face-sudo alone does not make the login screen work, so it does not
    // silence the "enable with" hint. Never suggest `login enable --apply` when
    // the active surface is excluded, unrecognized, or unreadable.
    if !any_login_wired(&facts) {
        if decision.nixos {
            println!("{}", enable_hint(true));
        } else if decision.apply_permitted && !any_unreadable {
            println!("{}", enable_hint(false));
        }
    }
    ExitCode::SUCCESS
}

/// The `login status` lines for overrides that need attention, named by path
/// like the rows above them. Pure, so the wording is pinned without a machine
/// that has any.
pub(super) fn override_notes(reports: &[OverrideReport]) -> Vec<String> {
    reports
        .iter()
        .map(|r| {
            let glyph = match r.level {
                overrides::Level::Warn => "⚠",
                _ => "·",
            };
            format!("  {glyph} {}: {}", r.path, r.note)
        })
        .collect()
}

/// The closing hint of `login status` when no login surface is wired. On
/// NixOS `irlume login enable` refuses, so it names the module instead.
fn enable_hint(nixos: bool) -> String {
    if nixos {
        format!("  → {}", crate::nixos::PAM_POINTER)
    } else {
        "  → enable with:  sudo irlume login enable --apply   (add --with-sudo for face-sudo, \
         --with-polkit for app prompts like Bitwarden)"
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PamReadFixture(std::path::PathBuf);

    impl Drop for PamReadFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pam_read_fixture(name: &str) -> (PamReadFixture, String, String) {
        let root = std::env::temp_dir().join(format!(
            "irlume-pam-read-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir(&root).unwrap();
        let etc = root.join("override").to_str().unwrap().to_owned();
        let vendor = root.join("vendor").to_str().unwrap().to_owned();
        (PamReadFixture(root), etc, vendor)
    }

    #[test]
    fn vendor_pam_read_uses_the_existing_stack_without_an_override() {
        let (_fixture, etc, vendor) = pam_read_fixture("vendor-only");
        for (contents, expected) in [
            ("auth sufficient pam_irlume.so unseal\n", Some(true)),
            ("auth required pam_unix.so\n", Some(false)),
        ] {
            std::fs::write(&vendor, contents).unwrap();
            let fact =
                surface_fact_from_sources("/etc/pam.d/test", ROLE_LOGIN, &etc, Some(&vendor));
            assert!(fact.present && fact.readable);
            assert_eq!(any_face_login_wired(&[fact]), expected);
        }
        assert!(
            !std::path::Path::new(&etc).exists(),
            "reporting never writes an override"
        );
    }

    #[test]
    fn vendor_pam_read_prefers_an_existing_override() {
        let (_fixture, etc, vendor) = pam_read_fixture("override");
        std::fs::write(&vendor, "auth sufficient pam_irlume.so unseal\n").unwrap();
        std::fs::write(&etc, "auth required pam_unix.so\n").unwrap();
        let fact = surface_fact_from_sources("/etc/pam.d/test", ROLE_LOGIN, &etc, Some(&vendor));
        assert!(fact.present && fact.readable);
        assert_eq!(any_face_login_wired(&[fact]), Some(false));
    }

    #[test]
    fn vendor_pam_read_does_not_hide_an_unreadable_override() {
        let (_fixture, etc, vendor) = pam_read_fixture("unreadable");
        std::fs::write(&vendor, "auth sufficient pam_irlume.so unseal\n").unwrap();
        std::fs::create_dir(&etc).unwrap();
        let fact = surface_fact_from_sources("/etc/pam.d/test", ROLE_LOGIN, &etc, Some(&vendor));
        assert!(fact.present && !fact.readable);
        assert_eq!(any_face_login_wired(&[fact]), None);
    }

    #[test]
    fn vendor_pam_read_does_not_hide_a_dangling_override() {
        let (_fixture, etc, vendor) = pam_read_fixture("dangling");
        std::fs::write(&vendor, "auth sufficient pam_irlume.so unseal\n").unwrap();
        std::os::unix::fs::symlink("missing-target", &etc).unwrap();
        let fact = surface_fact_from_sources("/etc/pam.d/test", ROLE_LOGIN, &etc, Some(&vendor));
        assert!(!fact.readable);
        assert_eq!(any_face_login_wired(&[fact]), None);
    }

    #[test]
    fn vendor_pam_read_absent_sources_are_known_unwired() {
        let (_fixture, etc, vendor) = pam_read_fixture("absent");
        let fact = surface_fact_from_sources("/etc/pam.d/test", ROLE_LOGIN, &etc, Some(&vendor));
        assert!(!fact.present && fact.readable);
        assert_eq!(any_face_login_wired(&[fact]), Some(false));
    }

    #[test]
    fn vendor_pam_read_preserves_an_unreadable_vendor_as_unknown() {
        let (_fixture, etc, vendor) = pam_read_fixture("unreadable-vendor");
        std::fs::create_dir(&vendor).unwrap();
        let fact = surface_fact_from_sources("/etc/pam.d/test", ROLE_LOGIN, &etc, Some(&vendor));
        assert!(fact.present && !fact.readable);
        assert_eq!(any_face_login_wired(&[fact]), None);
    }

    /// With nothing wired, `login status` names the command that wires a
    /// login surface, except on NixOS, where that command refuses and the
    /// hint names the module and docs/user/NIXOS.md.
    #[test]
    fn the_enable_hint_names_the_module_on_nixos() {
        let hint = enable_hint(false);
        assert!(hint.contains("sudo irlume login enable --apply"), "{hint}");
        let hint = enable_hint(true);
        assert!(
            hint.contains("services.irlume.pam.services") && hint.contains("docs/user/NIXOS.md"),
            "{hint}"
        );
        assert!(!hint.contains("irlume login enable"), "{hint}");
    }

    /// #607: the yield notice exists exactly when both lane facts hold, and a
    /// non-Omarchy host never sees it.
    #[test]
    fn yield_notice_names_the_dedicated_lane_only_when_yielding() {
        assert!(yield_notice_for(true, true).is_some());
        assert!(yield_notice_for(false, true).is_none());
        assert!(yield_notice_for(true, false).is_none());
        let line = yield_notice_for(true, true).unwrap();
        assert!(
            line.contains("omarchy-lock-face"),
            "must name the dedicated lane: {line}"
        );
        assert!(
            line.contains("yielded"),
            "must say what state the stock row is in: {line}"
        );
    }

    /// #584/#585 made the lock surface environment-aware; the status report
    /// must follow the SAME surface the wiring writes, or `login status`
    /// silently omits a wired lock (which is exactly what shipped: no desktop
    /// ever saw a lock row). The lock row's path tracks the chosen surface,
    /// including the Omarchy-beats-Cinnamon precedence.
    #[test]
    fn wiring_mode_names_each_shape_correctly() {
        // The Omarchy lock's polkit-recipe line: a consent keyword, not
        // keyring, not on-demand.
        let omarchy_lock = "auth       [success=done new_authtok_reqd=done abort=die default=ignore]   pam_irlume.so\n@include common-auth\n";
        assert_eq!(wiring_mode(ROLE_LOCK, omarchy_lock), Some("verify"));
        // The KDE/Cinnamon on-demand line.
        let ondemand =
            "auth       sufficient   pam_irlume.so unseal ondemand\n@include common-auth\n";
        assert_eq!(wiring_mode(ROLE_LOCK, ondemand), Some("on-demand"));
        // A keyring-only line on a greeter is the fingerprint unlock
        // (stanzas.rs KEYRING_UNSEAL's exact shape, no `unseal` token).
        let keyring = "auth       optional                     pam_irlume.so keyring\n";
        assert_eq!(wiring_mode(ROLE_LOGIN_FP, keyring), Some("keyring"));
        // Nothing wired says nothing.
        assert_eq!(wiring_mode(ROLE_LOCK, "#%PAM-1.0\n"), None);
    }

    /// The mode is read from the arguments of irlume's own rules. Another
    /// module's arguments or a comment naming pam_irlume.so, `unseal` or
    /// `ondemand` neither makes a surface wired nor changes its mode.
    #[test]
    fn wiring_mode_reads_only_irlume_rules() {
        let exec = "auth required pam_exec.so /usr/local/libexec/check-pam_irlume.so unseal\n";
        assert_eq!(wiring_mode(ROLE_LOGIN, exec), None);
        let keyring = format!(
            "auth optional pam_irlume.so keyring\n{exec}# unseal ondemand once face is enrolled\n"
        );
        assert_eq!(wiring_mode(ROLE_LOGIN_FP, &keyring), Some("keyring"));
        let facefirst = "auth [success=1 default=ignore] pam_irlume.so unseal facefirst\n\
             auth optional pam_exec.so /usr/local/bin/log ondemand\n";
        assert_eq!(wiring_mode(ROLE_LOGIN, facefirst), Some("face-first"));
    }

    #[test]
    fn wiring_mode_ignores_non_authentication_rules() {
        for role in [ROLE_LOGIN, ROLE_LOGIN_FP, ROLE_LOCK, ROLE_SUDO, ROLE_POLKIT] {
            for phase in ["account", "password", "session"] {
                for args in ["", "unseal", "unseal ondemand", "keyring", "reseal"] {
                    let content = format!("{phase} optional pam_irlume.so {args}\n");
                    let fact = surface_fact_from("/etc/pam.d/example", role, true, &content);
                    assert!(!fact.wired, "{role}: {content} => {:?}", fact.mode);
                    assert_eq!(fact.mode, None, "{role}: {content}");
                }
            }
        }
    }

    #[test]
    fn wiring_mode_ignores_reseal_only_rules_on_every_role() {
        let content = "auth optional pam_irlume.so reseal\n\
                       session optional pam_irlume.so reseal\n";
        for role in [ROLE_LOGIN, ROLE_LOGIN_FP, ROLE_LOCK, ROLE_SUDO, ROLE_POLKIT] {
            assert_eq!(wiring_mode(role, content), None, "{role}");
        }
    }

    #[test]
    fn wiring_mode_keeps_options_on_their_authentication_rule() {
        let face = "auth sufficient pam_irlume.so unseal facefirst\n";
        for other in [
            "session optional pam_irlume.so reseal ondemand\n",
            "auth optional pam_irlume.so reseal ondemand\n",
            "auth optional pam_irlume.so wait ondemand\n",
        ] {
            assert_eq!(
                wiring_mode(ROLE_LOGIN, &format!("{face}{other}")),
                Some("face-first"),
                "{other}"
            );
        }
        let demand = "auth sufficient pam_irlume.so unseal ondemand\n";
        for content in [format!("{face}{demand}"), format!("{demand}{face}")] {
            assert_eq!(wiring_mode(ROLE_LOGIN, &content), Some("face-first"));
        }
    }

    #[test]
    fn wiring_mode_keeps_verification_beside_a_keyring_marker() {
        let verify = "auth sufficient pam_irlume.so\n";
        let keyring = "auth optional pam_irlume.so keyring\n";
        for role in [ROLE_LOCK, ROLE_SUDO, ROLE_POLKIT] {
            for content in [format!("{verify}{keyring}"), format!("{keyring}{verify}")] {
                assert_eq!(wiring_mode(role, &content), Some("verify"), "{role}");
            }
        }
    }

    #[test]
    fn wiring_mode_immediate_options_override_on_demand() {
        for args in ["unseal facefirst ondemand", "unseal wait ondemand"] {
            assert_eq!(
                wiring_mode(
                    ROLE_LOGIN,
                    &format!("auth sufficient pam_irlume.so {args}\n")
                ),
                Some("face-first"),
                "{args}"
            );
        }
    }

    #[test]
    fn wiring_mode_respects_authentication_handler_precedence() {
        for args in ["reseal unseal", "unseal reseal ondemand"] {
            assert_eq!(
                wiring_mode(ROLE_LOGIN, &format!("auth optional pam_irlume.so {args}\n")),
                None,
                "{args}"
            );
        }
        for args in ["keyring reseal", "keyring unseal ondemand"] {
            assert_eq!(
                wiring_mode(
                    ROLE_LOGIN_FP,
                    &format!("auth optional pam_irlume.so {args}\n")
                ),
                Some("keyring"),
                "{args}"
            );
        }
    }

    /// A greeter left with only irlume's reseal lines (a LightDM serving
    /// remote login screens, #866) authenticates nothing: the TUI's Login &
    /// Apps row and its login state read it as not wired, as `login status`
    /// does, although the module is in its stack. The same greeter with its
    /// face lines reads wired, and a wired sudo alone is not a wired login
    /// (#859).
    #[test]
    fn the_tui_reads_a_reseal_only_greeter_as_not_wired() {
        let base = "#%PAM-1.0\n@include common-auth\n@include common-account\n\
                    @include common-session\n";
        let (reseal_only, changed) = wire_greeter_impl(base, false, false, false);
        assert!(changed && content_has_module(&reseal_only), "{reseal_only}");
        let (face, changed) = wire_greeter_impl(base, true, false, false);
        assert!(changed, "{face}");
        let sudo = "auth sufficient pam_irlume.so\n@include common-auth\n";
        for (stack, wired) in [(reseal_only.as_str(), false), (face.as_str(), true)] {
            let facts = [
                surface_fact_from("/etc/pam.d/lightdm", ROLE_LOGIN, true, stack),
                surface_fact_from("/etc/pam.d/sudo", ROLE_SUDO, true, sudo),
            ];
            assert_eq!(any_login_wired(&facts), wired, "{stack}");
            assert_eq!(
                status_rows(&facts),
                vec![
                    ("lightdm".to_string(), true, wired),
                    ("sudo".to_string(), true, true)
                ],
                "{stack}"
            );
        }
    }

    #[test]
    fn coexistence_face_wiring_excludes_keyring_reseal_and_privileged_only_rules() {
        for (role, stack, face, login) in [
            (
                ROLE_LOGIN,
                "auth sufficient pam_irlume.so unseal",
                true,
                true,
            ),
            (
                ROLE_LOGIN,
                "auth sufficient pam_irlume.so unseal ondemand",
                true,
                true,
            ),
            (ROLE_LOCK, "auth sufficient pam_irlume.so", true, true),
            (
                ROLE_LOGIN_FP,
                "auth optional pam_irlume.so keyring",
                false,
                true,
            ),
            (
                ROLE_LOGIN,
                "auth optional pam_irlume.so reseal",
                false,
                false,
            ),
            (ROLE_SUDO, "auth sufficient pam_irlume.so", false, false),
            (ROLE_POLKIT, "auth sufficient pam_irlume.so", false, false),
            (
                ROLE_LOGIN,
                "session optional pam_irlume.so unseal",
                false,
                false,
            ),
            (
                ROLE_LOGIN,
                "auth required pam_unix.so # pam_irlume.so unseal",
                false,
                false,
            ),
        ] {
            let facts = [surface_fact_from("/etc/pam.d/test", role, true, stack)];
            assert_eq!(any_face_login_wired(&facts), Some(face), "{role}: {stack}");
            assert_eq!(any_login_wired(&facts), login, "{role}: {stack}");
        }
    }

    #[test]
    fn coexistence_face_wiring_requires_a_present_surface() {
        let facts = [surface_fact_from(
            "/etc/pam.d/test",
            ROLE_LOGIN,
            false,
            "auth sufficient pam_irlume.so unseal",
        )];
        assert_eq!(any_face_login_wired(&facts), Some(false));
    }

    #[test]
    fn coexistence_unreadable_surface_is_unknown_unless_another_proves_face_wiring() {
        // A directory exists but cannot be read as a PAM stack, even as root.
        let unreadable = surface_fact("/", None, ROLE_LOGIN);
        assert!(unreadable.present && !unreadable.readable);
        assert_eq!(any_face_login_wired(&[unreadable]), None);
        let face = surface_fact_from(
            "/etc/pam.d/test",
            ROLE_LOCK,
            true,
            "auth sufficient pam_irlume.so",
        );
        assert_eq!(
            any_face_login_wired(&[surface_fact("/", None, ROLE_LOGIN), face,]),
            Some(true)
        );
        // An unreadable privileged-only service is not evidence about login.
        assert_eq!(
            any_face_login_wired(&[surface_fact("/", None, ROLE_SUDO)]),
            Some(false)
        );
    }

    #[test]
    fn override_notes_name_the_file_and_mark_warnings() {
        let notes = override_notes(&[
            OverrideReport {
                service: "plasmalogin",
                path: "/etc/pam.d/plasmalogin",
                level: overrides::Level::Warn,
                note: "kept with lines irlume did not write".into(),
            },
            OverrideReport {
                service: "polkit-1",
                path: "/etc/pam.d/polkit-1",
                level: overrides::Level::Info,
                note: "matches its vendor copy".into(),
            },
        ]);
        assert_eq!(
            notes,
            vec![
                "  ⚠ /etc/pam.d/plasmalogin: kept with lines irlume did not write",
                "  · /etc/pam.d/polkit-1: matches its vendor copy",
            ]
        );
    }

    #[test]
    fn surface_facts_lock_row_follows_the_dynamic_lock_surface() {
        let lock_row = |omarchy: bool, cinnamon: bool| {
            surface_facts_with(omarchy, cinnamon)
                .into_iter()
                .find(|f| f.role == ROLE_LOCK)
                .expect("exactly one lock row")
        };
        assert_eq!(
            lock_row(true, true).id,
            "omarchy-lock-password",
            "omarchy wins when both signals exist"
        );
        assert_eq!(
            lock_row(false, true).id,
            "cinnamon-screensaver",
            "Cinnamon's lock is reported when its service file exists"
        );
        assert_eq!(
            lock_row(false, false).id,
            "kde",
            "KDE remains the default lock row"
        );
    }

    #[test]
    fn non_utf8_and_unreadable_pam_stacks_are_detected_and_reported_distinctly() {
        let (dir, _guard) = crate::testenv::scratch("non-utf8-pam");
        let stack = dir.join("sudo");
        let raw = b"# \xe4\xf6\xfc\nauth required pam_irlume.so\nauth required pam_unix.so\n";
        std::fs::write(&stack, raw).unwrap();

        assert!(files::bytes_have_module(raw));
        assert!(files::file_has_module_checked(&stack).unwrap());
        assert_eq!(path_has_module_fail_closed(&stack), Some(true));

        let stack_s = stack.to_string_lossy();
        let fact = surface_fact_from_sources("/etc/pam.d/sudo", ROLE_SUDO, &stack_s, None);
        assert!(fact.present);
        assert!(!fact.readable);
        assert!(fact.wired, "non-UTF-8 wired PAM stack must report wired");
        assert_eq!(fact.read_state, SurfaceReadState::NonUtf8);

        // Unreadable (directory in place of file) reports Unreadable and fails closed.
        let as_dir = dir.join("polkit-1");
        std::fs::create_dir(&as_dir).unwrap();
        assert_eq!(path_has_module_fail_closed(&as_dir), Some(true));
        let as_dir_s = as_dir.to_string_lossy();
        let dir_fact =
            surface_fact_from_sources("/etc/pam.d/polkit-1", ROLE_POLKIT, &as_dir_s, None);
        assert!(dir_fact.present);
        assert!(!dir_fact.readable);
        assert_eq!(dir_fact.read_state, SurfaceReadState::Unreadable);

        // Dangling symlink fails closed (returns Some(true)) in path_has_module_fail_closed.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("missing-target"), &dangling).unwrap();
        assert_eq!(path_has_module_fail_closed(&dangling), Some(true));
    }

    #[test]
    fn non_utf8_reseal_only_greeter_reports_not_wired_while_uninstall_fails_closed() {
        let (dir, _guard) = crate::testenv::scratch("non-utf8-reseal-greeter");
        let greeter = dir.join("lightdm");
        let raw = b"# \xe4\xf6\xfc remote_seats reseal-only greeter\n\
                    auth optional pam_irlume.so reseal\n\
                    session optional pam_irlume.so reseal\n\
                    @include common-auth\n";
        std::fs::write(&greeter, raw).unwrap();

        let greeter_s = greeter.to_string_lossy();
        let fact = surface_fact_from_sources("/etc/pam.d/lightdm", ROLE_LOGIN, &greeter_s, None);
        assert!(fact.present);
        assert!(!fact.readable);
        assert_eq!(fact.read_state, SurfaceReadState::NonUtf8);
        assert_eq!(fact.mode, None);
        assert!(
            !fact.wired,
            "reseal-only greeter with non-UTF-8 comment must report wired=false"
        );
        assert!(
            !any_login_wired(&[fact]),
            "login_wired_by_mode / any_login_wired must treat non-UTF-8 reseal-only greeter as not wired"
        );

        // Uninstall's fail-closed module check still detects `pam_irlume.so`
        // so it refuses to delete the shared object out from under PAM.
        assert!(files::bytes_have_module(raw));
        assert!(files::file_has_module_checked(&greeter).unwrap());
        assert_eq!(path_has_module_fail_closed(&greeter), Some(true));
    }

    #[test]
    fn wiring_mode_classifies_unseal_defer_wallet_and_bare_unseal_as_on_demand() {
        for stack in [
            "auth sufficient pam_irlume.so unseal\n",
            "auth [success=1 default=ignore] pam_irlume.so unseal defer_wallet\n",
            "auth [success=1 default=ignore] pam_irlume.so unseal ondemand defer_wallet\n",
        ] {
            assert_eq!(
                wiring_mode(ROLE_LOGIN, stack),
                Some("on-demand"),
                "PAM only probes immediately with `facefirst` or `wait`: {stack}"
            );
        }
        for stack in [
            "auth sufficient pam_irlume.so unseal facefirst\n",
            "auth sufficient pam_irlume.so unseal wait\n",
            "auth sufficient pam_irlume.so unseal wait defer_wallet\n",
        ] {
            assert_eq!(
                wiring_mode(ROLE_LOGIN, stack),
                Some("face-first"),
                "{stack}"
            );
        }
    }

    #[test]
    fn bounded_pam_reader_fails_closed_on_dangling_symlink_fifo_and_oversized_stack() {
        use std::os::unix::ffi::OsStrExt as _;
        let (dir, _guard) = crate::testenv::scratch("bounded-pam-reader");

        // Truly absent path returns Ok(None) and None from path_has_module_fail_closed.
        let absent = dir.join("absent-stack");
        assert!(files::read_pam_bytes_bounded(&absent).unwrap().is_none());
        assert_eq!(path_has_module_fail_closed(&absent), None);

        // Dangling symlink fails closed instead of pretending the stack is absent.
        let dangling = dir.join("dangling-stack");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
        assert!(files::read_pam_bytes_bounded(&dangling).is_err());
        assert_eq!(path_has_module_fail_closed(&dangling), Some(true));
        let dangling_s = dangling.to_string_lossy();
        let dangling_fact =
            surface_fact_from_sources("/etc/pam.d/sudo", ROLE_SUDO, &dangling_s, None);
        assert!(dangling_fact.present);
        assert!(!dangling_fact.readable);
        assert_eq!(dangling_fact.read_state, SurfaceReadState::Unreadable);

        // FIFO must fail closed immediately without blocking.
        let fifo = dir.join("fifo-stack");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in our scratch directory.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(files::read_pam_bytes_bounded(&fifo).is_err());
        assert_eq!(path_has_module_fail_closed(&fifo), Some(true));
        let fifo_s = fifo.to_string_lossy();
        let fifo_fact = surface_fact_from_sources("/etc/pam.d/sudo", ROLE_SUDO, &fifo_s, None);
        assert!(fifo_fact.present);
        assert!(!fifo_fact.readable);
        assert_eq!(fifo_fact.read_state, SurfaceReadState::Unreadable);

        // Oversized (> 64 KiB) PAM file fails closed instead of exhausting memory.
        let huge = dir.join("oversized-stack");
        let mut payload = vec![b'#'; files::PAM_STACK_MAX_BYTES + 16];
        payload.push(b'\n');
        std::fs::write(&huge, &payload).unwrap();
        assert!(files::read_pam_bytes_bounded(&huge).is_err());
        assert_eq!(path_has_module_fail_closed(&huge), Some(true));
        let huge_s = huge.to_string_lossy();
        let huge_fact = surface_fact_from_sources("/etc/pam.d/sudo", ROLE_SUDO, &huge_s, None);
        assert!(huge_fact.present);
        assert!(!huge_fact.readable);
        assert_eq!(huge_fact.read_state, SurfaceReadState::Unreadable);
    }

    #[test]
    fn bytes_have_module_handles_continuations_and_exact_module_boundaries() {
        // Must match upstream Linux-PAM `_pam_line_assemble(..., ' ')`:
        // `\` + optional spaces/tabs + `\n` is replaced with a single space,
        // `#` ends continuation, `\r` is NOT continuation whitespace.
        for positive in [
            b"auth sufficient pam_irlume.so\n".as_slice(),
            b"auth sufficient pam_irlume.so\\\nunseal\n".as_slice(),
            b"auth sufficient pam_irlume.so\\  \t\nunseal\n".as_slice(),
            b"auth sufficient\\\npam_irlume.so\n".as_slice(),
            b"auth \\\nsufficient \\\n/usr/lib/security/pam_irlume.so\n".as_slice(),
            b"auth sufficient [pam_irlume.so]\n".as_slice(),
            b"# \xe4\xf6\xfc\nauth sufficient\\\npam_irlume.so\\\nunseal\n".as_slice(),
            b"auth sufficient pam_irlume.so arg=\xe4\n".as_slice(),
            b"auth [success=\xe4 pam_irlume.so\n".as_slice(),
            b"auth required /usr/local/lib/security/pam_irlume.so\n".as_slice(),
            // Comment `\` does NOT continue onto the next line.
            b"# comment\\\nauth sufficient pam_irlume.so\n".as_slice(),
            // Continuation followed by comment line still completes the rule.
            b"auth sufficient pam_irlume.so\\\n# comment\n".as_slice(),
            // Space before `\\\r\n`: module token is `pam_irlume.so` and `\\\r` is an arg.
            b"auth sufficient pam_irlume.so \\\r\n".as_slice(),
        ] {
            assert!(
                files::bytes_have_module(positive),
                "expected match for {:?}",
                String::from_utf8_lossy(positive)
            );
        }

        // Must NOT match:
        // - split module names: Linux-PAM replaces `\` with `' '`, yielding `pam_ irlume.so`
        // - `\\\r\n` immediately after module name: `\r` defuses continuation and stays in token
        // - bare `\r\n` immediately after module name: `\r` stays attached to token
        // - different modules sharing the prefix, disabled suffix, commented lines,
        //   unrelated module arguments, or valid UTF-8 unclosed bracket controls.
        for negative in [
            b"auth sufficient pam_\\\nirlume.so\n".as_slice(),
            b"auth sufficient pam_\\  \nirlume.so\n".as_slice(),
            b"auth sufficient pam_\\\r\nirlume.so unseal\n".as_slice(),
            b"# \xe4\xf6\xfc\nauth sufficient pam_\\\nirlume.so\n".as_slice(),
            b"auth sufficient pam_irlume.so\\\r\nunseal\n".as_slice(),
            b"auth sufficient pam_irlume.so\r\n".as_slice(),
            b"auth sufficient pam_irlume_view.so\n".as_slice(),
            b"auth sufficient pam_irlume.so.disabled\n".as_slice(),
            b"auth optional pam_exec.so /usr/local/bin/audit-pam_irlume\n".as_slice(),
            b"auth optional pam_exec.so /usr/lib/security/pam_irlume.so\n".as_slice(),
            b"# auth sufficient pam_irlume.so\n".as_slice(),
            b"# \xe4\xf6\xfc auth sufficient pam_irlume.so\n".as_slice(),
            b"auth [success=1 pam_irlume.so\n".as_slice(),
            b"auth [success=\xe4 pam_irlume_view.so\n".as_slice(),
            b"auth [success=\xe4 pam_irlume.so.bak\n".as_slice(),
        ] {
            assert!(
                !files::bytes_have_module(negative),
                "unexpected false positive for {:?}",
                String::from_utf8_lossy(negative)
            );
        }
    }

    #[test]
    fn fifo_override_and_vendor_only_facts_do_not_hang_or_disagree() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = std::env::temp_dir().join(format!(
            "irlume-report-fifo-vendor-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let etc_dir = dir.join("etc");
        let vendor_dir = dir.join("vendor");
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::create_dir_all(&vendor_dir).unwrap();

        // Secondary override/face-line checks must never hang on a FIFO.
        let fifo = etc_dir.join("gdm-password");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let vendor_sddm = vendor_dir.join("sddm");
        std::fs::write(
            &vendor_sddm,
            "auth sufficient pam_irlume.so unseal\nauth required pam_unix.so\n",
        )
        .unwrap();
        let vendor_polkit = vendor_dir.join("polkit-1");
        std::fs::write(
            &vendor_polkit,
            "auth sufficient pam_irlume.so\nauth required pam_unix.so\n",
        )
        .unwrap();

        let fifo_clone = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let opt = read_optional(&fifo_clone);
            let created = file_is_created_override(&fifo_clone);
            let face = carries_face_lines(fifo_clone.to_str().unwrap());
            let _ = tx.send((opt, created, face));
        });
        let (opt, created, face) = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("secondary PAM probes must not block on a FIFO");
        assert!(opt.is_err());
        assert!(!created);
        assert!(!face);

        // Vendor-only wired greeter and polkit-1 must agree between surface_fact()
        // and the doctor helper predicates.
        let sddm_etc = etc_dir.join("sddm");
        let sddm_fact = surface_fact_from_sources(
            "/etc/pam.d/sddm",
            ROLE_LOGIN,
            sddm_etc.to_str().unwrap(),
            Some(vendor_sddm.to_str().unwrap()),
        );
        assert!(sddm_fact.present && sddm_fact.wired);
        assert!(active_login_wired_from_facts(Some("sddm"), &[sddm_fact]));

        let polkit_etc = etc_dir.join("polkit-1");
        let polkit_fact = surface_fact_from_sources(
            "/etc/pam.d/polkit-1",
            ROLE_POLKIT,
            polkit_etc.to_str().unwrap(),
            Some(vendor_polkit.to_str().unwrap()),
        );
        assert_eq!(super::polkit_wired_from_fact(&polkit_fact), Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_login_wiring_and_surface_decision_distinguish_unreadable_unmapped_and_exclusions() {
        let mgr =
            |name: Option<&str>, recognized: bool, services: Vec<&'static str>| LoginManagerFact {
                name: name.map(str::to_owned),
                recognized,
                services,
            };
        let mk_fact = |etc: &'static str,
                       role: &'static str,
                       present: bool,
                       read_state: SurfaceReadState,
                       wired: bool,
                       mode: Option<&'static str>| SurfaceFact {
            id: service_name(etc),
            role,
            path: etc,
            present,
            readable: read_state == SurfaceReadState::Readable,
            read_state,
            wired,
            mode,
        };

        // 1. Unreadable active greeter -> Unreadable, apply_permitted = false.
        let unreadable_gdm = mk_fact(
            "/etc/pam.d/gdm-password",
            ROLE_LOGIN,
            true,
            SurfaceReadState::Unreadable,
            false,
            None,
        );
        let m_gdm = mgr(Some("gdm"), true, vec!["gdm-password"]);
        let dec = active_surface_decision(false, &m_gdm, &[unreadable_gdm], None, false, false);
        assert!(matches!(
            dec.active_greeter,
            ActiveLoginWiring::Unreadable {
                read_state: SurfaceReadState::Unreadable,
                ..
            }
        ));
        assert!(!dec.apply_permitted);

        // 2. Non-UTF-8 active greeter with visible pam_irlume marker -> still Unreadable
        //    (never falsely passes active-greeter face wiring or suggests --apply).
        let non_utf8_gdm = mk_fact(
            "/etc/pam.d/gdm-password",
            ROLE_LOGIN,
            true,
            SurfaceReadState::NonUtf8,
            true,
            Some("on-demand"),
        );
        let dec = active_surface_decision(false, &m_gdm, &[non_utf8_gdm], None, false, false);
        assert!(matches!(
            dec.active_greeter,
            ActiveLoginWiring::Unreadable {
                read_state: SurfaceReadState::NonUtf8,
                ..
            }
        ));
        assert!(!dec.apply_permitted);

        // 3. Missing active greeter PAM file -> confirmed NotWired(present=false).
        let absent_sddm = mk_fact(
            "/etc/pam.d/sddm",
            ROLE_LOGIN,
            false,
            SurfaceReadState::Readable,
            false,
            None,
        );
        let m_sddm = mgr(Some("sddm"), true, vec!["sddm"]);
        let dec = active_surface_decision(false, &m_sddm, &[absent_sddm], None, false, false);
        assert_eq!(
            dec.active_greeter,
            ActiveLoginWiring::NotWired {
                service: "sddm".into(),
                present: false,
                mode: None,
            }
        );
        assert!(dec.apply_permitted);

        // 4. Unrelated lock-only or fingerprint keyring-only line must NEVER pass
        //    active-greeter wiring when no manager is active or when greeter is keyring-only.
        let lock_only = mk_fact(
            "/etc/pam.d/kde",
            ROLE_LOCK,
            true,
            SurfaceReadState::Readable,
            true,
            Some("on-demand"),
        );
        let keyring_only = mk_fact(
            "/etc/pam.d/gdm-fingerprint",
            ROLE_LOGIN_FP,
            true,
            SurfaceReadState::Readable,
            true,
            Some("keyring"),
        );
        let no_mgr = mgr(None, false, Vec::new());
        assert_eq!(
            active_login_wiring(&no_mgr, &[lock_only, keyring_only]),
            ActiveLoginWiring::NoActiveManager {
                any_greeter_face_wired: Some(false),
                any_lock_face_wired: Some(true),
            }
        );

        // 5. Stale alternate greeter wired while active SDDM is unwired -> NotWired.
        let stale_gdm = mk_fact(
            "/etc/pam.d/gdm-password",
            ROLE_LOGIN,
            true,
            SurfaceReadState::Readable,
            true,
            Some("on-demand"),
        );
        let unwired_sddm = mk_fact(
            "/etc/pam.d/sddm",
            ROLE_LOGIN,
            true,
            SurfaceReadState::Readable,
            false,
            None,
        );
        let dormant_cosmic = mk_fact(
            "/etc/pam.d/cosmic-greeter",
            ROLE_LOGIN,
            true,
            SurfaceReadState::Readable,
            false,
            None,
        );
        let dec = active_surface_decision(
            false,
            &m_sddm,
            &[stale_gdm, unwired_sddm, dormant_cosmic],
            None,
            false,
            false,
        );
        assert!(matches!(
            dec.active_greeter,
            ActiveLoginWiring::NotWired { .. }
        ));
        assert!(
            !dec.active_is_cosmic,
            "dormant cosmic-greeter beside active SDDM must not set active_is_cosmic"
        );

        // 6. Active COSMIC sets active_is_cosmic and trigger line mentions hidden `yes`.
        let wired_cosmic = mk_fact(
            "/etc/pam.d/cosmic-greeter",
            ROLE_LOGIN,
            true,
            SurfaceReadState::Readable,
            true,
            Some("on-demand"),
        );
        let m_cosmic = mgr(Some("cosmic-greeter"), true, vec!["cosmic-greeter"]);
        let dec = active_surface_decision(false, &m_cosmic, &[wired_cosmic], None, false, false);
        assert!(dec.active_is_cosmic);
        let trigger = active_surface_trigger_lines(&dec).join("\n");
        assert!(trigger.contains("hidden `yes`"), "{trigger}");

        // 7. Remote-seat LightDM exclusion and unmapped DM suppress apply_permitted.
        let unwired_lightdm = mk_fact(
            "/etc/pam.d/lightdm",
            ROLE_LOGIN,
            true,
            SurfaceReadState::Readable,
            false,
            None,
        );
        let m_lightdm = mgr(Some("lightdm"), true, vec!["lightdm"]);
        let dec_remote = active_surface_decision(
            false,
            &m_lightdm,
            &[unwired_lightdm],
            Some(("lightdm".into(), "XDMCP enabled".into())),
            false,
            false,
        );
        assert!(!dec_remote.apply_permitted);
        let trigger = active_surface_trigger_lines(&dec_remote).join("\n");
        assert!(trigger.contains("excluded on lightdm"), "{trigger}");

        let m_unmapped = mgr(Some("unmapped"), false, Vec::new());
        let dec_unmapped = active_surface_decision(false, &m_unmapped, &[], None, false, false);
        assert_eq!(
            dec_unmapped.active_greeter,
            ActiveLoginWiring::UnrecognizedManager {
                dm: "unmapped".into(),
            }
        );
        assert!(!dec_unmapped.apply_permitted);

        // 8. NixOS suppresses apply_permitted even on unwired recognized DM.
        let dec_nix = active_surface_decision(true, &m_sddm, &[], None, false, false);
        assert!(!dec_nix.apply_permitted);
    }

    #[test]
    fn status_label_distinguishes_omarchy_verify_from_keyring_only() {
        let mk = |etc: &'static str,
                  role: &'static str,
                  read_state: SurfaceReadState,
                  wired: bool,
                  mode: Option<&'static str>| SurfaceFact {
            id: service_name(etc),
            role,
            path: etc,
            present: true,
            readable: read_state == SurfaceReadState::Readable,
            read_state,
            wired,
            mode,
        };
        let omarchy_lock = mk(
            "/etc/pam.d/omarchy-lock-password",
            ROLE_LOCK,
            SurfaceReadState::Readable,
            true,
            Some("verify"),
        );
        assert_eq!(status_label(&omarchy_lock), "● wired (face verify)");

        let gdm_fp = mk(
            "/etc/pam.d/gdm-fingerprint",
            ROLE_LOGIN_FP,
            SurfaceReadState::Readable,
            true,
            Some("keyring"),
        );
        assert_eq!(
            status_label(&gdm_fp),
            "● wired (keyring-only; no face rule)"
        );

        assert_eq!(
            status_label(&mk(
                "/etc/pam.d/kde",
                ROLE_LOCK,
                SurfaceReadState::Readable,
                true,
                Some("on-demand"),
            )),
            "● wired (face on-demand)"
        );
        assert_eq!(
            status_label(&mk(
                "/etc/pam.d/gdm-password",
                ROLE_LOGIN,
                SurfaceReadState::Readable,
                true,
                Some("face-first"),
            )),
            "● wired (face-first)"
        );
        assert_eq!(
            status_label(&mk(
                "/etc/pam.d/sudo",
                ROLE_SUDO,
                SurfaceReadState::Readable,
                true,
                Some("verify"),
            )),
            "● wired (sudo)"
        );
        assert_eq!(
            status_label(&mk(
                "/etc/pam.d/polkit-1",
                ROLE_POLKIT,
                SurfaceReadState::Readable,
                true,
                Some("verify"),
            )),
            "● wired (polkit app prompts)"
        );
        assert_eq!(
            status_label(&mk(
                "/etc/pam.d/sddm",
                ROLE_LOGIN,
                SurfaceReadState::Unreadable,
                false,
                None,
            )),
            "⚠ unreadable (cannot verify wiring)"
        );
    }
}
