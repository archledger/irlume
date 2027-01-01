// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Pure PAM-stack transformations and analysis, with no filesystem I/O, which
//! is what lets the upstream greeter files be checked in as fixtures and
//! compared byte-for-byte.
//!
//! Rewrite functions take stack text plus the policy inputs they need and
//! return `(rewritten_text, changed)`; `keyring_handoff` inspects a stack
//! without rewriting it. Deciding WHICH files to rewrite, and writing them
//! safely, belongs to the parent module.

use super::grammar::*;
use super::stanzas::*;

/// What a wired greeter stack does with the password irlume releases.
///
/// irlume's job ends at setting `PAM_AUTHTOK`. Turning that token into an OPEN
/// wallet is another module's work, and if that module is absent (or sits above
/// our line, where it runs before the token exists) the login succeeds by face
/// and the wallet stays locked, which surfaces to the user as KWallet
/// prompting for its password anyway. Nothing checked for this, so the failure
/// was indistinguishable from "wired ✓".
pub(super) struct KeyringHandoff {
    /// A module carrying BOTH halves: an `auth` line below ours (so it observes
    /// the token) and a `session` line of its own. That is a hand-off that
    /// actually opens a wallet.
    ///
    /// The two halves are paired PER MODULE rather than counted separately,
    /// because upstream stacks list several consumers side by side: Fedora's
    /// `plasmalogin` ships `pam_gnome_keyring.so`, `pam_kwallet5.so` AND
    /// `pam_kwallet.so`. Counting "some auth line" and "some session line"
    /// independently would call a stack complete when one module read the token
    /// and a different one started a daemon that never received it.
    pub(super) complete: Option<&'static str>,
    /// Modules with an auth line below ours but no session line of their own.
    /// `pam_kwallet.c` stashes the key with `pam_set_data` in
    /// `pam_sm_authenticate` and only `pam_sm_open_session` acts on it, so this
    /// half alone derives a key and then drops it.
    pub(super) auth_only: Vec<&'static str>,
}

/// Locate the keyring hand-off in a wired stack. `None` when this stack
/// releases no credential at all (no `unseal` line), which is how the plain
/// verify surfaces, sudo and polkit, opt out of being judged against a wallet
/// they were never meant to open. The lock screen opts out a level up instead:
/// `report_keyring_handoff` walks only `GREETERS`, because a warm screen unlock
/// runs against a wallet the login already opened.
pub(super) fn keyring_handoff(content: &str, service: &str) -> Option<KeyringHandoff> {
    // A continued file cannot be judged line-by-line, nor one with a line PAM
    // reads differently; silence beats a verdict reached on lines PAM does
    // not evaluate as written.
    if has_line_continuation(content) || unreadable_line(content).is_some() {
        return None;
    }
    let lines: Vec<&str> = content.lines().collect();
    // Anchor on the first line that RELEASES the sealed password into
    // PAM_AUTHTOK. Two modes do: `unseal` (face login) and `keyring` (the
    // post-auth fingerprint unlock). Anchoring on `unseal` alone left the
    // fingerprint path unchecked: a fingerprint-only box wires the greeter
    // with ONLY the `keyring` line, and a missing or mis-ordered wallet
    // module there went unreported: the wallet stayed locked after a
    // fingerprint login with nothing naming why.
    let unseal_at = lines
        .iter()
        .position(|l| irlume_rule_has_arg(l, "unseal") || irlume_rule_has_arg(l, "keyring"))?;
    let consumer_in = |l: &str| consumer_active_for(l, service);
    // A given module's session line may sit anywhere in the session phase, so
    // that half is searched across the whole file; only the AUTH half is
    // order-sensitive.
    let has_session_line = |module: &str| {
        lines.iter().any(|l| {
            // The session half is gated by `only_if=` exactly as the auth
            // half is: gkr-pam checks it in `pam_sm_open_session` too.
            is_session_directive(l) && consumer_active_for(l, service) == Some(module)
        })
    };
    // Only lines BELOW ours can see the token we set, so the search starts past
    // the unseal line rather than scanning the whole file.
    let mut complete = None;
    let mut auth_only: Vec<&'static str> = Vec::new();
    for module in lines
        .iter()
        .skip(unseal_at + 1)
        .filter(|l| is_auth_directive(l))
        .filter_map(|l| consumer_in(l))
    {
        if has_session_line(module) {
            complete = complete.or(Some(module));
        } else if !auth_only.contains(&module) {
            auth_only.push(module);
        }
    }
    Some(KeyringHandoff {
        complete,
        auth_only,
    })
}

/// Put the inert attempt boundary before any factor can short-circuit auth.
fn finish_login_stack(mut lines: Vec<String>) -> String {
    let first_auth = lines
        .iter()
        .position(|line| is_auth_directive(line) || is_at_include(line))
        .expect("a wired login has an authentication anchor");
    lines.insert(first_auth, RESEAL_BEGIN.to_string());
    format!("{}\n", lines.join("\n"))
}

/// Bind generated entry markers to the PAM service that owns the file.
/// An include retains its caller's PAM_SERVICE, so nested markers stay inert.
pub(super) fn scope_attempt_markers(content: &str, service: &str) -> String {
    content
        .split_inclusive('\n')
        .map(|line| {
            if line.trim_end_matches('\n') == RESEAL_BEGIN {
                format!(
                    "{RESEAL_BEGIN} service={service}{}",
                    if line.ends_with('\n') { "\n" } else { "" }
                )
            } else {
                line.to_owned()
            }
        })
        .collect()
}

/// Insert irlume's greeter block: `unseal` before the password substack, a
/// `pam_permit` landing + `reseal` after it, and a `session reseal` after the
/// session substack. Idempotent; falls back to the first `auth` line if there's
/// no password substack, only where that is safe ([`find_auth_anchor`]).
/// Wire a display-manager greeter. `face` adds the face-first login lines
/// (Secure-tier credential release); `keyring` adds the post-auth keyring-unseal
/// line (fingerprint keyring unlock; needed in gdm-password too, since GDM's
/// SESSION keyring unlock runs through gdm-password even on a fingerprint login).
/// Reseal (self-heal of the sealed password, and the GNOME keyring token
/// hand-off) always rides along. With neither set it is all this adds, which
/// is what a login screen `remote_seats` keeps the camera off gets.
pub(super) fn wire_greeter_impl(
    content: &str,
    face: bool,
    keyring: bool,
    ondemand: bool,
) -> (String, bool) {
    if has_line_continuation(content)
        || unreadable_line(content).is_some()
        || has_failing_auth_line(content)
    {
        return (content.to_string(), false);
    }
    if content_has_module(content) {
        return (content.to_string(), false);
    }
    let lines: Vec<&str> = content.lines().collect();
    // Debian/Ubuntu layout: face-first `sufficient` before the password path;
    // keyring-unseal after it (runs on any auth success, incl. a fingerprint via
    // common-auth's pam_fprintd). Most greeters `@include common-auth` directly;
    // greetd instead `@include login` (which itself pulls in common-auth) and adds
    // its own keyring modules after; inserting the face line before that include
    // works identically (face IGNORE on cold login → the include's pam_unix +
    // greetd's pam_gnome_keyring run with the unsealed AUTHTOK → keyring unlocks).
    if let Some(inc_at) = lines.iter().position(|l| is_include_auth_layout(l)) {
        let mut out = Vec::with_capacity(lines.len() + 4);
        for (i, l) in lines.iter().enumerate() {
            if i == inc_at {
                if face {
                    out.push(include_greeter_line(
                        if ondemand { "ondemand" } else { "facefirst" },
                        true,
                    ));
                }
                out.push((*l).to_string());
                if keyring {
                    out.push(KEYRING_UNSEAL.to_string());
                }
                out.push(RESEAL_AUTH.to_string());
            } else if is_session_include(l) {
                out.push((*l).to_string());
                out.push(RESEAL_SESSION.to_string());
            } else {
                out.push((*l).to_string());
            }
        }
        if !out.iter().any(|l| l == RESEAL_SESSION) {
            out.push(RESEAL_SESSION.to_string());
        }
        return (finish_login_stack(out), true);
    }
    let auth_at = find_auth_anchor(&lines);
    let sess_at = lines.iter().position(|l| is_passwd_substack(l, "session"));
    let Some(auth_at) = auth_at else {
        return (content.to_string(), false);
    };
    let mut out = Vec::with_capacity(lines.len() + 5);
    for (i, l) in lines.iter().enumerate() {
        if i == auth_at {
            if face {
                out.push(
                    if ondemand {
                        GREETER_UNSEAL_COSMIC_JUMP
                    } else {
                        GREETER_UNSEAL_FACEFIRST_JUMP
                    }
                    .to_string(),
                );
                out.push((*l).to_string());
                out.push(PERMIT_LANDING.to_string());
            } else {
                out.push((*l).to_string());
            }
            if keyring {
                out.push(KEYRING_UNSEAL.to_string());
            }
            out.push(RESEAL_AUTH.to_string());
        } else if Some(i) == sess_at {
            out.push((*l).to_string());
            out.push(RESEAL_SESSION.to_string());
        } else {
            out.push((*l).to_string());
        }
    }
    if sess_at.is_none() {
        out.push(RESEAL_SESSION.to_string()); // harmless optional session line
    }
    (finish_login_stack(out), true)
}

/// Wire the KDE lock (`kde`) with the consent-driven on-demand face block: face
/// engages only on an empty-field Enter, verifies identity for the unlock, and
/// otherwise falls through to the password. Same `ondemand` mode as
/// cosmic-greeter, applied to KDE's submit-driven lock service. No reseal (a
/// screen unlock releases no credential). Handles both the Debian `@include`
/// and the Fedora `substack` layouts.
pub(super) fn wire_lock(content: &str) -> (String, bool) {
    if has_line_continuation(content)
        || unreadable_line(content).is_some()
        || has_failing_auth_line(content)
    {
        return (content.to_string(), false);
    }
    if content_has_module(content) {
        return (content.to_string(), false);
    }
    let lines: Vec<&str> = content.lines().collect();
    // Include layout (Debian `@include common-auth`, Arch `auth include
    // system-local-login`) → face-first `sufficient` before it. A warm lock so
    // no keyring-continue arg; on face success the module returns SUCCESS and
    // `sufficient` grants the unlock.
    if let Some(inc_at) = lines.iter().position(|l| is_include_auth_layout(l)) {
        let mut out = Vec::with_capacity(lines.len() + 1);
        for (i, l) in lines.iter().enumerate() {
            if i == inc_at {
                out.push(include_greeter_line("ondemand", false));
            }
            out.push((*l).to_string());
        }
        return (format!("{}\n", out.join("\n")), true);
    }
    // Fedora `substack password-auth` layout → jump stanza + permit landing.
    let auth_at = find_auth_anchor(&lines);
    let Some(auth_at) = auth_at else {
        return (content.to_string(), false);
    };
    let mut out = Vec::with_capacity(lines.len() + 2);
    for (i, l) in lines.iter().enumerate() {
        if i == auth_at {
            out.push(LOCK_UNSEAL_ONDEMAND_JUMP.to_string());
            out.push((*l).to_string());
            out.push(PERMIT_LANDING.to_string());
        } else {
            out.push((*l).to_string());
        }
    }
    (format!("{}\n", out.join("\n")), true)
}

/// Wire a separate fingerprint login service (`gdm-fingerprint`).
///
/// When `keyring` is true, inserts `KEYRING_UNSEAL` right after the
/// `pam_fprintd.so` auth line (and adds tagged `pam_gnome_keyring.so` lines
/// when no complete keyring consumer exists), plus `RESEAL_SESSION` and the
/// attempt-boundary marker `RESEAL_BEGIN` (ADR-0003, 2026-10-06 amendment).
///
/// When `keyring` is false (no fingerprint reader attached or `method=face`),
/// omits the fingerprint `keyring` auth landing while still wiring
/// `RESEAL_BEGIN`, a tagged `pam_gnome_keyring.so auto_start` session line if
/// no session consumer exists, and `RESEAL_SESSION`, so GNOME keyring token
/// delivery stays satisfied on GDM without a reader and unplugging a USB
/// reader does not drop the delivery line.
pub(super) fn wire_fp_greeter(content: &str, service: &str, keyring: bool) -> (String, bool) {
    if has_line_continuation(content) || unreadable_line(content).is_some() {
        return (content.to_string(), false);
    }
    let lines: Vec<&str> = content.lines().collect();
    if !keyring {
        if content_has_module(content) {
            return (content.to_string(), false);
        }
        if !lines
            .iter()
            .any(|l| is_auth_directive(l) || is_at_include(l))
        {
            return (content.to_string(), false);
        }
        let has_session_consumer = KEYRING_CONSUMERS.iter().copied().any(|module| {
            lines
                .iter()
                .any(|l| is_session_directive(l) && consumer_active_for(l, service) == Some(module))
        });
        let mut out: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();
        if !has_session_consumer {
            out.push(FP_GKR_SESSION.to_string());
        }
        out.push(RESEAL_SESSION.to_string());
        return (finish_login_stack(out), true);
    }
    if content.lines().any(|l| irlume_rule_has_arg(l, "keyring")) {
        return (content.to_string(), false); // already wired
    }
    let Some(fp_at) = lines.iter().position(|l| is_fingerprint_auth(l)) else {
        return (content.to_string(), false);
    };
    // Does this stack already turn the token we are about to set into an open
    // keyring? That takes ONE module holding BOTH halves in working positions:
    // an auth line BELOW the fprintd anchor (above it, the module runs before
    // PAM_AUTHTOK exists) and a session line of its own (the half that starts
    // the daemon and unlocks with the stashed key), the same per-module rule
    // `keyring_handoff` reports by. Any weaker test suppressed our lines on
    // stacks where a lone session line, a lone auth line, a misplaced auth
    // line, or even a password-phase line named the module, and the
    // fingerprint login then succeeded with the wallet still locked.
    // `only_if=` aware in both halves: a keyring line that stands down for
    // THIS service is not a consumer here, however plainly it names the
    // module. Supplying our tagged pair beside an incomplete foreign pair is
    // the safe direction: unwiring removes exactly ours, and an extra pair
    // risks redundant work where a suppressed pair leaves the wallet locked,
    // the exact failure this function exists to close.
    let has_complete_consumer = KEYRING_CONSUMERS.iter().copied().any(|module| {
        let auth_below_anchor = lines
            .iter()
            .skip(fp_at + 1)
            .any(|l| is_auth_directive(l) && consumer_active_for(l, service) == Some(module));
        let session_present = lines
            .iter()
            .any(|l| is_session_directive(l) && consumer_active_for(l, service) == Some(module));
        auth_below_anchor && session_present
    });
    let mut out = Vec::with_capacity(lines.len() + 3);
    for (i, l) in lines.iter().enumerate() {
        out.push((*l).to_string());
        if i == fp_at {
            out.push(KEYRING_UNSEAL.to_string());
            if !has_complete_consumer {
                out.push(FP_GKR_AUTH.to_string());
            }
        }
    }
    if !has_complete_consumer {
        // Appended last: gnome-keyring's session half wants to run once the
        // session is otherwise set up.
        out.push(FP_GKR_SESSION.to_string());
    }
    // Our own session half, and on a token-armed GNOME account it is the only
    // thing that opens the keyring at all.
    //
    // A `keyring` auth line releases a GNOME keyring token into PAM data; the
    // delivery to gnome-keyring's control socket happens in `open_session`,
    // because at auth time the user's runtime directory (and so the socket)
    // need not exist yet. Without this line the token is released and then
    // dropped when the transaction ends, and the login keyring stays locked
    // with nothing saying why. GDM runs auth and session for a fingerprint
    // login on ONE pam handle for THIS service, so the PAM data set above is
    // readable here and nowhere else.
    //
    // After `FP_GKR_SESSION` on purpose: that line may be what starts the
    // daemon (`auto_start`), and our helper needs something listening.
    if !lines
        .iter()
        .any(|l| irlume_rule(l).is_some_and(|r| r.phase == "session"))
    {
        out.push(RESEAL_SESSION.to_string());
    }
    (finish_login_stack(out), true)
}

/// Wire the `keyring` unseal line into a fingerprint login service
/// (`gdm-fingerprint`).
#[cfg(test)]
pub(super) fn wire_fp_keyring(content: &str, service: &str) -> (String, bool) {
    wire_fp_greeter(content, service, true)
}

/// Wire a single-stanza verify service (`sudo`, `polkit-1`): the stanza goes
/// ABOVE the password step, whether that is Fedora's `auth include
/// system-auth` or Debian/Ubuntu's `@include common-auth`, below any line an
/// administrator put above it ([`insert_verify_stanza`]). An anchor that only
/// matched a literal `auth` token missed the include layout entirely and the
/// stanza got appended at EOF, i.e. AFTER the password modules, where it is dead:
/// a wrong password already hit common-auth's pam_deny, a right one already
/// granted via pam_unix. No anchor at all → no wiring: appending to a file with
/// no auth phase would leave pam_irlume as the only auth module, and its IGNORE
/// on a failed face would then fail the whole prompt instead of falling back to
/// the password.
pub(super) fn wire_verify_service(content: &str) -> (String, bool) {
    if has_line_continuation(content)
        || unreadable_line(content).is_some()
        || has_failing_auth_line(content)
    {
        return (content.to_string(), false);
    }
    if content_has_module(content) {
        return (content.to_string(), false);
    }
    insert_verify_stanza(content, VERIFY_STANZA)
}

/// Put `stanza` into a verify service's stack: just above its password step
/// (the password include or substack, or the `pam_unix.so` line), so every
/// line above that step (an administrator's gate such as a `requisite`
/// group check, `pam_nologin`, faillock's preauth) still runs first. When an
/// existing numeric jump would then count irlume's line and land elsewhere,
/// the stanza goes higher, up to the first auth line, where no jump can count
/// it. `(content, false)` when the file has no auth line to anchor at.
fn insert_verify_stanza(content: &str, stanza: &str) -> (String, bool) {
    let lines: Vec<&str> = content.lines().collect();
    let is_auth = |l: &str| is_auth_directive(l) || is_include_auth_layout(l);
    let Some(first) = lines.iter().position(|l| is_auth(l)) else {
        return (content.to_string(), false);
    };
    let password = lines
        .iter()
        .position(|l| is_password_step(l))
        .map_or(first, |at| at.max(first));
    let with_stanza_at = |at: usize| {
        let mut out = Vec::with_capacity(lines.len() + 1);
        for (i, l) in lines.iter().enumerate() {
            if i == at {
                out.push(stanza.to_string());
            }
            out.push((*l).to_string());
        }
        format!("{}\n", out.join("\n"))
    };
    for at in (first + 1..=password).rev() {
        if !is_auth(lines[at]) {
            continue;
        }
        let wired = with_stanza_at(at);
        if super::overrides::jumps_moved_by_irlume(content, &wired).is_empty() {
            return (wired, true);
        }
    }
    (with_stanza_at(first), true)
}

/// Wire the polkit consent dialog. Identical to [`wire_verify_service`] except it
/// installs [`POLKIT_VERIFY_STANZA`] (the `abort=die` control) so an explicit
/// decline from the module terminates the dialog rather than falling through to
/// the password (legacy daemons produced that decline from a head shake;
/// current daemons cancel only via the wire's explicit-cancel arm). Migration of an
/// older plain-`sufficient` install to the abort=die control is handled UPSTREAM by
/// [`super::wire_service_with`], which strips every irlume line with [`unwire_lines`] and
/// then calls this on the clean base, so this only ever INSERTS (in an override
/// with an administrator's lines above the anchor, `overrides.rs` then puts the
/// new stanza in the old one's place instead of above those lines). There is
/// deliberately no in-place upgrade branch: with the pre-strip it would be dead
/// code (the base never carries an irlume line), and a `.position`-based rewrite
/// would miss a second stray irlume line and leave a plain-`sufficient` control
/// under which a shake is silently `default=ignore`d.
pub(super) fn wire_polkit_service(content: &str) -> (String, bool) {
    if has_line_continuation(content)
        || unreadable_line(content).is_some()
        || has_failing_auth_line(content)
    {
        return (content.to_string(), false);
    }
    if content_has_module(content) {
        return (content.to_string(), false);
    }
    insert_verify_stanza(content, POLKIT_VERIFY_STANZA)
}

/// Omarchy's stock lock lane: the polkit consent stanza above the first auth
/// line, ahead of the whole stack including faillock's preauth, the placement
/// the lane was validated with on hardware. A lock screen's stack is the
/// vendor's own lane, not a verify service an administrator gates, so it keeps
/// that placement rather than [`insert_verify_stanza`]'s.
pub(super) fn wire_omarchy_lock(content: &str) -> (String, bool) {
    if has_line_continuation(content)
        || unreadable_line(content).is_some()
        || has_failing_auth_line(content)
        || content_has_module(content)
    {
        return (content.to_string(), false);
    }
    let lines: Vec<&str> = content.lines().collect();
    let Some(anchor) = lines
        .iter()
        .position(|l| is_include_auth_layout(l) || is_auth_directive(l))
    else {
        return (content.to_string(), false);
    };
    let mut out = Vec::with_capacity(lines.len() + 1);
    for (i, l) in lines.iter().enumerate() {
        if i == anchor {
            out.push(POLKIT_VERIFY_STANZA.to_string());
        }
        out.push((*l).to_string());
    }
    (format!("{}\n", out.join("\n")), true)
}

/// Whether this stack line is one of irlume's: a rule whose module path is
/// pam_irlume.so, the pam_permit landing irlume tagged, an inactive pam_permit
/// line holding the place of one of irlume's lines ([`INERT_TAG`]), or a
/// gnome-keyring line irlume tagged. Exactly the lines [`unwire_lines`]
/// removes, and the lines an override's recorded digest leaves out.
pub(super) fn is_irlume_line(l: &str) -> bool {
    // Modules are matched on the module-path FIELD of the directive (what
    // PAM loads), so a module named only in a comment or in another
    // module's arguments (`pam_exec.so /usr/local/libexec/
    // check-pam_irlume.so`) is never taken for irlume's. The tags are
    // matched on the RAW line, because that is where they live; they are
    // comments, invisible to PAM by design. libpam reads a line up to its
    // first NUL byte, so the module and the tags are told from what comes
    // before one: a tag after it marks no line of irlume's.
    let read = l.split('\0').next().unwrap_or(l);
    irlume_rule(read).is_some()
        || (rule_names_module(read, "pam_permit.so")
            && (read.contains("# irlume-landing") || read.contains(INERT_TAG)))
        // Only the gnome-keyring lines WE tagged; a distro-shipped
        // keyring line carries no tag and must survive unwiring.
        || (rule_names_module(read, "pam_gnome_keyring.so") && read.contains(KEYRING_TAG))
}

/// Whether `text` holds a line of irlume's, each line told with every
/// carriage return at its end taken off ([`is_irlume_line`]).
pub(super) fn holds_irlume_line(text: &str) -> bool {
    text.split('\n')
        .any(|l| is_irlume_line(l.trim_end_matches('\r')))
}

/// Remove every irlume line AND the pam_permit landing we added (used only when
/// no backup exists; the backup-restore path is preferred).
pub(super) fn unwire_lines(content: &str) -> (String, bool) {
    // Strip every pam_irlume line, plus ONLY the pam_permit landing WE tagged
    // (`# irlume-landing`), never a foreign pam_permit.so.
    let mut changed = false;
    let kept: Vec<&str> = content
        .lines()
        .filter(|l| {
            let drop = is_irlume_line(l);
            if drop {
                changed = true;
            }
            !drop
        })
        .collect();
    (format!("{}\n", kept.join("\n")), changed)
}

/// `content` without irlume's lines ([`is_irlume_line`]), every other byte
/// kept as it is, a carriage return before a newline included.
pub(super) fn without_irlume_lines(content: &str) -> String {
    content
        .split_inclusive('\n')
        .filter(|l| {
            let line = l.strip_suffix('\n').unwrap_or(l);
            !is_irlume_line(line.trim_end_matches('\r'))
        })
        .collect()
}

/// Removing irlume's physical lines must not splice a PAM continuation onto
/// a different next line, remove part of a continued logical rule, or shift
/// a jump whose numeric control spans physical lines before ours.
pub(super) fn removal_preserves_continuations(content: &str) -> bool {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let last_ours = lines.iter().rposition(|line| {
        let physical = line.strip_suffix('\n').unwrap_or(line);
        is_irlume_line(physical.trim_end_matches('\r'))
    });
    let mut previous_continues = false;
    for (index, line) in lines.into_iter().enumerate() {
        let physical = line.strip_suffix('\n').unwrap_or(line);
        let ours = is_irlume_line(physical.trim_end_matches('\r'));
        let continues = has_line_continuation(physical);
        if (ours && (previous_continues || continues))
            || (continues && last_ours.is_some_and(|last| index < last))
        {
            return false;
        }
        previous_continues = continues;
    }
    true
}

/// A recipe's `false` also means it refused unreadable or continued text.
/// Probe only the readable physical rules to establish that its anchor is
/// genuinely absent. An unreadable auth rule or include may still contain the
/// anchor PAM reads, so dropping it cannot establish absence. A continued auth
/// rule cannot establish absence without assembling PAM's logical rule first.
pub(super) fn recipe_has_no_anchor(content: &str, wire: &dyn Fn(&str) -> (String, bool)) -> bool {
    if content.split_inclusive('\n').any(|line| {
        has_line_continuation(line) && head(line).is_some_and(|rule| rule.phase == "auth")
    }) {
        return false;
    }
    let mut may_hide_anchor = false;
    let readable: String = content
        .split_inclusive('\n')
        .filter(|line| {
            if has_line_continuation(line) {
                return false;
            }
            if let Some(unreadable) = unreadable_line(line) {
                let pam_prefix = line.split('\0').next().unwrap_or(line);
                may_hide_anchor |= is_at_include(pam_prefix)
                    || head(pam_prefix).is_some_and(|rule| {
                        rule.phase == "auth"
                            && !matches!(unreadable.why, Unread::UnknownType { names_stack: false })
                    });
                return false;
            }
            true
        })
        .collect();
    !may_hide_anchor && !wire(&readable).1
}

/// Whether a numeric jump could count irlume's lines: a line above one of
/// them that is not irlume's carries a numeric action ([`numeric_actions`]),
/// read as libpam reads it, up to its first NUL byte, or is an `include` or
/// a Debian `@include` whose lines a jump could leave for irlume's
/// ([`include_could_jump_past`]). When none does, taking irlume's lines out
/// moves no other line's landing, whatever else in the file irlume does not
/// read as PAM does.
pub(super) fn jump_could_count_irlume_lines(content: &str) -> bool {
    let irlume = |l: &str| is_irlume_line(l.trim_end_matches('\r'));
    let lines: Vec<&str> = content.split('\n').collect();
    let Some(last) = lines.iter().rposition(|l| irlume(l)) else {
        return false;
    };
    // Whether one of irlume's lines of type `phase` comes after `at`.
    let later_irlume = |at: usize, phase: &str| {
        lines[at + 1..]
            .iter()
            .any(|m| irlume(m) && head(m.trim_end_matches('\r')).is_some_and(|h| h.phase == phase))
    };
    lines[..last].iter().enumerate().any(|(at, l)| {
        let read = l.split('\0').next().unwrap_or(l);
        if irlume(l) {
            return false;
        }
        if let Some(past) = include_could_jump_past(read, |phase| later_irlume(at, phase), false) {
            return past;
        }
        head(read).is_some_and(|h| !numeric_actions(&h).is_empty())
    })
}
