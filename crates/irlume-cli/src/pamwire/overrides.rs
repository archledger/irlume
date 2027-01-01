// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! irlume-created `/etc/pam.d` overrides of vendor PAM files.
//!
//! A distribution that ships a service only under `/usr/lib/pam.d` leaves no
//! `/etc` file to edit, so irlume writes an `/etc` copy of the vendor file with
//! its own lines added. That copy shadows the vendor file from then on: a
//! vendor update never reaches it, and an administrator may add lines to it.
//! This module holds everything about such a file that needs no filesystem:
//! its two header lines, whether anybody but irlume changed it, whether the
//! vendor file moved on since irlume wrote it, and the one decision every
//! caller takes for it (human enable and disable, reconcile, the machine plan
//! and apply, uninstall).
//!
//! In a file with an administrator's lines, irlume never lets its own writes
//! change what those lines do: a numeric jump in them keeps landing on the
//! same line, and irlume's lines stay on the same side of each of them. A
//! write that cannot keep both is not made.
//!
//! Pure: text in, text out. Nothing here reads a file, asks the daemon or reads
//! a capability, which is what lets reconcile maintain overrides without ever
//! unwiring anything on a capability reading.

use super::grammar::{
    self, carriage_return_line, content_has_module, directive, has_line_continuation,
    has_read_carriage_return, head, irlume_rule, is_at_include, is_auth_directive,
    is_auth_substack_anchor, is_include_auth_layout, is_passwd_substack, unreadable_line,
    UnreadLine,
};
use super::stanzas::{inert_line, BACKUP, CREATED_PREFIX, INERT_TAG, KEYRING_TAG};
use super::transform::{
    holds_irlume_line, is_irlume_line, jump_could_count_irlume_lines, recipe_has_no_anchor,
    removal_preserves_continuations, scope_attempt_markers, unwire_lines, wire_fp_greeter,
    wire_greeter_impl, wire_lock, wire_polkit_service, wire_verify_service, without_irlume_lines,
};
use super::PlannedChange;

mod adjust;

/// The second header line of an override irlume writes, followed by a version
/// token (`v1`) and that version's fields.
pub(super) const OVERRIDE_TRACK_PREFIX: &str = "# irlume: override ";

/// Most diff lines a human report prints for one file.
const DIFF_CAP: usize = 40;

/// The first header line. The same text releases that wrote only this line
/// used, so every reader, older binaries included, still recognizes the file
/// by its first bytes.
pub(super) fn created_line(vendor_path: &str) -> String {
    format!("{CREATED_PREFIX}{vendor_path}; delete this file to restore the vendor copy")
}

fn tracking_line(vendor_sha: &str, body_sha: &str) -> String {
    format!("{OVERRIDE_TRACK_PREFIX}v1 vendor-sha256={vendor_sha} body-sha256={body_sha}")
}

fn sha256(text: &str) -> String {
    crate::logintx::sha256_hex(text.as_bytes())
}

/// A tracking line of any version: the prefix, `v`, one or more digits, then a
/// space or the end of the line. Anything else that starts with the prefix is
/// an ordinary comment, so recording a tracking line never replaces one.
fn is_tracking_line(line: &str) -> bool {
    let Some(rest) = line
        .strip_prefix(OVERRIDE_TRACK_PREFIX)
        .and_then(|r| r.strip_prefix('v'))
    else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && (rest.len() == digits || rest.as_bytes()[digits] == b' ')
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The two digests of a `v1` tracking line, or `None` for anything this
/// version cannot read (a newer version, an extra field, bad hex). Fails
/// closed: an unreadable line makes the file legacy, the cautious class.
fn parse_v1(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix(OVERRIDE_TRACK_PREFIX)?;
    let mut parts = rest.split(' ');
    if parts.next()? != "v1" {
        return None;
    }
    let vendor = parts.next()?.strip_prefix("vendor-sha256=")?;
    let body = parts.next()?.strip_prefix("body-sha256=")?;
    if parts.next().is_some() || !is_sha256_hex(vendor) || !is_sha256_hex(body) {
        return None;
    }
    Some((vendor.to_string(), body.to_string()))
}

/// An override split into its header lines and its body.
pub(super) struct Parsed<'a> {
    /// The two header lines, without trailing carriage returns, like the body.
    first: &'a str,
    track_line: Option<&'a str>,
    /// Which line of the file the tracking line is, counting from 0.
    track_at: Option<usize>,
    /// The whole file as read, carriage returns included.
    text: &'a str,
    /// `(vendor, body)` digests from a readable tracking line.
    digests: Option<(String, String)>,
    /// Every line except the two header lines, newline-terminated, without
    /// the carriage returns lines end in.
    body: String,
    /// A line of the file ends in a carriage return. Linux-PAM reads one as
    /// part of that line, so irlume changes nothing in a file with one
    /// outside a comment ([`Parsed::unreadable`]). The digests leave them
    /// out, so such a file still reads as unedited; every write irlume makes
    /// has LF endings. A carriage return inside a line, which PAM skips in a
    /// bracketed control, stays in the body and is not one of these.
    crlf: bool,
}

/// Said when a write drops trailing carriage returns, which can then only
/// be in comments: a CRLF ending in what PAM reads makes the file unreadable.
const CRLF_FIXED: &str = "the carriage returns in its comments are gone";

/// Split an override. `None` when the text is not one (no first header line).
///
/// The tracking line is looked for in the comment block above the first
/// directive rather than on line 2 alone, so a comment an administrator adds
/// under line 1 leaves the file tracked (and edited) instead of legacy.
pub(super) fn parse(content: &str) -> Option<Parsed<'_>> {
    if !content.starts_with(CREATED_PREFIX) {
        return None;
    }
    // `str::lines` takes the `\r` of a CRLF ending off; this takes any other a
    // line ends in (a file converted to CRLF twice ends its lines in
    // `\r\r\n`), from the header lines too, so a write that keeps them has
    // no carriage return left.
    let lines: Vec<&str> = content.lines().map(|l| l.trim_end_matches('\r')).collect();
    let first = *lines.first()?;
    let track_at = lines
        .iter()
        .enumerate()
        .skip(1)
        .take_while(|(_, l)| directive(l).is_empty())
        .find(|(_, l)| is_tracking_line(l))
        .map(|(i, _)| i);
    let body_lines: Vec<&str> = lines
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(i, _)| Some(*i) != track_at)
        .map(|(_, l)| *l)
        .collect();
    let body = if body_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", body_lines.join("\n"))
    };
    let track_line = track_at.map(|i| lines[i]);
    Some(Parsed {
        first,
        track_line,
        track_at,
        text: content,
        digests: track_line.and_then(parse_v1),
        body,
        crlf: content.split('\n').any(|l| l.ends_with('\r')),
    })
}

impl Parsed<'_> {
    /// The first line of the file irlume does not read as PAM does (see
    /// [`unreadable_line`]): read from the file as it is, so a carriage
    /// return the body leaves out counts, and numbered as a line of it. The
    /// header lines are comments, which PAM does not read.
    fn unreadable(&self) -> Option<UnreadLine<'_>> {
        unreadable_line(self.text)
    }

    /// The number, counting from 1, of the line of the file that the line of
    /// the body at `at` is: the body leaves out the first header line and
    /// the tracking line.
    fn line_number(&self, at: usize) -> usize {
        let in_file = at + 1;
        match self.track_at {
            Some(track) if in_file >= track => in_file + 2,
            _ => in_file + 1,
        }
    }

    /// How a message names the lines of the body: by their numbers in the
    /// file ([`Parsed::line_number`]).
    fn names(&self) -> Names<'_> {
        Names {
            text: &self.body,
            number: Box::new(|at| self.line_number(at)),
            of: String::new(),
        }
    }
}

/// The text without irlume's lines, line endings normalized.
pub(super) fn base(text: &str) -> String {
    unwire_lines(text).0
}

/// The digest recorded as `body-sha256`: the body without irlume's lines. So
/// irlume rewriting its own lines (a method switch, a stanza migration) never
/// makes an override read as edited, while any other added, removed or changed
/// line does.
pub(super) fn body_digest(body: &str) -> String {
    sha256(&base(body))
}

/// A fresh override: both header lines, then the wired body.
pub(super) fn render(vendor_path: &str, vendor: &str, wired: &str) -> String {
    let wired = scope_attempt_markers(wired, super::service_name(vendor_path));
    format!(
        "{}\n{}\n{wired}",
        created_line(vendor_path),
        tracking_line(&sha256(vendor), &body_digest(&wired))
    )
}

/// The same header lines over a new body, for a write that keeps the file
/// rather than rebuilding it. The digests keep describing the last generation
/// on purpose: refreshing them here would make an edited file read as
/// unedited, and the next vendor change would then rebuild it.
fn keep_header(p: &Parsed<'_>, body: &str) -> String {
    match p.track_line {
        Some(track) => format!("{}\n{track}\n{body}", p.first),
        None => format!("{}\n{body}", p.first),
    }
}

pub(super) fn normalize(text: &str) -> String {
    format!("{}\n", text.lines().collect::<Vec<_>>().join("\n"))
}

/// What an override is, compared with the vendor file it was made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    /// Tracked, unedited, and the vendor file is the one it was built from.
    U1,
    /// Tracked and unedited; the vendor file changed since.
    U2,
    /// Tracked and unedited; the vendor file is gone.
    U3,
    /// Its lines other than irlume's are exactly the current vendor file's:
    /// a file that predates tracking, or a tracked one edited back to the
    /// vendor copy. Rebuilding it loses nothing.
    L1,
    /// Tracked and edited; the vendor file is the one it was built from.
    E1,
    /// Tracked and edited; the vendor file changed since.
    E2,
    /// Tracked and edited; the vendor file is gone.
    E3,
    /// Predates tracking and differs from the vendor file: the vendor may
    /// have changed, an administrator may have edited it, or both.
    L2,
    /// Predates tracking; the vendor file is gone.
    L3,
}

impl Class {
    /// Whether the file may hold lines an administrator wrote.
    fn edited(self) -> bool {
        !matches!(self, Class::U1 | Class::U2 | Class::U3 | Class::L1)
    }
}

pub(super) fn classify(p: &Parsed<'_>, vendor: Option<&str>) -> Class {
    use Class::*;
    if let Some((vendor_sha, body_sha)) = &p.digests {
        if body_digest(&p.body) == *body_sha {
            return match vendor {
                None => U3,
                Some(v) if sha256(v) == *vendor_sha => U1,
                Some(_) => U2,
            };
        }
    }
    if let Some(v) = vendor {
        if base(&p.body) == base(v) {
            return L1;
        }
    }
    match (&p.digests, vendor) {
        (Some((vendor_sha, _)), Some(v)) if sha256(v) == *vendor_sha => E1,
        (Some(_), Some(_)) => E2,
        (Some(_), None) => E3,
        (None, Some(_)) => L2,
        (None, None) => L3,
    }
}

fn has_irlume_line(text: &str) -> bool {
    holds_irlume_line(text)
}

/// Whether irlume's lines in `text` are held by inactive lines (see
/// [`neutralize`]) and none of them is live.
fn only_inert_lines(text: &str) -> bool {
    !content_has_module(text)
        && text
            .lines()
            .any(|l| is_irlume_line(l) && l.contains(INERT_TAG))
}

fn norm(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// irlume's lines as a sorted list, so two files compare by WHICH lines irlume
/// has in them and not where. An administrator may have placed an edited
/// file's lines around irlume's deliberately; moving irlume's lines back is a
/// change of its own, made only as a named migration.
fn irlume_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| is_irlume_line(l))
        .map(norm)
        .collect();
    lines.sort();
    lines
}

// ---- irlume's lines by job -------------------------------------------------------

const PHASES: [&str; 4] = ["auth", "account", "password", "session"];

/// The phase of a PAM line, without the `-` that tolerates a missing module,
/// read as libpam reads the type (a bracketed `[auth]` included): the chain
/// libpam puts the line in, `auth` for a type it does not know (see
/// [`grammar::Head::phase`]). `None` for a comment, a blank line or an
/// `@include`.
fn phase(line: &str) -> Option<&'static str> {
    head(line).map(|h| h.phase)
}

/// What one of irlume's lines is for, so an old and a new version of it can
/// be paired: its phase and its job. The job is the module argument that
/// names it (`unseal`, `keyring`, `reseal`, or nothing for a verify stanza),
/// `landing` for the permit landing, `keyring-tag` for a gnome-keyring line
/// irlume added. An inactive line holding the place of one of irlume's lines
/// has the kind of the line it replaced.
fn kind(line: &str) -> String {
    let phase = phase(line).unwrap_or("auth");
    let job = if let Some((_, rest)) = line.split_once(INERT_TAG) {
        rest.split_whitespace().next().unwrap_or("").to_string()
    } else if line.contains("# irlume-landing") {
        "landing".to_string()
    } else if line.contains(KEYRING_TAG) {
        "keyring-tag".to_string()
    } else {
        irlume_rule(line)
            .and_then(|r| r.args.first().copied())
            .unwrap_or("")
            .to_string()
    };
    format!("{phase} {job}")
}

/// `body` with every rule loading pam_irlume.so replaced by an inactive line of
/// the same phase and job, in the same place. Every other line stays, irlume's
/// permit landing included. So every numeric jump counts the same lines and
/// lands where it did, and the stack runs as the wired one does when
/// pam_irlume.so returns `PAM_IGNORE`, which it does whenever it cannot help
/// (no daemon, no match, an error): a state the wired stack must already be
/// safe in.
pub(super) fn neutralize(body: &str) -> String {
    let lines: Vec<String> = body
        .lines()
        .map(|l| {
            if irlume_rule(l).is_some() {
                let k = kind(l);
                let (phase, job) = k.split_once(' ').unwrap_or((k.as_str(), ""));
                inert_line(phase, job)
            } else {
                l.to_string()
            }
        })
        .collect();
    format!("{}\n", lines.join("\n"))
}

/// `body` with irlume's lines updated in their own places: each line of
/// irlume's takes the line `wired` has for the same job (see [`kind`]), an
/// inactive line holding a place included, and a rule loading pam_irlume.so
/// that `wired` has no line for becomes an inactive line in the same place.
/// irlume's other lines (its permit landing, its tagged keyring lines, and
/// inactive lines `wired` does not fill) stay as they are. So every line
/// keeps its position and no jump that counts irlume's lines moves.
///
/// `None` when `wired` has a line of irlume's that `body` has no place for:
/// adding one is a move of its own, which [`arrange`] and [`check_jumps`]
/// decide.
fn fill_slots(body: &str, wired: &str) -> Option<String> {
    let mut wanted: Vec<(String, &str)> = wired
        .lines()
        .filter(|l| is_irlume_line(l))
        .map(|l| (kind(l), l))
        .collect();
    let mut out: Vec<String> = Vec::new();
    for line in body.lines() {
        if !is_irlume_line(line) {
            out.push(line.to_string());
            continue;
        }
        let k = kind(line);
        if let Some(at) = wanted.iter().position(|(w, _)| *w == k) {
            out.push(wanted.remove(at).1.to_string());
        } else if irlume_rule(line).is_some() {
            let (phase, job) = k.split_once(' ').unwrap_or((k.as_str(), ""));
            out.push(inert_line(phase, job));
        } else {
            out.push(line.to_string());
        }
    }
    wanted.is_empty().then(|| format!("{}\n", out.join("\n")))
}

/// Where each numeric jump of irlume's own rules lands, keyed by the rule's
/// kind and the action: what [`fill_slots`] must leave as the recipe has it.
fn own_landings(text: &str) -> Vec<(String, String, Landing)> {
    let mut out = Vec::new();
    for phase_name in PHASES {
        let chain = chain(text, phase_name);
        for (at, line) in chain.iter().enumerate() {
            if irlume_rule(line).is_none() {
                continue;
            }
            for (key, n) in numeric_actions(line) {
                out.push((kind(line), key, landing_of(&chain, at, n)));
            }
        }
    }
    out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    out
}

/// [`fill_slots`] as an alternative to a write [`check_jumps`] refused: the
/// filled file when it moves no jump of the other lines and irlume's own
/// jumps land as they do in `wired`.
fn filled_in_place(
    body: &str,
    wired: &str,
    edited: bool,
    names: &[Names<'_>],
) -> Option<(String, JumpCheck)> {
    let filled = fill_slots(body, wired)?;
    if own_landings(&filled) != own_landings(wired) {
        return None;
    }
    match check_jumps(body, &filled, edited, names) {
        JumpCheck::Refuse(_) => None,
        check => Some((filled, check)),
    }
}

/// [`fill_slots`] for a stack irlume edits in place: `current` with each of
/// irlume's lines, an inactive line holding a place included, taking the line
/// `wired` has for the same job. The filled text when every numeric jump of
/// the other lines lands where it does in `current`, irlume's own jumps land
/// as they do in `wired`, and each of irlume's lines sits on the side of the
/// password step the recipe puts it on; `None` when irlume's lines do not fit
/// those places.
pub(super) fn refill(current: &str, wired: &str) -> Option<String> {
    let filled = fill_slots(current, wired)?;
    (own_landings(&filled) == own_landings(wired)
        && jump_shifts(current, &filled).is_empty()
        && same_side_of_the_password_step(&filled, wired)
        && recipe_lines_above_stay_above(&filled, wired))
    .then_some(filled)
}

/// Whether the refill keeps the recipe's order around each of irlume's
/// active lines. Every line the recipe puts above one of them is still above
/// it in `filled`: a gate an administrator moves or adds between a held place
/// and the password step after a disable is such a line, and refilled above
/// it, a face match would end the stack before the gate ran. A line the
/// recipe puts below it may sit above it in `filled` only when it carries a
/// numeric jump, the jump the held place is kept for; any other line there,
/// such as a keyring consumer that must run after irlume's unseal line to see
/// the released password, refuses the refill. irlume's own tagged keyring
/// consumer counts as such a line too. Only lines of the same PAM phase as
/// irlume's line count, since each phase runs as its own chain; an
/// `@include`, which brings in every phase of its file, counts for every
/// phase. Lines without a PAM directive (comments, blank lines) do not
/// count.
pub(super) fn recipe_lines_above_stay_above(filled: &str, wired: &str) -> bool {
    // Every line that runs, except irlume's module lines and the inactive
    // and landing lines that hold its places (their places are checked by
    // the jump landings).
    let ordered = |l: &str| {
        !directive(l).trim().is_empty()
            && (!is_irlume_line(l)
                || (grammar::rule_names_module(l, "pam_gnome_keyring.so")
                    && l.contains(KEYRING_TAG)))
    };
    let others_above = |text: &str, line: &str| -> Option<Vec<String>> {
        let lines: Vec<&str> = text.lines().collect();
        let at = lines.iter().position(|l| l.trim() == line)?;
        let own = phase(line);
        Some(
            lines[..at]
                .iter()
                .filter(|l| ordered(l))
                .filter(|l| match (own, phase(l)) {
                    (Some(own), Some(other)) => own == other,
                    _ => true,
                })
                .map(|l| l.trim().to_string())
                .collect(),
        )
    };
    wired
        .lines()
        .filter(|l| is_irlume_line(l) && !l.contains(INERT_TAG))
        .all(|line| {
            let line = line.trim();
            match (others_above(wired, line), others_above(filled, line)) {
                (Some(needed), Some(mut have)) => {
                    needed.iter().all(|other| {
                        have.iter()
                            .position(|h| h == other)
                            .map(|at| have.remove(at))
                            .is_some()
                    }) && have.iter().all(|moved| !numeric_actions(moved).is_empty())
                }
                // The recipe's line is not in the refill: nothing it keeps.
                (Some(_), None) | (None, _) => true,
            }
        })
}

/// Whether each of irlume's active lines in `wired` sits on the same side of
/// the first password step ([`grammar::is_password_step`]) in `filled`: the
/// recipe puts a verify or face line above it and a reseal line below it. A
/// place a disable held stops being that line's place once the step has
/// moved across it, as when an administrator moves `pam_unix.so` above it:
/// a verify line refilled below the step would never be reached. Only auth
/// lines are compared: the other phases run as their own chains. True when
/// either stack has no password step.
pub(super) fn same_side_of_the_password_step(filled: &str, wired: &str) -> bool {
    let sides = |text: &str| -> Option<Vec<(String, bool)>> {
        let lines: Vec<&str> = text.lines().collect();
        let step = lines
            .iter()
            .position(|l| !is_irlume_line(l) && grammar::is_password_step(l))?;
        Some(
            lines
                .iter()
                .enumerate()
                .filter(|(_, l)| {
                    is_irlume_line(l) && !l.contains(INERT_TAG) && phase(l) == Some("auth")
                })
                .map(|(at, l)| (l.trim().to_string(), at < step))
                .collect(),
        )
    };
    match (sides(filled), sides(wired)) {
        (Some(filled), Some(wired)) => wired
            .iter()
            .all(|line| filled.iter().any(|placed| placed == line)),
        _ => true,
    }
}

// ---- numeric jumps -------------------------------------------------------------
//
// A control such as `[success=2 default=ignore]` skips the next two modules of
// its phase. An administrator who writes one into an override counts irlume's
// lines as they stand, so a write that adds, removes or moves irlume's lines
// can make that jump land somewhere else with nothing reported, which changes
// what the administrator's line does.

/// Where a numeric jump lands.
#[derive(Clone, Debug)]
pub(super) enum Landing {
    /// On this line. Two landings are the same when their `key` and `nth`
    /// are: the line itself, whitespace normalized, or for one of irlume's
    /// lines its job (see [`kind`]), so a new version of irlume's line, or an
    /// inactive line holding its place, is the same landing; and which line
    /// of the phase with that key it is, counting from 1, so a jump that
    /// moves from one copy of a rule to the next copy is seen to move. A
    /// message names it through [`Names`], never by its text.
    Line { key: String, nth: usize },
    /// Just past the last module of the phase: the stack ends there.
    End,
    /// Past the end of the stack, which libpam logs as a bad jump and fails.
    PastEnd,
    /// The skipped lines include an `include`, whose expansion irlume cannot
    /// count. Equal only when the same lines are skipped to the same target.
    Across {
        skipped: Vec<String>,
        target: Option<(String, usize)>,
    },
}

impl PartialEq for Landing {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Landing::Line { key: a, nth: m }, Landing::Line { key: b, nth: n }) => {
                a == b && m == n
            }
            (Landing::End, Landing::End) | (Landing::PastEnd, Landing::PastEnd) => true,
            (
                Landing::Across {
                    skipped: a,
                    target: t,
                },
                Landing::Across {
                    skipped: b,
                    target: u,
                },
            ) => a == b && t == u,
            _ => false,
        }
    }
}

impl Eq for Landing {}

impl Landing {
    /// The landing for a message: one of irlume's lines by what it is, any
    /// other line by its number ([`Names`]).
    fn describe(&self, phase: &str, names: &[Names<'_>]) -> String {
        match self {
            Landing::Line { key, nth } => match key.strip_prefix("irlume ") {
                Some(kind) => format!("irlume's {}", role_of_kind(kind)),
                None => name_line(names, phase, key, *nth),
            },
            Landing::End => format!("the end of the {phase} stack"),
            Landing::PastEnd => format!("past the end of the {phase} stack, which fails it"),
            Landing::Across { .. } => {
                "a line irlume cannot name, because the jump crosses an include".to_string()
            }
        }
    }
}

/// What one of irlume's lines of kind `kind` (see [`kind`]) is, for a
/// message: `pam_permit.so landing`, `auth keyring line`. Only the jobs
/// irlume writes are named, so nothing else from the line reaches a message.
pub(super) fn role_of_kind(kind: &str) -> String {
    let (phase, job) = kind.split_once(' ').unwrap_or(("auth", ""));
    let phase = PHASES.into_iter().find(|p| *p == phase).unwrap_or("auth");
    match job {
        "landing" => "pam_permit.so landing".to_string(),
        "keyring-tag" => "pam_gnome_keyring.so line".to_string(),
        "unseal" | "keyring" | "reseal" | "wait" => format!("{phase} {job} line"),
        _ => format!("{phase} line"),
    }
}

/// How a message names the lines of a file irlume read: by their number,
/// never by their text, since a module's arguments can hold a secret and
/// reconcile's messages reach the system journal.
pub(super) struct Names<'a> {
    /// The file's text as irlume read it (an override's body, say).
    pub(super) text: &'a str,
    /// The number, counting from 1, of the line of the file at an index of
    /// `text`.
    pub(super) number: Box<dyn Fn(usize) -> usize + 'a>,
    /// What follows the number: ` of <file>`, or nothing for the file the
    /// message is about.
    pub(super) of: String,
}

impl<'a> Names<'a> {
    /// Names the lines of `text`, a whole file, by their place in it.
    pub(super) fn whole(text: &'a str) -> Names<'a> {
        Names {
            text,
            number: Box::new(|at| at + 1),
            of: String::new(),
        }
    }

    /// Names the lines of the file `file` holds, `text`, as ` of <file>`.
    fn of(text: &'a str, file: &str) -> Names<'a> {
        Names {
            of: format!(" of {file}"),
            ..Names::whole(text)
        }
    }

    /// `line N`, for the `nth` line of the `phase` chain of the text whose
    /// key is `key` ([`line_key`]), when the text has one.
    fn find(&self, phase: &str, key: &str, nth: usize) -> Option<String> {
        self.text
            .lines()
            .enumerate()
            .filter(|(_, l)| in_chain(l, phase) && line_key(l) == key)
            .nth(nth.checked_sub(1)?)
            .map(|(at, _)| format!("line {}{}", (self.number)(at), self.of))
    }
}

/// The `nth` line of the `phase` chain whose key is `key`, named by the
/// first of `names` that has it.
fn name_line(names: &[Names<'_>], phase: &str, key: &str, nth: usize) -> String {
    names
        .iter()
        .find_map(|n| n.find(phase, key, nth))
        .unwrap_or_else(|| "a line irlume did not write".to_string())
}

/// How a landing identifies a line: see [`Landing::Line`].
fn line_key(line: &str) -> String {
    if is_irlume_line(line) {
        format!("irlume {}", kind(line))
    } else {
        norm(line)
    }
}

/// Whether libpam puts `line` in the chain of one phase: a line of that
/// phase, or a Debian `@include`, which brings in every phase of its file.
fn in_chain(line: &str, phase_name: &str) -> bool {
    is_at_include(line) || phase(line) == Some(phase_name)
}

/// The lines libpam puts in one phase's chain, one module each (a `substack`
/// counts as one; an `include` expands to lines this file does not show).
fn chain<'a>(text: &'a str, phase_name: &str) -> Vec<&'a str> {
    text.lines().filter(|l| in_chain(l, phase_name)).collect()
}

fn is_include(line: &str) -> bool {
    is_at_include(line) || head(line).is_some_and(|h| h.control.eq_ignore_ascii_case("include"))
}

/// The numeric actions of a line's control, as `(value, count)` (see
/// [`grammar::numeric_actions`]).
fn numeric_actions(line: &str) -> Vec<(String, usize)> {
    head(line).map_or_else(Vec::new, |h| grammar::numeric_actions(&h))
}

/// The key of the chain's line at `at` and which line with that key it is,
/// counting from 1 (see [`Landing::Line`]).
fn occurrence(chain: &[&str], at: usize) -> (String, usize) {
    let key = line_key(chain[at]);
    let nth = chain[..=at].iter().filter(|l| line_key(l) == key).count();
    (key, nth)
}

fn landing_of(chain: &[&str], at: usize, n: usize) -> Landing {
    let last = chain.len() - 1;
    // A jump longer than the lines left can still land inside an include's
    // expansion, which this file does not show, so an include among the
    // lines it skips makes it `Across` either way.
    let skipped = &chain[at + 1..=(at + n).min(last)];
    let target = (at + n + 1 < chain.len()).then(|| at + n + 1);
    if skipped.iter().any(|l| is_include(l)) {
        return Landing::Across {
            skipped: skipped.iter().map(|l| line_key(l)).collect(),
            target: target.map(|to| occurrence(chain, to)),
        };
    }
    if n > last - at {
        return Landing::PastEnd;
    }
    match target {
        Some(to) => {
            let (key, nth) = occurrence(chain, to);
            Landing::Line { key, nth }
        }
        None => Landing::End,
    }
}

/// One numeric action of a line irlume did not write. Identified by the line's
/// text, which occurrence of that text it is, and the action's value.
struct Jump {
    phase: &'static str,
    line: String,
    ordinal: usize,
    key: String,
    landing: Landing,
    /// The lines it skips (see [`line_key`]).
    skipped: Vec<String>,
}

/// Every numeric action in every phase, of the lines irlume did not write.
fn jumps(text: &str) -> Vec<Jump> {
    let mut out = Vec::new();
    for phase_name in PHASES {
        let chain = chain(text, phase_name);
        let mut seen: Vec<(String, usize)> = Vec::new();
        for (at, line) in chain.iter().enumerate() {
            if is_irlume_line(line) {
                continue;
            }
            let actions = numeric_actions(line);
            if actions.is_empty() {
                continue;
            }
            let text = norm(line);
            let ordinal = match seen.iter_mut().find(|(t, _)| *t == text) {
                Some((_, count)) => {
                    *count += 1;
                    *count
                }
                None => {
                    seen.push((text.clone(), 1));
                    1
                }
            };
            for (key, n) in actions {
                let skipped = chain
                    .iter()
                    .skip(at + 1)
                    .take(n)
                    .map(|l| line_key(l))
                    .collect();
                out.push(Jump {
                    phase: phase_name,
                    line: text.clone(),
                    ordinal,
                    key,
                    landing: landing_of(&chain, at, n),
                    skipped,
                });
            }
        }
    }
    out
}

fn has_numeric_jump(text: &str) -> bool {
    !jumps(text).is_empty()
}

/// A jump irlume did not write that lands somewhere else after a write.
pub(super) struct Shift {
    phase: &'static str,
    /// The jump's line, whitespace normalized, to compare with; a message
    /// names it through [`Names`] instead.
    line: String,
    /// Which line of its phase with that text it is, counting from 1.
    ordinal: usize,
    now: Landing,
    included: bool,
}

fn find_landing(set: &[Jump], j: &Jump) -> Option<Landing> {
    set.iter()
        .find(|o| o.line == j.line && o.ordinal == j.ordinal && o.key == j.key)
        .map(|o| o.landing.clone())
}

/// Every jump in `after` that a line irlume did not write carries and that
/// lands somewhere other than it did in `before`. A jump `before` does not have
/// (a vendor update added it) is compared with the same file without irlume's
/// lines instead: irlume's lines must not change where it lands.
pub(super) fn jump_shifts(before: &str, after: &str) -> Vec<Shift> {
    let old = jumps(before);
    let unwired = jumps(&base(after));
    let mut out: Vec<Shift> = Vec::new();
    for j in jumps(after) {
        let reference = find_landing(&old, &j).or_else(|| find_landing(&unwired, &j));
        if reference.is_some_and(|r| r != j.landing) && !out.iter().any(|s| s.line == j.line) {
            out.push(Shift {
                phase: j.phase,
                line: j.line,
                ordinal: j.ordinal,
                now: j.landing,
                included: false,
            });
        }
    }
    out.extend(included_shifts(before, after, false, false));
    out
}

/// Where an included stack's jump lands in this parent chain. Its offset is
/// counted from the first line after the include, with zero naming that line.
fn included_landing(
    text: &str,
    phase: &str,
    include: &str,
    ordinal: usize,
    offset: usize,
) -> Option<Landing> {
    let (at, expanded) = landing_chain(text, phase, include, ordinal, offset)?;
    let lines: Vec<&str> = expanded.iter().map(String::as_str).collect();
    Some(landing_of(&lines, at, offset.min(lines.len())))
}

/// The chain a landing past an include's end counts lines in, with the jump's
/// own include kept as its starting marker: the parent file's lines of this
/// phase up to and including the `ordinal`th `include`, then every later line
/// with each later include expanded in place, read only as far as `offset`
/// needs. Later includes whose expansion cannot be read end the whole answer.
fn landing_chain(
    text: &str,
    phase: &str,
    include: &str,
    ordinal: usize,
    offset: usize,
) -> Option<(usize, Vec<String>)> {
    let chain = chain(text, phase);
    let at = chain
        .iter()
        .enumerate()
        .filter(|(_, line)| is_include(line) && norm(line) == include)
        .nth(ordinal - 1)
        .map(|(at, _)| at)?;
    // Each later include contributes its modules, not one directive. Keep
    // the source include as a marker so its jump starts at the right place.
    let mut expanded: Vec<String> = chain[..=at].iter().map(|line| line.to_string()).collect();
    let target = at.saturating_add(offset).saturating_add(1);
    for line in chain.iter().skip(at + 1) {
        if expanded.len() > target {
            break;
        }
        if is_include(line) {
            expanded.extend(grammar::expanded_include_lines(line, phase)?);
        } else {
            expanded.push(line.to_string());
        }
    }
    Some((at, expanded))
}

/// Whether a jump that lands on `line` and goes on runs nothing it did not
/// run before: `line` must be irlume's own, of the session phase, under the
/// plain `optional` control, which is `[success=ok new_authtok_reqd=ok
/// default=ignore]` (Linux-PAM `pam.conf(5)`, verified at v1.7.2): it can
/// never terminate that dispatch, never fail it, never jump, so the jump
/// continues to the line it landed on before. Every other control a
/// `pam_irlume.so` session rule can carry (a bracketed one that merely
/// spells `optional` out included) keeps the strict comparison, and so does
/// anything irlume does not own, whose normalized text can still begin with
/// `irlume session`. The module field decides ownership, never a text
/// prefix, and a session stack's failure can still reject
/// `pam_open_session`, which is why nothing but `optional` is walked past.
fn transparent_irlume_session_line(line: &str) -> bool {
    is_irlume_line(line)
        && phase(line) == Some("session")
        && head(line).is_some_and(|h| h.control.eq_ignore_ascii_case("optional"))
}

/// Where an included jump goes on to, past any of irlume's session lines it
/// lands on. Those are all `optional`: they never end the stack, and what a
/// session stack returns grants nothing. So a jump that lands on one runs the
/// same other lines it did. Fedora's `password-auth` ends with such a jump, past
/// `pam_unix.so` for crond, and irlume's line goes right after that include.
/// `pam_irlume.so` lines of the auth phase can decide the stack, so they do not
/// count here, and neither can a session rule of any other control, which a
/// later include may hold: the landing rule itself is checked, not the key.
fn past_session_lines(
    text: &str,
    phase: &str,
    include: &str,
    ordinal: usize,
    offset: usize,
) -> Option<Landing> {
    let mut at = offset;
    loop {
        let (jump_at, expanded) = landing_chain(text, phase, include, ordinal, at)?;
        let lines: Vec<&str> = expanded.iter().map(String::as_str).collect();
        let landing = landing_of(&lines, jump_at, at.min(lines.len()));
        match &landing {
            Landing::Line { .. }
                if lines
                    .get(jump_at + at + 1)
                    .is_some_and(|line| transparent_irlume_session_line(line)) =>
            {
                at += 1
            }
            _ => return Some(landing),
        }
    }
}

/// An included stack may jump onto lines after its include. Compare those
/// actual landing lines, rather than every later irlume line: adding a line
/// beyond the jump's reach does not move it. For the enable check, compare
/// with the proposed file without irlume's lines to exclude vendor-only
/// changes. The caller's reader resolves the include in this service's PAM
/// directory.
fn included_shifts(
    before: &str,
    after: &str,
    caused_by_irlume: bool,
    first_following: bool,
) -> Vec<Shift> {
    let mut out = Vec::new();
    let old_bare = caused_by_irlume.then(|| base(before));
    let new_bare = caused_by_irlume.then(|| base(after));
    for phase_name in PHASES {
        let mut seen: Vec<(String, usize)> = Vec::new();
        for line in chain(after, phase_name) {
            if !is_include(line) {
                continue;
            }
            let key = norm(line);
            let ordinal = match seen.iter_mut().find(|(name, _)| *name == key) {
                Some((_, count)) => {
                    *count += 1;
                    *count
                }
                None => {
                    seen.push((key.clone(), 1));
                    1
                }
            };
            // An unreadable include is handled by the separate no-read
            // policy; this check compares jumps in stacks we can inspect.
            let Some(offsets) = grammar::included_jump_offsets(line, phase_name, first_following)
            else {
                continue;
            };
            for offset in offsets {
                let prior = included_landing(before, phase_name, &key, ordinal, offset);
                let next = included_landing(after, phase_name, &key, ordinal, offset);
                if let (Some(old_bare), Some(new_bare)) = (&old_bare, &new_bare) {
                    let bare = included_landing(new_bare, phase_name, &key, ordinal, offset);
                    let through = past_session_lines(after, phase_name, &key, ordinal, offset);
                    let moved_by_irlume = bare
                        .as_ref()
                        .is_some_and(|bare| through.as_ref() != Some(bare));
                    let already = prior == next
                        && included_landing(old_bare, phase_name, &key, ordinal, offset) == bare;
                    if !moved_by_irlume || already {
                        continue;
                    }
                } else if prior == next {
                    continue;
                }
                let Some(now) = next else { continue };
                out.push(Shift {
                    phase: phase_name,
                    line: key.clone(),
                    ordinal,
                    now,
                    included: true,
                });
                break;
            }
        }
    }
    out
}

/// Included jumps moved by irlume's new lines, including a first write to
/// an in-place stack that has no existing irlume lines to refill.
pub(super) fn included_jumps_moved_by_irlume(before: &str, after: &str) -> Vec<Shift> {
    included_shifts(before, after, true, true)
}

/// The lines of `stripped`, a file without irlume's lines, each of whose
/// numeric jumps skips the same lines and lands on the same line as in the
/// vendor copy, as `(phase, line, ordinal)` ([`Jump`]): irlume's lines had
/// moved them, and taking those lines out gives them back the vendor's own
/// behaviour, as [`strip_shifts`] reads it.
pub(super) fn as_the_vendor_has_them(
    stripped: &str,
    vendor: Option<&str>,
) -> Vec<(&'static str, String, usize)> {
    let Some(v) = vendor else {
        return Vec::new();
    };
    let vendor_jumps = jumps(&base(v));
    let stripped_jumps = jumps(stripped);
    let as_vendor = |j: &Jump| {
        vendor_jumps.iter().any(|o| {
            o.phase == j.phase
                && o.line == j.line
                && o.ordinal == j.ordinal
                && o.key == j.key
                && o.landing == j.landing
                && o.skipped == j.skipped
        })
    };
    let mut out: Vec<(&'static str, String, usize)> = Vec::new();
    for j in &stripped_jumps {
        let id = (j.phase, j.line.clone(), j.ordinal);
        let every = stripped_jumps
            .iter()
            .filter(|o| o.phase == j.phase && o.line == j.line && o.ordinal == j.ordinal)
            .all(as_vendor);
        if every && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// The jumps taking irlume's lines out of `body` moves (see [`jump_shifts`]),
/// except one that then skips the same lines and lands on the same line as in
/// the vendor copy: irlume's lines had moved that jump, and taking them out
/// gives it back the vendor's own behaviour.
fn strip_shifts(body: &str, stripped: &str, vendor: Option<&str>) -> Vec<Shift> {
    let shifts = jump_shifts(body, stripped);
    let Some(v) = vendor else {
        return shifts;
    };
    let vendor_jumps = jumps(&base(v));
    let stripped_jumps = jumps(stripped);
    let as_vendor_has_it = |j: &&Jump| {
        vendor_jumps.iter().any(|o| {
            o.line == j.line
                && o.ordinal == j.ordinal
                && o.key == j.key
                && o.landing == j.landing
                && o.skipped == j.skipped
        })
    };
    // A shift is reported once per line, so it is dropped only when every
    // jump of that line is as the vendor has it.
    shifts
        .into_iter()
        .filter(|s| {
            if s.included {
                let include = chain(stripped, s.phase)
                    .into_iter()
                    .filter(|line| is_include(line) && norm(line) == s.line)
                    .nth(s.ordinal - 1);
                let Some(offsets) =
                    include.and_then(|line| grammar::included_jump_offsets(line, s.phase, false))
                else {
                    return true;
                };
                let vendor_bare = base(v);
                return !offsets.into_iter().all(|offset| {
                    let now = included_landing(stripped, s.phase, &s.line, s.ordinal, offset);
                    now.is_some()
                        && now
                            == included_landing(&vendor_bare, s.phase, &s.line, s.ordinal, offset)
                });
            }
            !stripped_jumps
                .iter()
                .filter(|j| j.line == s.line)
                .all(|j| as_vendor_has_it(&j))
        })
        .collect()
}

impl Shift {
    /// The jump's line for a message ([`Names`]).
    fn named(&self, names: &[Names<'_>]) -> String {
        name_line(names, self.phase, &self.line, self.ordinal)
    }
}

/// Why a write that moves `shifts` is refused, naming each line by its
/// number through `names`, never quoting one.
pub(super) fn shift_reason(shifts: &[Shift], names: &[Names<'_>]) -> String {
    let first = &shifts[0];
    let more = match shifts.len() {
        1 => String::new(),
        n => format!(" (and {} more)", n - 1),
    };
    if first.included {
        return format!(
            "the include on {} would count different lines{more}",
            first.named(names)
        );
    }
    format!(
        "the jump on {} would then land on {}{more}",
        first.named(names),
        first.now.describe(first.phase, names)
    )
}

fn shift_warnings(shifts: &[Shift], why: &str, names: &[Names<'_>]) -> String {
    shifts
        .iter()
        .map(|s| {
            if s.included {
                return format!(
                    "\n    ⚠ the include on {} counts the lines irlume adds; check that include",
                    s.named(names)
                );
            }
            format!(
                "\n    ⚠ the jump on {} now lands on {}{why}; check that jump",
                s.named(names),
                s.now.describe(s.phase, names)
            )
        })
        .collect()
}

/// What a write would do to the numeric jumps in lines irlume did not write.
enum JumpCheck {
    /// No jump lands anywhere new.
    Clear,
    /// A jump the vendor copy carries moves in a file nobody edited that has
    /// none of irlume's lines now, as it does when irlume first creates the
    /// override. The write goes ahead and says where each lands.
    Warn(String),
    /// A jump moves in a file an administrator may have written it into, or
    /// while irlume's lines are in the file and it may count them. Why, for
    /// the message.
    Refuse(String),
}

/// The jumps a write moves because of irlume's lines: each lands somewhere
/// other than it would with irlume's lines taken out, and is not an
/// arrangement the file already had. A vendor file that changed the lines
/// inside its own jump moves that jump without irlume's help, so that does
/// not count. An arrangement the file already had is the same jump landing
/// on the same line as in `before`, where without irlume's lines it also
/// landed where it does now without them: a vendor update that changes where
/// the jump lands without irlume's lines makes it new, even when irlume's
/// lines keep it on the line the old file had.
pub(super) fn jumps_moved_by_irlume(before: &str, after: &str) -> Vec<Shift> {
    let old = jumps(before);
    let old_bare = jumps(&base(before));
    let unwired = jumps(&base(after));
    let mut out: Vec<Shift> = Vec::new();
    for j in jumps(after) {
        let bare = find_landing(&unwired, &j);
        let moved_by_irlume = bare.as_ref().is_some_and(|bare| *bare != j.landing);
        let already = find_landing(&old, &j).is_some_and(|prior| prior == j.landing)
            && find_landing(&old_bare, &j) == bare;
        if moved_by_irlume && !already && !out.iter().any(|s| s.line == j.line) {
            out.push(Shift {
                phase: j.phase,
                line: j.line,
                ordinal: j.ordinal,
                now: j.landing,
                included: false,
            });
        }
    }
    out.extend(included_shifts(before, after, true, false));
    out
}

/// `edited`: the file may hold an administrator's lines, and so jumps written
/// by someone who counted what they saw. The messages name lines through
/// `names`.
fn check_jumps(before: &str, after: &str, edited: bool, names: &[Names<'_>]) -> JumpCheck {
    let shifts = jumps_moved_by_irlume(before, after);
    if shifts.is_empty() {
        JumpCheck::Clear
    } else if edited || has_irlume_line(before) {
        JumpCheck::Refuse(shift_reason(&shifts, names))
    } else {
        JumpCheck::Warn(shift_warnings(
            &shifts,
            " once irlume's lines are in",
            names,
        ))
    }
}

// ---- where irlume's lines go in a file it keeps --------------------------------

/// The longest-common-subsequence table of two line lists. PAM files are a
/// few dozen lines, so the quadratic table is fine.
fn lcs_table(a: &[&str], b: &[&str]) -> Vec<Vec<usize>> {
    let (n, m) = (a.len(), b.len());
    let mut lcs = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    lcs
}

/// For each line of `ours`, whether the longest common subsequence with
/// `theirs` that [`line_diff`] reports keeps it.
fn common_lines(ours: &[&str], theirs: &[&str]) -> Vec<bool> {
    let lcs = lcs_table(ours, theirs);
    let (mut i, mut j) = (0, 0);
    let mut out = vec![false; ours.len()];
    while i < ours.len() && j < theirs.len() {
        if ours[i] == theirs[j] {
            out[i] = true;
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// What PAM reads of a line, whitespace normalized: how irlume compares a
/// file's lines with its vendor copy's. A comment added to a vendor line
/// leaves it the vendor's line, and a blank or comment line, which PAM does
/// not read, is empty.
fn pam_key(line: &str) -> String {
    norm(directive(line))
}

/// For each line of `bare` (a file without irlume's lines), whether an
/// administrator may have written it.
///
/// In a file nobody edited (`edited` false) none is. Otherwise it is a line
/// PAM reads that the vendor copy does not have there, matched on what PAM
/// reads by a longest common subsequence. A line whose text the file has more
/// often than the vendor copy is an administrator's copy, and since the match
/// cannot tell which copy is the vendor's, every copy counts as theirs. With
/// no vendor copy to compare with, every line PAM reads may be theirs. A
/// blank or comment line never is: moving past it changes nothing PAM does.
fn own_lines(bare: &str, vendor: Option<&str>, edited: bool) -> Vec<bool> {
    let ours: Vec<String> = bare.lines().map(pam_key).collect();
    if !edited {
        return vec![false; ours.len()];
    }
    let Some(v) = vendor else {
        return ours.iter().map(|k| !k.is_empty()).collect();
    };
    let read: Vec<usize> = (0..ours.len()).filter(|&i| !ours[i].is_empty()).collect();
    let a: Vec<&str> = read.iter().map(|&i| ours[i].as_str()).collect();
    let theirs: Vec<String> = base(v)
        .lines()
        .map(pam_key)
        .filter(|k| !k.is_empty())
        .collect();
    let b: Vec<&str> = theirs.iter().map(String::as_str).collect();
    let count = |set: &[&str], key: &str| set.iter().filter(|k| **k == key).count();
    let common = common_lines(&a, &b);
    let mut own = vec![false; ours.len()];
    for (n, &i) in read.iter().enumerate() {
        own[i] = !common[n] || count(&a, a[n]) > count(&b, a[n]);
    }
    own
}

/// Each of irlume's lines in `text` with its kind and its slot: how many of
/// the administrator's lines (`own`, indexed by the lines irlume did not
/// write) come before it.
fn slots(text: &str, own: &[bool]) -> Vec<(String, usize)> {
    let (mut seen, mut admin) = (0usize, 0usize);
    let mut out = Vec::new();
    for line in text.lines() {
        if is_irlume_line(line) {
            out.push((kind(line), admin));
        } else {
            if own.get(seen).copied().unwrap_or(true) {
                admin += 1;
            }
            seen += 1;
        }
    }
    out
}

/// The first administrator's line `candidate` would move one of irlume's
/// lines past, compared with `body`; both have the same lines irlume did not
/// write. A line of a kind `body` has must keep its slot; a line of a new kind
/// may only go into a slot where irlume already has a line. `Some` of the
/// line's index in `body`, or of `None` when it cannot be told.
fn crossing(body: &str, candidate: &str, bare: &str, own: &[bool]) -> Option<Option<usize>> {
    // `bare` is `body` without irlume's lines, in order.
    let theirs: Vec<usize> = body
        .lines()
        .enumerate()
        .filter(|(_, l)| !is_irlume_line(l))
        .map(|(at, _)| at)
        .collect();
    let admin_lines: Vec<usize> = bare
        .lines()
        .zip(own)
        .enumerate()
        .filter(|(_, (_, admin))| **admin)
        .map(|(at, _)| at)
        .collect();
    let before = slots(body, own);
    let held: Vec<usize> = before.iter().map(|(_, s)| *s).collect();
    let mut paired: Vec<(String, usize)> = Vec::new();
    for (k, slot) in slots(candidate, own) {
        let n = match paired.iter_mut().find(|(pk, _)| *pk == k) {
            Some((_, count)) => {
                *count += 1;
                *count - 1
            }
            None => {
                paired.push((k.clone(), 1));
                0
            }
        };
        let old = before
            .iter()
            .filter(|(bk, _)| *bk == k)
            .nth(n)
            .map(|(_, s)| *s);
        let other = match old {
            Some(o) if o == slot => continue,
            Some(o) => o,
            None if held.contains(&slot) => continue,
            None => held
                .iter()
                .copied()
                .min_by_key(|h| h.abs_diff(slot))
                .unwrap_or(slot),
        };
        let crossed = slot.min(other);
        return Some(
            admin_lines
                .get(crossed)
                .and_then(|&at| theirs.get(at).copied()),
        );
    }
    None
}

/// `body` with each of irlume's lines replaced by the line of the same kind in
/// `candidate`, in order: the new text in the old places. A line of a kind
/// `candidate` has fewer of (a stray copy, or a job the new settings drop) is
/// removed. `None` when `candidate` has a line with no old place to take.
fn substitute(body: &str, candidate: &str) -> Option<String> {
    let mut want: Vec<(String, &str)> = candidate
        .lines()
        .filter(|l| is_irlume_line(l))
        .map(|l| (kind(l), l))
        .collect();
    let mut out = Vec::new();
    for line in body.lines() {
        if is_irlume_line(line) {
            let k = kind(line);
            if let Some(at) = want.iter().position(|(wk, _)| *wk == k) {
                out.push(want.remove(at).1.to_string());
            }
        } else {
            out.push(line.to_string());
        }
    }
    want.is_empty().then(|| format!("{}\n", out.join("\n")))
}

/// The index of the password line of `bare` (a file without irlume's lines
/// that may hold an administrator's): the line irlume wires next to when none
/// of its lines are in such a file.
///
/// It is the first line that includes or substacks a shared password stack
/// irlume knows by name, else the first auth substack. With a vendor copy it
/// is the first such line that is not an administrator's (`own`). Without one
/// (`vendor_known` false) every line may be an administrator's, so it is the
/// first such line, taken only when no other line of the file has its text.
fn password_line(bare: &str, own: &[bool], vendor_known: bool) -> Option<usize> {
    let lines: Vec<&str> = bare.lines().collect();
    let named = |l: &str| is_include_auth_layout(l) || is_passwd_substack(l, "auth");
    let first = |take: &dyn Fn(usize) -> bool| {
        (0..lines.len())
            .find(|&i| named(lines[i]) && take(i))
            .or_else(|| (0..lines.len()).find(|&i| is_auth_substack_anchor(lines[i]) && take(i)))
    };
    if vendor_known {
        return first(&|i| !own.get(i).copied().unwrap_or(true));
    }
    let k = first(&|_| true)?;
    let key = pam_key(lines[k]);
    (lines.iter().filter(|l| pam_key(l) == key).count() == 1).then_some(k)
}

/// Whether taking irlume's lines out of `body` would leave a file irlume
/// cannot wire again where they are: an edited file (`edited`) whose password
/// line irlume cannot tell (see [`password_line`]). A disable then keeps
/// inactive lines in their places, as it does for a jump that counts them.
fn strip_loses_place(body: &str, vendor: Option<&str>, edited: bool) -> bool {
    let bare = base(body);
    edited && password_line(&bare, &own_lines(&bare, vendor, true), vendor.is_some()).is_none()
}

/// `wire` applied from the file's password line on (see [`password_line`]),
/// in a file with none of irlume's lines that may hold an administrator's:
/// every line above it (a faillock or a group gate, the vendor's or not)
/// stays above irlume's lines, which the recipe puts next to it. `None` when
/// there is no such line, the recipe refuses, or the recipe anchors on
/// another line.
fn anchored(
    bare: &str,
    own: &[bool],
    vendor_known: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Option<String> {
    let lines: Vec<&str> = bare.lines().collect();
    let k = password_line(bare, own, vendor_known)?;
    let (tail, ok) = wire(&format!("{}\n", lines[k..].join("\n")));
    if !ok {
        return None;
    }
    // Every recipe puts one of its lines directly above or below the line it
    // anchors on, and that line is the first of the tail it did not write.
    let t: Vec<&str> = tail.lines().collect();
    let at = t.iter().position(|l| !is_irlume_line(l))?;
    let irlume_at = |j: Option<usize>| j.and_then(|j| t.get(j)).is_some_and(|l| is_irlume_line(l));
    if !irlume_at(at.checked_sub(1)) && !irlume_at(Some(at + 1)) {
        return None;
    }
    Some(if k == 0 {
        tail
    } else {
        format!("{}\n{tail}", lines[..k].join("\n"))
    })
}

/// Why irlume's lines cannot be updated in a file it keeps.
enum Misplaced {
    /// The update would move one of irlume's lines past this line, which an
    /// administrator may have placed around irlume's on purpose: its index in
    /// the body, when it can be told.
    Crossing(Option<usize>),
    /// The file has none of irlume's lines and no password stack irlume can
    /// tell is not an administrator's to wire next to (see [`anchored`]).
    NoPasswordAnchor,
}

/// Where irlume's lines go when it updates them in a file it keeps.
///
/// `wired` is the recipe applied to the file without irlume's lines. In a
/// file nobody edited (`edited` false) every line is the vendor's, so it is
/// used as a rebuild would use it. Otherwise it is used when it keeps each of
/// irlume's lines on the same side of every line an administrator added. The
/// recipe anchors on the first auth line of some shapes (sudo, polkit), which
/// can be an administrator's faillock or group gate above irlume's line; then
/// each new line takes the place of the old one of the same kind instead,
/// which covers a change of irlume's line text such as the polkit stanza
/// migration. A file with none of irlume's lines gets them next to its
/// password stack, below every line above it (see [`anchored`]).
fn arrange(
    body: &str,
    bare: &str,
    wired: String,
    vendor: Option<&str>,
    edited: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<String, Misplaced> {
    let begin = wired
        .lines()
        .find(|line| is_irlume_line(line) && kind(line) == "auth begin");
    let Some(begin) = begin else {
        return arrange_without_begin(body, bare, wired, vendor, edited, wire);
    };
    let without_begin = |text: &str| {
        format!(
            "{}\n",
            text.lines()
                .filter(|line| !(is_irlume_line(line) && kind(line) == "auth begin"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let body = without_begin(body);
    let next = without_begin(&wired);
    let wire_without_begin = |text: &str| {
        let (text, ok) = wire(text);
        (without_begin(&text), ok)
    };
    let arranged = arrange_without_begin(&body, bare, next, vendor, edited, &wire_without_begin)?;
    let mut lines: Vec<&str> = arranged.lines().collect();
    let first = lines
        .iter()
        .position(|line| is_auth_directive(line) || is_at_include(line))
        .ok_or(Misplaced::NoPasswordAnchor)?;
    // The entry marker never grants and must run before every factor. All
    // other irlume lines retain the ordinary crossing and substitution rules;
    // the caller still checks jumps against the complete result below.
    lines.insert(first, begin);
    Ok(format!("{}\n", lines.join("\n")))
}

fn arrange_without_begin(
    body: &str,
    bare: &str,
    wired: String,
    vendor: Option<&str>,
    edited: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<String, Misplaced> {
    let own = own_lines(bare, vendor, edited);
    if !has_irlume_line(body) {
        if !edited {
            return Ok(wired);
        }
        return anchored(bare, &own, vendor.is_some(), wire).ok_or(Misplaced::NoPasswordAnchor);
    }
    match crossing(body, &wired, bare, &own) {
        None => Ok(wired),
        Some(line) => substitute(body, &wired).ok_or(Misplaced::Crossing(line)),
    }
}

// ---- the human diff ------------------------------------------------------------

/// A plain line diff: `- ` for a line only in `ours`, `+ ` for one only in
/// `theirs`, unchanged lines left out.
pub(super) fn line_diff(ours: &str, theirs: &str) -> Vec<String> {
    let a: Vec<&str> = ours.lines().collect();
    let b: Vec<&str> = theirs.lines().collect();
    let (n, m) = (a.len(), b.len());
    let lcs = lcs_table(&a, &b);
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < n && j < m {
        if a[i] == b[j] {
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            out.push(format!("- {}", a[i]));
            i += 1;
        } else {
            out.push(format!("+ {}", b[j]));
            j += 1;
        }
    }
    out.extend(a[i..].iter().map(|l| format!("- {l}")));
    out.extend(b[j..].iter().map(|l| format!("+ {l}")));
    out
}

fn diff_block(etc: &str, vendor_path: &str, body: &str, vendor: &str) -> String {
    let lines = line_diff(&base(body), &base(vendor));
    let mut out = format!(
        "    lines that differ from {vendor_path} (irlume's own lines not shown; \
         - only in {etc}, + only in {vendor_path}):"
    );
    for line in lines.iter().take(DIFF_CAP) {
        out.push_str("\n    ");
        out.push_str(line);
    }
    if lines.len() > DIFF_CAP {
        out.push_str(&format!("\n    … {} more", lines.len() - DIFF_CAP));
    }
    out
}

/// `stale`: `<etc>.pre-irlume` already holds a different file, which stops
/// `--force` until it is moved away.
fn force_hint(etc: &str, vendor_path: &str, scope_flag: &str, stale: bool) -> String {
    let first = if stale {
        format!("\n      move {etc}{BACKUP} away first: it holds a different file")
    } else {
        String::new()
    };
    format!(
        "\n    to rebuild it from {vendor_path} and keep this file as {etc}{BACKUP}:{first}\
         \n      irlume login enable{scope_flag} --force   (preview)\
         \n      sudo irlume login enable{scope_flag} --apply --force"
    )
}

/// Whether `<etc>.pre-irlume` holds a file other than the current one.
fn stale_backup(i: &Input<'_>) -> bool {
    i.backup.is_some_and(|b| Some(b) != i.current)
}

/// How many lines the vendor copy has that the file lacks, when that is the
/// only way the file differs from it: every line irlume did not write is the
/// vendor's, in the vendor's order. The vendor added lines after irlume wrote
/// the file, or someone deleted them; irlume cannot tell which, so such a
/// file is kept like any other it did not write, and says so.
fn lacks(body: &str, vendor: Option<&str>) -> Option<usize> {
    let diff = line_diff(&base(body), &base(vendor?));
    (!diff.is_empty() && diff.iter().all(|l| l.starts_with("+ "))).then_some(diff.len())
}

fn lines_word(n: usize) -> String {
    match n {
        1 => "1 line".to_string(),
        n => format!("{n} lines"),
    }
}

// ---- the decision --------------------------------------------------------------

/// Everything the decision for one override needs, read by the caller.
pub(super) struct Input<'a> {
    pub(super) etc: &'a str,
    pub(super) vendor_path: &'a str,
    /// The `/etc` file, which must be an override, or `None` when absent.
    pub(super) current: Option<&'a str>,
    /// The vendor file, or `None` when absent. An unreadable one is the
    /// caller's error: it is never treated as removed.
    pub(super) vendor: Option<&'a str>,
    /// `<etc>.pre-irlume`, when there is one.
    pub(super) backup: Option<&'a str>,
    /// Whether this run wants irlume's lines in the file.
    pub(super) enable: bool,
    /// `login enable --force`: rebuild an edited override from the vendor file.
    pub(super) force: bool,
    /// `login enable --adjust-jumps` or `login disable --adjust-jumps`: when
    /// irlume's lines would move a numeric jump, change the jump's value so
    /// it skips the same lines of the file and lands on the same line (a
    /// fingerprint's success on irlume's permit landing), where that can be
    /// shown ([`adjust`]).
    pub(super) adjust_jumps: bool,
    /// The command the person ran, `enable` or `disable`, for the commands a
    /// message offers. An `enable` also takes irlume's lines out of a file
    /// its configuration no longer wants them in, with `enable` false.
    pub(super) command: &'a str,
    /// ` --with-sudo` or ` --with-polkit` for the hint, or empty.
    pub(super) scope_flag: &'a str,
    pub(super) wire: &'a dyn Fn(&str) -> (String, bool),
    /// Whether libpam loads the file a `substack` line names as one stack,
    /// which `--adjust-jumps` needs to count the lines a jump skips as libpam
    /// does ([`adjust`]). The caller reads it through the same reader it sets
    /// around the decision for the stacks an include names
    /// ([`grammar::with_stack_reader`]).
    pub(super) opens: &'a dyn Fn(&str) -> bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Write {
    Nothing,
    Replace(String),
    Remove,
}

pub(super) struct Decision {
    pub(super) change: PlannedChange,
    pub(super) write: Write,
    /// Copy the current file to `<etc>.pre-irlume` before the write.
    pub(super) keep_copy: bool,
    pub(super) message: String,
    /// The diff and the `--force` hint, for a human run.
    pub(super) detail: Option<String>,
    /// irlume's lines in the file are not the ones this run wanted: updating
    /// or adding them was refused, and the file keeps what it has.
    pub(super) unmet: bool,
    /// `--adjust-jumps` would handle the file differently: an enable refused
    /// (`unmet`) only because it would move a numeric jump, which the flag
    /// makes by changing that jump's value, or a run taking irlume's lines
    /// out that leaves inactive lines where the flag removes them, lowering
    /// a jump that counts them or moving a landing off one of them. False
    /// when the run has the flag.
    pub(super) adjustable: bool,
    /// The write adds the tracking line to a file and changes no PAM line.
    /// A file that may not be written (immutable, or on a read-only mount)
    /// then loses nothing by being left as it is.
    pub(super) header_only: bool,
}

fn keep(change: PlannedChange, message: String) -> Decision {
    Decision {
        change,
        write: Write::Nothing,
        keep_copy: false,
        message,
        detail: None,
        unmet: false,
        adjustable: false,
        header_only: false,
    }
}

fn replace(change: PlannedChange, content: String, message: String) -> Decision {
    Decision {
        change,
        write: Write::Replace(content),
        keep_copy: false,
        message,
        detail: None,
        unmet: false,
        adjustable: false,
        header_only: false,
    }
}

/// The lines an adjustment changes, each by its number with its jumps before
/// and after, then where an action of the line now lands when that is
/// another line, then each action that lands elsewhere with its value kept,
/// indented for continuation lines of a message. No line is quoted: a
/// module's arguments can hold a secret, and reconcile's messages reach the
/// system journal.
fn changed_lines(adjusted: &adjust::Adjusted) -> String {
    let mut out = String::new();
    for c in &adjusted.changed {
        out.push_str(&format!("\n      {}", c.describe()));
        for note in &c.notes {
            out.push_str(&format!("\n        {note}"));
        }
    }
    for note in &adjusted.moved {
        out.push_str(&format!("\n      {note}"));
    }
    out
}

/// What an adjustment does to the jumps, for the line that introduces
/// [`changed_lines`]: the lines it changes, and that every jump skips the
/// same lines of the administrator's as before and lands on the same line,
/// except where [`changed_lines`] says otherwise.
fn adjusted_summary(adjusted: &adjust::Adjusted, done: bool) -> String {
    let lines = match adjusted.changed.len() {
        0 => "no value",
        1 => "this line",
        _ => "these lines",
    };
    let noted = !adjusted.moved.is_empty() || adjusted.changed.iter().any(|c| !c.notes.is_empty());
    format!(
        "{} {lines}; every numeric jump {}skips the same lines of yours as before and lands on \
         the same line{}",
        if done { "changed" } else { "changing" },
        if done { "" } else { "then " },
        if noted { ", except as noted" } else { "" }
    )
}

/// What a write made with `--adjust-jumps` did to the jumps, for its line.
fn adjusted_note(adjusted: &adjust::Adjusted) -> String {
    format!(
        "\n    --adjust-jumps {}:{}",
        adjusted_summary(adjusted, true),
        changed_lines(adjusted)
    )
}

/// Why `--adjust-jumps` cannot keep a jump's landing, for the line after a
/// refusal.
fn adjust_refusal(cannot: &str) -> String {
    format!("\n    --adjust-jumps cannot keep that jump's landing: {cannot}")
}

/// What follows [`adjust::OWN_LINES`] in an enable's refusal: the two
/// commands that get there when a disable with the flag takes irlume's lines
/// out of this file (so that an enable with it then only adds them), or why
/// that disable cannot either. It keeps inactive lines where irlume could
/// not tell where to put its lines back, and where lowering a jump is
/// refused.
fn own_lines_way(
    i: &Input<'_>,
    p: &Parsed<'_>,
    bare: &str,
    edited: bool,
    source: &adjust::Source<'_>,
) -> String {
    let cannot = if strip_loses_place(&p.body, i.vendor, edited) {
        Some("irlume could not tell where to put them back".to_string())
    } else {
        adjust::lower(&p.body, bare, source).err()
    };
    let scope = i.scope_flag;
    match cannot {
        None => format!(
            "; take them out first, then add irlume's lines:\
             \n      sudo irlume login disable{scope} --apply --adjust-jumps\
             \n      sudo irlume login enable{scope} --apply --adjust-jumps"
        ),
        Some(why) => {
            format!("; `irlume login disable --adjust-jumps` cannot take them out either: {why}")
        }
    }
}

/// What `--adjust-jumps` would change instead of keeping the file, and the
/// commands, for the refusal a run without it prints.
fn adjust_offer(action: &str, scope_flag: &str, adjusted: &adjust::Adjusted, what: &str) -> String {
    format!(
        "\n    --adjust-jumps {what}, {}:{}\
         \n      irlume login {action}{scope_flag} --adjust-jumps   (preview)\
         \n      sudo irlume login {action}{scope_flag} --apply --adjust-jumps",
        adjusted_summary(adjusted, false),
        changed_lines(adjusted)
    )
}

fn no_anchor(etc: &str) -> Decision {
    keep(
        PlannedChange::NoAnchor,
        format!("· {etc}: no anchor to wire (skipped)"),
    )
}

/// A file with a line that ends in `\`, left as it is. PAM joins such a
/// line with the next one into one rule, so taking out, adding or rewriting
/// one physical line can change another rule: remove irlume's line after a
/// continued one and the continued rule takes in the next line instead, the
/// password stack included. Every wiring recipe refuses such a file for the
/// same reason.
fn continued(i: &Input<'_>) -> Decision {
    Decision {
        unmet: true,
        ..keep(
            PlannedChange::KeepEditedOverride,
            continued_message(i.etc, i.enable, i.vendor.map(|_| i.vendor_path)),
        )
    }
}

/// The line that reports a file kept as it is because a line in it ends in
/// `\`, for an override and for a stack irlume edits in place alike.
/// `vendor_path` names the vendor copy a disable can fall back to by deleting
/// the file, when there is one.
pub(super) fn continued_message(etc: &str, enable: bool, vendor_path: Option<&str>) -> String {
    let way = match (enable, vendor_path) {
        (true, _) => "join those lines by hand and run this again".to_string(),
        (false, Some(vendor_path)) => format!(
            "join those lines or take irlume's lines out by hand, or delete it to use \
             {vendor_path}"
        ),
        (false, None) => "join those lines or take irlume's lines out by hand".to_string(),
    };
    format!(
        "⚠ {etc}: kept as it is: a line in it ends in `\\`, which PAM joins with the next \
         line, and irlume does not change such a file line by line; {way}"
    )
}

/// A file with a line irlume does not read as PAM does ([`unreadable_line`]),
/// left as it is: irlume cannot tell what a change to it would do.
fn unreadable(i: &Input<'_>, line: &UnreadLine<'_>) -> Decision {
    Decision {
        unmet: true,
        ..keep(
            PlannedChange::KeepEditedOverride,
            unreadable_message(i.etc, i.enable, i.vendor.map(|_| i.vendor_path), line),
        )
    }
}

/// A line irlume does not read as PAM does, for a message: `irlume does not
/// read line 7 as PAM does (why)`, with `of <file>` after the number when
/// `file` is given. The line itself is never quoted: a module's arguments
/// can hold a secret, and reconcile's messages go to the system journal.
pub(super) fn unread_sentence(line: &UnreadLine<'_>, file: Option<&str>) -> String {
    let of = file.map_or_else(String::new, |file| format!(" of {file}"));
    format!(
        "irlume does not read line {}{of} as PAM does ({})",
        line.number,
        line.why.describe()
    )
}

/// The line that reports a file kept as it is because PAM reads one of its
/// lines differently from irlume ([`unreadable_line`]), for an override and
/// for a stack irlume edits in place alike. `vendor_path` names the vendor
/// copy a disable can fall back to by deleting the file, when there is one.
pub(super) fn unreadable_message(
    etc: &str,
    enable: bool,
    vendor_path: Option<&str>,
    line: &UnreadLine<'_>,
) -> String {
    let way = match (enable, vendor_path) {
        (true, _) => "correct that line and run this again".to_string(),
        (false, Some(vendor_path)) => format!(
            "correct that line or take irlume's lines out by hand, or delete it to use \
             {vendor_path}"
        ),
        (false, None) => "correct that line or take irlume's lines out by hand".to_string(),
    };
    format!(
        "⚠ {etc}: kept as it is: {}, and it changes no file it cannot read as PAM does; {way}",
        unread_sentence(line, None)
    )
}

/// How to take the vendor file after all when irlume's lines would move one
/// of its numeric jumps.
fn take_anyway(etc: &str, vendor_path: &str, scope_flag: &str) -> String {
    format!(
        "to take {vendor_path} anyway, delete {etc} and run `sudo irlume login \
         enable{scope_flag} --apply`, which creates it again with irlume's lines in, and then \
         check that jump"
    )
}

/// The one decision for an irlume-created override, whoever runs it.
///
/// An override with lines irlume did not write is never rebuilt from the
/// vendor file without `force`; irlume updates only its own lines in it, and
/// only when that changes neither where a jump in the other lines lands nor
/// which side of them its lines are on. One nobody edited follows the vendor
/// file. One whose vendor file is gone is the service's only configuration
/// and is never deleted.
///
/// # Errors
///
/// The current file is not an override (it changed after the caller looked),
/// or `force` would replace a different `<etc>.pre-irlume`.
pub(super) fn decide(i: &Input<'_>) -> Result<Decision, String> {
    let scoped_wire = |text: &str| {
        let (text, changed) = (i.wire)(text);
        (
            scope_attempt_markers(&text, super::service_name(i.etc)),
            changed,
        )
    };
    let scoped = Input {
        wire: &scoped_wire,
        ..*i
    };
    let i = &scoped;
    use Class::*;
    let etc = i.etc;
    let Some(current) = i.current else {
        return Ok(match (i.enable, i.vendor) {
            (false, None) => keep(
                PlannedChange::NotInstalled,
                format!("· {etc}: not installed (skipped)"),
            ),
            (false, Some(_)) => keep(PlannedChange::NotWired, format!("· {etc}: not wired")),
            (true, None) => keep(
                PlannedChange::NotInstalled,
                format!("· {etc}: not installed (skipped)"),
            ),
            (true, Some(v)) => {
                if let Some(line) = unreadable_line(v) {
                    return Ok(Decision {
                        unmet: true,
                        ..keep(
                            PlannedChange::KeepEditedOverride,
                            format!(
                                "⚠ {etc}: not created: {}, and it makes no file from one it \
                                 cannot read as PAM does",
                                unread_sentence(&line, Some(i.vendor_path))
                            ),
                        )
                    });
                }
                let (wired, ok) = (i.wire)(&base(v));
                if !ok {
                    no_anchor(etc)
                } else {
                    let names = [Names::of(v, i.vendor_path)];
                    let warn = match check_jumps(&base(v), &wired, false, &names) {
                        JumpCheck::Warn(w) => w,
                        _ => String::new(),
                    };
                    replace(
                        PlannedChange::MaterializeOverride,
                        render(i.vendor_path, v, &wired),
                        format!(
                            "✓ {etc}: materialized override from {}{warn}",
                            i.vendor_path
                        ),
                    )
                }
            }
        });
    };
    let Some(p) = parse(current) else {
        return Err(format!(
            "{etc} changed while irlume was reading it; not touched"
        ));
    };
    let class = classify(&p, i.vendor);
    if !i.enable {
        return Ok(remove_or_strip(i, &p, class, false));
    }
    // An unedited override follows its vendor copy. The old body's anchor
    // may be gone while the updated vendor supplies a new one; rebuild from
    // that copy before considering no-anchor removal of the old lines.
    if class == U2 && i.vendor.is_some_and(|v| (i.wire)(&base(v)).1) {
        return Ok(rebuild(i, current, &p, class));
    }
    // Every enable reads the file's own lines, if only to check where their
    // jumps land, even one that rebuilds it from the vendor file.
    // A no-anchor cleanup can discard an unedited override whole, even if
    // one of its lines cannot be parsed. An edited one keeps its other bytes.
    if has_irlume_line(&p.body) && recipe_has_no_anchor(&base(&p.body), i.wire) {
        return Ok(remove_or_strip(i, &p, class, true));
    }
    if let Some(line) = p.unreadable() {
        return Ok(unreadable(i, &line));
    }
    if i.force && matches!(class, E1 | E2 | L2) {
        return forced(i, current, &p, class);
    }
    Ok(match class {
        U3 | E3 | L3 => vendor_gone(i, &p, class),
        U1 | U2 | L1 => rebuild(i, current, &p, class),
        E1 | E2 | L2 => rewire_edited(i, &p, class),
    })
}

/// Disable, and the removal an enable that finds no anchor makes
/// (`no_anchor` true, #932). A file nobody edited is deleted, which restores
/// the vendor copy. Any other is kept: irlume's lines are removed from it,
/// or replaced by inactive lines in the same places when a numeric jump in
/// the other lines counts them and would land somewhere else without them,
/// or when irlume could not tell where to put them back without them (see
/// [`strip_loses_place`]). `no_anchor` words the reports as the reason the
/// lines come out, and the held file reports `NoAnchor` rather than
/// `NotWired`, so a requested scope still counts as unmet.
fn remove_or_strip(i: &Input<'_>, p: &Parsed<'_>, class: Class, no_anchor: bool) -> Decision {
    let (etc, vendor_path) = (i.etc, i.vendor_path);
    if matches!(class, Class::U1 | Class::U2 | Class::L1) {
        // Vendor text plus irlume's lines: deleting it loses nothing.
        return Decision {
            write: Write::Remove,
            ..keep(
                PlannedChange::RemoveOverride,
                if no_anchor {
                    format!(
                        "✓ {etc}: no anchor to wire, so the override came out ({vendor_path} \
                             restored)"
                    )
                } else {
                    format!("✓ {etc}: removed override (vendor restored)")
                },
            )
        };
    }
    let (stripped, had) = unwire_lines(&p.body);
    if !had {
        return keep(PlannedChange::NotWired, format!("· {etc}: not wired"));
    }
    if has_line_continuation(p.text) && (!no_anchor || !removal_preserves_continuations(p.text)) {
        return continued(i);
    }
    let kept_why = match (i.vendor, lacks(&p.body, i.vendor)) {
        (None, _) => {
            format!("{vendor_path} is gone, so this file is the service's only configuration")
        }
        (Some(_), Some(n)) => format!(
            "it lacks {} {vendor_path} has, and irlume cannot tell whether they were removed on \
             purpose; delete it to use {vendor_path}",
            lines_word(n)
        ),
        (Some(_), None) => {
            format!("it has lines irlume did not write; delete it to use {vendor_path}")
        }
    };
    // With a line irlume does not read as PAM does, irlume's lines come out
    // with every other byte kept, which moves no other line's landing while
    // no numeric jump counts them; the file is kept as it is otherwise.
    if let Some(line) = p.unreadable() {
        if jump_could_count_irlume_lines(p.text) {
            return unreadable(i, &line);
        }
        return replace(
            PlannedChange::StripInPlace,
            without_irlume_lines(p.text),
            format!(
                "✓ {etc}: removed irlume's lines and kept every other byte as it is, since {}; \
                 {kept_why}",
                unread_sentence(&line, None)
            ),
        );
    }
    if has_line_continuation(p.text) {
        if jump_could_count_irlume_lines(p.text) {
            return continued(i);
        }
        return replace(
            PlannedChange::StripInPlace,
            without_irlume_lines(p.text),
            format!(
                "✓ {etc}: removed irlume's lines and kept every other byte as it is; {kept_why}"
            ),
        );
    }
    let shifts = strip_shifts(&p.body, &stripped, i.vendor);
    let loses_place = strip_loses_place(&p.body, i.vendor, class.edited());
    // Why removing irlume's lines would change the file's behaviour or lose
    // their places, and when a later disable can remove them after all.
    let held = if !shifts.is_empty() {
        let why =
            shift_reason(&shifts, &[p.names()]).replacen("would then land on", "would land on", 1);
        Some((
            format!("change a jump: without them {why}"),
            format!("without them {why}"),
            "once that jump no longer counts them",
        ))
    } else if loses_place {
        let why = "irlume could not tell where to put them back";
        Some((
            format!("lose their places: {why}"),
            format!("without them {why}"),
            "once the file has a password line irlume can tell apart",
        ))
    } else {
        None
    };
    // A jump that counts irlume's lines can instead be lowered by the lines
    // taken out of it, so it skips the same lines of the file and lands on
    // the same line, or on the first line after irlume's when it landed on
    // one of them: with `--adjust-jumps`, or offered without it, naming the
    // command the person ran (an enable takes irlume's lines out of a file
    // its configuration no longer wants them in). Not while irlume could
    // not tell where to put its lines back.
    let source = adjust::Source {
        carriage_return: has_read_carriage_return(p.text),
        opens: i.opens,
        number: &|at| p.line_number(at),
        vendor: i.vendor,
    };
    let lowered = (!shifts.is_empty() && !loses_place).then(|| {
        if shifts.iter().any(|shift| shift.included) {
            Err("the jump is in a stack this file includes".to_string())
        } else {
            adjust::lower(&p.body, &stripped, &source)
        }
    });
    // The plan marks a surface the flag would handle differently: inactive
    // lines without it, irlume's lines removed with it.
    let adjustable = held.is_some() && !i.adjust_jumps && matches!(lowered, Some(Ok(_)));
    let (body, message) = match (held, &lowered) {
        (None, _) => (
            stripped,
            if no_anchor {
                format!("✓ {etc}: no anchor to wire, so irlume's lines came out; {kept_why}")
            } else {
                format!("✓ {etc}: removed irlume's lines and kept the file; {kept_why}")
            },
        ),
        (Some(_), Some(Ok(adjusted))) if i.adjust_jumps => (
            adjusted.text.clone(),
            if no_anchor {
                format!(
                    "✓ {etc}: no anchor to wire, so irlume's lines came out and the jump that \
                     counted them was lowered; {kept_why}{}",
                    adjusted_note(adjusted)
                )
            } else {
                format!(
                    "✓ {etc}: removed irlume's lines and kept the file; {kept_why}{}",
                    adjusted_note(adjusted)
                )
            },
        ),
        (Some((change, without, until)), _) => {
            let then = match &lowered {
                Some(Ok(adjusted)) if !i.adjust_jumps => adjust_offer(
                    i.command,
                    i.scope_flag,
                    adjusted,
                    "removes irlume's lines instead",
                ),
                Some(Err(cannot)) if i.adjust_jumps => adjust_refusal(cannot),
                _ => String::new(),
            };
            // Inactive lines in their places keep every jump where it lands
            // now, and keep the places for the next enable.
            let inert = neutralize(&p.body);
            if inert == normalize(&p.body) {
                return Decision {
                    adjustable,
                    ..keep(
                        if no_anchor {
                            PlannedChange::NoAnchor
                        } else {
                            PlannedChange::NotWired
                        },
                        if no_anchor {
                            format!(
                                "· {etc}: no anchor to wire; inactive lines hold the places of \
                                 irlume's lines, because {without}{then}"
                            )
                        } else {
                            format!(
                                "· {etc}: not wired; inactive lines hold the places of irlume's \
                                 lines, because {without}{then}"
                            )
                        },
                    )
                };
            }
            (
                inert,
                if no_anchor {
                    format!(
                        "✓ {etc}: no anchor to wire, so irlume's lines turned into inactive \
                         pam_permit.so lines and kept the file; {kept_why}\n    removing them \
                         instead would {change}; {until}, `sudo irlume login disable --apply` \
                         removes them{then}"
                    )
                } else {
                    format!(
                        "✓ {etc}: turned irlume's lines into inactive pam_permit.so lines and \
                         kept the file; {kept_why}\n    removing them instead would {change}; \
                         {until}, `sudo irlume login disable --apply` removes them{then}"
                    )
                },
            )
        }
    };
    Decision {
        detail: i.vendor.map(|v| {
            format!(
                "{}\n    delete {etc} to use {vendor_path}",
                diff_block(etc, vendor_path, &p.body, v)
            )
        }),
        adjustable,
        ..replace(PlannedChange::StripInPlace, keep_header(p, &body), message)
    }
}

fn forced(i: &Input<'_>, current: &str, p: &Parsed<'_>, class: Class) -> Result<Decision, String> {
    let (etc, vendor_path) = (i.etc, i.vendor_path);
    let v = i
        .vendor
        .ok_or_else(|| format!("{etc}: {vendor_path} is gone"))?;
    if let Some(line) = unreadable_line(v) {
        return Ok(Decision {
            unmet: true,
            ..keep(
                PlannedChange::KeepEditedOverride,
                format!(
                    "⚠ {etc}: not rebuilt from {vendor_path}: {}, and it makes no file from one \
                     it cannot read as PAM does",
                    unread_sentence(&line, Some(vendor_path))
                ),
            )
        });
    }
    let (wired, ok) = (i.wire)(&base(v));
    if !ok {
        // #932: the forced rebuild has no anchor to land either, so the
        // lines an earlier release wired come out as in the plain enable,
        // the administrator's lines kept.
        if has_irlume_line(&p.body) {
            return Ok(remove_or_strip(i, p, class, true));
        }
        return Ok(no_anchor(etc));
    }
    if i.backup.is_some_and(|b| b != current) {
        return Err(format!(
            "{etc}: not rebuilt: {etc}{BACKUP} already holds a different file; move it away \
             and run again"
        ));
    }
    // The preview shows what the rebuild drops before `--apply`.
    let detail = Some(diff_block(etc, vendor_path, &p.body, v));
    // `--force` gives up the lines irlume did not write, not the vendor's
    // own jumps: irlume's lines must not move one, as in any other rebuild.
    // Its jumps are the vendor copy's, named by their lines there.
    let names = [Names::of(v, vendor_path)];
    let warn = match check_jumps(&p.body, &wired, false, &names) {
        JumpCheck::Refuse(reason) => {
            return Ok(Decision {
                detail,
                unmet: true,
                ..keep(
                    PlannedChange::KeepEditedOverride,
                    format!(
                        "⚠ {etc}: not rebuilt from {vendor_path}: {reason}; {}",
                        take_anyway(etc, vendor_path, i.scope_flag)
                    ),
                )
            });
        }
        JumpCheck::Warn(warn) => warn,
        JumpCheck::Clear => String::new(),
    };
    Ok(Decision {
        keep_copy: true,
        detail,
        ..replace(
            PlannedChange::MaterializeOverride,
            render(vendor_path, v, &wired),
            format!(
                "✓ {etc}: rebuilt from {vendor_path}; the previous file is at {etc}{BACKUP}{warn}"
            ),
        )
    })
}

/// Stands for why an update of irlume's lines was refused, in
/// [`InPlace::refused`].
const WHY: &str = "{why}";

/// Stands for `other ` in [`InPlace::rewired`] when `--adjust-jumps` changed
/// a line irlume did not write, which the message names after it.
const OTHER: &str = "{other}";

/// U1, U2 and L1: nothing of anybody else's is in the file, so it follows the
/// vendor file.
fn rebuild(i: &Input<'_>, current: &str, p: &Parsed<'_>, class: Class) -> Decision {
    let (etc, vendor_path) = (i.etc, i.vendor_path);
    let Some(v) = i.vendor else {
        return vendor_gone(i, p, class);
    };
    let (wired, ok) = (i.wire)(&base(v));
    let (why, way_out) = if let Some(line) = unreadable_line(v) {
        (unread_sentence(&line, Some(vendor_path)), String::new())
    } else if !ok {
        (
            "irlume finds no line to wire in it".to_string(),
            String::new(),
        )
    } else {
        let fresh = render(vendor_path, v, &wired);
        if normalize(current) == fresh && !p.crlf {
            return keep(
                PlannedChange::AlreadyCorrect,
                format!("· {etc}: already correctly wired"),
            );
        }
        // Its jumps are the vendor copy's, named by their lines there.
        let names = [Names::of(v, vendor_path)];
        let warn = match check_jumps(&p.body, &wired, false, &names) {
            JumpCheck::Refuse(reason) => Err(reason),
            JumpCheck::Warn(w) => Ok(w),
            JumpCheck::Clear => Ok(String::new()),
        };
        match warn {
            Ok(warn) => {
                let same_lines = normalize(&p.body) == wired;
                let mut what = match class {
                    Class::U2 => format!(
                        "rebuilt from {vendor_path}, which changed since irlume created this \
                         override"
                    ),
                    Class::L1 if same_lines && !p.crlf => format!(
                        "recorded {vendor_path} in the override header; no PAM line changed"
                    ),
                    _ if same_lines => CRLF_FIXED.to_string(),
                    _ => format!("updated irlume's lines in the override of {vendor_path}"),
                };
                if p.crlf && !same_lines {
                    what.push_str(&format!("; {CRLF_FIXED}"));
                }
                return Decision {
                    header_only: class == Class::L1 && same_lines && !p.crlf,
                    ..replace(
                        PlannedChange::MaterializeOverride,
                        fresh,
                        format!("✓ {etc}: {what}{warn}"),
                    )
                };
            }
            Err(reason) => (
                reason,
                format!("; {}", take_anyway(etc, vendor_path, i.scope_flag)),
            ),
        }
    };
    // The vendor file cannot be used as it is. The file still works on the
    // vendor text it was built from, so keep that and touch irlume's lines only.
    let not_rebuilt = match class {
        Class::U2 => format!(
            "not rebuilt from {vendor_path}, which changed since irlume created this override: \
             {why}"
        ),
        _ => format!("not rebuilt from {vendor_path}: {why}"),
    };
    in_place(
        i,
        p,
        class,
        InPlace {
            edited: false,
            unchanged: (
                PlannedChange::AlreadyCorrect,
                format!("⚠ {etc}: {not_rebuilt}; the override is left as it is{way_out}"),
            ),
            rewired: format!("✓ {etc}: updated irlume's lines in place; {not_rebuilt}"),
            refused: format!(
                "⚠ {etc}: {not_rebuilt}; it is left as it is, because updating irlume's lines \
                 in place would {WHY}"
            ),
            detail: None,
            refused_detail: None,
        },
    )
}

/// The messages of an in-place update, one per way it can end.
struct InPlace {
    /// Whether the file may hold lines an administrator wrote (see
    /// [`check_jumps`]).
    edited: bool,
    /// irlume's lines are already right: the outcome and its line.
    unchanged: (PlannedChange, String),
    /// irlume's lines are updated; [`OTHER`] may mark where `other ` goes.
    rewired: String,
    /// Nothing is written; [`WHY`] marks where the reason goes.
    refused: String,
    /// Shown with every outcome.
    detail: Option<String>,
    /// Shown with a refusal only.
    refused_detail: Option<String>,
}

/// Update irlume's lines in an override and keep every other line, the
/// header included. Refused, with nothing written, when the update would
/// change where a numeric jump in the other lines lands or would move one of
/// irlume's lines past an administrator's line. An override that holds
/// irlume's lines and whose recipe finds no anchor loses them here, as a
/// disable takes them out (#932); `class` says how.
fn in_place(i: &Input<'_>, p: &Parsed<'_>, class: Class, m: InPlace) -> Decision {
    let etc = i.etc;
    // Checked on the whole file: the recipe refuses a continued line in the
    // lines irlume did not write, but a `\` added to one of irlume's own
    // lines is gone once they are taken out. Read with its carriage returns,
    // since a `\` before one does not continue the line.
    let bare = base(&p.body);
    let (wired, ok) = (i.wire)(&bare);
    if !ok && recipe_has_no_anchor(&bare, i.wire) {
        // #932: no anchor for the recipe, and the override holds lines an
        // earlier release wired: they come out, as a disable takes them
        // out, with its checks for the jumps that count them. An override
        // without irlume's lines has nothing to take out and is skipped.
        if has_irlume_line(&p.body) {
            return remove_or_strip(i, p, class, true);
        }
        return no_anchor(etc);
    }
    if has_line_continuation(p.text) {
        return continued(i);
    }
    if let Some(line) = p.unreadable() {
        return unreadable(i, &line);
    }
    let InPlace {
        edited,
        unchanged,
        rewired,
        refused,
        detail,
        refused_detail,
    } = m;
    if irlume_lines(&p.body) == irlume_lines(&wired) {
        if p.crlf {
            // The lines are right, and the carriage returns are all in
            // comments ([`Parsed::unreadable`] refused any other). Every
            // line is kept; only the carriage returns go.
            return Decision {
                detail,
                ..replace(
                    PlannedChange::RewireOverride,
                    keep_header(p, &p.body),
                    format!("✓ {etc}: {CRLF_FIXED}; every line is kept"),
                )
            };
        }
        let (change, message) = unchanged;
        return Decision {
            detail,
            ..keep(change, message)
        };
    }
    let wired_now = has_irlume_line(&p.body);
    // `then` follows the line: what `--adjust-jumps` would do instead, or
    // why it cannot. `adjustable`: it can.
    let refuse = |why: String, then: String, adjustable: bool| {
        let message = if wired_now {
            refused.replace(WHY, &why)
        } else {
            // Nothing of irlume's to keep: say it is not wired, and what
            // stands in the way.
            let way = if i.vendor.is_some() && edited {
                "adjust that line, or rebuild the file with --force"
            } else {
                "adjust that line"
            };
            format!(
                "⚠ {etc}: not wired: irlume's lines are not in it, and adding them would {why}, \
                 so it is left as it is; {way}"
            )
        };
        Decision {
            detail: detail.clone().or_else(|| refused_detail.clone()),
            unmet: true,
            adjustable,
            ..keep(
                PlannedChange::KeepEditedOverride,
                format!("{message}{then}"),
            )
        }
    };
    let arranged = match arrange(&p.body, &bare, wired.clone(), i.vendor, edited, i.wire) {
        Ok(text) => text,
        Err(Misplaced::Crossing(line)) => {
            return refuse(
                format!(
                    "move one of them past {}, which irlume did not write",
                    line.map_or_else(
                        || "a line".to_string(),
                        |at| format!("line {}", p.line_number(at))
                    )
                ),
                String::new(),
                false,
            );
        }
        Err(Misplaced::NoPasswordAnchor) => {
            let why = match i.vendor {
                Some(_) => format!(
                    "irlume finds no password line in it that it can tell is {}'s to wire them \
                     next to",
                    i.vendor_path
                ),
                None => format!(
                    "without {} irlume cannot tell which password line to wire them next to",
                    i.vendor_path
                ),
            };
            return Decision {
                detail: refused_detail.clone().or_else(|| detail.clone()),
                ..keep(
                    PlannedChange::NoAnchor,
                    format!(
                        "⚠ {etc}: not wired: irlume's lines are not in it, and {why} (skipped)"
                    ),
                )
            };
        }
    };
    // A write that would move a jump can often be made without moving
    // anything: each of irlume's lines updated in its own place, and an
    // inactive line kept where this configuration no longer wants one (face
    // login turned off where a jump counts the face line, or lines a disable
    // left inactive). Failing that, `--adjust-jumps` changes the value of
    // each jump irlume's new lines land inside, so it skips the same lines of
    // the file and lands on the same line (a fingerprint's success on
    // irlume's permit landing); without the flag the file is kept and the
    // refusal says what the flag would change.
    let mut raised: Option<adjust::Adjusted> = None;
    let names = [p.names()];
    let (arranged, check, filled) = match check_jumps(&p.body, &arranged, edited, &names) {
        JumpCheck::Refuse(reason) => match filled_in_place(&p.body, &wired, edited, &names) {
            Some((text, check)) => (text, check, true),
            None => {
                let why = format!("move a jump: {reason}");
                if jumps_moved_by_irlume(&p.body, &arranged)
                    .iter()
                    .any(|shift| shift.included)
                {
                    return refuse(
                        why,
                        adjust_refusal("the jump is in a stack this file includes"),
                        false,
                    );
                }
                let source = adjust::Source {
                    carriage_return: has_read_carriage_return(p.text),
                    opens: i.opens,
                    number: &|at| p.line_number(at),
                    vendor: i.vendor,
                };
                match adjust::raise(&p.body, &arranged, &source) {
                    Ok(adjusted) if i.adjust_jumps => {
                        // `check_jumps` cannot pass on the adjusted text by
                        // design (its adjusted lines are jumps it has not
                        // seen, which land elsewhere without irlume's
                        // lines); `raise` proved it instead, running the
                        // same jump check over every other line.
                        let text = adjusted.text.clone();
                        raised = Some(adjusted);
                        (text, JumpCheck::Clear, false)
                    }
                    Ok(adjusted) => {
                        let offer =
                            adjust_offer(i.command, i.scope_flag, &adjusted, "adds irlume's lines");
                        return refuse(why, offer, true);
                    }
                    // With the flag, why it cannot help. With or without
                    // it, when irlume's own lines are in the way, what a
                    // disable with the flag does about them.
                    Err(cannot) if cannot == adjust::OWN_LINES => {
                        let way = own_lines_way(i, p, &bare, edited, &source);
                        return refuse(why, format!("{}{way}", adjust_refusal(&cannot)), false);
                    }
                    Err(cannot) if i.adjust_jumps => {
                        return refuse(why, adjust_refusal(&cannot), false);
                    }
                    Err(_) => return refuse(why, String::new(), false),
                }
            }
        },
        check => (arranged, check, false),
    };
    if filled && normalize(&arranged) == normalize(&p.body) && !p.crlf {
        let (change, message) = unchanged;
        return Decision {
            detail,
            ..keep(change, message)
        };
    }
    let mut message = match check {
        JumpCheck::Warn(warn) => format!("{rewired}{warn}"),
        JumpCheck::Clear | JumpCheck::Refuse(_) => rewired,
    }
    .replace(OTHER, if raised.is_some() { "other " } else { "" });
    if filled && arranged.contains(INERT_TAG) {
        message.push_str(
            "; an inactive line holds the place of each of irlume's lines this configuration \
             does not use, so every jump lands where it did",
        );
    }
    if p.crlf {
        message.push_str(&format!("; {CRLF_FIXED}"));
    }
    if let Some(adjusted) = &raised {
        message.push_str(&adjusted_note(adjusted));
    }
    Decision {
        detail,
        ..replace(
            PlannedChange::RewireOverride,
            keep_header(p, &arranged),
            message,
        )
    }
}

/// E1, E2 and L2 without `force`: irlume's lines are updated in place and
/// every other line is kept. Never rebuilt from the vendor file.
fn rewire_edited(i: &Input<'_>, p: &Parsed<'_>, class: Class) -> Decision {
    let (etc, vendor_path) = (i.etc, i.vendor_path);
    let hint = i.vendor.map(|v| {
        format!(
            "{}{}",
            diff_block(etc, vendor_path, &p.body, v),
            force_hint(etc, vendor_path, i.scope_flag, stale_backup(i))
        )
    });
    // What the file keeps besides irlume's lines: lines of its own, or only
    // the vendor lines it has, when it lacks some the vendor copy has now.
    let (kept, rewired_kept) = match lacks(&p.body, i.vendor) {
        Some(n) => {
            let lacking = format!(
                "it lacks {} {vendor_path} has, and has no line of its own",
                lines_word(n)
            );
            (
                format!("kept; {lacking}"),
                format!("kept the file; {lacking}"),
            )
        }
        None => (
            "kept, with the lines irlume did not write".to_string(),
            format!("kept the {OTHER}lines irlume did not write"),
        ),
    };
    let refusal = match class {
        Class::E2 => format!(
            "not rebuilt from {vendor_path}, which changed since irlume created this override"
        ),
        Class::L2 => format!(
            "it differs from {vendor_path} and predates vendor tracking, so it is not rebuilt"
        ),
        // E1: built from the vendor file as it is now, so there is nothing to
        // rebuild from; only irlume's lines can need work.
        _ => {
            return in_place(
                i,
                p,
                class,
                InPlace {
                    edited: true,
                    unchanged: (
                        PlannedChange::AlreadyCorrect,
                        format!("· {etc}: already correctly wired"),
                    ),
                    rewired: format!(
                        "✓ {etc}: updated irlume's lines and kept the {OTHER}lines irlume did \
                         not write"
                    ),
                    refused: format!(
                        "⚠ {etc}: kept as it is, because updating irlume's lines would {WHY}; \
                         adjust that line, or rebuild the file with --force"
                    ),
                    detail: None,
                    refused_detail: hint,
                },
            );
        }
    };
    in_place(
        i,
        p,
        class,
        InPlace {
            edited: true,
            unchanged: (
                PlannedChange::KeepEditedOverride,
                format!("⚠ {etc}: {kept}; {refusal}"),
            ),
            rewired: format!("⚠ {etc}: updated irlume's lines and {rewired_kept}; {refusal}"),
            refused: format!(
                "⚠ {etc}: kept as it is ({refusal}); irlume's lines were not updated either, \
                 because that would {WHY}"
            ),
            detail: hint,
            refused_detail: None,
        },
    )
}

/// U3, E3 and L3: the vendor file is gone, so this file is what PAM reads for
/// the service. It is wired in place like an administrator's file and never
/// deleted.
fn vendor_gone(i: &Input<'_>, p: &Parsed<'_>, class: Class) -> Decision {
    let etc = i.etc;
    let vendor_path = i.vendor_path;
    let gone = format!("{vendor_path} is gone, so this file is the service's only configuration");
    // Without the vendor copy irlume cannot tell an administrator's lines
    // from the vendor's in a file that may hold some, so it moves none of
    // its lines past any of them. Say how to go on.
    let way_out = if class.edited() {
        format!(
            "; without it irlume cannot tell which lines came from it: put it back and run this \
             again, or move irlume's lines in {etc} by hand"
        )
    } else {
        String::new()
    };
    in_place(
        i,
        p,
        class,
        InPlace {
            edited: class.edited(),
            unchanged: (
                PlannedChange::AlreadyCorrect,
                format!("· {etc}: already correctly wired; {gone}"),
            ),
            rewired: format!("✓ {etc}: updated irlume's lines in place; {gone}"),
            refused: format!(
                "⚠ {etc}: kept as it is, because updating irlume's lines would {WHY}; \
                 {gone}{way_out}"
            ),
            detail: None,
            refused_detail: None,
        },
    )
}

// ---- reconcile's maintenance step ---------------------------------------------

/// Which wiring recipe a surface takes. Reconcile infers the recipe's settings
/// from the lines in the file rather than asking the daemon, so maintaining an
/// override never depends on a capability reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Recipe {
    Greeter,
    FpGreeter(&'static str),
    Lock,
    Verify,
    Polkit,
}

/// The settings a greeter's irlume lines were written with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Settings {
    face: bool,
    keyring: bool,
    ondemand: bool,
}

/// Read the settings back from irlume's lines. `None` when there are none, or
/// when they contradict each other (an `ondemand` and a `facefirst` face line).
/// A greeter with neither face nor keyring lines is the reseal-only stack a
/// remote LightDM seat gets, recognised only when every irlume line is a
/// reseal line.
fn infer(recipe: Recipe, body: &str) -> Option<Settings> {
    let lines: Vec<Vec<&str>> = body
        .lines()
        .filter_map(irlume_rule)
        .map(|r| r.args)
        .collect();
    if lines.is_empty() {
        return None;
    }
    if matches!(recipe, Recipe::FpGreeter(_)) {
        if !lines
            .iter()
            .all(|t| t.contains(&"keyring") || t.contains(&"reseal"))
        {
            return None;
        }
        let keyring = lines.iter().any(|t| t.contains(&"keyring"));
        return Some(Settings {
            face: false,
            keyring,
            ondemand: false,
        });
    }
    if recipe != Recipe::Greeter {
        return Some(Settings::default());
    }
    let unseal: Vec<&Vec<&str>> = lines.iter().filter(|t| t.contains(&"unseal")).collect();
    let face = !unseal.is_empty();
    let keyring = lines.iter().any(|t| t.contains(&"keyring"));
    let ondemand = if face {
        let on = unseal.iter().filter(|t| t.contains(&"ondemand")).count();
        let first = unseal.iter().filter(|t| t.contains(&"facefirst")).count();
        if on == unseal.len() && first == 0 {
            true
        } else if first == unseal.len() && on == 0 {
            false
        } else {
            return None;
        }
    } else {
        false
    };
    if !face && !keyring {
        return lines
            .iter()
            .all(|t| t.contains(&"reseal"))
            .then_some(Settings::default());
    }
    Some(Settings {
        face,
        keyring,
        ondemand,
    })
}

fn wire_with(recipe: Recipe, settings: Settings, content: &str) -> (String, bool) {
    match recipe {
        Recipe::Greeter => {
            wire_greeter_impl(content, settings.face, settings.keyring, settings.ondemand)
        }
        Recipe::FpGreeter(service) => wire_fp_greeter(content, service, settings.keyring),
        Recipe::Lock => wire_lock(content),
        Recipe::Verify => wire_verify_service(content),
        Recipe::Polkit => wire_polkit_service(content),
    }
}

/// Why reconcile does not rebuild an override nobody edited whose vendor copy
/// changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hold {
    /// irlume's lines do not say which login methods they were written for.
    UnknownSettings,
    /// The new vendor copy has no line irlume can wire next to.
    NoAnchor,
    /// Rebuilt, irlume's lines would serve other login methods than now.
    SettingsChange,
    /// irlume's lines would make a numeric jump in the new vendor copy land
    /// somewhere else.
    Jump,
    /// The file or its vendor copy has a line irlume does not read as PAM
    /// does ([`unreadable_line`]).
    Unreadable,
}

/// What reconcile's maintenance step does to one override.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Maintenance {
    Nothing,
    /// Add the tracking line to a file that matches its vendor copy. Every
    /// other line stays byte for byte.
    Record(String),
    /// Rebuild a file nobody edited from its changed vendor copy, with the
    /// settings its irlume lines have now.
    Refresh(String),
    /// The vendor copy changed but reconcile will not rebuild the file.
    Blocked(Hold),
}

pub(super) fn maintenance(
    recipe: Recipe,
    current: &str,
    vendor_path: &str,
    vendor: Option<&str>,
) -> Maintenance {
    let (Some(p), Some(v)) = (parse(current), vendor) else {
        return Maintenance::Nothing;
    };
    // A carriage return PAM reads counts in a continued file too, which
    // `unreadable_line` leaves to `has_line_continuation`: the parsed body
    // has none, so a write from it would change what PAM reads.
    let unread = p.unreadable().is_some() || has_read_carriage_return(p.text);
    match classify(&p, Some(v)) {
        Class::L1 if unread => Maintenance::Blocked(Hold::Unreadable),
        Class::L1 => Maintenance::Record(format!(
            "{}\n{}\n{}",
            p.first,
            tracking_line(&sha256(v), &body_digest(&p.body)),
            p.body
        )),
        Class::U2 if unread || unreadable_line(v).is_some() => {
            Maintenance::Blocked(Hold::Unreadable)
        }
        Class::U2 => {
            let Some(settings) = infer(recipe, &p.body) else {
                return Maintenance::Blocked(Hold::UnknownSettings);
            };
            let (wired, ok) = wire_with(recipe, settings, &base(v));
            if !ok {
                return Maintenance::Blocked(Hold::NoAnchor);
            }
            if infer(recipe, &wired) != Some(settings) {
                return Maintenance::Blocked(Hold::SettingsChange);
            }
            if !jumps_moved_by_irlume(&p.body, &wired).is_empty() {
                return Maintenance::Blocked(Hold::Jump);
            }
            Maintenance::Refresh(render(vendor_path, v, &wired))
        }
        _ => Maintenance::Nothing,
    }
}

/// Why reconcile left an override as it is for [`Hold::Unreadable`], for its
/// log: the line of the file, or of its vendor copy, irlume does not read as
/// PAM does.
pub(super) fn maintenance_unread(
    current: &str,
    vendor_path: &str,
    vendor: Option<&str>,
) -> Option<String> {
    let p = parse(current)?;
    if let Some(line) = p.unreadable().or_else(|| carriage_return_line(p.text)) {
        return Some(unread_sentence(&line, None));
    }
    vendor
        .and_then(unreadable_line)
        .map(|line| unread_sentence(&line, Some(vendor_path)))
}

// ---- doctor and status -----------------------------------------------------------

/// How much an override needs attention. Ordered, so a report takes the worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    Pass,
    Info,
    Warn,
}

/// One override's state for doctor and `login status`, without its service
/// name or any path, and without quoting a PAM line (a module can be named by
/// path): the caller names the service.
///
/// `siblings` are the package-manager leftovers next to the file (`.rpmnew`
/// and the like), which say where a vendor file that left `/usr/lib/pam.d`
/// went. `stale_backup` is the name of a `.pre-irlume` next to the file that
/// holds a different file, which stops `--force` until it is moved away.
pub(super) fn assess(
    recipe: Recipe,
    current: &str,
    vendor_path: &str,
    vendor: Option<&str>,
    siblings: &[String],
    stale_backup: Option<&str>,
    scope_flag: &str,
) -> (Level, Option<String>) {
    let Some(p) = parse(current) else {
        return (Level::Pass, None);
    };
    let class = classify(&p, vendor);
    let enable_apply = format!("`sudo irlume login enable{scope_flag} --apply`");
    let (mut level, mut note) = match class {
        Class::U1 => (Level::Pass, None),
        // Reconcile does not record it: see below.
        Class::L1 if p.unreadable().is_some() => (Level::Pass, None),
        Class::L1 => (
            Level::Info,
            Some("matches its vendor copy; the next reconcile records that in its header".into()),
        ),
        Class::U2 => match maintenance(recipe, current, vendor_path, vendor) {
            Maintenance::Refresh(_) => (
                Level::Info,
                Some("its vendor copy changed; the next reconcile rebuilds it".into()),
            ),
            Maintenance::Blocked(hold) => (
                Level::Info,
                Some(match hold {
                    Hold::UnknownSettings | Hold::SettingsChange => format!(
                        "its vendor copy changed, and irlume cannot tell from its lines which \
                         login methods they were written for, so reconcile does not rebuild \
                         it; {enable_apply} rebuilds it for this machine's settings"
                    ),
                    Hold::NoAnchor => "its vendor copy changed, and irlume finds no line to \
                                       wire in the new one, so the file keeps working on the \
                                       old one"
                        .to_string(),
                    Hold::Jump => format!(
                        "its vendor copy changed, and irlume's lines would make a numeric jump \
                         in the new one land somewhere other than it does there, so reconcile \
                         does not rebuild it; to take the new vendor copy anyway, delete the \
                         file and run {enable_apply}, then check that jump"
                    ),
                    Hold::Unreadable => match vendor.and_then(unreadable_line) {
                        Some(line) if p.unreadable().is_none() => format!(
                            "its vendor copy changed, and irlume does not read line {} of the \
                             new one as PAM does ({}), so reconcile does not rebuild it",
                            line.number,
                            line.why.describe()
                        ),
                        _ => {
                            "its vendor copy changed, and reconcile does not rebuild it".to_string()
                        }
                    },
                }),
            ),
            _ => (Level::Pass, None),
        },
        Class::U3 | Class::E3 | Class::L3 => {
            let mut note =
                "its vendor copy is gone, so this file is the service's only configuration"
                    .to_string();
            for name in siblings {
                note.push_str(&format!("; {name} is next to it"));
            }
            (Level::Info, Some(note))
        }
        Class::E2 | Class::L2 => {
            let since = if class == Class::E2 {
                "its vendor copy changed since irlume created it"
            } else {
                "it predates vendor tracking and differs from its vendor copy"
            };
            // A file that lacks only lines its vendor copy has now may
            // equally be one the vendor updated or one somebody cut lines
            // from, so it is kept and reported like any other.
            let what = match lacks(&p.body, vendor) {
                Some(n) => format!(
                    "kept; it lacks {} its vendor copy has and has no line of its own",
                    lines_word(n)
                ),
                None => "kept with lines irlume did not write".to_string(),
            };
            let next = if content_has_module(&p.body) {
                let force = format!(
                    "`sudo irlume login enable{scope_flag} --apply --force` rebuilds it and keeps \
                     the old file as .pre-irlume"
                );
                let force = match stale_backup {
                    Some(name) => {
                        format!("once {name}, which holds a different file, is moved away, {force}")
                    }
                    None => force,
                };
                format!("`irlume login enable{scope_flag}` shows how it differs, and {force}")
            } else {
                "delete it to use its vendor copy".to_string()
            };
            (Level::Warn, Some(format!("{what}; {since}; {next}")))
        }
        Class::E1 => (Level::Pass, None),
    };
    if only_inert_lines(&p.body) {
        let held = "inactive lines hold the places of irlume's lines";
        let inert = if !strip_shifts(&p.body, &base(&p.body), vendor).is_empty() {
            format!("{held}, because a numeric jump in a line irlume did not write counts them")
        } else if strip_loses_place(&p.body, vendor, class.edited()) {
            format!("{held}, because irlume could not tell where to put them back without them")
        } else {
            let removes = if class.edited() || class == Class::U3 {
                "removes them"
            } else {
                "deletes the file, which restores its vendor copy"
            };
            format!(
                "{held}, and nothing needs them any more; `sudo irlume login disable --apply` \
                 {removes}"
            )
        };
        match note.as_mut() {
            Some(text) => {
                text.push_str("; ");
                text.push_str(&inert);
            }
            None => {
                level = Level::Info;
                note = Some(inert);
            }
        }
    } else if class.edited() && !has_irlume_line(&p.body) {
        let absent = "irlume's lines are not in it, and it has lines irlume did not write";
        // A tracked file irlume stripped itself was checked: no jump moved.
        // A file from before tracking was not, whoever took the lines out.
        if matches!(class, Class::L2 | Class::L3) && has_numeric_jump(&p.body) {
            level = Level::Warn;
            note = Some(format!(
                "{absent}; a numeric jump in one of those lines may have counted irlume's lines, \
                 so check where it lands"
            ));
        } else if note.is_none() {
            level = Level::Info;
            note = Some(format!("{absent}; delete it to use its vendor copy"));
        }
    }
    // Named without quoting the line: a module can be named by its path. A
    // carriage return PAM reads is such a line, named for what it is (the
    // end of a CRLF line, or a carriage return inside one); one only in
    // comments changes nothing PAM reads, and the next write drops it.
    let unread = if let Some(line) = p.unreadable() {
        Some(format!(
            "irlume does not read line {} of it as PAM does ({}), so it adds nothing to it \
             until that line is corrected",
            line.number,
            line.why.describe()
        ))
    } else if has_read_carriage_return(p.text) {
        // A continued file, which `unreadable_line` leaves to
        // `has_line_continuation`.
        Some(
            "a line of it holds a carriage return outside a comment, which PAM reads as part \
             of that line, so irlume adds nothing to it until it is taken out"
                .to_string(),
        )
    } else {
        None
    };
    if let Some(unread) = unread {
        level = Level::Warn;
        note = Some(match note {
            Some(rest) => format!("{unread}; {rest}"),
            None => unread,
        });
    }
    (level, note)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pamwire::stanzas::{PERMIT_LANDING, POLKIT_VERIFY_STANZA, VERIFY_STANZA};

    type WireFn<'a> = &'a dyn Fn(&str) -> (String, bool);
    /// current, vendor, enable, force, recipe, expected outcome
    type Row<'a> = (
        Option<&'a str>,
        Option<&'a str>,
        bool,
        bool,
        WireFn<'a>,
        PlannedChange,
    );

    const VENDOR: &str = "auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so
auth        substack      password-auth
-auth        optional      pam_gnome_keyring.so
-auth        optional      pam_kwallet5.so
auth        include       postlogin

account     include       password-auth

session     include       password-auth
-session     optional      pam_kwallet5.so auto_start
";

    const ADMIN: &str =
        "auth       [success=2 default=ignore]   pam_fprintd.so max-tries=1 timeout=15   # local";

    fn greeter(content: &str) -> (String, bool) {
        let (wired, changed) = wire_greeter_impl(content, true, true, true);
        (scope_attempt_markers(&wired, "plasmalogin"), changed)
    }

    fn keyring_only(content: &str) -> (String, bool) {
        let (wired, changed) = wire_greeter_impl(content, false, true, false);
        (scope_attempt_markers(&wired, "plasmalogin"), changed)
    }

    /// The landing on `text`, as [`landing_of`] builds it.
    fn line(text: &str) -> Landing {
        Landing::Line {
            key: line_key(text),
            nth: 1,
        }
    }

    fn with_admin_line(text: &str) -> String {
        text.replacen(
            "pam_selinux_permit.so\n",
            &format!("pam_selinux_permit.so\n{ADMIN}\n"),
            1,
        )
    }

    fn vendor_v2() -> String {
        VENDOR.replacen(
            "-auth        optional      pam_kwallet5.so\n",
            "-auth        optional      pam_kwallet5.so\n-auth        optional      pam_oo7.so\n",
            1,
        )
    }

    fn generation(vendor: &str) -> String {
        let (wired, ok) = greeter(&base(vendor));
        assert!(ok);
        render("/usr/lib/pam.d/plasmalogin", vendor, &wired)
    }

    fn legacy(vendor: &str) -> String {
        let (wired, _) = greeter(&base(vendor));
        format!("{}\n{wired}", created_line("/usr/lib/pam.d/plasmalogin"))
    }

    fn input<'a>(
        current: Option<&'a str>,
        vendor: Option<&'a str>,
        enable: bool,
        wire: WireFn<'a>,
    ) -> Input<'a> {
        Input {
            etc: "/etc/pam.d/plasmalogin",
            vendor_path: "/usr/lib/pam.d/plasmalogin",
            current,
            vendor,
            backup: None,
            enable,
            force: false,
            adjust_jumps: false,
            command: if enable { "enable" } else { "disable" },
            scope_flag: "",
            wire,
            opens: &fedora_stacks,
        }
    }

    /// The stack files these tests' files name: Fedora's password stack.
    fn fedora_stacks(name: &str) -> bool {
        name == "password-auth"
    }

    /// How irlume told its own lines apart before it read the module-path
    /// field: the module named anywhere in the directive, plus the tagged
    /// lines. Kept here to compare the digests earlier builds recorded.
    fn is_irlume_line_by_substring(l: &str) -> bool {
        let d = directive(l);
        d.contains("pam_irlume.so")
            || (d.contains("pam_permit.so")
                && (l.contains("# irlume-landing") || l.contains(INERT_TAG)))
            || (d.contains("pam_gnome_keyring.so") && l.contains(KEYRING_TAG))
    }

    fn body_digest_by_substring(body: &str) -> String {
        let kept: Vec<&str> = body
            .lines()
            .filter(|l| !is_irlume_line_by_substring(l))
            .collect();
        sha256(&format!("{}\n", kept.join("\n")))
    }

    /// Only irlume's own session rules under the plain `optional` control are
    /// transparent to a jump: ownership comes from the module field, never a
    /// text prefix, and every other control a `pam_irlume.so` rule can carry
    /// keeps the strict comparison, a bracketed spelling of `optional` too.
    #[test]
    fn only_an_optional_irlume_session_rule_is_transparent_to_a_landing() {
        for (line, expect) in [
            ("session optional pam_irlume.so reseal", true),
            ("SESSION    OPTIONAL   pam_irlume.so reseal", true),
            ("-session   optional   pam_irlume.so reseal", true),
            ("session    optional   pam_irlume.so", true),
            ("session [default=die] pam_irlume.so reseal", false),
            ("session required pam_irlume.so reseal", false),
            ("session sufficient pam_irlume.so unseal facefirst", false),
            (
                "session [success=ok new_authtok_reqd=ok default=ignore] pam_irlume.so reseal",
                false,
            ),
            (
                "session [success=1 default=ignore] pam_irlume.so unseal facefirst",
                false,
            ),
            ("auth optional pam_irlume.so reseal", false),
            ("session optional pam_env.so", false),
            ("session optional pam_gnome_keyring.so auto_start", false),
            ("irlume session bogus", false),
            ("irlume session pam_irlume.so reseal", false),
        ] {
            assert_eq!(transparent_irlume_session_line(line), expect, "{line:?}");
        }
    }

    /// The chains jumps are counted in are libpam's: a line with a type but
    /// no control is in its type's chain (every value `bad`), a type libpam
    /// does not know puts the line in the auth chain, and a Debian
    /// `@include` counts in every chain, whatever case it is written in.
    #[test]
    fn jumps_count_every_line_libpam_puts_in_the_chain() {
        let gate = "auth [success=1 default=ignore] pam_succeed_if.so user ingroup wheel";
        let sub = "auth substack password-auth";
        for between in [
            "auth",
            "-AUTH",
            "auth optional",
            "[auth] [] pam_foo.so",
            "auht optional pam_foo.so",
            "\u{b}auth optional pam_foo.so",
        ] {
            let text = format!("{gate}\n{between}\n{sub}\n");
            let found = jumps(&text);
            assert_eq!(found.len(), 1, "{between:?}");
            assert_eq!(found[0].landing, line(sub), "{between:?}");
            assert_eq!(found[0].skipped, vec![norm(between)], "{between:?}");
        }
        // Not in the auth chain: another type's line, a comment, a blank.
        for between in ["session optional pam_foo.so", "# auth optional x", "   "] {
            let text = format!("{gate}\n{between}\n{sub}\nauth optional pam_bar.so\n");
            assert_eq!(
                jumps(&text)[0].landing,
                line("auth optional pam_bar.so"),
                "{between:?}"
            );
        }
        // An @include, in any case, is an include in every chain.
        for include in [
            "@include common-auth",
            "@INCLUDE common-auth",
            "-@include x",
        ] {
            let text = format!("{gate}\n{include}\n{sub}\n");
            assert!(
                matches!(jumps(&text)[0].landing, Landing::Across { .. }),
                "{include}"
            );
            let session = format!(
                "session [success=1 default=ignore] pam_x.so\n{include}\nsession optional pam_y.so\n"
            );
            assert!(
                matches!(jumps(&session)[0].landing, Landing::Across { .. }),
                "{include}"
            );
        }
        // Glued to its file, it is a type libpam does not know: an auth line.
        let glued = format!("{gate}\n@includecommon-auth\n{sub}\n");
        assert_eq!(jumps(&glued)[0].landing, line(sub));
    }

    /// A line of an override's body is named by its line in the whole file:
    /// the first header line and the tracking line, wherever it sits in the
    /// comment block above the first directive, are counted.
    #[test]
    fn an_unread_line_of_an_override_is_numbered_as_in_the_file() {
        let typo = "auht optional pam_foo.so";
        let tracked = generation(VENDOR);
        let edited = with_admin_line(&tracked).replacen(ADMIN, typo, 1);
        let number = |text: &str| text.lines().position(|l| l == typo).unwrap() + 1;
        let moved_track = {
            let mut lines: Vec<&str> = edited.lines().collect();
            let track = lines.remove(1);
            lines.insert(1, "# a note");
            lines.insert(2, "# another");
            lines.insert(3, track);
            format!("{}\n", lines.join("\n"))
        };
        let untracked = {
            let mut lines: Vec<&str> = edited.lines().collect();
            lines.remove(1);
            format!("{}\n", lines.join("\n"))
        };
        for text in [edited.clone(), moved_track, untracked] {
            let p = parse(&text).expect("an override");
            let found = p.unreadable().expect("the line");
            assert_eq!(found.number, number(&text), "{text}");
            let d = run(&text, Some(VENDOR), true, &greeter);
            assert!(
                d.message.contains(&format!(
                    "irlume does not read line {} as PAM does (",
                    number(&text)
                )),
                "{}",
                d.message
            );
            assert_eq!(d.write, Write::Nothing);
        }
    }

    /// Every override irlume writes is its vendor copy plus irlume's own
    /// lines, and every one of those loads pam_irlume.so by its module path
    /// or is a tagged line. So the body digest an earlier build recorded with
    /// the substring rule is the one this build computes, and a file nobody
    /// edited still reads as unedited, and still follows its vendor copy,
    /// after the upgrade. Checked over every vendor fixture and recipe.
    #[test]
    fn an_unedited_override_digests_as_it_did_under_the_substring_rule() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pam");
        let mut vendors = vec![VENDOR.to_string(), vendor_v2()];
        for distro in std::fs::read_dir(&root).unwrap() {
            for file in std::fs::read_dir(distro.unwrap().path()).unwrap() {
                vendors.push(std::fs::read_to_string(file.unwrap().path()).unwrap());
            }
        }
        let fp_keyring = |c: &str| super::super::transform::wire_fp_keyring(c, "gdm-fingerprint");
        let fp_reseal =
            |c: &str| super::super::transform::wire_fp_greeter(c, "gdm-fingerprint", false);
        type OwnedWire = Box<dyn Fn(&str) -> (String, bool)>;
        let mut recipes: Vec<(String, OwnedWire)> = vec![
            ("lock".into(), Box::new(wire_lock)),
            ("verify".into(), Box::new(wire_verify_service)),
            ("polkit".into(), Box::new(wire_polkit_service)),
            ("fingerprint keyring".into(), Box::new(fp_keyring)),
            ("fingerprint reseal".into(), Box::new(fp_reseal)),
        ];
        for (face, keyring, ondemand) in [
            (true, true, true),
            (true, true, false),
            (true, false, true),
            (true, false, false),
            (false, true, false),
        ] {
            recipes.push((
                format!("greeter face={face} keyring={keyring} ondemand={ondemand}"),
                Box::new(move |c: &str| wire_greeter_impl(c, face, keyring, ondemand)),
            ));
        }
        let vp = "/usr/lib/pam.d/plasmalogin";
        let mut checked = 0;
        for vendor in &vendors {
            for (label, wire) in &recipes {
                let (wired, ok) = wire(&base(vendor));
                if !ok {
                    continue;
                }
                let written = render(vp, vendor, &wired);
                let p = parse(&written).unwrap();
                assert_eq!(
                    body_digest(&p.body),
                    body_digest_by_substring(&p.body),
                    "{label}\n{written}"
                );
                let earlier = format!(
                    "{}\n{}\n{wired}",
                    created_line(vp),
                    tracking_line(&sha256(vendor), &body_digest_by_substring(&wired))
                );
                let p = parse(&earlier).unwrap();
                assert_eq!(classify(&p, Some(vendor)), Class::U1, "{label}\n{earlier}");
                assert_eq!(
                    classify(
                        &p,
                        Some(&format!("{vendor}session optional pam_keyinit.so\n"))
                    ),
                    Class::U2,
                    "{label}: a vendor update still reaches it"
                );
                checked += 1;
            }
        }
        assert!(checked >= 100, "only {checked} files checked");
    }

    #[test]
    fn a_tracked_header_round_trips_and_keeps_the_legacy_first_line() {
        let text = generation(VENDOR);
        let mut lines = text.lines();
        assert_eq!(
            lines.next(),
            Some(created_line("/usr/lib/pam.d/plasmalogin").as_str())
        );
        assert!(
            text.starts_with(CREATED_PREFIX),
            "older readers still see it"
        );
        let second = lines.next().unwrap();
        assert!(second.starts_with(OVERRIDE_TRACK_PREFIX), "{second}");
        let p = parse(&text).unwrap();
        let (vendor_sha, body_sha) = p.digests.clone().expect("a v1 line parses");
        assert_eq!(vendor_sha, sha256(VENDOR));
        assert_eq!(body_sha, sha256(&base(VENDOR)));
        assert!(
            !p.body.contains("# irlume: override"),
            "the body excludes it"
        );
        assert_eq!(classify(&p, Some(VENDOR)), Class::U1);
    }

    #[test]
    fn a_second_header_line_irlume_cannot_read_makes_the_override_legacy() {
        let text = generation(VENDOR);
        let second = text.lines().nth(1).unwrap().to_string();
        let hex = "a".repeat(64);
        for unreadable in [
            second.replace(" v1 ", " v2 "),
            second.replacen("vendor-sha256=", "vendor-sha256=zz", 1),
            format!("{second} extra=1"),
            format!("{OVERRIDE_TRACK_PREFIX}v1 body-sha256={hex} vendor-sha256={hex}"),
        ] {
            let changed = text.replace(&second, &unreadable);
            let p = parse(&changed).unwrap();
            assert!(p.digests.is_none(), "{unreadable}");
            assert!(
                !p.body.contains(&unreadable),
                "a versioned line stays a header line"
            );
            // Legacy, and matching its vendor copy, so it is L1, not tracked.
            assert_eq!(classify(&p, Some(VENDOR)), Class::L1, "{unreadable}");
        }
        // A comment that only looks like the prefix is an ordinary line.
        let lookalike = text.replace(&second, "# irlume: override notes from the admin");
        let p = parse(&lookalike).unwrap();
        assert!(p.digests.is_none());
        assert!(
            p.body.contains("notes from the admin"),
            "it stays in the body"
        );
        assert_eq!(classify(&p, Some(VENDOR)), Class::L2);
        // An admin comment above the tracking line leaves it tracked and
        // edited, not legacy.
        let first = created_line("/usr/lib/pam.d/plasmalogin");
        let commented = text.replacen(&first, &format!("{first}\n# my note"), 1);
        let p = parse(&commented).unwrap();
        assert!(p.digests.is_some());
        assert_eq!(classify(&p, Some(VENDOR)), Class::E1);
    }

    #[test]
    fn the_body_digest_leaves_irlume_lines_out() {
        let (face_and_keyring, _) = greeter(&base(VENDOR));
        let (keyring, _) = keyring_only(&base(VENDOR));
        assert_ne!(face_and_keyring, keyring);
        assert_eq!(body_digest(&face_and_keyring), body_digest(&keyring));
        // The polkit stanza migration is irlume's own line changing.
        let old_polkit =
            "auth       sufficient                   pam_irlume.so\nauth include system-auth\n";
        let (new_polkit, _) = wire_polkit_service(&base(old_polkit));
        assert_eq!(body_digest(old_polkit), body_digest(&new_polkit));
        // Any other line added, removed or changed does change it.
        let added = with_admin_line(&face_and_keyring);
        let removed = face_and_keyring.replace("-auth        optional      pam_kwallet5.so\n", "");
        let changed = face_and_keyring.replace("pam_kwallet5.so auto_start", "pam_kwallet5.so");
        for edit in [added, removed, changed] {
            assert_ne!(body_digest(&edit), body_digest(&face_and_keyring));
        }
        // A pam_irlume.so line an administrator typed counts as irlume's: a
        // documented choice, the same one the in-place branch makes.
        let typed = format!("{face_and_keyring}auth optional pam_irlume.so reseal\n");
        assert_eq!(body_digest(&typed), body_digest(&face_and_keyring));
    }

    #[test]
    fn classification_covers_every_edit_and_vendor_state() {
        let v2 = vendor_v2();
        let tracked = generation(VENDOR);
        let edited = with_admin_line(&tracked);
        let old = legacy(VENDOR);
        let old_edited = with_admin_line(&old);
        let cases: [(&str, Option<&str>, Class); 11] = [
            (&tracked, Some(VENDOR), Class::U1),
            (&tracked, Some(&v2), Class::U2),
            (&tracked, None, Class::U3),
            (&edited, Some(VENDOR), Class::E1),
            (&edited, Some(&v2), Class::E2),
            (&edited, None, Class::E3),
            (&old, Some(VENDOR), Class::L1),
            (&old, Some(&v2), Class::L2),
            (&old_edited, Some(VENDOR), Class::L2),
            (&old, None, Class::L3),
            // Edited back to the new vendor copy by hand: loses nothing.
            (
                &format!(
                    "{}\n{}\n{}",
                    created_line("/usr/lib/pam.d/plasmalogin"),
                    tracked.lines().nth(1).unwrap(),
                    greeter(&base(&v2)).0
                ),
                Some(&v2),
                Class::L1,
            ),
        ];
        for (text, vendor, want) in cases {
            let p = parse(text).unwrap();
            assert_eq!(classify(&p, vendor), want, "{text}");
        }
    }

    #[test]
    fn the_decision_table_matches_the_design() {
        use PlannedChange::*;
        let v2 = vendor_v2();
        let tracked = generation(VENDOR);
        let edited = with_admin_line(&tracked);
        let old = legacy(VENDOR);
        let old_edited = with_admin_line(&old);
        let wire: WireFn<'_> = &greeter;
        let other: WireFn<'_> = &|c: &str| wire_greeter_impl(c, true, false, true);
        let rows: Vec<Row<'_>> = vec![
            // no file
            (None, Some(VENDOR), true, false, wire, MaterializeOverride),
            (None, None, true, false, wire, NotInstalled),
            (None, Some(VENDOR), false, false, wire, NotWired),
            // enable without force
            (
                Some(&tracked),
                Some(VENDOR),
                true,
                false,
                wire,
                AlreadyCorrect,
            ),
            (
                Some(&tracked),
                Some(VENDOR),
                true,
                false,
                other,
                MaterializeOverride,
            ),
            (
                Some(&tracked),
                Some(&v2),
                true,
                false,
                wire,
                MaterializeOverride,
            ),
            (Some(&tracked), None, true, false, wire, AlreadyCorrect),
            (Some(&tracked), None, true, false, other, RewireOverride),
            (
                Some(&old),
                Some(VENDOR),
                true,
                false,
                wire,
                MaterializeOverride,
            ),
            (
                Some(&edited),
                Some(VENDOR),
                true,
                false,
                wire,
                AlreadyCorrect,
            ),
            (
                Some(&edited),
                Some(&v2),
                true,
                false,
                wire,
                KeepEditedOverride,
            ),
            (
                Some(&old_edited),
                Some(&v2),
                true,
                false,
                wire,
                KeepEditedOverride,
            ),
            (Some(&old), Some(&v2), true, false, wire, KeepEditedOverride),
            (Some(&edited), None, true, false, wire, AlreadyCorrect),
            // enable with force
            (
                Some(&edited),
                Some(VENDOR),
                true,
                true,
                wire,
                MaterializeOverride,
            ),
            (
                Some(&edited),
                Some(&v2),
                true,
                true,
                wire,
                MaterializeOverride,
            ),
            (
                Some(&old_edited),
                Some(&v2),
                true,
                true,
                wire,
                MaterializeOverride,
            ),
            (Some(&edited), None, true, true, wire, AlreadyCorrect),
            (
                Some(&tracked),
                Some(&v2),
                true,
                true,
                wire,
                MaterializeOverride,
            ),
            // removal
            (
                Some(&tracked),
                Some(VENDOR),
                false,
                false,
                wire,
                RemoveOverride,
            ),
            (
                Some(&tracked),
                Some(&v2),
                false,
                false,
                wire,
                RemoveOverride,
            ),
            (Some(&old), Some(VENDOR), false, false, wire, RemoveOverride),
            (Some(&tracked), None, false, false, wire, StripInPlace),
            (
                Some(&edited),
                Some(VENDOR),
                false,
                false,
                wire,
                StripInPlace,
            ),
            (Some(&edited), Some(&v2), false, false, wire, StripInPlace),
            (
                Some(&old_edited),
                Some(&v2),
                false,
                false,
                wire,
                StripInPlace,
            ),
            (Some(&old), None, false, false, wire, StripInPlace),
        ];
        for (n, (current, vendor, enable, force, wire, want)) in rows.into_iter().enumerate() {
            let mut i = input(current, vendor, enable, wire);
            i.force = force;
            let d = decide(&i).unwrap();
            assert_eq!(d.change, want, "row {n}: {}", d.message);
            assert_eq!(d.change.writes(), d.write != Write::Nothing, "row {n}");
            let edited_file = current.is_some_and(|c| c != tracked.as_str());
            assert_eq!(
                d.keep_copy,
                force && want == MaterializeOverride && edited_file,
                "row {n}"
            );
        }
        // A stripped edited override with nothing of irlume's left is not
        // wired, and disable leaves it alone.
        let stripped = with_admin_line(&keep_header(
            &parse(&tracked).unwrap(),
            &base(&parse(&tracked).unwrap().body),
        ));
        let d = decide(&input(Some(&stripped), Some(VENDOR), false, wire)).unwrap();
        assert_eq!(d.change, NotWired);
    }

    #[test]
    fn force_refuses_to_replace_a_different_backup() {
        let edited = with_admin_line(&generation(VENDOR));
        let wire: WireFn<'_> = &greeter;
        let mut i = input(Some(&edited), Some(VENDOR), true, wire);
        i.force = true;
        i.backup = Some("an older file\n");
        let err = decide(&i).err().expect("a different backup is in the way");
        assert!(err.contains("already holds a different file"), "{err}");
        i.backup = Some(&edited);
        assert!(decide(&i).unwrap().keep_copy, "an identical backup is fine");
    }

    #[test]
    fn line_diff_lists_only_the_lines_that_differ() {
        let ours = "a\nb\nlocal\nc\n";
        let theirs = "a\nb\nc\nnew\n";
        assert_eq!(line_diff(ours, theirs), vec!["- local", "+ new"]);
        assert!(line_diff(ours, ours).is_empty());
        let many: String = (0..60).map(|n| format!("line {n}\n")).collect();
        // 60 lines only here and one only there: 61 diff lines, 40 shown.
        let block = diff_block("/etc/x", "/usr/x", &many, "vendor line\n");
        assert_eq!(
            block.lines().filter(|l| l.starts_with("    - ")).count(),
            DIFF_CAP
        );
        assert!(block.ends_with("… 21 more"), "{block}");
    }

    #[test]
    fn a_jump_that_counts_irlume_lines_is_followed_through_every_write() {
        let wired = greeter(&base(VENDOR)).0;
        let thinkpad = with_admin_line(&wired);
        // The admin's success=2 skips irlume's face line and the password
        // substack and lands on irlume's permit landing.
        let js = jumps(&thinkpad);
        assert_eq!(js.len(), 1);
        assert_eq!(js[0].landing, line(PERMIT_LANDING));
        // Rewiring with the same recipe keeps it there.
        let (same, _) = greeter(&base(&thinkpad));
        assert!(jump_shifts(&thinkpad, &same).is_empty());
        // The keyring-only recipe would move it onto irlume's reseal line.
        let (moved, _) = keyring_only(&base(&thinkpad));
        let shifts = jump_shifts(&thinkpad, &moved);
        assert_eq!(shifts.len(), 1);
        let reason = shift_reason(&shifts, &[Names::whole(&thinkpad)]);
        assert!(
            reason.ends_with("would then land on irlume's auth reseal line"),
            "{reason}"
        );
        // Stripping moves it onto a wallet line.
        let shifts = jump_shifts(&thinkpad, &base(&thinkpad));
        assert_eq!(shifts[0].now, line("-auth optional pam_kwallet5.so"));
        // A vendor jump added right above the anchor would now skip irlume's
        // face line instead of the password substack.
        let v3 = VENDOR.replacen(
            "auth        substack      password-auth\n",
            "auth       [success=1 default=ignore]   pam_fprintd.so\nauth        substack      password-auth\n",
            1,
        );
        let (rewired, _) = greeter(&base(&v3));
        let shifts = jump_shifts(&wired, &rewired);
        assert_eq!(
            shifts.len(),
            1,
            "irlume's line lands inside the vendor jump"
        );
    }

    #[test]
    fn a_jump_the_vendor_moved_itself_does_not_block_a_rebuild() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        // A vendor jump that skips only the SELinux line, above irlume's lines.
        let v1 = VENDOR.replacen(
            "auth     [success=done",
            "auth       [success=1 default=ignore]   pam_vendor_check.so\nauth     [success=done",
            1,
        );
        // The vendor then puts a line inside its own jump.
        let v2 = v1.replacen(
            "pam_vendor_check.so\n",
            "pam_vendor_check.so\nauth       optional     pam_vendor_note.so\n",
            1,
        );
        let m = maintenance(Recipe::Greeter, &generation(&v1), vp, Some(&v2));
        assert!(matches!(m, Maintenance::Refresh(_)), "{m:?}");
        // The same jump spanning irlume's lines from the start is not new
        // either, so it does not block a rebuild after an unrelated change.
        let spanning = VENDOR.replacen(
            "auth        substack      password-auth\n",
            "auth       [success=1 default=ignore]   pam_fprintd.so\nauth        substack      password-auth\n",
            1,
        );
        let later = format!("{spanning}session     optional      pam_extra.so\n");
        let m = maintenance(Recipe::Greeter, &generation(&spanning), vp, Some(&later));
        assert!(matches!(m, Maintenance::Refresh(_)), "{m:?}");
    }

    #[test]
    fn landings_follow_libpam_counting() {
        let chain = "auth [success=1 default=ignore] pam_a.so\nauth required pam_b.so\n";
        assert_eq!(jumps(chain)[0].landing, Landing::End);
        let past = "auth [success=2 default=ignore] pam_a.so\nauth required pam_b.so\n";
        assert_eq!(jumps(past)[0].landing, Landing::PastEnd);
        let across = "auth [success=1 default=ignore] pam_a.so\nauth include system-auth\nauth required pam_c.so\n";
        assert!(matches!(jumps(across)[0].landing, Landing::Across { .. }));
        // Non-auth lines are not in the chain.
        let mixed = "auth [success=1 default=ignore] pam_a.so\naccount required pam_x.so\nauth required pam_b.so\nauth required pam_c.so\n";
        assert_eq!(jumps(mixed)[0].landing, line("auth required pam_c.so"));
        assert!(!has_numeric_jump(
            "auth [success=done default=bad] pam_a.so\n"
        ));
    }

    #[test]
    fn recipe_inference_reads_each_recipe_back_and_refuses_contradictions() {
        let base_text = base(VENDOR);
        for face in [false, true] {
            for keyring in [false, true] {
                for ondemand in [false, true] {
                    let (wired, ok) = wire_greeter_impl(&base_text, face, keyring, ondemand);
                    assert!(ok);
                    let got = infer(Recipe::Greeter, &wired).unwrap();
                    assert_eq!((got.face, got.keyring), (face, keyring));
                    if face {
                        assert_eq!(got.ondemand, ondemand);
                    }
                }
            }
        }
        let (wired, _) = greeter(&base_text);
        let contradiction = format!("{wired}auth sufficient pam_irlume.so unseal facefirst\n");
        assert_eq!(infer(Recipe::Greeter, &contradiction), None);
        assert_eq!(
            infer(Recipe::Greeter, &base_text),
            None,
            "nothing of irlume's"
        );
        let (reseal_only, _) = wire_greeter_impl(&base_text, false, false, false);
        let stray = format!("{reseal_only}auth optional pam_irlume.so wait\n");
        assert_eq!(
            infer(Recipe::Greeter, &stray),
            None,
            "a line beside the reseal ones is not a known recipe"
        );
        let (sudo, _) = wire_verify_service("auth include system-auth\n");
        assert!(infer(Recipe::Verify, &sudo).is_some());

        // Fingerprint greeter (`gdm-fingerprint`): distinguishes keyring+reseal
        // from reseal-only, and refuses any unrecognized pam_irlume.so rule.
        let fp_base =
            "auth required pam_fprintd.so\nsession optional pam_gnome_keyring.so auto_start\n";
        let (fp_keyring, ok) = wire_fp_greeter(fp_base, "gdm-fingerprint", true);
        assert!(ok);
        assert_eq!(
            infer(Recipe::FpGreeter("gdm-fingerprint"), &fp_keyring),
            Some(Settings {
                face: false,
                keyring: true,
                ondemand: false,
            })
        );
        let (fp_reseal, ok) = wire_fp_greeter(fp_base, "gdm-fingerprint", false);
        assert!(ok);
        assert_eq!(
            infer(Recipe::FpGreeter("gdm-fingerprint"), &fp_reseal),
            Some(Settings::default())
        );
        assert_eq!(infer(Recipe::FpGreeter("gdm-fingerprint"), fp_base), None);
        let fp_keyring_with_stray = format!("{fp_keyring}auth optional pam_irlume.so wait\n");
        assert_eq!(
            infer(Recipe::FpGreeter("gdm-fingerprint"), &fp_keyring_with_stray),
            None,
            "an unrecognized pam_irlume rule beside keyring must return None"
        );
        let fp_reseal_with_stray = format!("{fp_reseal}auth optional pam_irlume.so wait\n");
        assert_eq!(
            infer(Recipe::FpGreeter("gdm-fingerprint"), &fp_reseal_with_stray),
            None,
            "an unrecognized pam_irlume rule beside reseal must return None"
        );
    }

    #[test]
    fn maintenance_refreshes_and_holds_fp_greeter_overrides() {
        let vp = "/usr/lib/pam.d/gdm-fingerprint";
        let fp_v1 = "#%PAM-1.0\n\
auth        required      pam_fprintd.so\n\
account     include       password-auth\n\
session     optional      pam_gnome_keyring.so auto_start\n";
        let fp_v2 = "#%PAM-1.0\n\
auth        required      pam_fprintd.so\n\
account     include       password-auth\n\
session     optional      pam_gnome_keyring.so auto_start\n\
session     optional      pam_oo7.so\n";

        // Keyring+reseal override refreshes cleanly on vendor update.
        let keyring_file = {
            let (w, ok) = wire_fp_greeter(&base(fp_v1), "gdm-fingerprint", true);
            assert!(ok);
            render(vp, fp_v1, &w)
        };
        let Maintenance::Refresh(fresh_kr) = maintenance(
            Recipe::FpGreeter("gdm-fingerprint"),
            &keyring_file,
            vp,
            Some(fp_v2),
        ) else {
            panic!("unedited gdm-fingerprint keyring override must refresh");
        };
        assert!(fresh_kr.contains("pam_oo7.so"));
        assert_eq!(irlume_lines(&fresh_kr), irlume_lines(&keyring_file));

        // Reseal-only override refreshes cleanly without adding a keyring line.
        let reseal_file = {
            let (w, ok) = wire_fp_greeter(&base(fp_v1), "gdm-fingerprint", false);
            assert!(ok);
            render(vp, fp_v1, &w)
        };
        let Maintenance::Refresh(fresh_rs) = maintenance(
            Recipe::FpGreeter("gdm-fingerprint"),
            &reseal_file,
            vp,
            Some(fp_v2),
        ) else {
            panic!("unedited gdm-fingerprint reseal override must refresh");
        };
        assert!(fresh_rs.contains("pam_oo7.so"));
        assert_eq!(irlume_lines(&fresh_rs), irlume_lines(&reseal_file));
        assert!(!fresh_rs.contains("pam_irlume.so keyring"));

        // An override carrying an unrecognized pam_irlume.so rule alongside
        // keyring holds with UnknownSettings instead of silently dropping it.
        let unknown_file = {
            let (w, ok) = wire_fp_greeter(&base(fp_v1), "gdm-fingerprint", true);
            assert!(ok);
            let with_unknown = format!("{w}auth optional pam_irlume.so wait\n");
            render(vp, fp_v1, &with_unknown)
        };
        assert_eq!(
            maintenance(
                Recipe::FpGreeter("gdm-fingerprint"),
                &unknown_file,
                vp,
                Some(fp_v2),
            ),
            Maintenance::Blocked(Hold::UnknownSettings)
        );
    }

    /// A legacy override with a continued line and CRLF endings on its other
    /// lines: PAM reads
    /// each carriage return as part of its line, and a record written from
    /// the parsed body would drop them. Reconcile holds it and names the
    /// line, as for a file without a continued line; the same file with LF
    /// endings is recorded.
    #[test]
    fn maintenance_holds_a_continued_legacy_file_with_carriage_returns() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let vendor = format!("{VENDOR}auth optional pam_env.so \\\n    readenv=1\n");
        let lf = legacy(&vendor);
        assert!(has_line_continuation(&lf));
        assert!(matches!(
            maintenance(Recipe::Greeter, &lf, vp, Some(&vendor)),
            Maintenance::Record(_)
        ));
        // The continued line keeps its LF ending: a `\` before a carriage
        // return continues no line for PAM.
        let crlf = lf.replace('\n', "\r\n").replace("\\\r\n", "\\\n");
        assert!(has_line_continuation(&crlf));
        assert_eq!(unreadable_line(&crlf), None);
        assert_eq!(
            maintenance(Recipe::Greeter, &crlf, vp, Some(&vendor)),
            Maintenance::Blocked(Hold::Unreadable)
        );
        let why = maintenance_unread(&crlf, vp, Some(&vendor)).expect("reconcile says why");
        assert!(why.starts_with("irlume does not read line "), "{why}");
        assert!(why.contains("a CRLF line ending"), "{why}");
    }

    #[test]
    fn maintenance_records_matching_legacy_files_and_refreshes_only_unedited_tracked_ones() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let v2 = vendor_v2();
        // L1: only the tracking line is added.
        let old = legacy(VENDOR);
        let Maintenance::Record(recorded) = maintenance(Recipe::Greeter, &old, vp, Some(VENDOR))
        else {
            panic!("a matching legacy file is recorded");
        };
        let mut without_track: Vec<&str> = recorded.lines().collect();
        without_track.remove(1);
        assert_eq!(
            format!("{}\n", without_track.join("\n")),
            old,
            "no other line changes"
        );
        assert_eq!(
            classify(&parse(&recorded).unwrap(), Some(VENDOR)),
            Class::U1
        );
        assert_eq!(
            maintenance(Recipe::Greeter, &recorded, vp, Some(VENDOR)),
            Maintenance::Nothing,
            "idempotent"
        );
        // U2: rebuilt with the same settings.
        let keyring_file = {
            let (w, _) = keyring_only(&base(VENDOR));
            render(vp, VENDOR, &w)
        };
        let Maintenance::Refresh(fresh) =
            maintenance(Recipe::Greeter, &keyring_file, vp, Some(&v2))
        else {
            panic!("an unedited file follows its vendor copy");
        };
        assert!(fresh.contains("pam_oo7.so"));
        assert_eq!(
            irlume_lines(&fresh),
            irlume_lines(&keyring_file),
            "the same settings"
        );
        assert_eq!(classify(&parse(&fresh).unwrap(), Some(&v2)), Class::U1);
        assert_eq!(
            maintenance(Recipe::Greeter, &fresh, vp, Some(&v2)),
            Maintenance::Nothing
        );
        // A reseal-only file (a remote LightDM seat) follows its vendor copy too.
        let reseal_file = {
            let (w, _) = wire_greeter_impl(&base(VENDOR), false, false, false);
            render(vp, VENDOR, &w)
        };
        let Maintenance::Refresh(fresh) = maintenance(Recipe::Greeter, &reseal_file, vp, Some(&v2))
        else {
            panic!("an unedited reseal-only file follows its vendor copy");
        };
        assert!(fresh.contains("pam_oo7.so"));
        assert_eq!(irlume_lines(&fresh), irlume_lines(&reseal_file));
        // Edited or differing files are never written here.
        for text in [
            with_admin_line(&generation(VENDOR)),
            with_admin_line(&old),
            old.clone(),
        ] {
            let m = maintenance(Recipe::Greeter, &text, vp, Some(&v2));
            assert!(matches!(m, Maintenance::Nothing), "{m:?}");
        }
        // Vendor gone: nothing.
        assert_eq!(
            maintenance(Recipe::Greeter, &old, vp, None),
            Maintenance::Nothing
        );
    }

    #[test]
    fn maintenance_does_not_rebuild_when_a_vendor_jump_would_span_irlume_lines() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let v3 = VENDOR.replacen(
            "auth        substack      password-auth\n",
            "auth       [success=1 default=ignore]   pam_fprintd.so\nauth        substack      password-auth\n",
            1,
        );
        let m = maintenance(Recipe::Greeter, &generation(VENDOR), vp, Some(&v3));
        assert!(matches!(m, Maintenance::Blocked(Hold::Jump)), "{m:?}");
    }

    /// The maintenance step must be able to run with no capability reading at
    /// all, so reconcile can never unwire anything on one. Checked on the
    /// source: this module reaches neither the daemon nor the capability
    /// cache, and only pure sibling modules.
    #[test]
    fn this_module_reads_no_capability_and_asks_no_daemon() {
        let source = include_str!("overrides.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        for forbidden in [
            "caps(",
            "wants(",
            "client::",
            "std::fs",
            "Command::",
            "super::files",
        ] {
            assert!(!code.contains(forbidden), "{forbidden} in overrides.rs");
        }
    }

    #[test]
    fn assessment_names_what_needs_attention() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let v2 = vendor_v2();
        let tracked = generation(VENDOR);
        let a = |text: &str, vendor: Option<&str>| {
            assess(Recipe::Greeter, text, vp, vendor, &[], None, "")
        };
        assert_eq!(a(&tracked, Some(VENDOR)).0, Level::Pass);
        assert_eq!(
            a(&with_admin_line(&tracked), Some(VENDOR)).0,
            Level::Pass,
            "E1 is fine"
        );
        assert_eq!(a(&with_admin_line(&tracked), Some(&v2)).0, Level::Warn);
        assert_eq!(
            a(&with_admin_line(&legacy(VENDOR)), Some(&v2)).0,
            Level::Warn
        );
        // Only vendor additions missing: irlume cannot tell a vendor update
        // from lines someone cut, so it warns as for any file it keeps.
        let (level, note) = a(&legacy(VENDOR), Some(&v2));
        assert_eq!(level, Level::Warn);
        assert!(note
            .unwrap()
            .contains("it lacks 1 line its vendor copy has"));
        assert_eq!(a(&tracked, Some(&v2)).0, Level::Info);
        let (level, note) = assess(
            Recipe::Greeter,
            &tracked,
            vp,
            None,
            &["plasmalogin.rpmnew".to_string()],
            None,
            "",
        );
        assert_eq!(level, Level::Info);
        assert!(note.unwrap().contains("plasmalogin.rpmnew is next to it"));
        // Without irlume's lines and with a jump that may have counted them:
        // a tracked file irlume stripped itself was checked, and one from
        // before tracking was not.
        let p = parse(&tracked).unwrap();
        let kept = with_admin_line(&keep_header(&p, &base(&p.body)));
        assert_eq!(a(&kept, Some(VENDOR)).0, Level::Info);
        let old = legacy(VENDOR);
        let p = parse(&old).unwrap();
        let kept = with_admin_line(&keep_header(&p, &base(&p.body)));
        let (level, note) = a(&kept, Some(VENDOR));
        assert_eq!(level, Level::Warn);
        assert!(note.unwrap().contains("check where it lands"));
        // The main case names both next steps, commands only.
        let (_, note) = a(&with_admin_line(&tracked), Some(&v2));
        let note = note.unwrap();
        for step in [
            "`irlume login enable` shows how it differs",
            "`sudo irlume login enable --apply --force` rebuilds it and keeps the old file as \
             .pre-irlume",
        ] {
            assert!(note.contains(step), "{note}");
        }
        assert!(!note.contains('/'), "no path: {note}");
        let (_, note) = assess(
            Recipe::Polkit,
            &with_admin_line(&tracked),
            vp,
            Some(&v2),
            &[],
            None,
            " --with-polkit",
        );
        assert!(
            note.unwrap()
                .contains("`sudo irlume login enable --with-polkit --apply --force`"),
            "the opt-in flag is named"
        );
        // Kept after disable with inactive lines in irlume's places.
        let edited = with_admin_line(&tracked);
        let p = parse(&edited).unwrap();
        let held = keep_header(&p, &neutralize(&p.body));
        let (level, note) = a(&held, Some(VENDOR));
        assert_eq!(level, Level::Info);
        assert!(note.unwrap().contains("inactive lines hold"));
        // A blocked rebuild names no PAM line (a module can be named by path).
        let v3 = VENDOR.replacen(
            "auth        substack      password-auth\n",
            "auth       [success=1 default=ignore]   /usr/lib64/security/pam_fprintd.so\n\
             auth        substack      password-auth\n",
            1,
        );
        let (level, note) = a(&tracked, Some(&v3));
        assert_eq!(level, Level::Info);
        let note = note.unwrap();
        assert!(note.contains("delete the file"), "{note}");
        assert!(!note.contains("pam_fprintd"), "{note}");
    }

    /// Inactive lines take the places of irlume's module lines, with the same
    /// phase and job, and the permit landing stays: every jump lands where it
    /// did, and the lines still read as irlume's.
    #[test]
    fn neutralizing_keeps_every_jump_and_the_lines_stay_irlume_lines() {
        let wired = greeter(&base(VENDOR)).0;
        let thinkpad = with_admin_line(&wired);
        let inert = neutralize(&thinkpad);
        assert!(!content_has_module(&inert), "{inert}");
        assert!(only_inert_lines(&inert));
        assert!(inert.contains(PERMIT_LANDING), "the landing stays: {inert}");
        assert_eq!(base(&inert), base(&thinkpad), "nothing else changes");
        assert_eq!(inert.lines().count(), thinkpad.lines().count());
        for (was, now) in thinkpad.lines().zip(inert.lines()) {
            if is_irlume_line(was) {
                assert!(is_irlume_line(now), "{now}");
                assert_eq!(kind(was), kind(now), "{was} / {now}");
            } else {
                assert_eq!(was, now);
            }
        }
        assert!(jump_shifts(&thinkpad, &inert).is_empty());
        assert_eq!(neutralize(&inert), inert, "idempotent");
        // The inactive line cannot change the stack's result.
        assert!(inert.contains(
            "auth       [default=ignore]             pam_permit.so   # irlume-inert unseal"
        ));
        assert!(inert.contains(
            "session    [default=ignore]             pam_permit.so   # irlume-inert reseal"
        ));
    }

    /// An administrator's failure jump that skips irlume's face line lands on
    /// the password stack. Disable keeps inactive lines in irlume's places, so
    /// it still lands there, with the vendor copy present or gone.
    #[test]
    fn disable_keeps_a_failure_jump_landing_on_the_password_stack() {
        let fail_jump =
            "auth       [success=done default=1]   pam_fprintd.so max-tries=1 timeout=15   # local";
        let edited = generation(VENDOR).replacen(
            "pam_selinux_permit.so\n",
            &format!("pam_selinux_permit.so\n{fail_jump}\n"),
            1,
        );
        let default_lands = |text: &str| {
            jumps(text)
                .into_iter()
                .find(|j| j.line == norm(fail_jump) && j.key == "default")
                .map(|j| j.landing)
        };
        let password = line("auth        substack      password-auth");
        assert_eq!(default_lands(&edited), Some(password.clone()));
        for vendor in [Some(VENDOR), None] {
            let wire: WireFn<'_> = &greeter;
            let d = decide(&input(Some(&edited), vendor, false, wire)).unwrap();
            assert_eq!(d.change, PlannedChange::StripInPlace, "{}", d.message);
            let Write::Replace(after) = d.write else {
                panic!("a write");
            };
            assert!(!content_has_module(&after), "{after}");
            assert!(after.contains(fail_jump));
            assert_eq!(
                default_lands(&after),
                Some(password.clone()),
                "{}\n{after}",
                d.message
            );
            assert!(d.message.contains("inactive"), "{}", d.message);
        }
        // Without a jump that counts them, irlume's lines are simply removed.
        let plain = generation(VENDOR).replacen(
            "pam_selinux_permit.so\n",
            "pam_selinux_permit.so\nauth       required     pam_faillock.so preauth\n",
            1,
        );
        let d = decide(&input(Some(&plain), Some(VENDOR), false, &greeter)).unwrap();
        let Write::Replace(after) = d.write else {
            panic!("a write");
        };
        assert!(!has_irlume_line(&after), "{after}");
    }

    /// irlume adds a session line too, so a session jump that counts it is
    /// followed the same way.
    #[test]
    fn a_session_jump_that_counts_irlume_lines_is_followed() {
        let session_jump = "session    [success=1 default=ignore]   pam_succeed_if.so service = x";
        let wired = generation(VENDOR).replacen(
            "session     include       password-auth\n",
            &format!("{session_jump}\nsession     include       password-auth\n"),
            1,
        );
        let p = parse(&wired).unwrap();
        let stripped = base(&p.body);
        let shifts = jump_shifts(&p.body, &stripped);
        assert_eq!(shifts.len(), 1, "{stripped}");
        let number = wired.lines().position(|l| l == session_jump).unwrap() + 1;
        let reason = shift_reason(&shifts, &[p.names()]);
        assert!(
            reason.starts_with(&format!("the jump on line {number} would then land on ")),
            "{reason}"
        );
        assert!(!reason.contains("service = x"), "{reason}");
        assert!(jump_shifts(&p.body, &neutralize(&p.body)).is_empty());
        let d = decide(&input(Some(&wired), Some(VENDOR), false, &greeter)).unwrap();
        let Write::Replace(after) = d.write else {
            panic!("a write");
        };
        assert!(after.contains("# irlume-inert reseal"), "{after}");
    }

    /// Two vendor jumps irlume's face line moved when the override was made,
    /// and a line an administrator then added right after the password
    /// substack. The plain disable offers the flag, and `--adjust-jumps`
    /// leaves the first vendor jump as the vendor wrote it, since it lands
    /// where the vendor file has it once irlume's lines are out, and lowers
    /// the second, whose landing the added line changed, from 2 to 1.
    #[test]
    fn disable_with_adjust_jumps_lowers_a_vendor_jump_the_other_one_skips() {
        let v = "auth [success=1 default=ignore] pam_v.so";
        let w = "auth [success=2 default=ignore] pam_w.so";
        let substack = "auth substack password-auth";
        let vendor =
            format!("{v}\n{w}\n{substack}\nauth required pam_b.so\nauth required pam_c.so\n");
        let (wired, ok) = greeter(&base(&vendor));
        assert!(ok);
        let made = render("/usr/lib/pam.d/plasmalogin", &vendor, &wired);
        let current = made.replacen(
            &format!("{substack}\n"),
            &format!("{substack}\nauth optional pam_z.so\n"),
            1,
        );
        let plain = run(&current, Some(&vendor), false, &greeter);
        assert!(plain.adjustable, "{}", plain.message);
        let number = current.lines().position(|l| l == w).unwrap() + 1;
        assert!(
            plain
                .message
                .contains(&format!("line {number}: `success=2` becomes `success=1`")),
            "{}",
            plain.message
        );
        let mut with = input(Some(&current), Some(&vendor), false, &greeter);
        with.adjust_jumps = true;
        let d = decide(&with).unwrap();
        let after = written(&d).unwrap_or_else(|| panic!("a write: {}", d.message));
        let p = parse(&current).unwrap();
        let lowered = w.replacen("success=2", "success=1", 1);
        assert_eq!(
            after,
            keep_header(&p, &base(&p.body).replacen(w, &lowered, 1)),
            "{}",
            d.message
        );
        assert!(after.contains(&format!("{v}\n")), "{after}");
    }

    /// A rebuild from a vendor copy with a line irlume does not read as PAM
    /// does names that line by its number in the vendor copy, never by its
    /// text, and leaves the override as it is.
    #[test]
    fn a_rebuild_names_the_vendor_copys_unread_line_by_its_number_there() {
        let typo = "auht       optional     pam_foo.so secret=kept-out-of-logs";
        let updated = format!("{VENDOR}{typo}\n");
        let number = updated.lines().position(|l| l == typo).unwrap() + 1;
        let d = run(&generation(VENDOR), Some(&updated), true, &greeter);
        assert_eq!(d.write, Write::Nothing, "{}", d.message);
        assert!(
            d.message.contains(&format!(
                "irlume does not read line {number} of /usr/lib/pam.d/plasmalogin as PAM does ("
            )),
            "{}",
            d.message
        );
        assert!(!d.message.contains("kept-out-of-logs"), "{}", d.message);
    }

    /// The refusal of an update that would move one of irlume's lines past
    /// an administrator's line names that line by its number in the file,
    /// never by its text: a module's arguments can hold a secret.
    #[test]
    fn a_crossing_is_named_by_its_line_number() {
        let faillock = "auth       required     pam_faillock.so preauth secret=kept-out-of-logs";
        // irlume's face line above the administrator's line, where the
        // polkit recipe wants its verify line below it, in no place irlume
        // holds: the update is refused.
        let body = format!(
            "#%PAM-1.0\nauth       sufficient   pam_irlume.so unseal\n{faillock}\n\
             auth       include      system-auth\naccount    include      system-auth\n"
        );
        let current = format!("{}\n{body}", created_line("/usr/lib/pam.d/plasmalogin"));
        let d = run(&current, Some(POLKIT_VENDOR), true, &wire_polkit_service);
        assert_eq!(d.write, Write::Nothing, "{}", d.message);
        let number = current.lines().position(|l| l == faillock).unwrap() + 1;
        assert!(
            d.message.contains(&format!(
                "move one of them past line {number}, which irlume did not write"
            )),
            "{}",
            d.message
        );
        assert!(!d.message.contains("kept-out-of-logs"), "{}", d.message);
    }

    /// `Parsed::line_number` gives the number in the file of each line of the
    /// body, which leaves out the first header line and the tracking line:
    /// for a file with the tracking line on line 2, one with comments above
    /// it, and a legacy one with none.
    #[test]
    fn a_body_line_is_numbered_as_in_the_file() {
        let tracked = with_admin_line(&generation(VENDOR));
        let moved_track = {
            let mut lines: Vec<&str> = tracked.lines().collect();
            let track = lines.remove(1);
            lines.insert(1, "# a note");
            lines.insert(2, "# another");
            lines.insert(3, track);
            format!("{}\n", lines.join("\n"))
        };
        let untracked = {
            let mut lines: Vec<&str> = tracked.lines().collect();
            lines.remove(1);
            format!("{}\n", lines.join("\n"))
        };
        for text in [tracked.clone(), moved_track, untracked] {
            let p = parse(&text).expect("an override");
            let file: Vec<&str> = text.lines().collect();
            for (at, line) in p.body.lines().enumerate() {
                let number = p.line_number(at);
                assert_eq!(file[number - 1], line, "{at}: {text}");
                assert!(!is_tracking_line(file[number - 1]), "{text}");
            }
            assert_eq!(p.line_number(0), 2 + usize::from(p.track_at == Some(1)));
        }
    }

    /// A disable with `--adjust-jumps` leaves a vendor jump that irlume's
    /// face line had moved as the vendor wrote it: taking irlume's lines out
    /// gives it back its vendor landing (DISABLE.md). Only the jump the
    /// administrator added is lowered, and the offer without the flag names
    /// only that line.
    #[test]
    fn disable_with_adjust_jumps_gives_a_vendor_jump_back_its_vendor_landing() {
        let vendor_jump = "auth [success=2 default=ignore] pam_x.so";
        let vendor = format!(
            "{vendor_jump}\nauth required pam_a.so\nauth substack password-auth\n\
             auth optional pam_b.so\n"
        );
        let (wired, ok) = greeter(&base(&vendor));
        assert!(ok);
        let made = render("/usr/lib/pam.d/plasmalogin", &vendor, &wired);
        // The administrator's #875 line over the vendor jump, pam_a, irlume's
        // face line and the substack, onto irlume's permit landing.
        let fingerprint = "auth [success=4 default=ignore] pam_fprintd.so";
        let current = made.replacen(vendor_jump, &format!("{fingerprint}\n{vendor_jump}"), 1);
        let lowered = fingerprint.replacen("success=4", "success=3", 1);
        let plain = run(&current, Some(&vendor), false, &greeter);
        assert!(plain.adjustable, "{}", plain.message);
        let number = current.lines().position(|l| l == fingerprint).unwrap() + 1;
        assert!(
            plain
                .message
                .contains(&format!("line {number}: `success=4` becomes `success=3`")),
            "{}",
            plain.message
        );
        assert_eq!(
            plain.message.matches(" becomes `").count(),
            1,
            "{}",
            plain.message
        );
        // The vendor jump keeps its value and lands elsewhere, as the vendor
        // copy has it: a note says so, by line numbers.
        let at = |line: &str| current.lines().position(|l| l == line).unwrap() + 1;
        let given_back = format!(
            "`success=2` on line {} lands on line {} rather than line {}, as the vendor copy \
             has it",
            at(vendor_jump),
            at("auth optional pam_b.so"),
            at("auth substack password-auth")
        );
        assert!(plain.message.contains(&given_back), "{}", plain.message);
        let mut with = input(Some(&current), Some(&vendor), false, &greeter);
        with.adjust_jumps = true;
        let d = decide(&with).unwrap();
        assert!(d.message.contains(&given_back), "{}", d.message);
        let after = written(&d).unwrap_or_else(|| panic!("a write: {}", d.message));
        let p = parse(&current).unwrap();
        assert_eq!(
            after,
            keep_header(&p, &base(&p.body).replacen(fingerprint, &lowered, 1)),
            "{}",
            d.message
        );
        assert!(after.contains(&format!("{vendor_jump}\n")), "{after}");
    }

    /// Updating irlume's lines never moves one past an administrator's line.
    /// A text change lands in the old place; a new line goes only where
    /// irlume already has lines; anything else is refused.
    #[test]
    fn irlume_lines_stay_on_their_side_of_every_admin_line() {
        let polkit_vendor =
            "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n";
        let faillock = "auth       required     pam_faillock.so preauth   # local";
        let body = format!(
            "#%PAM-1.0\n{faillock}\nauth       sufficient                   pam_irlume.so\nauth       include      system-auth\naccount    include      system-auth\n"
        );
        let bare = base(&body);
        let (wired, _) = wire_polkit_service(&bare);
        let own = own_lines(&bare, Some(polkit_vendor), true);
        assert_eq!(
            own,
            vec![false, true, false, false],
            "only faillock is theirs"
        );
        // The recipe anchors above the password step, below faillock, which
        // is the side irlume's line is already on: nothing crosses.
        assert_eq!(crossing(&body, &wired, &bare, &own), None);
        // A line of irlume's above the administrator's line, which the recipe
        // would now put below it, is kept where it is.
        let above = format!(
            "#%PAM-1.0\nauth       sufficient                   pam_irlume.so\n{faillock}\nauth       include      system-auth\naccount    include      system-auth\n"
        );
        let above_bare = base(&above);
        let above_own = own_lines(&above_bare, Some(polkit_vendor), true);
        let (above_wired, _) = wire_polkit_service(&above_bare);
        let faillock_at = above.lines().position(|l| l == faillock).unwrap();
        assert_eq!(
            crossing(&above, &above_wired, &above_bare, &above_own),
            Some(Some(faillock_at)),
            "the recipe would move irlume's line past faillock"
        );
        let arranged = arrange(
            &body,
            &bare,
            wired,
            Some(polkit_vendor),
            true,
            &wire_polkit_service,
        )
        .ok()
        .expect("the stanza migrates in place");
        let pos = |t: &str, n: &str| t.lines().position(|l| l.contains(n)).unwrap();
        assert!(pos(&arranged, "pam_faillock") < pos(&arranged, "pam_irlume"));
        assert!(arranged.contains("abort=die"), "{arranged}");
        // A stray second copy of the old stanza is dropped, not left behind
        // with the old control.
        let doubled = body.replacen(
            "auth       sufficient                   pam_irlume.so\n",
            "auth       sufficient                   pam_irlume.so\nauth       sufficient                   pam_irlume.so\n",
            1,
        );
        let migrated = substitute(&doubled, &wire_polkit_service(&base(&doubled)).0).unwrap();
        assert_eq!(migrated.matches("pam_irlume.so").count(), 1, "{migrated}");
        assert!(pos(&migrated, "pam_faillock") < pos(&migrated, "abort=die"));
        // Different jobs cannot swap places: an include-layout face line and
        // a keyring line are not the same line.
        let debian = "auth    include    common-auth\nsession include    common-session\n";
        let (face, _) = wire_greeter_impl(debian, true, false, true);
        let (keyring, _) = wire_greeter_impl(debian, false, true, true);
        assert!(substitute(&face, &keyring).is_none());
        // With none of irlume's lines left, the stanza goes below a line an
        // administrator put above the vendor's first auth line.
        let stripped = format!("#%PAM-1.0\n{faillock}\nauth       include      system-auth\naccount    include      system-auth\n");
        let own = own_lines(&stripped, Some(polkit_vendor), true);
        let wired = anchored(&stripped, &own, true, &wire_verify_service).unwrap();
        assert!(
            pos(&wired, "pam_faillock") < pos(&wired, "pam_irlume"),
            "{wired}"
        );
        // No auth line of the vendor's left: nothing to anchor on.
        let only_admin = format!("#%PAM-1.0\n{faillock}\n");
        let own = own_lines(&only_admin, Some(polkit_vendor), true);
        assert!(anchored(&only_admin, &own, true, &wire_verify_service).is_none());
    }

    // ---- irlume's lines and an administrator's lines, more shapes ------------------

    const POLKIT_VENDOR: &str = "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n";

    /// sudo as Fedora ships it, as a vendor file only.
    const FEDORA_SUDO: &str = "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    optional     pam_keyinit.so revoke\nsession    include      system-auth\n";

    const FAILLOCK: &str = "auth       required     pam_faillock.so preauth   # local";

    fn written(d: &Decision) -> Option<String> {
        match &d.write {
            Write::Replace(text) => Some(text.clone()),
            _ => None,
        }
    }

    fn position(text: &str, needle: &str) -> usize {
        text.lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not in\n{text}"))
    }

    /// `text` with `line` inserted directly above its first line containing
    /// `needle`.
    fn insert_above(text: &str, needle: &str, line: &str) -> String {
        let at = position(text, needle);
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(at, line);
        format!("{}\n", lines.join("\n"))
    }

    fn insert_below(text: &str, needle: &str, line: &str) -> String {
        let at = position(text, needle);
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(at + 1, line);
        format!("{}\n", lines.join("\n"))
    }

    fn created(vendor: &str, wire: WireFn<'_>) -> String {
        let (wired, ok) = wire(&base(vendor));
        assert!(ok);
        render("/usr/lib/pam.d/plasmalogin", vendor, &wired)
    }

    fn opensuse_sudo() -> String {
        crate::pamwire::tests::fixture("opensuse", "sudo")
    }

    /// A gate an administrator put above irlume's sudo or polkit line stays
    /// above it when the vendor copy goes away, whether it goes before or
    /// after a disable: the file then comes back byte for byte.
    #[test]
    fn a_gate_above_irlume_stays_above_it_when_the_vendor_copy_is_gone() {
        let suse = opensuse_sudo();
        let cases: [(&str, WireFn<'_>); 3] = [
            (&suse, &wire_verify_service),
            (FEDORA_SUDO, &wire_verify_service),
            (POLKIT_VENDOR, &wire_polkit_service),
        ];
        for (vendor, wire) in cases {
            let edited = insert_above(&created(vendor, wire), "pam_irlume.so", FAILLOCK);
            // The vendor copy goes after the disable, then before it.
            for vendor_at_disable in [Some(vendor), None] {
                let off =
                    written(&run(&edited, vendor_at_disable, false, wire)).expect("disable writes");
                assert!(!content_has_module(&off), "{off}");
                let d = run(&off, None, true, wire);
                let Some(on) = written(&d) else {
                    panic!("not wired again: {}\n{off}", d.message);
                };
                assert!(
                    position(&on, "pam_faillock.so") < position(&on, "pam_irlume.so"),
                    "{}\n{on}",
                    d.message
                );
                assert_eq!(on, edited, "{}", d.message);
            }
        }
    }

    fn run(current: &str, vendor: Option<&str>, enable: bool, wire: WireFn<'_>) -> Decision {
        decide(&input(Some(current), vendor, enable, wire)).unwrap()
    }

    /// A comment an administrator adds to the vendor's password line does not
    /// make it an administrator's line: disable then enable puts irlume's
    /// lines back next to it.
    #[test]
    fn a_comment_on_the_password_line_leaves_it_the_vendors() {
        let greetd = crate::pamwire::tests::fixture("fedora-45", "greetd");
        let face: WireFn<'_> = &|c: &str| wire_greeter_impl(c, true, false, true);
        let suse = opensuse_sudo();
        let cases: [(&str, &str, WireFn<'_>); 3] = [
            (&greetd, "auth       substack    system-auth", face),
            (
                &suse,
                "auth     include        common-auth",
                &wire_verify_service,
            ),
            (
                POLKIT_VENDOR,
                "auth       include      system-auth",
                &wire_polkit_service,
            ),
        ];
        for (vendor, password, wire) in cases {
            let commented = format!("{password}   # reviewed locally");
            let edited = created(vendor, wire).replacen(
                &format!("{password}\n"),
                &format!("{commented}\n"),
                1,
            );
            assert!(edited.contains(&commented));
            let off = written(&run(&edited, Some(vendor), false, wire)).expect("disable writes");
            let d = run(&off, Some(vendor), true, wire);
            assert_eq!(
                written(&d).as_deref(),
                Some(edited.as_str()),
                "{}\n{off}",
                d.message
            );
        }
    }

    /// An administrator's verbatim copy of a vendor line is theirs, whichever
    /// copy a line-by-line match would pair with the vendor's: irlume's line
    /// keeps its side of both copies.
    #[test]
    fn a_copied_vendor_line_above_irlume_stays_above_it() {
        let copy = "auth       include      system-auth";
        // The polkit stanza migration, in a file with the copy above it.
        let old = format!(
            "{}\n#%PAM-1.0\n{copy}\n{VERIFY_STANZA}\n{}",
            created_line("/usr/lib/pam.d/plasmalogin"),
            POLKIT_VENDOR.trim_start_matches("#%PAM-1.0\n")
        );
        let d = run(&old, Some(POLKIT_VENDOR), true, &wire_polkit_service);
        assert_eq!(
            written(&d).as_deref(),
            Some(
                old.replacen(VERIFY_STANZA, POLKIT_VERIFY_STANZA, 1)
                    .as_str()
            ),
            "the new stanza takes the old one's place: {}",
            d.message
        );
        // Disable, then enable, with the vendor copy there or gone: irlume
        // cannot tell which copy is the vendor's, so disable keeps an
        // inactive line in its place and enable puts it back there.
        let edited = insert_above(
            &created(POLKIT_VENDOR, &wire_polkit_service),
            "pam_irlume.so",
            copy,
        );
        for vendor in [Some(POLKIT_VENDOR), None] {
            let d = run(&edited, vendor, false, &wire_polkit_service);
            let off = written(&d).expect("disable writes");
            assert!(!content_has_module(&off), "{off}");
            assert!(off.contains(INERT_TAG), "{}\n{off}", d.message);
            let d = run(&off, vendor, true, &wire_polkit_service);
            assert_eq!(
                written(&d).as_deref(),
                Some(edited.as_str()),
                "{}",
                d.message
            );
            // Stripped by hand instead: enable does not guess.
            let p = parse(&off).unwrap();
            let bare = keep_header(&p, &base(&p.body));
            let d = run(&bare, vendor, true, &wire_polkit_service);
            assert_eq!(d.write, Write::Nothing, "{}", d.message);
            assert!(d.message.starts_with('⚠'), "{}", d.message);
        }
    }

    /// An override nobody edited whose vendor copy is gone can take new
    /// kinds of irlume's lines: every line in it is the vendor's, so irlume's
    /// lines go where a rebuild from that text puts them.
    #[test]
    fn an_unedited_override_whose_vendor_copy_is_gone_can_gain_face() {
        let arch = crate::pamwire::tests::fixture("arch", "sddm");
        for vendor in [VENDOR, arch.as_str()] {
            let tracked = created(vendor, &keyring_only);
            let p = parse(&tracked).unwrap();
            assert_eq!(classify(&p, None), Class::U3);
            let want = keep_header(&p, &greeter(&base(&p.body)).0);
            for force in [false, true] {
                let mut i = input(Some(&tracked), None, true, &greeter);
                i.force = force;
                let d = decide(&i).unwrap();
                assert!(!d.unmet, "{}", d.message);
                assert_eq!(d.change, PlannedChange::RewireOverride, "{}", d.message);
                assert_eq!(written(&d).as_deref(), Some(want.as_str()), "{}", d.message);
            }
            // With a line of an administrator's, irlume cannot tell which
            // lines are the vendor's, and says how to go on.
            let edited = insert_above(&tracked, "pam_irlume.so keyring", "# local");
            let edited = insert_above(&edited, "# local", FAILLOCK);
            let d = run(&edited, None, true, &greeter);
            assert!(d.unmet, "{}", d.message);
            assert!(d.message.contains("put it back"), "{}", d.message);
        }
    }

    /// A legacy override whose only difference from its vendor copy is lines
    /// the vendor added after irlume wrote it reads as such, and doctor warns
    /// about it, as it does for any file irlume will not rebuild.
    #[test]
    fn an_override_that_only_lacks_vendor_lines_says_so() {
        let v2 = vendor_v2();
        let old = legacy(VENDOR);
        let (level, note) = assess(
            Recipe::Greeter,
            &old,
            "/usr/lib/pam.d/plasmalogin",
            Some(&v2),
            &[],
            None,
            "",
        );
        assert_eq!(level, Level::Warn, "{note:?}");
        let note = note.unwrap();
        assert!(note.contains("lacks 1 line"), "{note}");
        let on = run(&old, Some(&v2), true, &greeter);
        assert_eq!(on.change, PlannedChange::KeepEditedOverride);
        assert!(on.message.contains("lacks 1 line"), "{}", on.message);
        assert!(
            !on.message.contains("lines irlume did not write"),
            "{}",
            on.message
        );
        let off = run(&old, Some(&v2), false, &greeter);
        assert_eq!(off.change, PlannedChange::StripInPlace);
        assert!(off.message.contains("lacks 1 line"), "{}", off.message);
        assert!(
            !off.message.contains("lines irlume did not write"),
            "{}",
            off.message
        );
    }

    /// A blank line or a comment has no effect on PAM, so one under the
    /// password stack does not stop irlume adding a line above that stack.
    #[test]
    fn a_blank_or_comment_line_does_not_block_adding_face() {
        let tracked = created(VENDOR, &keyring_only);
        for extra in ["", "# local: wallet below"] {
            let edited = insert_below(&tracked, "substack      password-auth", extra);
            let d = run(&edited, Some(VENDOR), true, &greeter);
            assert!(!d.unmet, "{}", d.message);
            assert_eq!(d.change, PlannedChange::RewireOverride, "{}", d.message);
            let on = written(&d).unwrap();
            assert!(on.contains("pam_irlume.so unseal"), "{on}");
            assert!(on.contains(&format!("\n{extra}\n")), "{on}");
        }
    }

    /// Doctor does not keep warning about a strip irlume checked moved no
    /// jump, and does not claim a jump counts inactive lines once none does.
    #[test]
    fn doctor_notes_follow_what_the_strip_found() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let tracked = generation(VENDOR);
        let account_jump =
            "account    [success=1 default=ignore]   pam_succeed_if.so uid < 1000 quiet   # local";
        let edited = insert_above(
            &tracked,
            "account     include       password-auth",
            account_jump,
        );
        let d = run(&edited, Some(VENDOR), false, &greeter);
        assert!(
            d.message.contains("removed irlume's lines"),
            "{}",
            d.message
        );
        let off = written(&d).unwrap();
        let (level, note) = assess(Recipe::Greeter, &off, vp, Some(VENDOR), &[], None, "");
        assert_ne!(level, Level::Warn, "{note:?}");
        // Inactive lines whose jump the administrator removed again.
        let gate = "auth       [success=1 default=ignore]   pam_succeed_if.so user ingroup noface quiet   # local";
        let edited = insert_above(&tracked, "pam_irlume.so unseal", gate);
        let off = written(&run(&edited, Some(VENDOR), false, &greeter)).unwrap();
        assert!(off.contains(INERT_TAG), "{off}");
        let reverted: String = off
            .lines()
            .filter(|l| !l.contains("noface"))
            .map(|l| format!("{l}\n"))
            .collect();
        let (_, note) = assess(Recipe::Greeter, &reverted, vp, Some(VENDOR), &[], None, "");
        let note = note.unwrap_or_default();
        assert!(!note.contains("because a numeric jump"), "{note}");
        assert!(note.contains("nothing needs them any more"), "{note}");
        assert!(note.contains("login disable --apply"), "{note}");
    }

    /// A vendor jump that irlume's lines had moved lands where the vendor
    /// meant once disable takes them out.
    #[test]
    fn disable_returns_a_vendor_jump_irlume_moved_to_the_vendors_landing() {
        let vendor = VENDOR.replacen(
            "auth        substack      password-auth\n",
            "auth       [success=1 default=ignore]   pam_fprintd.so\nauth        substack      password-auth\n",
            1,
        );
        let edited = insert_above(
            &generation(&vendor),
            "include       postlogin",
            "# local note",
        );
        let off = written(&run(&edited, Some(&vendor), false, &greeter)).unwrap();
        let landings =
            |text: &str| -> Vec<Landing> { jumps(text).into_iter().map(|j| j.landing).collect() };
        assert_eq!(landings(&off), landings(&vendor), "{off}");
        assert!(!has_irlume_line(&off), "{off}");
        // With an administrator's line inside that jump, the jump would
        // skip it without irlume's lines, so they stay as inactive lines.
        let inside = insert_above(&edited, "pam_irlume.so unseal", FAILLOCK);
        let off = written(&run(&inside, Some(&vendor), false, &greeter)).unwrap();
        assert!(off.contains(INERT_TAG), "{off}");
    }

    /// libpam reads the carriage return of a CRLF ending as part of the
    /// line, so irlume does not read an override saved with CRLF endings as
    /// PAM does, and writing it with LF endings would change which lines PAM
    /// runs. An enable keeps it as it is, names the line and fails, and
    /// doctor warns about it once, naming the first such line. A disable
    /// still deletes one nobody edited, which restores its vendor copy; an
    /// edited one whose numeric jump counts irlume's lines is kept.
    #[test]
    fn an_override_with_crlf_endings_is_not_correctly_wired() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let tracked = generation(VENDOR);
        for text in [tracked.clone(), with_admin_line(&tracked)] {
            let crlf = text.replace('\n', "\r\n");
            let d = run(&crlf, Some(VENDOR), true, &greeter);
            assert_eq!(d.write, Write::Nothing, "{}", d.message);
            assert_eq!(d.change, PlannedChange::KeepEditedOverride, "{}", d.message);
            assert!(d.unmet, "{}", d.message);
            assert!(
                d.message
                    .contains("irlume does not read line 3 as PAM does (")
                    && d.message.contains("a CRLF line ending"),
                "{}",
                d.message
            );
            let (level, note) = assess(Recipe::Greeter, &crlf, vp, Some(VENDOR), &[], None, "");
            assert_eq!(level, Level::Warn, "{note:?}");
            let note = note.unwrap();
            assert!(
                note.starts_with(
                    "irlume does not read line 3 of it as PAM does (it ends in a \
                                  carriage return (a CRLF line ending)"
                ) && note.contains("save the file with LF line endings"),
                "{note}"
            );
            assert_eq!(
                note.matches("carriage return").count(),
                1,
                "one note: {note}"
            );
            let off = run(&crlf, Some(VENDOR), false, &greeter);
            if text == tracked {
                assert_eq!(off.write, Write::Remove, "{}", off.message);
            } else {
                assert_eq!(off.write, Write::Nothing, "{}", off.message);
                assert!(off.unmet, "{}", off.message);
            }
        }
    }

    /// Doctor names a carriage return PAM reads once, for what it is: one
    /// inside a line is not CRLF line endings. In a continued file, which
    /// names no line, it is still reported.
    #[test]
    fn a_carriage_return_inside_a_line_is_named_as_one() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let tracked = generation(VENDOR);
        let postlogin = "auth        include       postlogin";
        let mid = tracked.replacen(postlogin, "auth        include\rpostlogin", 1);
        assert_ne!(mid, tracked);
        let (level, note) = assess(Recipe::Greeter, &mid, vp, Some(VENDOR), &[], None, "");
        assert_eq!(level, Level::Warn, "{note:?}");
        let note = note.unwrap();
        assert!(
            note.contains(
                "(it holds a carriage return, which PAM does not take for a blank between fields)"
            ),
            "{note}"
        );
        assert!(!note.contains("CRLF"), "{note}");
        assert_eq!(note.matches("carriage return").count(), 1, "{note}");
        let continued = tracked.replacen(
            postlogin,
            &format!("auth        optional      pam_foo.so \\\n{postlogin}\r"),
            1,
        );
        assert_ne!(continued, tracked);
        let (level, note) = assess(Recipe::Greeter, &continued, vp, Some(VENDOR), &[], None, "");
        assert_eq!(level, Level::Warn, "{note:?}");
        let note = note.unwrap();
        assert!(
            note.starts_with("a line of it holds a carriage return outside a comment"),
            "{note}"
        );
    }

    /// A kept file whose irlume lines were taken out by hand says it is not
    /// wired and what stands in the way, not that irlume's lines were left
    /// as they were.
    #[test]
    fn a_kept_file_without_irlume_lines_says_it_is_not_wired() {
        let tracked = generation(VENDOR);
        let p = parse(&tracked).unwrap();
        let stripped = with_admin_line(&keep_header(&p, &base(&p.body)));
        let d = run(&stripped, Some(VENDOR), true, &greeter);
        assert!(d.unmet, "{}", d.message);
        assert_eq!(d.write, Write::Nothing);
        assert!(
            d.message.contains(
                "not wired: irlume's lines are not in it, and adding them would move a jump"
            ),
            "{}",
            d.message
        );
        assert!(!d.message.contains("were not updated"), "{}", d.message);
    }

    /// `--force` stops when `.pre-irlume` holds another file, so every place
    /// that suggests it says to move that file first.
    #[test]
    fn a_different_backup_is_named_where_force_is_suggested() {
        let v2 = vendor_v2();
        let old = with_admin_line(&legacy(VENDOR));
        let name = "plasmalogin.pre-irlume";
        let vp = "/usr/lib/pam.d/plasmalogin";
        let (_, note) = assess(Recipe::Greeter, &old, vp, Some(&v2), &[], Some(name), "");
        let note = note.unwrap();
        assert!(
            note.contains(
                "once plasmalogin.pre-irlume, which holds a different file, is moved away"
            ),
            "{note}"
        );
        let (_, note) = assess(Recipe::Greeter, &old, vp, Some(&v2), &[], None, "");
        assert!(!note.unwrap().contains("moved away"));
        let mut i = input(Some(&old), Some(&v2), true, &greeter);
        i.backup = Some("an older stack\n");
        let detail = decide(&i).unwrap().detail.unwrap();
        assert!(
            detail.contains("move /etc/pam.d/plasmalogin.pre-irlume away first"),
            "{detail}"
        );
        i.backup = Some(&old);
        let detail = decide(&i).unwrap().detail.unwrap();
        assert!(!detail.contains("away first"), "{detail}");
    }

    /// Only recording the tracking line in a legacy file that matches its
    /// vendor copy changes no PAM line; a caller may skip that write when the
    /// file cannot be written.
    #[test]
    fn only_the_record_of_a_matching_legacy_file_is_header_only() {
        let d = run(&legacy(VENDOR), Some(VENDOR), true, &greeter);
        assert_eq!(d.change, PlannedChange::MaterializeOverride);
        assert!(d.header_only, "{}", d.message);
        for (text, vendor) in [
            (generation(VENDOR), vendor_v2()),
            // A carriage return in the header: a write drops it.
            (legacy(VENDOR).replacen('\n', "\r\n", 1), VENDOR.to_string()),
        ] {
            let d = run(&text, Some(&vendor), true, &greeter);
            assert_ne!(d.write, Write::Nothing, "{}", d.message);
            assert!(!d.header_only, "{}", d.message);
        }
        let d = run(&legacy(VENDOR), Some(VENDOR), true, &keyring_only);
        assert!(!d.header_only, "{}", d.message);
    }

    /// A jump onto the first of two identical rules lands on the second one
    /// once the line it skips is gone. That is a move: disable keeps an
    /// inactive line in irlume's place, with the vendor copy present or gone.
    #[test]
    fn a_jump_onto_the_first_of_two_identical_rules_is_followed() {
        let gate = "auth       [success=1 default=ignore]   pam_succeed_if.so quiet user ingroup kiosk   # local";
        let hook = "auth       optional     pam_exec.so quiet /usr/local/sbin/login-hook   # local";
        let reseal = "pam_irlume.so reseal";
        let with_gate = insert_above(&generation(VENDOR), reseal, gate);
        let edited = insert_below(&insert_below(&with_gate, reseal, hook), reseal, hook);
        let gate_lands = |text: &str| {
            jumps(text)
                .into_iter()
                .find(|j| j.line == norm(gate))
                .map(|j| j.landing)
        };
        assert_eq!(gate_lands(&edited), Some(line(hook)), "{edited}");
        let second = Landing::Line {
            key: line_key(hook),
            nth: 2,
        };
        // The second hook line, by its number in the file.
        let second_hook = edited
            .lines()
            .enumerate()
            .filter(|(_, l)| *l == hook)
            .nth(1)
            .unwrap()
            .0
            + 1;
        assert_eq!(gate_lands(&base(&edited)), Some(second));
        for vendor in [Some(VENDOR), None] {
            let d = run(&edited, vendor, false, &greeter);
            assert_eq!(d.change, PlannedChange::StripInPlace, "{}", d.message);
            assert!(
                d.message
                    .contains(&format!("would land on line {second_hook};")),
                "{}",
                d.message
            );
            assert!(!d.message.contains("login-hook"), "{}", d.message);
            let after = written(&d).expect("a write");
            assert!(!content_has_module(&after), "{after}");
            assert!(after.contains("# irlume-inert reseal"), "{after}");
            assert_eq!(gate_lands(&after), Some(line(hook)), "{after}");
        }
    }

    /// PAM joins a line that ends in `\` with the next one into one rule, so
    /// such a file is not what its lines say one at a time. Disable leaves it
    /// byte for byte, with irlume's lines in, and says why: taking out
    /// irlume's line after a continued one would make that rule take in the
    /// password line instead. Enable does not rewrite irlume's lines in it
    /// either, a `\` added to one of them included.
    #[test]
    fn a_file_with_a_continued_line_is_left_as_it_is() {
        let continued_above = insert_above(
            &generation(VENDOR),
            "pam_irlume.so unseal",
            "auth       optional     pam_echo.so before face \\",
        );
        for vendor in [Some(VENDOR), None] {
            let d = run(&continued_above, vendor, false, &greeter);
            assert_eq!(d.write, Write::Nothing, "{}", d.message);
            assert_eq!(d.change, PlannedChange::KeepEditedOverride);
            assert!(d.unmet, "{}", d.message);
            assert!(d.message.contains("ends in `\\`"), "{}", d.message);
            assert_eq!(
                d.message.contains("delete it to use"),
                vendor.is_some(),
                "{}",
                d.message
            );
        }
        let original = generation(VENDOR);
        let continued_own = original.replacen(
            "pam_irlume.so unseal ondemand defer_wallet\n",
            "pam_irlume.so unseal ondemand defer_wallet \\\n                                        debug\n",
            1,
        );
        assert_ne!(
            continued_own, original,
            "the fixture must contain a continuation"
        );
        let facefirst: WireFn<'_> = &|c: &str| wire_greeter_impl(c, true, true, false);
        for vendor in [Some(VENDOR), None] {
            let d = run(&continued_own, vendor, true, facefirst);
            assert_eq!(d.write, Write::Nothing, "{}", d.message);
            assert!(d.unmet, "{}", d.message);
            assert!(d.message.contains("ends in `\\`"), "{}", d.message);
        }
    }

    /// Carriage returns only in comments change nothing PAM reads: a
    /// rewrite drops them, the header lines' included, and the next run
    /// finds nothing to do. Doubled ones (`\r\r\n`) in the lines PAM reads
    /// keep the file as CRLF endings do.
    #[test]
    fn carriage_returns_in_comments_are_gone_after_one_rewrite() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let tracked = generation(VENDOR);
        for text in [tracked.clone(), with_admin_line(&tracked)] {
            let in_comments = text.replacen('\n', "\r\r\n", 2);
            let (_, note) = assess(
                Recipe::Greeter,
                &in_comments,
                vp,
                Some(VENDOR),
                &[],
                None,
                "",
            );
            assert!(!note.is_some_and(|n| n.contains("CRLF")));
            let d = run(&in_comments, Some(VENDOR), true, &greeter);
            let after = written(&d).unwrap_or_else(|| panic!("a write: {}", d.message));
            assert!(d.message.contains(CRLF_FIXED), "{}", d.message);
            assert!(!after.contains('\r'), "{after:?}");
            assert_eq!(after, text);
            let again = run(&after, Some(VENDOR), true, &greeter);
            assert_eq!(again.write, Write::Nothing, "{}", again.message);
            let doubled = text.replace('\n', "\r\r\n");
            let d = run(&doubled, Some(VENDOR), true, &greeter);
            assert_eq!(d.write, Write::Nothing, "{}", d.message);
            assert!(d.message.contains("a CRLF line ending"), "{}", d.message);
        }
    }

    /// `--force` gives up the lines irlume did not write, not the vendor
    /// file's own jumps: when irlume's lines would move one, the rebuild is
    /// refused as any rebuild is, with the way to take the vendor file
    /// anyway. A file without irlume's lines in it is rebuilt, and the
    /// message says where the jump lands, as a creation does.
    #[test]
    fn force_does_not_let_irlume_lines_move_a_vendor_jump() {
        let v3 = VENDOR.replacen(
            "auth        substack      password-auth\n",
            "auth       [success=1 default=ignore]   pam_fprintd.so\nauth        substack      password-auth\n",
            1,
        );
        let forced = |current: &str| {
            let mut i = input(Some(current), Some(&v3), true, &greeter);
            i.force = true;
            decide(&i).unwrap()
        };
        let edited = with_admin_line(&generation(VENDOR));
        let d = forced(&edited);
        assert_eq!(d.write, Write::Nothing, "{}", d.message);
        assert!(d.unmet && !d.keep_copy, "{}", d.message);
        // Named by its line in the vendor copy the rebuild would take.
        let number = v3
            .lines()
            .position(|l| l.contains("pam_fprintd.so"))
            .unwrap()
            + 1;
        assert!(
            d.message.contains(&format!(
                "the jump on line {number} of /usr/lib/pam.d/plasmalogin would then land on"
            )),
            "{}",
            d.message
        );
        assert!(!d.message.contains("pam_fprintd.so"), "{}", d.message);
        assert!(
            d.message.contains("delete /etc/pam.d/plasmalogin and run"),
            "{}",
            d.message
        );
        assert!(d.detail.is_some(), "the diff is still shown");
        let p = parse(&edited).unwrap();
        let unwired = keep_header(&p, &base(&p.body));
        let d = forced(&unwired);
        assert!(written(&d).is_some(), "{}", d.message);
        assert!(d.keep_copy);
        assert!(
            d.message.contains(&format!(
                "⚠ the jump on line {number} of /usr/lib/pam.d/plasmalogin now lands on line"
            )),
            "{}",
            d.message
        );
        assert!(!d.message.contains("pam_fprintd.so"), "{}", d.message);
    }

    /// A vendor update that changes where one of its jumps lands blocks a
    /// rebuild even when irlume's lines keep that jump on the line the old
    /// file had: measured against the new vendor file, irlume's lines move
    /// it.
    #[test]
    fn a_jump_whose_landing_the_vendor_changed_is_measured_against_the_new_vendor_file() {
        let vp = "/usr/lib/pam.d/plasmalogin";
        let substack = "auth        substack      password-auth\n";
        let jump = "auth       [success=1 default=ignore]   pam_fprintd.so";
        let v1 = VENDOR.replacen(substack, &format!("{jump}\n{substack}"), 1);
        let v2 = v1.replacen(
            substack,
            &format!("{substack}auth        optional      pam_vendor_note.so\n"),
            1,
        );
        let lands = |text: &str| {
            jumps(text)
                .into_iter()
                .find(|j| j.line == norm(jump))
                .map(|j| j.landing)
        };
        let old = generation(&v1);
        let (rebuilt, ok) = greeter(&base(&v2));
        assert!(ok);
        let password = line(substack.trim_end());
        assert_eq!(lands(&old), Some(password.clone()), "{old}");
        assert_eq!(lands(&rebuilt), Some(password), "{rebuilt}");
        assert_eq!(
            lands(&v2),
            Some(line("auth        optional      pam_vendor_note.so")),
            "the vendor file now means it to land here"
        );
        let m = maintenance(Recipe::Greeter, &old, vp, Some(&v2));
        assert!(matches!(m, Maintenance::Blocked(Hold::Jump)), "{m:?}");
        let d = run(&old, Some(&v2), true, &greeter);
        assert_eq!(d.write, Write::Nothing, "{}", d.message);
        assert!(d.message.contains("not rebuilt"), "{}", d.message);
    }

    /// A jump longer than the lines left can land inside an include's
    /// expansion, so taking out a line it skips changes where it lands
    /// there. That is a move: disable keeps an inactive line in irlume's
    /// place.
    #[test]
    fn an_overlong_jump_into_an_include_is_followed() {
        let polkit_vendor =
            "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n";
        let gate =
            "auth       [success=5 default=ignore]   pam_succeed_if.so quiet user ingroup wheel   # local";
        let file = insert_above(
            &created(polkit_vendor, &wire_polkit_service),
            "pam_irlume.so",
            gate,
        );
        let lands = |text: &str| {
            jumps(text)
                .into_iter()
                .find(|j| j.line == norm(gate))
                .map(|j| j.landing)
        };
        assert!(
            matches!(lands(&file), Some(Landing::Across { target: None, .. })),
            "{:?}",
            lands(&file)
        );
        assert_ne!(lands(&file), lands(&base(&file)));
        let d = run(&file, Some(polkit_vendor), false, &wire_polkit_service);
        assert_eq!(d.change, PlannedChange::StripInPlace, "{}", d.message);
        let after = written(&d).expect("a write");
        assert!(!content_has_module(&after), "{after}");
        assert!(after.contains(INERT_TAG), "{after}");
        assert_eq!(lands(&after), lands(&file), "{after}");
    }
}
