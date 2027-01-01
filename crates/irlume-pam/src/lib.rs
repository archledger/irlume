// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `pam_irlume.so`: the thin, UNPRIVILEGED PAM module.
//!
//! It does almost nothing itself: open the Unix socket to `irlumed`, send a
//! request, and map the reply to a PAM return code. No camera, no models, no
//! templates, no image data ever live here; that is the privilege split.
//!
//! Two modes, selected by a module argument in the PAM line:
//!   * default (`auth sufficient pam_irlume.so`): VERIFY only. Sends
//!     `Authenticate`; a live match grants WITHOUT touching the password.
//!     Use for `sudo`, polkit, and in-session unlocks where the keyring is
//!     already open. Shared privileged services first offer one hidden field
//!     through PAM: `yes` selects one face attempt, while any other non-empty
//!     value remains the authentication token for the downstream password
//!     provider. On such a service the module returns `PAM_IGNORE` before
//!     that field when the device is known to be RGB-only
//!     (`privileged_face_is_rgb_only`), and the owner can waive the field
//!     (`privileged_face_consent` in settings.conf; irlumed checks the same
//!     key).
//!   * `unseal` (`auth sufficient pam_irlume.so unseal`): VERIFY + KEYRING
//!     UNLOCK. Sends `UnsealPassword`; on a live match the daemon releases a
//!     TPM-sealed keyring secret, which `release_secret` delivers by kind: a
//!     login password becomes `PAM_AUTHTOK` so a downstream `pam_kwallet5` /
//!     `pam_gnome_keyring` unlocks the wallet, a KDE wallet key goes to
//!     `irlume-kwallet-init`, which starts the wallet daemon with it, and a
//!     GNOME keyring token waits in PAM data for the `reseal` session line.
//!     A release grants only when that hand-off or stash succeeded
//!     (`code_for`); a failed one earns `PAM_IGNORE`, as a refused match does,
//!     and `wait` tries again.
//!     Use for login (SDDM/GDM) and the lock screen after a cold boot.
//!
//! When `is_remote_session` reports a remote session, every auth line except
//! the `begin reseal` marker returns `PAM_IGNORE` before any request or stash.
//! In either mode a password the user already typed keeps the camera off: the
//! module returns `PAM_IGNORE` and leaves the password to the modules below
//! it. On an `unseal` line without `wait` or `facefirst` the module asks PAM
//! once for that password, and only an empty answer selects face (`ondemand`
//! on `cosmic-greeter` replaces this probe, below); elsewhere it reads a
//! `PAM_AUTHTOK` an earlier module set. On a shared privileged service, a
//! `wait` or `unseal` line returns `PAM_IGNORE` before any face attempt.
//!
//! Further module arguments act within a mode. `wait` works in either mode;
//! `kr`, `ondemand`, `facefirst` and `defer_wallet` act only with `unseal`.
//!   * `wait` keeps the module retrying for ~20s instead of doing a single
//!     capture. This is what the KDE lock screen needs: kscreenlocker starts
//!     the non-interactive auth stack the moment the screen appears, so the
//!     window is what lets the user sit back down and be recognized without
//!     touching a key. A one-shot capture fires long before they return and
//!     is useless there. `scripts/deploy-keyring-unlock.sh` writes `wait` on
//!     that non-interactive `kde-fingerprint` stack; irlume-cli's wiring
//!     never writes it and puts `unseal ondemand` on KDE's submit-driven
//!     `kde` lock service instead.
//!   * `kr` (keyring-continue): when the release set the login password as
//!     `PAM_AUTHTOK` and the user has no live local graphical session yet (a
//!     cold login), the line returns `PAM_IGNORE` instead of `PAM_SUCCESS`,
//!     so the stack goes on past it (a `sufficient` line continues, a
//!     `success=1` jump is not taken) and `pam_unix` and the keyring module
//!     below authenticate and unlock from that password. A warm unlock, the
//!     identity-only fallback and every other kind of delivery still return
//!     `PAM_SUCCESS`.
//!   * `ondemand`: on `cosmic-greeter`, whose frontend drops empty input, an
//!     `ondemand` line without `wait` or `facefirst` replaces the probe with
//!     one hidden prompt for a password or `yes`: only a fresh `yes` selects
//!     face, and any other non-empty answer stays the password. Elsewhere it
//!     leaves the probe as it is. On `cosmic-greeter` and elsewhere, a
//!     release the daemon refuses before any face attempt
//!     (`UnsealUnavailable`) falls back, in that attempt, to one
//!     identity-only verify (`Authenticate`), which delivers nothing; a
//!     denial, a transport error or a failed delivery does not.
//!   * `facefirst` skips the password probe and scans at once, for a greeter
//!     whose PAM conversation can block on that probe until the user types;
//!     irlume-cli writes it for GDM with a GNOME Shell older than 46 or not
//!     detected, and for greeters not yet validated for the probe. It gets
//!     the same identity-only fallback as `ondemand`.
//!   * `defer_wallet` is for login stacks with a `session ... reseal`
//!     consumer: it stashes a face-released KDE key only when the helper
//!     reports that the runtime directory does not exist yet. Other delivery
//!     failures still fall back to the password, and legacy stacks without
//!     it keep their behavior.
//!
//! These lines run neither mode; their `authenticate` and session hooks always
//! return `PAM_IGNORE` (`setcred` returns `PAM_SUCCESS` on every line):
//!   * `begin reseal service=SERVICE` (auth, at the top of a login stack)
//!     discards the attempt state an earlier authentication attempt left in
//!     PAM data (`session_state`), as every mode line does when it starts,
//!     but before a password or fingerprint provider can end authentication.
//!     `begin` acts only beside `reseal`, which keeps the line inert on older
//!     modules too, and it resets only when the line carries exactly one
//!     `service=` naming this transaction's PAM service, so it is inert where
//!     another service's stack includes it.
//!   * `reseal` on its auth line (after the password provider) copies a
//!     non-empty `PAM_AUTHTOK` into PAM data bound to the user and service,
//!     and contacts nothing. On its session line (`open_session`, which PAM
//!     runs only after authentication and account management succeeded) it
//!     takes that state once. When the auth line stashed a password it asks
//!     irlumed (`ResealPassword`) to re-seal the armed envelope with that
//!     password if the PCRs or the password changed (passing
//!     `wallet_salt: None, wallet_salt_checked: false` when `read_wallet_salt`
//!     fails so GNOME and login-password envelopes still self-heal while the
//!     daemon refuses an unchecked KDE wallet-key reseal; irlumed also checks
//!     the password against the login hash where it can read one). It then
//!     stands down if `is_remote_session` is true, and otherwise delivers the
//!     keyring secret this login still needs: a KDE wallet key or GNOME token
//!     the auth phase stashed, else the reply to one `UnsealKeyring` query. A
//!     GNOME token goes to `irlume-gkr-unlock`, a KDE wallet key goes to
//!     `irlume-kwallet-init`, and a login password derives and delivers the
//!     KDE wallet key when a readable KDE salt exists and `PAM_KWALLET5_LOGIN`
//!     is unset while skipping `irlume-gkr-unlock` when legacy `login.keyring`
//!     is verified absent or migrated to `oo7`. `close_session` discards
//!     whatever state is left.
//!   * `keyring` is the fingerprint lane's landing marker: it requests and
//!     releases nothing, and that lane's secret is released on the `reseal`
//!     session line instead.
//!
//! See the comments in `authenticate` and the wiring recipes in irlume-cli's
//! `pamwire`.
//!
//! Per NIST SP 800-63B-4, face is one factor and a non-biometric fallback MUST
//! always exist: on any decline/timeout we return `PAM_IGNORE` so the stack
//! cleanly cascades to the password module (never `AUTH_ERR`, which would just
//! log a failure; the password is always the floor). Two paths return
//! `PAM_ABORT` instead: a `yes` or empty token that `clear_authtok` cannot
//! clear at the face-intent check of a shared privileged service or of
//! `cosmic-greeter`, and an older daemon's explicit decline at a polkit
//! consent prompt. The control on the PAM line decides what follows:
//! `abort=die`, which irlume-cli's polkit stanza carries, ends the stack;
//! under plain `sufficient` or a `success=1 default=ignore` jump the code
//! is ignored and the stack goes on to the password module.

use irlume_common::pam_service::ServiceKind;
use irlume_common::{IntentAttestation, Request, Response, SecretBytes};
use pamlume::{
    export_module, Account, AccountFlags, Arguments, AuthFlags, Authentication, Context,
    CredentialFlags, MessageOutcome, Password, PasswordFlags, Session, SessionFlags,
    Status as PamError, TokenAcquisition, UserAcquisition,
};
use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::time::{Duration, Instant};

mod session_state;

/// How long `wait` keeps retrying before giving up to the password fallback.
const WAIT_BUDGET: Duration = Duration::from_secs(20);
/// Pause between attempts in `wait` mode: lets the daemon release the camera
/// (avoids back-to-back EBUSY) and keeps us from busy-looping.
const WAIT_RETRY_GAP: Duration = Duration::from_millis(400);

/// Return the retry pause for `wait` mode when another attempt can still begin
/// strictly before `deadline`, or `None` once the remaining budget cannot cover
/// `retry_gap` (so `wait` cascades immediately to `PAM_IGNORE` without dead
/// sleep).
fn wait_retry_sleep(now: Instant, deadline: Instant, retry_gap: Duration) -> Option<Duration> {
    let remaining = deadline.checked_duration_since(now)?;
    if remaining <= retry_gap {
        return None;
    }
    Some(retry_gap)
}

/// Execute authentication attempts with optional `wait` retries bounded by
/// `budget`.
///
/// Stops immediately without sleeping when the remaining budget cannot cover
/// `retry_gap`, and rechecks `now() >= deadline` after sleeping (for scheduler
/// oversleep) so `wait` cannot begin a fresh daemon request after `budget`
/// expires. Preserves `PAM_ABORT` for explicit polkit declines and
/// `PAM_IGNORE` fail-safe password fallback everywhere else.
fn run_wait_loop(
    wait: bool,
    budget: Duration,
    retry_gap: Duration,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
    mut attempt_once: impl FnMut(Option<Instant>) -> (PamError, Released, bool),
    mut on_success: impl FnMut(Released) -> PamError,
) -> PamError {
    let deadline = now() + budget;
    let wait_deadline = wait.then_some(deadline);
    loop {
        let (attempt, delivered, stop_wait) = attempt_once(wait_deadline);
        // A polkit decline is terminal (legacy daemons produced it from a
        // head shake; current daemons never send one):
        // try_verify returned ABORT, so
        // abort the whole PAM stack instead of cascading to the password. The
        // attempt then fails with no password prompt, and the polkit agent
        // decides what to show (polkit-kde re-prompts and closes after its own
        // retry count; see POLKIT_VERIFY_STANZA in irlume-cli). Never retried,
        // even in `wait` mode: the user said no. Only an explicit decline on a
        // polkit dialog reaches this; every other non-SUCCESS falls to IGNORE below.
        if attempt == PamError::ABORT {
            return PamError::ABORT;
        }
        if attempt == PamError::SUCCESS {
            return on_success(delivered);
        }
        if !wait || stop_wait {
            return PamError::IGNORE;
        }
        let Some(sleep_for) = wait_retry_sleep(now(), deadline, retry_gap) else {
            return PamError::IGNORE;
        };
        sleep(sleep_for);
        if now() >= deadline {
            return PamError::IGNORE;
        }
    }
}

/// Run one unseal attempt and, when release is refused pre-auth on a
/// `facefirst` or `ondemand` rule, fall back to identity verification within
/// any active `wait` deadline.
fn unseal_or_fallback(
    allow_verify_fallback: bool,
    wait_deadline: Option<Instant>,
    mut now: impl FnMut() -> Instant,
    unseal_once: impl FnOnce(Option<Instant>) -> UnsealAttempt,
    verify_once: impl FnOnce(Option<Instant>) -> VerifyOutcome,
) -> (PamError, Released, bool) {
    match unseal_once(wait_deadline) {
        UnsealAttempt::Delivered(delivered) => (code_for(delivered), delivered, false),
        // Shared login/lock services may need identity only when release was
        // refused BEFORE any face attempt. A denial, transport error or failed
        // delivery must not buy a new scan and deadline. Verify rechecks daemon
        // policy. In `wait` mode, check the shared wait deadline before
        // starting the fallback request and bound that request to the time
        // remaining.
        UnsealAttempt::Unavailable if allow_verify_fallback => {
            if let Some(deadline) = wait_deadline {
                if now() >= deadline {
                    return (PamError::IGNORE, Released::Failed, true);
                }
            }
            let outcome = verify_once(wait_deadline);
            (outcome.code, Released::Failed, outcome.stop_wait)
        }
        // Without verify fallback (`unseal wait` alone), UnsealUnavailable
        // reports a pre-auth refusal (unarmed account, non-root caller,
        // RGB-only or missing camera, or verify-only policy) that will not
        // clear during WAIT_BUDGET: stop waiting immediately so PAM falls
        // back to the password without hammering the daemon.
        UnsealAttempt::Unavailable => (PamError::IGNORE, Released::Failed, true),
        UnsealAttempt::Failed { stop_wait } => (PamError::IGNORE, Released::Failed, stop_wait),
    }
}

/// Dispatch one primary authentication attempt (unseal or direct verify),
/// forwarding any active `wait` deadline to the primary daemon request so
/// retries cannot overrun the shared wait budget.
fn run_primary_attempt(
    unseal: bool,
    allow_verify_fallback: bool,
    wait_deadline: Option<Instant>,
    now: impl FnMut() -> Instant,
    unseal_once: impl FnOnce(Option<Instant>) -> UnsealAttempt,
    verify_once: impl FnOnce(Option<Instant>) -> VerifyOutcome,
) -> (PamError, Released, bool) {
    if unseal {
        unseal_or_fallback(
            allow_verify_fallback,
            wait_deadline,
            now,
            unseal_once,
            verify_once,
        )
    } else {
        let outcome = verify_once(wait_deadline);
        (outcome.code, Released::Failed, outcome.stop_wait)
    }
}

/// Cap a `wait`-mode fallback deadline so it never exceeds either the shared
/// wait deadline or the recorded per-request reply budget.
fn bounded_fallback_deadline(
    now: Instant,
    wait_deadline: Instant,
    max_budget: Duration,
) -> Instant {
    now.checked_add(max_budget)
        .map_or(wait_deadline, |cap| wait_deadline.min(cap))
}
const FACE_INTENT_INFO: &str = "Type yes to use face authentication";
const COSMIC_FACE_PROMPT: &CStr = c"Password or yes for face: ";

// The intent callbacks share one context. Finish each borrow before the next
// operation, especially before clearing a token or touching transaction data.
struct Pam<'a, 'call> {
    ctx: RefCell<&'a mut Context<'call>>,
}

impl<'a, 'call> Pam<'a, 'call> {
    fn new(ctx: &'a mut Context<'call>) -> Self {
        Self {
            ctx: RefCell::new(ctx),
        }
    }

    fn user(&self) -> Option<String> {
        match self.ctx.borrow_mut().acquire_user(None) {
            Ok(UserAcquisition::Name(name)) => Some(name.to_string_lossy().into_owned()),
            Ok(UserAcquisition::Silent | UserAcquisition::Pending) | Err(_) => None,
        }
    }

    fn service(&self) -> Result<String, PamError> {
        self.ctx
            .borrow_mut()
            .service()
            .map_err(|_| PamError::SYSTEM_ERR)?
            .into_string()
            .map_err(|_| PamError::SYSTEM_ERR)
    }

    fn info(&self, message: &str) -> Result<(), PamError> {
        let message = CString::new(message).map_err(|_| PamError::SYSTEM_ERR)?;
        match self.ctx.borrow_mut().info(&message) {
            Ok(MessageOutcome::Accepted) => Ok(()),
            Ok(MessageOutcome::Silent | MessageOutcome::Pending) | Err(_) => {
                Err(PamError::CONV_ERR)
            }
        }
    }

    fn acquire_token<R>(
        &self,
        prompt: Option<&CStr>,
        read: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, PamError> {
        let result = self
            .ctx
            .borrow_mut()
            .acquire_token(prompt, |token| read(token.expose_bytes()));
        match result {
            Ok(TokenAcquisition::Available(value)) => Ok(value),
            Ok(TokenAcquisition::Silent) | Err(_) => Err(PamError::CONV_ERR),
        }
    }

    fn cached_token_empty(&self) -> Result<Option<bool>, pamlume::TokenError> {
        self.ctx
            .borrow_mut()
            .with_cached_token(|token| token.expose_bytes().is_empty())
    }

    fn clear_authtok(&self) -> Result<(), PamError> {
        self.ctx
            .borrow_mut()
            .clear_token()
            .map_err(|_| PamError::SYSTEM_ERR)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntentInput {
    Confirmed,
    Empty,
    Password,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntentConfirmation {
    Confirmed,
    Fallback,
    Abort,
}

fn classify_intent_input(response: Option<&[u8]>) -> IntentInput {
    let Some(response) = response else {
        return IntentInput::Empty;
    };
    if response.is_empty() {
        return IntentInput::Empty;
    }
    if response.len() <= 16
        && response.is_ascii()
        && std::str::from_utf8(response).is_ok_and(|text| text.trim().eq_ignore_ascii_case("yes"))
    {
        return IntentInput::Confirmed;
    }
    IntentInput::Password
}

fn resolve_intent_input(
    input: IntentInput,
    clear: impl FnOnce() -> Result<(), PamError>,
) -> IntentConfirmation {
    match input {
        IntentInput::Password => IntentConfirmation::Fallback,
        IntentInput::Empty => match clear() {
            Ok(()) => IntentConfirmation::Fallback,
            Err(_) => IntentConfirmation::Abort,
        },
        IntentInput::Confirmed => match clear() {
            Ok(()) => IntentConfirmation::Confirmed,
            Err(_) => IntentConfirmation::Abort,
        },
    }
}

fn confirm_face_intent_with(
    service: ServiceKind,
    show_info: impl FnOnce() -> Result<(), PamError>,
    get_token: impl FnOnce() -> Result<IntentInput, PamError>,
    clear: impl FnOnce() -> Result<(), PamError>,
) -> IntentConfirmation {
    if !service.requires_face_intent_confirmation() || show_info().is_err() {
        return IntentConfirmation::Fallback;
    }
    let Ok(input) = get_token() else {
        return IntentConfirmation::Fallback;
    };
    resolve_intent_input(input, clear)
}

fn confirm_face_intent(pamh: &Pam, service: ServiceKind) -> IntentConfirmation {
    confirm_face_intent_with(
        service,
        || pamh.info(FACE_INTENT_INFO),
        || pamh.acquire_token(None, |bytes| classify_intent_input(Some(bytes))),
        || pamh.clear_authtok(),
    )
}

/// Suppress a known-impossible privileged face choice without deciding a grant.
/// Health is the daemon's published hardware tier, not the effective IR-only
/// policy, so a convenience observation needs the camera-free policy read too.
/// Older daemons may not implement status: an unknown tier keeps the existing
/// consent path and its daemon-side authorization. Once RGB-only is known,
/// only an explicit IR-only policy can keep the choice available.
///
/// A daemon that reports the experimental split opt-in (`split_trust`) is not
/// known RGB-only: a split-only host's standing tier is convenience, yet its
/// account routing can choose the split pair (ADR-0032, amendment 2026-10-13).
/// The daemon's chosen-tier admission then decides. An older daemon omits the
/// field and keeps this suppression.
fn privileged_face_is_rgb_only() -> bool {
    use irlume_common::client::request_until;
    use irlume_common::config::FaceSensorPolicy;

    let deadline = Instant::now() + Duration::from_millis(1500);
    if !matches!(
        request_until(&Request::Health, deadline),
        Ok(Response::Health { tier, split_trust, .. })
            if tier == "convenience" && split_trust != Some(true)
    ) {
        return false;
    }
    !matches!(
        request_until(&Request::FaceSensorStatus { user: None }, deadline),
        Ok(Response::FaceSensorStatus { policy, .. })
            if matches!(policy.resolve(), Ok(FaceSensorPolicy::IrOnlyExperimental))
    )
}

/// COSMIC discards empty submissions before answering PAM. Ask for a fresh,
/// nonempty choice in its hidden prompt; an earlier module's token is never
/// consent, even when that password happens to be `yes`.
fn confirm_cosmic_face(pamh: &Pam) -> IntentConfirmation {
    match pamh.cached_token_empty() {
        Ok(Some(false)) => return IntentConfirmation::Fallback,
        Ok(Some(true)) => {
            if pamh.clear_authtok().is_err() {
                return IntentConfirmation::Abort;
            }
        }
        Ok(None) => {}
        Err(_) => return IntentConfirmation::Fallback,
    }
    let Ok(input) = pamh.acquire_token(Some(COSMIC_FACE_PROMPT), |bytes| {
        classify_intent_input(Some(bytes))
    }) else {
        return IntentConfirmation::Fallback;
    };
    resolve_intent_input(input, || pamh.clear_authtok())
}

struct IrlumePam;

/// Panic firewall for the PAM entry points. Unwinding across the C FFI boundary
/// into libpam is undefined behavior, and a crashing auth module historically
/// takes the calling process (sudo, the greeter) down with it or wedges the
/// stack in a fail-open state. An unwind caught inside the handler maps to
/// `PAM_IGNORE`: the stack cascades to the password, the floor factor.
fn firewall(body: impl FnOnce() -> PamError) -> PamError {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(code) => code,
        Err(_) => PamError::IGNORE,
    }
}

/// True when the PAM transaction is for a remote (non-local) session, so the
/// local camera must not be engaged. Checks PAM_RHOST first (set by sshd and
/// other network services to the client host); an empty, "localhost", or
/// loopback (127.0.0.1 / ::1) rhost is local. Then an X display on another
/// host in PAM_XDISPLAY or PAM_TTY (a login screen served over XDMCP), the
/// service name, a consent prompt's requesting session, and an elevation
/// command's or screen locker's own session. Last, the SSH_CONNECTION /
/// SSH_TTY environment markers for services that do not set rhost but run
/// under an ssh session; the caller controls its environment, so these only
/// add to the checks above.
fn is_remote_session(pamh: &Pam) -> bool {
    let Ok(rhost) = pamh.ctx.borrow_mut().remote_host() else {
        return true;
    };
    if let Some(rhost) = rhost {
        let h = rhost.to_string_lossy();
        let h = h.trim();
        let local = h.is_empty()
            || h.eq_ignore_ascii_case("localhost")
            || h.eq_ignore_ascii_case("localhost.localdomain")
            || h == "127.0.0.1"
            || h == "::1";
        if !local {
            return true;
        }
    }
    // A login screen on an X server at another host (XDMCP) is remote
    // whatever the service: the display manager names that display in
    // PAM_XDISPLAY, and some also in PAM_TTY, while PAM_RHOST stays unset.
    let item = |value: Result<Option<CString>, pamlume::Error>| match value {
        Ok(Some(v)) => names_remote_x_display(&v.to_string_lossy()),
        Ok(None) => false,
        Err(_) => true,
    };
    {
        let mut ctx = pamh.ctx.borrow_mut();
        if item(ctx.x_display()) || item(ctx.tty()) {
            return true;
        }
    }
    // Remote-desktop PAM services (xrdp / VNC / xpra / NoMachine) frequently set
    // NEITHER a PAM_RHOST nor the SSH_* markers, yet the person driving them is
    // NOT the one at the local camera. Deny face auth for those services by name:
    // xrdp-sesman in particular includes common-auth on many distros, which is
    // the exact vector by which a locally-oriented biometric runs during a remote
    // login (see xrdp issue #1546). For a login, logind seat/session data that
    // could prove a local seat is not populated yet at authenticate() time
    // (pam_systemd runs in the later session phase), so the service-name
    // deny-list plus the rhost/SSH_* checks are the best available
    // authenticate()-time signal. They are NOT a complete remote-desktop policy
    // (see the residual below). A consent prompt, an elevation command, or a
    // screen unlock runs inside a session that already exists, so for those
    // the process's own session is read as well.
    if let Ok(svc) = pamh.service() {
        if is_remote_desktop_service(&svc) {
            return true;
        }
        if service_session_is_remote(
            irlume_common::pam_service::classify(&svc),
            consent_requester_is_local,
            elevation_caller_is_local,
            || process_session_is_local(Process::Current),
        ) {
            return true;
        }
    } else {
        return true;
    }
    // RESIDUAL (docs/security/THREAT_MODEL.md, "Remote sessions"): a deny-list by service name
    // cannot catch every remote login. Two known classes:
    //  - Remote-control software attached to the GENUINE local greeter/desktop on
    //    seat0 (x11vnc of :0, an RDP screen-share, NoMachine to the physical
    //    session): the PAM request originates from the real local GDM/SDDM and is
    //    intentionally indistinguishable from someone typing at the monitor.
    //  - GNOME Remote Desktop's headless multi-user RDP mode spins up a remote GDM
    //    login that authenticates through the ORDINARY `gdm-password` service (a
    //    permitted local name), so if that transaction sets no PAM_RHOST it is not
    //    distinguishable here either.
    // Both must be handled outside the module: do not expose the greeter/lock
    // screen to remote control, and do not wire face auth where GNOME Remote Login
    // is enabled.
    std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some()
}

/// Whether a classified PAM service's logind session marks the transaction
/// remote. `AppConsent` checks the requesting polkit agent; `Elevation` and
/// `ScreenUnlock` run inside an existing session (either `session-<id>.scope`
/// or `user@<uid>.service`) and check the calling process's own logind session
/// (`REMOTE=0`). Remote graphical sessions (xrdp, TigerVNC, WayVNC, headless
/// RDP) record `REMOTE=1` while leaving `PAM_RHOST` unset, `SSH_*` absent, and
/// `PAM_XDISPLAY` local-shaped (`:10`), so checking `ScreenUnlock` here blocks
/// unlocking a remote desktop from the physical camera.
fn service_session_is_remote(
    kind: Option<ServiceKind>,
    consent_local: impl FnOnce() -> bool,
    elevation_local: impl FnOnce() -> bool,
    screen_unlock_local: impl FnOnce() -> bool,
) -> bool {
    match kind {
        // polkit's agent helper carries no remote marker: it clears its
        // environment (or starts fresh from a socket), and polkit sets no
        // PAM_RHOST. An administrator in an SSH session who runs pkexec,
        // run0 or systemctl answers the prompt at pkttyagent, so the agent
        // that asked is what says where the requester is.
        Some(ServiceKind::AppConsent) => !consent_local(),
        // sudo, su and doas set no PAM_RHOST, and the SSH_* variables
        // come from the caller's own environment. The elevation command runs
        // this transaction in its own process, so that process's login session
        // says where the command was typed.
        Some(ServiceKind::Elevation) => !elevation_local(),
        // Screen lockers (kde, swaylock, hyprlock, xscreensaver, ...) run
        // inside an existing session; check the locker's own logind session.
        Some(ServiceKind::ScreenUnlock) => !screen_unlock_local(),
        _ => false,
    }
}

/// Whether `display` is an X display on another host, in X11's
/// `[protocol/][host]:N[.S]` form: a host part other than empty (`:0`, a local
/// display) or `unix` (`unix:0`), and a protocol other than `unix` or `local`
/// (`unix/:0`, the local socket). A TCP display on this machine
/// (`localhost:10`, the shape ssh X11 forwarding gives, or `tcp/...`) counts
/// as remote too: a login screen at the machine's own seat does not run on
/// one. A device path (`/dev/tty1`) or a value without a display number is not
/// a display.
fn names_remote_x_display(display: &str) -> bool {
    let display = display.trim();
    if display.starts_with('/') {
        return false;
    }
    let Some((host, number)) = display.rsplit_once(':') else {
        return false;
    };
    let is_display_number = number
        .split('.')
        .next()
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if !is_display_number {
        return false;
    }
    // Transport names are case-insensitive in X11 (`UNIX/:0`).
    match host.split_once('/') {
        Some((protocol, _)) => {
            !(protocol.eq_ignore_ascii_case("unix") || protocol.eq_ignore_ascii_case("local"))
        }
        None => !host.is_empty() && !host.eq_ignore_ascii_case("unix"),
    }
}

/// Known remote-desktop / remote-shell PAM service names whose sessions are not
/// physically at the local camera. Matched conservatively (a curated set, not a
/// broad substring sweep) so a legitimate local greeter is never stranded; an
/// unmatched service just falls through to the ordinary remote checks. Face auth
/// standing down here means IGNORE -> the password path, never a denied login.
///
/// The shared service table's remote rows count too (`remote` for rlogin and
/// telnet-style daemons, `cockpit` for the web console), so the module and the
/// daemon's classifier cannot disagree about a name both know. A web console
/// behind a local reverse proxy reports a loopback PAM_RHOST, so only the name
/// catches it.
fn is_remote_desktop_service(service: &str) -> bool {
    if irlume_common::pam_service::classify(service) == Some(ServiceKind::Remote) {
        return true;
    }
    let s = service.trim().to_ascii_lowercase();
    s.starts_with("xrdp")            // xrdp, xrdp-sesman
        || s.contains("vnc")         // tigervnc, x11vnc, vncserver, kde vnc, ...
        || s.starts_with("xpra")
        || s == "nx"                 // NoMachine
        || s.starts_with("nxagent")
        || s.starts_with("nxnode")
        || s.starts_with("nxserver")
        || s == "sshd" // belt-and-suspenders alongside the rhost / SSH_* checks
}

/// Where a process sits in logind's view, read from its cgroup path.
#[derive(Debug, PartialEq, Eq)]
enum CgroupOwner {
    /// A process in a login session's scope (`session-<id>.scope`), of the
    /// user whose slice holds it.
    Session { id: String, uid: u32 },
    /// A process the user's service manager started (`user@<uid>.service`),
    /// which belongs to no session. logind names the user's display session
    /// for it, as polkit itself does for such a subject.
    UserManager(u32),
}

/// The owner of a process from its `/proc/<pid>/cgroup` text: the unified
/// hierarchy's line (`0::`), else systemd's legacy one (`name=systemd`).
/// `None` for anything else, such as a system service.
fn cgroup_owner(text: &str) -> Option<CgroupOwner> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, ':');
            let (_, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
            (controllers.is_empty() || controllers == "name=systemd").then_some(path)
        })
        .find_map(owner_of_path)
}

/// The owner of a cgroup path, read only where logind and the system
/// manager place things: `/user.slice/user-<uid>.slice/session-<id>.scope`
/// for a session (a scope with no children), and
/// `/user.slice/user-<uid>.slice/user@<uid>.service/...` for the user's
/// service manager. A scope the user creates themselves (`systemd-run
/// --user --scope`) lives below their service manager whatever it is named,
/// so it reads as the service manager, never as a session.
fn owner_of_path(path: &str) -> Option<CgroupOwner> {
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    if parts.next()? != "user.slice" {
        return None;
    }
    let uid: u32 = parts
        .next()?
        .strip_prefix("user-")?
        .strip_suffix(".slice")?
        .parse()
        .ok()?;
    let unit = parts.next()?;
    if let Some(id) = unit
        .strip_prefix("session-")
        .and_then(|u| u.strip_suffix(".scope"))
    {
        return (parts.next().is_none() && logind_id(id)).then(|| CgroupOwner::Session {
            id: id.to_string(),
            uid,
        });
    }
    let manager: u32 = unit
        .strip_prefix("user@")?
        .strip_suffix(".service")?
        .parse()
        .ok()?;
    (manager == uid).then_some(CgroupOwner::UserManager(uid))
}

/// Whether `id` can be a logind session id, which becomes a file name.
fn logind_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The value of `key` in one of logind's `KEY=value` state files.
fn logind_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(str::trim)
    })
}

/// The process that asked polkit's agent helper for this authentication: the
/// agent at the other end of its standard input when that is a socket (the
/// socket-activated helper), else its parent (the setuid helper the agent
/// spawns). `None` when neither names a process other than init.
fn requesting_agent_pid() -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes of the sizes passed, and
    // `getsockopt` writes at most `len` bytes. Standard input may be closed or
    // not a socket; the call then fails and nothing is read from `cred`.
    let peer = unsafe {
        libc::getsockopt(
            0,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    } == 0;
    let pid = if peer {
        u32::try_from(cred.pid).ok()?
    } else {
        std::os::unix::process::parent_id()
    };
    (pid > 1).then_some(pid)
}

/// Whether the agent behind a consent prompt is in a local login session.
/// False when the session is remote, and also when the agent, its session or
/// the session's remoteness cannot be established: the prompt then goes to
/// the password, never to the camera.
fn consent_requester_is_local() -> bool {
    requesting_agent_pid().is_some_and(|pid| process_session_is_local(Process::Pid(pid)))
}

/// Whether the process running this PAM transaction is in a local login
/// session. For an elevation service (`sudo`, `su`, `doas`) that process is
/// the elevation command itself, started from the user's shell, so its cgroup
/// names the session the command was typed in. False when that session is
/// remote, and also when it cannot be established, as for a command run from
/// cron or a system service: the prompt then goes to the password, never to
/// the camera.
fn elevation_caller_is_local() -> bool {
    process_session_is_local(Process::Current)
}

/// A process whose login session the module looks up.
#[derive(Clone, Copy, Debug)]
enum Process {
    /// The process running this PAM transaction (`/proc/self`).
    Current,
    /// Another process, by pid.
    Pid(u32),
}

/// [`session_is_local`] against the real `/proc` and logind state
/// directory, or the trees `IRLUME_PROC_DIR` and `IRLUME_LOGIND_DIR` name.
/// Those are read through `secure_env`, so a setuid caller such as `sudo`
/// always reads the real ones.
fn process_session_is_local(process: Process) -> bool {
    let proc_dir = irlume_common::client::secure_env("IRLUME_PROC_DIR").map_or_else(
        || std::path::PathBuf::from("/proc"),
        std::path::PathBuf::from,
    );
    let logind_dir = irlume_common::client::secure_env("IRLUME_LOGIND_DIR").map_or_else(
        || std::path::PathBuf::from("/run/systemd"),
        std::path::PathBuf::from,
    );
    session_is_local(&proc_dir, &logind_dir, process)
}

/// Whether `process` is in a local login session, read from its cgroup under
/// `proc_dir` and logind's state files under `logind_dir`. A process in a
/// session's scope is judged by that session; one its user's service manager
/// runs (a desktop's polkit agent, a terminal a desktop started) by the user's
/// display session. The session must belong to the user whose slice holds the
/// process and say `REMOTE=0`. Anything that cannot be read or resolved is
/// not local.
fn session_is_local(
    proc_dir: &std::path::Path,
    logind_dir: &std::path::Path,
    process: Process,
) -> bool {
    let entry = match process {
        Process::Current => "self".to_string(),
        Process::Pid(pid) => pid.to_string(),
    };
    let Ok(cgroup) = std::fs::read_to_string(proc_dir.join(entry).join("cgroup")) else {
        return false;
    };
    let (session, uid) = match cgroup_owner(&cgroup) {
        Some(CgroupOwner::Session { id, uid }) => (id, uid),
        Some(CgroupOwner::UserManager(uid)) => {
            let Ok(user) = std::fs::read_to_string(logind_dir.join("users").join(uid.to_string()))
            else {
                return false;
            };
            match logind_value(&user, "DISPLAY") {
                Some(id) if logind_id(id) => (id.to_string(), uid),
                _ => return false,
            }
        }
        None => return false,
    };
    // The session must be the process's user's, and say it is local.
    std::fs::read_to_string(logind_dir.join("sessions").join(session)).is_ok_and(|text| {
        logind_value(&text, "UID") == Some(uid.to_string().as_str())
            && logind_value(&text, "REMOTE") == Some("0")
    })
}

impl Authentication for IrlumePam {
    fn authenticate(ctx: &mut Context<'_>, _: AuthFlags, args: Arguments<'_>) -> PamError {
        firewall(move || {
            let pamh = Pam::new(ctx);
            let args = args.as_slice();
            // `reseal` keeps this entry marker inert on older modules too.
            // It must precede every factor, including an inline provider that
            // can end authentication before the post-auth bookkeeping lines.
            if args.contains(&c"reseal") && args.contains(&c"begin") {
                let mut scopes = args
                    .iter()
                    .filter_map(|arg| arg.to_bytes().strip_prefix(b"service="));
                let scope = scopes.next();
                if scopes.next().is_none()
                    && pamh
                        .service()
                        .is_ok_and(|service| scope == Some(service.as_bytes()))
                {
                    let _ = session_state::reset(&pamh);
                }
                return PamError::IGNORE;
            }
            // Each authentication attempt starts with empty attempt state.
            // The optional bookkeeping lines belong to the current attempt.
            let reseal = args.contains(&c"reseal");
            let keyring = args.contains(&c"keyring");
            if !reseal && !keyring && session_state::reset(&pamh).is_err() {
                return PamError::IGNORE;
            }
            if reseal && !keyring && session_state::clear_password(&pamh).is_err() {
                return PamError::IGNORE;
            }
            let Some(user) = pamh.user() else {
                return PamError::IGNORE;
            };
            // Remote-session guard: never fire the local camera for an SSH / remote
            // login or sudo. The camera is physically at the machine, so whoever is
            // in front of it (not the remote user) would grant the remote session.
            // A non-empty PAM_RHOST, a remote or unresolvable session behind a
            // consent prompt, an elevation command, or a screen unlock, or the
            // SSH_* env markers mean remote; return IGNORE so the
            // password/other factor authenticates instead, before any prompt or
            // daemon request. Always-on,
            // independent of biopolicy or how the stack is wired (a hand-added
            // pam_irlume line in system-auth is covered too).
            if is_remote_session(&pamh) {
                return PamError::IGNORE;
            }
            let unseal = args.contains(&c"unseal");
            // Only login stacks with a matching reseal session hook opt in.
            let defer_wallet = args.contains(&c"defer_wallet");
            let wait = args.contains(&c"wait");
            // `kr` (keyring-continue): on a Debian `@include` greeter whose face line
            // is `sufficient`, a plain SUCCESS short-circuits before pam_gnome_keyring,
            // so a COLD face login leaves the login keyring locked. With `kr` we
            // instead return IGNORE on a cold login that released the password;
            // `sufficient` then CONTINUES, pam_unix authenticates with the token, and
            // pam_gnome_keyring unlocks the keyring. A WARM lock still returns SUCCESS
            // (short-circuit: keyring already open, and cosmic's locker needs it).
            // Opt-in, so the Fedora success=1 layout (no `kr`) is unchanged.
            let kr = args.contains(&c"kr");

            // `keyring` mode: the fingerprint lane's post-auth landing. This
            // line makes no request and releases nothing. PAM keeps running
            // `optional` lines after a failed `required` anchor or a failed
            // substack, and the module cannot tell whether the trusted factor
            // above it succeeded, so any release here could follow a failed
            // factor (the audit's X4). The release happens in `open_session`
            // on the matching `reseal` session line, which PAM runs only after
            // authentication and account management succeeded (ADR-0003,
            // 2026-10-06 amendment). The line stays in the wired stacks as the
            // landing marker `login status` and unwire recognize. ALWAYS
            // IGNORE: keyring unlock is best-effort and must never fail or
            // block a login.
            if keyring {
                return PamError::IGNORE;
            }
            // `facefirst` (irlume-cli writes it for GDM below GNOME Shell 46 or
            // with an undetected version, and for greeters not yet validated
            // for the probe): older GDM's PAM conversation BLOCKS on the active
            // password probe until the user types (unlike plasmalogin/SDDM,
            // which answer instantly from the buffered field), so skip the
            // probe and scan right away; a typed password still wins via the
            // modules after us.
            let facefirst = args.contains(&c"facefirst");

            // `ondemand`: explicit input selects face, with the warm
            // unseal→verify fallback for shared login/lock services. COSMIC needs
            // a nonempty `yes` choice because its frontend drops empty input;
            // other on-demand frontends keep their empty-Enter selection.
            let ondemand = args.contains(&c"ondemand");

            // `reseal` AUTH line (placed AFTER password-auth): STASH ONLY. We copy the
            // current PAM_AUTHTOK into PAM transaction data so the matching `reseal`
            // SESSION line can re-bind it later. We deliberately do NOT contact the
            // daemon or touch the TPM here, because this auth line runs even after a
            // FAILED password attempt; acting on the token here is exactly the bug
            // that let a typo overwrite the good seal. The mutation happens in
            // open_session, which PAM only runs once auth has SUCCEEDED. That success
            // can come from another factor after a mistyped password, so irlumed also
            // checks the token against the login hash where it can read one. Always
            // IGNORE.
            if reseal {
                stash_authtok(&pamh, &user);
                return PamError::IGNORE;
            }

            let Ok(service) = pamh.service() else {
                return PamError::IGNORE;
            };
            let active_probe = unseal && !wait && !facefirst;
            // Except for COSMIC's consumed explicit choice, if the user
            // has typed a password, defer to it; don't power up the
            // camera at all. Scanning a face when they already chose to type would be
            // a 2-3s annoyance for nothing, and we lose no capability by skipping:
            // pam_kwallet5/pam_gnome_keyring open the wallet from the typed password
            // exactly as they would from an unsealed one. Returning IGNORE keeps the
            // password fallback intact.
            //
            // Learning whether they typed depends on the surface:
            //
            //  * Active probe (interactive login greeter; `unseal`, no `wait`): the
            //    plasmalogin/SDDM greeter does NOT pre-set PAM_AUTHTOK; the typed
            //    password only reaches PAM when a module asks for it. So we ask, once:
            //    `pam_get_authtok` returns whatever the user already entered (an empty
            //    string if they submitted a blank field to choose face) WITHOUT
            //    re-prompting (the greeter answers it immediately from the password
            //    it buffered on submit) and caches a non-empty answer as PAM_AUTHTOK
            //    so the downstream pam_unix reuses it with no second prompt. Any
            //    typed character ⇒ non-empty ⇒ we bail before the camera.
            //
            //  * Passive peek (everything else: sudo verify, lock screen `wait`): just
            //    read PAM_AUTHTOK if some earlier module/greeter already set it. We must
            //    NOT actively prompt here: a dedicated biometric transaction must
            //    leave password input to the frontend's password transaction.
            //    Cancellation depends on that frontend's worker lifecycle; a queued
            //    PAM conversation cancellation may not interrupt our synchronous
            //    daemon request (see docs/user/DESKTOP-AUTH.md).
            //    A privileged one-shot service offers its explicit
            //    face-intent choice only after this password-first check, then obtains
            //    the ordinary PAM token so a non-`yes` password is not asked twice.
            if active_probe && ondemand && service == "cosmic-greeter" {
                match confirm_cosmic_face(&pamh) {
                    IntentConfirmation::Confirmed => {}
                    IntentConfirmation::Fallback => return PamError::IGNORE,
                    IntentConfirmation::Abort => return PamError::ABORT,
                }
            } else if active_probe {
                // Only an explicitly returned empty token chooses face.
                // Cancellation, suppression and missing output all fall back.
                if !matches!(
                    pamh.acquire_token(Some(c"Password: "), <[u8]>::is_empty),
                    Ok(true)
                ) {
                    return PamError::IGNORE;
                }
                // The active probe caches even an empty answer. It selected
                // face, not an empty Unix password: consume it so a timeout or
                // refusal lets the next provider ask for a fresh password.
                if pamh.clear_authtok().is_err() {
                    return PamError::IGNORE;
                }
            } else if !matches!(pamh.cached_token_empty(), Ok(None | Some(true))) {
                return PamError::IGNORE;
            }

            let service_kind = irlume_common::pam_service::classify(&service);
            let intent_confirmation = match service_kind {
                Some(kind) if kind.requires_face_intent_confirmation() => {
                    // A single response cannot authorize a retry loop or the
                    // structurally different credential-release request.
                    if wait || unseal {
                        return PamError::IGNORE;
                    }
                    // Do not consume a password as `yes` when this tier can
                    // never satisfy elevation. The password provider owns the
                    // first prompt, including when consent is waived.
                    if privileged_face_is_rgb_only() {
                        return PamError::IGNORE;
                    }
                    // The machine's owner can put privileged services on the
                    // same footing as screen unlock, where the PAM wiring is
                    // itself the consent. Off by default; the daemon checks the
                    // same key before it honours the waiver.
                    if !irlume_common::config::privileged_face_consent_required() {
                        Some(IntentAttestation::PolicyWaived)
                    } else {
                        match confirm_face_intent(&pamh, kind) {
                            IntentConfirmation::Confirmed => {
                                Some(IntentAttestation::PamConversation)
                            }
                            IntentConfirmation::Fallback => return PamError::IGNORE,
                            IntentConfirmation::Abort => return PamError::ABORT,
                        }
                    }
                }
                _ => None,
            };

            // In `wait` mode, retry until a match or the budget runs out; otherwise
            // a single attempt. Every non-SUCCESS path returns PAM_IGNORE so the
            // stack cascades to the password (NIST: a fallback must exist), with ONE
            // deliberate exception handled just below: a polkit shake-decline returns
            // ABORT to close the dialog, because the user explicitly declined and no
            // fallback is wanted for THAT attempt (a timeout or no-match still
            // IGNOREs, so the password box still appears when the user did not decline).
            run_wait_loop(
                wait,
                WAIT_BUDGET,
                WAIT_RETRY_GAP,
                Instant::now,
                std::thread::sleep,
                |wait_deadline| {
                    run_primary_attempt(
                        unseal,
                        facefirst || ondemand,
                        wait_deadline,
                        Instant::now,
                        |deadline| try_unseal(&pamh, &user, defer_wallet, deadline),
                        |deadline| {
                            let confirm = if unseal { None } else { intent_confirmation };
                            try_verify(&pamh, &user, confirm, deadline)
                        },
                    )
                },
                |delivered| {
                    // `kr` + a COLD login that put the login PASSWORD in
                    // `PAM_AUTHTOK` -> IGNORE, so the `sufficient` control
                    // CONTINUES and pam_unix + pam_gnome_keyring authenticate
                    // and unlock from it. Every other success short-circuits:
                    // warm lock, nothing released, no `kr`, and every non-
                    // password delivery. A wallet key or keyring token left
                    // nothing pam_unix could accept, so continuing would turn a
                    // verified face into a password prompt; those kinds unlock
                    // through their own channels (the ksecretd pipe, the
                    // session helper) after this SUCCESS ends the auth phase.
                    if kr {
                        if let Released::AuthtokSet(uid) = delivered {
                            // Prefer the daemon-resolved UID so the PAM thread
                            // reads logind session files directly with zero NSS
                            // calls; fall back to `user_has_live_session(&user)`
                            // only for older daemons that omit `uid`.
                            let warm = uid.map_or_else(
                                || irlume_common::platform::user_has_live_session(&user),
                                irlume_common::platform::user_has_live_session_for_uid,
                            );
                            if !warm {
                                return PamError::IGNORE;
                            }
                        }
                    }
                    PamError::SUCCESS
                },
            )
        })
    }

    fn set_credentials(_: &mut Context<'_>, _: CredentialFlags, _: Arguments<'_>) -> PamError {
        firewall(|| PamError::SUCCESS)
    }
}

impl Account for IrlumePam {
    fn check_account(_: &mut Context<'_>, _: AccountFlags, _: Arguments<'_>) -> PamError {
        firewall(|| PamError::SERVICE_ERR)
    }
}

impl Password for IrlumePam {
    fn change_token(_: &mut Context<'_>, _: PasswordFlags, _: Arguments<'_>) -> PamError {
        firewall(|| PamError::SERVICE_ERR)
    }
}

impl Session for IrlumePam {
    /// `reseal` SESSION line: the self-heal, plus the fingerprint lane's
    /// release and every deferred delivery. Reached ONLY after auth + account
    /// succeeded, which is what makes it the right home for the release: a
    /// failed finger or password never gets here, so it never unseals
    /// (ADR-0003, 2026-10-06 amendment). The password the `reseal` AUTH line
    /// stashed is one the system accepted, or one a later factor proved
    /// replaceable; hand it to the daemon, which re-binds the TPM-sealed
    /// password to today's PCRs iff it is armed and has gone stale. Then
    /// release and deliver the keyring secret this login still needs: a GNOME
    /// token or opted-in KDE key stashed by the auth phase, or a session query serving
    /// every kind. Best-effort and always IGNORE: a session must never fail
    /// because of this, and other modes (unseal/verify/wait) wire no session
    /// line so they fall straight through.
    fn open_session(ctx: &mut Context<'_>, _: SessionFlags, args: Arguments<'_>) -> PamError {
        firewall(move || {
            if args.as_slice().contains(&c"reseal") {
                let pamh = Pam::new(ctx);
                if let Some(user) = pamh.user() {
                    let secrets = match session_state::take(&pamh, &user) {
                        Ok(Some(secrets)) => secrets,
                        Ok(None) | Err(_) => return PamError::IGNORE,
                    };
                    // Stand down on remote sessions after taking/zeroizing
                    // transaction state so neither ResealPassword nor
                    // UnsealKeyring runs for remote logins.
                    if is_remote_session(&pamh) {
                        return PamError::IGNORE;
                    }
                    // Reseal first: on a typed-password login after PCR drift
                    // it repairs the token envelope from its password wrap, so
                    // the delivery below can then unseal what a moment ago
                    // could not be unsealed. Its reply is also the password
                    // evidence for the release query below.
                    let accepted_password = try_reseal_session(&user, secrets.password);
                    // Evidence, not presence: a token merely cached in
                    // PAM_AUTHTOK says nothing (it may be a typo the stack
                    // recovered from by granting on another factor), so only a
                    // wallet this login already started, or a stashed password
                    // the daemon accepted for resealing, counts. Where the
                    // daemon cannot check the password (no readable login
                    // hash), its acceptance says nothing and the release
                    // query's `have_password` stays the conservative skip it
                    // always was there.
                    let have_password = accepted_password || kwallet_login_set(&pamh);
                    deliver_keyring_secret(&pamh, &user, have_password, secrets.released);
                } else {
                    session_state::close(&pamh);
                }
            }
            PamError::IGNORE
        })
    }

    fn close_session(ctx: &mut Context<'_>, _: SessionFlags, _: Arguments<'_>) -> PamError {
        firewall(|| {
            let pamh = Pam::new(ctx);
            session_state::close(&pamh);
            PamError::IGNORE
        })
    }
}

/// AUTH-phase half of `reseal`: copy the current PAM_AUTHTOK into PAM
/// transaction data for the SESSION half to pick up. Pure read + stash; no
/// daemon, no TPM. If auth ultimately fails the session never opens and PAM
/// drops this data without it ever being acted on. We stash only a non-empty
/// token (a blank submit on the face path has nothing to heal with).
fn stash_authtok(pamh: &Pam, user: &str) {
    let password = pamh.ctx.borrow_mut().with_cached_token(|token| {
        let bytes = token.expose_bytes();
        (!bytes.is_empty()).then(|| SecretBytes::new(bytes.to_vec()))
    });
    if let Ok(Some(Some(password))) = password {
        session_state::store_password(pamh, user, password);
    }
}

/// SESSION-phase half of `reseal`: retrieve the stashed password and ask the
/// daemon to re-seal it if the envelope is armed and stale (the daemon checks
/// it against the login hash where it can read one).
/// Best-effort and silent: a login session must never fail because of this.
/// Returns whether the daemon accepted a stashed password, which is the
/// password evidence the release query below reports: a refusal (a password
/// that failed the login-hash check), a missing stash, or a transport failure
/// return `false`. When `read_wallet_salt` fails, `ResealPassword` is still
/// sent with `wallet_salt: None, wallet_salt_checked: false` so GNOME and
/// login-password envelopes still self-heal while the daemon refuses an
/// unchecked KDE wallet-key reseal.
fn try_reseal_session(user: &str, password: Option<SecretBytes>) -> bool {
    let Some(pw) = password else { return false };
    let (wallet_salt, wallet_salt_checked) = match irlume_common::client::read_wallet_salt(user) {
        Ok(salt) => (salt, true),
        Err(_) => (None, false),
    };
    matches!(
        request(&Request::ResealPassword {
            user: user.to_string(),
            password: pw,
            wallet_salt,
            wallet_salt_checked,
        }),
        Ok(Response::PasswordResealed { .. })
    )
}

/// SESSION-phase release and delivery of the keyring secret this login still
/// needs (ADR-0003, 2026-10-06 amendment). Two sources, in order:
///
/// 1. A KDE wallet key or GNOME token the AUTH phase stashed (the face
///    `unseal` line's release) delivers without a new request.
/// 2. Otherwise one `UnsealKeyring` query serves the fingerprint lane and the
///    stash-less logins alike: after the session-phase move, a fingerprint
///    login releases its secret here (the auth-phase `keyring` line requests
///    nothing), and a typed-password login still asks for a token, which the
///    typed password does not open. `have_password` carries the verified
///    password evidence from [`try_reseal_session`] and the running-wallet
///    interlock, so a daemon answers `KeyringUnlockNotNeeded` for a
///    password-derived secret that is already served without touching the TPM.
///
/// Delivery is routed by kind, never assumed interchangeable: a GNOME token
/// goes to the keyring daemon's control socket, a KDE wallet key starts the
/// wallet daemon (which at this phase finds `/run/user/<uid>` in place), and a
/// login password derives and delivers the KDE wallet key when a readable KDE
/// salt exists and `PAM_KWALLET5_LOGIN` is unset while delegating GNOME
/// delivery (including post-drop `oo7`/absent probing under [`HELPER_BUDGET`])
/// to `irlume-gkr-unlock --password`.
///
/// Callers (`open_session`) must reject remote sessions (`PAM_RHOST`,
/// `PAM_XDISPLAY`, `SSH_*`, etc.) before calling here to deliver stashed
/// secrets or send `UnsealKeyring`.
///
/// A handle delivers at most once per authentication attempt: `open_session`
/// consumes its transaction state before calling here, whether a credential
/// was stashed or a query is needed. No fallible PAM data replacement follows
/// that transition. A second session open neither asks the daemon again nor
/// starts a second helper.
/// Best-effort like everything else in the session phase:
/// nothing reaches the prompt and the session opens either way, but a failed
/// hand-off to the GNOME helper writes one journal warning
/// ([`hand_token_to_keyring_daemon`]).
// Caller (`open_session`) has already enforced `is_remote_session`.
fn deliver_keyring_secret(
    pamh: &Pam,
    user: &str,
    have_password: bool,
    stashed: Option<(SecretBytes, irlume_common::KeyringSecretKind)>,
) {
    let (secret, kind) = match stashed {
        Some(secret) => secret,
        None => {
            let Ok(service) = pamh.service() else {
                return;
            };
            // This session is being opened, so it is a login, not a
            // lock-screen unlock of a running desktop, although logind
            // lists it as live already.
            match request(&Request::UnsealKeyring {
                user: user.to_string(),
                service: Some(service),
                have_password,
                auth_phase: false,
            }) {
                Ok(Response::PasswordUnsealed { secret, kind, .. }) => (secret, kind),
                // Not needed, an error, or a reply shape this hook cannot
                // act on: the vendor password path keeps whatever it had.
                _ => return,
            }
        }
    };
    use irlume_common::KeyringSecretKind as K;
    match kind {
        // The control socket takes the keyring's own secret: the token of a
        // token-keyed keyring, or the login password of a password-keyed one.
        K::GnomeKeyringToken => {
            let _ = hand_token_to_keyring_daemon(pamh, user, &secret, false);
        }
        K::LoginPassword => {
            deliver_login_password(pamh, user, &secret);
        }
        K::KdeWalletKey => {
            if let Some(failure) = wallet_handoff_warning(
                hand_key_to_wallet_daemon(pamh, user, secret.expose(), false),
                false,
            ) {
                log_wallet_handoff_failure(pamh, failure);
            }
        }
    }
}

/// Deliver a session-phase `LoginPassword` to KWallet (when a readable KDE
/// wallet salt exists and `PAM_KWALLET5_LOGIN` is unset) and to
/// `irlume-gkr-unlock --password`, which probes for `oo7` or an absent legacy
/// `login.keyring` after dropping privileges inside [`HELPER_BUDGET`].
fn deliver_login_password(pamh: &Pam, user: &str, password: &SecretBytes) {
    deliver_login_password_with(
        password,
        kwallet_login_set(pamh),
        || irlume_common::client::read_wallet_salt(user).ok().flatten(),
        |key| {
            if let Some(failure) =
                wallet_handoff_warning(hand_key_to_wallet_daemon(pamh, user, key, false), false)
            {
                log_wallet_handoff_failure(pamh, failure);
            }
        },
        || {
            let _ = hand_token_to_keyring_daemon(pamh, user, password, true);
        },
    );
}

fn deliver_login_password_with(
    password: &SecretBytes,
    kwallet_already_running: bool,
    read_salt: impl FnOnce() -> Option<irlume_common::WalletSalt>,
    deliver_kwallet: impl FnOnce(&[u8]),
    deliver_gkr: impl FnOnce(),
) {
    if !kwallet_already_running {
        if let Some(salt) = read_salt() {
            if let Ok(key) =
                irlume_common::client::derive_kwallet_key(password.expose(), salt.expose())
            {
                deliver_kwallet(&key);
            }
        }
    }
    deliver_gkr();
}

/// Resolve a helper binary, ignoring the environment override under
/// secure execution.
///
/// The same rule `socket_path` already follows, and for the same reason: this
/// module is linked into PAM stacks that can be entered setuid-root (notably
/// `/etc/pam.d/sudo` under `--with-sudo`), which inherit the invoking user's
/// environment. These two helpers are spawned AS ROOT with a TPM-released
/// secret written to their stdin, so a plain `env::var` there would hand an
/// attacker root execution and the credential together. `secure_getenv`
/// returns NULL under AT_SECURE, so the compiled path wins in exactly those
/// contexts while the daemon and the test harness keep the override.
///
/// The shipped wiring does not put `unseal` in a setuid stack today, so this
/// closes a latent hole rather than a live one.
fn secure_helper_path(var: &str, compiled: &str) -> String {
    irlume_common::client::secure_env(var)
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| compiled.to_string())
}

/// Spawn the unlock helper with the keyring secret (a GNOME keyring token, or
/// a login password on a password-keyed keyring) on stdin. The helper drops
/// to the target user before touching their runtime directory (the daemon's
/// control socket authenticates the peer uid, and root pathname work inside a
/// user-owned directory is the CVE-2018-10380 shape irlume-kwallet-init
/// already refuses to repeat). It then forks a detached waiter, which
/// delivers the secret at once if gnome-keyring is already initialized and
/// otherwise waits for it, and exits at the waiter's first report or after
/// one second, whichever comes first. Only the helper process itself is
/// waited for, never the waiter.
///
/// Exit status 0 means the secret was delivered or handed to the waiter,
/// which logs its own outcome under `irlume-gkr-unlock`; that returns `true`
/// and writes nothing here. Anything else writes one warning through
/// `pam_syslog` ([`log_hand_off_failure`]): the helper is missing, cannot be
/// started, closes its input early, exits non-zero (1 is a refusal or an
/// error before the hand-off, or a waiter that failed or died within its
/// first second), ends on a signal, is killed at [`HELPER_BUDGET`], or cannot
/// be waited for. The helper's own stderr goes to /dev/null, so for an error
/// before the hand-off that line is the only trace of a secret that never
/// reached the keyring.
fn hand_token_to_keyring_daemon(
    pamh: &Pam,
    user: &str,
    secret: &irlume_common::SecretBytes,
    password: bool,
) -> bool {
    let helper = secure_helper_path("IRLUME_GKR_UNLOCK", irlume_common::GKR_UNLOCK_PATH);
    match hand_token_to_keyring_daemon_with(&helper, user, secret.expose(), password, HELPER_BUDGET)
    {
        Ok(()) => true,
        Err(failure) => {
            log_hand_off_failure(pamh, failure);
            false
        }
    }
}

/// Write all of `bytes` to `stream` via `send(..., MSG_NOSIGNAL)` so a helper
/// that exits before reading stdin yields `EPIPE` instead of delivering
/// `SIGPIPE` to a C PAM host whose `SIGPIPE` disposition is `SIG_DFL`.
///
/// Rust's `io::Write` for `UnixStream` uses `write(2)` rather than
/// `send(..., MSG_NOSIGNAL)`, which still raises `SIGPIPE` under `SIG_DFL`.
fn send_all_nosigpipe(
    stream: &std::os::unix::net::UnixStream,
    mut bytes: &[u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    while !bytes.is_empty() {
        // SAFETY: `stream` owns a live socket fd for the duration of the call,
        // and `bytes.as_ptr()` is valid for `bytes.len()` readable bytes.
        let sent = unsafe {
            libc::send(
                stream.as_raw_fd(),
                bytes.as_ptr().cast::<libc::c_void>(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let sent = usize::try_from(sent)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
        if sent == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        bytes = bytes
            .get(sent..)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    }
    Ok(())
}

fn hand_token_to_keyring_daemon_with(
    helper: &str,
    user: &str,
    secret: &[u8],
    password: bool,
    budget: Duration,
) -> Result<(), HandOffFailure> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Stdio};

    if !std::path::Path::new(helper).is_file() {
        return Err(HandOffFailure::Missing);
    }
    let (stdin_writer, child_stdin) = UnixStream::pair().map_err(|_| HandOffFailure::Spawn)?;
    let mut child = {
        let mut command = Command::new(helper);
        if password {
            command.arg("--password");
        }
        command
            .arg(user)
            .stdin(Stdio::from(OwnedFd::from(child_stdin)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| HandOffFailure::Spawn)?
    };
    // `command` has dropped, closing the parent end of `child_stdin`. Sending
    // with `MSG_NOSIGNAL` turns an early helper exit into EPIPE without
    // mutating the PAM host's process-wide signal handlers.
    let _ = stdin_writer.set_write_timeout(Some(budget));
    if send_all_nosigpipe(&stdin_writer, secret).is_err() {
        drop(stdin_writer);
        irlume_common::client::kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
        return Err(HandOffFailure::Input);
    }
    // EOF tells the helper the secret is complete.
    drop(stdin_writer);
    // Bounded, because this is the PAM session phase and the login blocks on
    // it. The helper normally exits within a second, but a wedged or stopped
    // child would otherwise hang the login here; a child still running past
    // the budget is killed rather than waited on. `reap_by` also gives up
    // when the status cannot be read, which the deadline check tells apart.
    let deadline = Instant::now() + budget;
    let failure = match reap_by(&mut child, deadline) {
        Some(status) if status.success() => return Ok(()),
        Some(status) => match (status.code(), status.signal()) {
            (Some(code), _) => HandOffFailure::Exit(code),
            (None, Some(signal)) => HandOffFailure::Signal(signal),
            (None, None) => HandOffFailure::Unknown,
        },
        None if Instant::now() >= deadline => HandOffFailure::TimedOut,
        None => HandOffFailure::Unknown,
    };
    Err(failure)
}

/// Why [`hand_token_to_keyring_daemon`] failed. It holds no secret: only the
/// step that failed and the helper's exit code or signal number, so nothing
/// logged from it can carry the token, its length or a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandOffFailure {
    /// The helper path does not name a regular file.
    Missing,
    /// The helper could not be started.
    Spawn,
    /// The helper closed its input before taking the whole token.
    Input,
    /// The helper exited with this non-zero code.
    Exit(i32),
    /// The helper was ended by this signal.
    Signal(i32),
    /// The helper was still running at [`HELPER_BUDGET`] and was killed.
    TimedOut,
    /// Waiting for the helper failed, so its exit status is unknown.
    Unknown,
}

impl HandOffFailure {
    /// The journal text: fixed wording plus at most one number.
    fn message(self) -> String {
        const HELPER: &str = "irlume-gkr-unlock";
        let what = match self {
            HandOffFailure::Missing => format!("{HELPER} not found"),
            HandOffFailure::Spawn => format!("{HELPER} could not be started"),
            HandOffFailure::Input => format!("{HELPER} closed its input early"),
            HandOffFailure::Exit(code) => format!("{HELPER} exited with code {code}"),
            HandOffFailure::Signal(signal) => format!("{HELPER} was ended by signal {signal}"),
            HandOffFailure::TimedOut => format!(
                "{HELPER} was still running after {} s and was killed",
                HELPER_BUDGET.as_secs()
            ),
            HandOffFailure::Unknown => format!("{HELPER} could not be waited for"),
        };
        format!("GNOME keyring token hand-off failed: {what}")
    }
}

/// Write `failure` to the journal as one warning.
///
/// `pam_syslog` logs under `LOG_AUTHPRIV` with the standard
/// `pam_irlume(<service>:session):` prefix and never calls `openlog`, so the
/// host process's own syslog identity and facility stay as they were. Taking
/// a [`HandOffFailure`] instead of text keeps secrets out by construction.
fn log_hand_off_failure(pamh: &Pam, failure: HandOffFailure) {
    if let Ok(message) = CString::new(failure.message()) {
        pamh.ctx.borrow_mut().warning(&message);
    }
}

/// Ceiling on the keyring helpers, not their expected time. The GNOME unlock
/// helper returns within about a second: the process waited for here never
/// touches the control socket and waits at most one second for its detached
/// waiter's first report, so this covers a slow user lookup (NSS) and room
/// to start and exit; the KDE helper forks and execs the wallet daemon and normally exits
/// in milliseconds, so the same ceiling is generous there.
const HELPER_BUDGET: Duration = Duration::from_secs(15);
const HELPER_KILL_REAP_TIMEOUT: Duration = Duration::from_millis(200);

/// Reap `child`, giving up (and killing it) at `deadline`.
///
/// `Child::wait` has no timeout, and polling `try_wait` is the only way to put
/// a ceiling on it without another thread. The poll interval is coarse on
/// purpose: this runs once per login and the common case exits immediately.
fn reap_by(child: &mut std::process::Child, deadline: Instant) -> Option<std::process::ExitStatus> {
    loop {
        match irlume_common::client::try_wait_eintr(child) {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    irlume_common::client::kill_bounded(child, HELPER_KILL_REAP_TIMEOUT);
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                irlume_common::client::kill_bounded(child, HELPER_KILL_REAP_TIMEOUT);
                return None;
            }
        }
    }
}

/// Cap on what the kwallet helper may print. Its whole output is one socket
/// path, far below this; a helper past the cap is misbehaving and gets killed
/// rather than read further.
const HELPER_STDOUT_MAX: usize = 4096;

/// Read `child`'s stdout to completion while reaping it, giving up (and
/// killing it) after `budget`.
///
/// `wait_with_output` would be unbounded twice over: the wait has no deadline,
/// and the read returns only when every holder of the pipe's write end has
/// closed it. One holder is outside our control: the helper points the wallet
/// daemon's stdio at /dev/null before exec, but if its open of /dev/null
/// fails, the daemon inherits the pipe and outlives the login. So the deadline
/// has to sit on the read itself: a non-blocking pipe polled alongside
/// `try_wait`, which also stops trusting the helper to ever exit.
///
/// `None` means the deadline expired, the output cap was hit, or the pipe
/// broke; the child is killed in every such case so nothing is left holding
/// the login open. `Some` carries the exit status and whatever stdout the
/// child produced.
/// Failure reason for [`read_stdout_bounded_detailed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StdoutReadFailure {
    TimedOut,
    OutputLimit,
    Io,
}

#[cfg(test)]
fn read_stdout_bounded(
    child: &mut std::process::Child,
    budget: Duration,
) -> Option<(std::process::ExitStatus, Vec<u8>)> {
    read_stdout_bounded_detailed(child, budget).ok()
}

fn read_stdout_bounded_detailed(
    child: &mut std::process::Child,
    budget: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>), StdoutReadFailure> {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    let kill_and_fail = |child: &mut std::process::Child, reason: StdoutReadFailure| {
        irlume_common::client::kill_bounded(child, HELPER_KILL_REAP_TIMEOUT);
        Err(reason)
    };
    let Some(mut stdout) = child.stdout.take() else {
        return kill_and_fail(child, StdoutReadFailure::Io);
    };
    let fd = stdout.as_raw_fd();
    // SAFETY: stdout owns this fd, and F_GETFL takes no pointer argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // A blocking read could outlive the helper's deadline.
    if flags < 0
        // SAFETY: stdout still owns the fd; F_SETFL takes an integer flag set.
        || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return kill_and_fail(child, StdoutReadFailure::Io);
    }

    let deadline = Instant::now() + budget;
    let mut out = Vec::new();
    let mut chunk = [0u8; 256];
    let mut exited = None;
    loop {
        match stdout.read(&mut chunk) {
            // EOF: every write end is closed, nothing more can arrive.
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > HELPER_STDOUT_MAX {
                    return kill_and_fail(child, StdoutReadFailure::OutputLimit);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if exited.is_some() {
                    // The child is gone and the pipe is drained. Anything it
                    // wrote landed before it exited and was read above; only a
                    // leaked write end could still delay the EOF, and waiting
                    // for that would hang until the wallet daemon dies. What is
                    // in hand is everything the helper said.
                    break;
                }
                match irlume_common::client::try_wait_eintr(child) {
                    // Exited between the read and now: go around once more to
                    // drain what it wrote just before exiting.
                    Ok(Some(status)) => exited = Some(status),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            return kill_and_fail(child, StdoutReadFailure::TimedOut);
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => return kill_and_fail(child, StdoutReadFailure::Io),
                }
            }
            Err(_) => return kill_and_fail(child, StdoutReadFailure::Io),
        }
    }
    match exited {
        Some(status) => Ok((status, out)),
        // EOF arrived before the exit was observed: the helper is on its way
        // out, so reap it under what remains of the budget.
        None => match reap_by(child, deadline) {
            Some(status) => Ok((status, out)),
            None if Instant::now() >= deadline => Err(StdoutReadFailure::TimedOut),
            None => Err(StdoutReadFailure::Io),
        },
    }
}

/// #616 step 3: action wording for a failed attempt's situation, mapped
/// from the daemon-reported stable vocabulary. Usability situations tell
/// the person what to DO; attack-shaped situations (`spoof`, `glint
/// below`, `below score`), `declined`, `other`, and unknown or empty
/// labels return `None` and stay SILENT at the prompt: wording that names
/// the cue that fired is a free oracle for a presentation attacker tuning
/// a spoof, and no threshold value ever reaches a prompt surface (the
/// numbers live in the journal and the diagnostic trace, root-visible).
fn situation_prompt(situation: &str) -> Option<&'static str> {
    match situation {
        "timed out" => Some("authentication timed out; use your password"),
        "unavailable" => Some("face authentication unavailable; use your password"),
        "no face" => Some("look at the camera"),
        "too far" => Some("come closer"),
        "off-center" => Some("center your face in the frame"),
        "looking away" => Some("look directly at the camera"),
        "too dark" => Some("it is too dark to see your face; add light"),
        "soft lighting" => {
            Some("lighting is too dim or soft; add light on your face or use your password")
        }
        "high backlighting" => Some("too much backlight"),
        "IR source" => {
            Some("an IR-bright source is overwhelming the camera; reposition or use your password")
        }
        _ => None,
    }
}

/// Outcome of one [`try_verify`] call: the PAM return code and whether a
/// `wait` loop should stop early instead of retrying until `WAIT_BUDGET`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct VerifyOutcome {
    code: PamError,
    stop_wait: bool,
}

/// Whether a failed `AuthResult` cause is a genuinely terminal operational
/// refusal that `wait` mode should stop retrying immediately. Never true for
/// `CameraInUse` or other transient/contended causes.
fn is_terminal_verify_cause(cause: Option<irlume_common::OutcomeCause>) -> bool {
    matches!(
        cause,
        Some(
            irlume_common::OutcomeCause::LidClosed
                | irlume_common::OutcomeCause::PrivacyShutter
                | irlume_common::OutcomeCause::StartupTimedOut
        )
    )
}

/// Whether a structured `OperationError` is a terminal operational refusal
/// that `wait` mode should stop retrying immediately. Never true for
/// `CameraBusy` / `CameraInUse`. `EnrollmentWaitExhausted` is terminal because
/// the next request would repeat the same slow enrollment load; other
/// setup failures, which share its `SetupUnavailable` cause, keep retrying.
fn is_terminal_operation_error(
    code: irlume_common::OperationErrorCode,
    cause: Option<irlume_common::OutcomeCause>,
) -> bool {
    matches!(
        code,
        irlume_common::OperationErrorCode::StartupTimedOut
            | irlume_common::OperationErrorCode::DeadlineExpired
            | irlume_common::OperationErrorCode::EnrollmentWaitExhausted
    ) || is_terminal_verify_cause(cause)
}

/// One verify attempt (sudo / polkit / in-session unlock): no password released.
/// Returns `SUCCESS` on a live match; `ABORT` on a DELIBERATE decline
/// at a polkit consent dialog (only a legacy head-shake daemon sends one),
/// so the whole stack aborts and the agent closes its
/// window; and `IGNORE` on anything else so the password fallback survives. Passes
/// the PAM service so the daemon can apply tier×operation-class gating (an RGB-only
/// convenience device honours only a screen-unlock service).
///
/// #616 step 3: a denial whose situation is usability-shaped also puts ONE
/// action-oriented line at the prompt via [`situation_prompt`] before the
/// password fallback (suppressed for `OutcomeCause::LidClosed`).
fn try_verify(
    pamh: &Pam,
    user: &str,
    intent_confirmation: Option<IntentAttestation>,
    deadline: Option<Instant>,
) -> VerifyOutcome {
    let Ok(service) = pamh.service() else {
        return VerifyOutcome {
            code: PamError::IGNORE,
            stop_wait: false,
        };
    };
    let is_polkit_consent = irlume_common::pam_service::classify(&service)
        .is_some_and(irlume_common::pam_service::ServiceKind::wants_consent_instruction);
    match request_with_deadline(
        &Request::Authenticate {
            guidance: false,
            extended_guidance: false,
            brightness_boost_opt_in: false,
            structured_errors: true,
            user: user.to_string(),
            service: Some(service),
            intent_confirmation,
        },
        deadline,
    ) {
        Ok(Response::AuthResult {
            granted: true,
            live: true,
            ..
        }) => VerifyOutcome {
            code: PamError::SUCCESS,
            stop_wait: false,
        },
        // Honor legacy daemons' explicit cancellation as deny-only compatibility.
        Ok(Response::AuthResult {
            granted: false,
            declined_by_gesture: true,
            ..
        }) if is_polkit_consent => VerifyOutcome {
            code: PamError::ABORT,
            stop_wait: true,
        },
        // #616 step 3: a usability situation gets ONE best-effort action
        // line at the prompt (some agents never display module info text;
        // the XFCE lesson), numbers-free by construction. Attack-shaped
        // situations map to nothing and stay silent: wording that names the
        // cue that fired is a free oracle for a presentation attacker
        // tuning a spoof, and no threshold value ever reaches a prompt
        // surface (the numbers live in the journal and trace, root-visible).
        // `LidClosed` suppresses info wording for a quiet password fallback.
        Ok(Response::AuthResult {
            granted: false,
            situation,
            cause,
            ..
        }) => {
            if cause != Some(irlume_common::OutcomeCause::LidClosed) {
                if let Some(action) = situation_prompt(&situation) {
                    let _ = pamh.info(&format!("irlume: {action}"));
                }
            }
            VerifyOutcome {
                code: PamError::IGNORE,
                stop_wait: is_terminal_verify_cause(cause),
            }
        }
        Ok(Response::OperationError { code, cause, .. }) => VerifyOutcome {
            code: PamError::IGNORE,
            stop_wait: is_terminal_operation_error(code, cause),
        },
        _ => VerifyOutcome {
            code: PamError::IGNORE,
            stop_wait: false,
        },
    }
}

/// One unseal attempt: only an explicit pre-authentication refusal permits
/// identity-only fallback.
/// Unknown replies and legacy daemon errors fail closed to the password.
enum UnsealAttempt {
    Delivered(Released),
    Unavailable,
    Failed { stop_wait: bool },
}

/// Release and deliver a secret by kind, preserving pre-auth refusal separately
/// from failed authentication or delivery. Never log the secret.
fn try_unseal(
    pamh: &Pam,
    user: &str,
    defer_wallet: bool,
    deadline: Option<Instant>,
) -> UnsealAttempt {
    // Pass the PAM service name so the daemon can apply opt-in biopolicy
    // operation-class gating (e.g. refuse credential release to a remote service).
    let Ok(service) = pamh.service() else {
        return UnsealAttempt::Failed { stop_wait: false };
    };
    match request_with_deadline(
        &Request::UnsealPassword {
            user: user.to_string(),
            service: Some(service),
            structured_errors: true,
        },
        deadline,
    ) {
        Ok(Response::PasswordUnsealed { secret, kind, uid }) => {
            UnsealAttempt::Delivered(release_secret(pamh, user, &secret, kind, uid, defer_wallet))
        }
        Ok(Response::UnsealUnavailable { .. }) => UnsealAttempt::Unavailable,
        Ok(Response::UnsealDenied {
            situation, cause, ..
        }) => {
            if cause != Some(irlume_common::OutcomeCause::LidClosed) {
                if let Some(action) = situation_prompt(&situation) {
                    let _ = pamh.info(&format!("irlume: {action}"));
                }
            }
            UnsealAttempt::Failed {
                stop_wait: is_terminal_verify_cause(cause),
            }
        }
        Ok(Response::OperationError { code, cause, .. }) => UnsealAttempt::Failed {
            stop_wait: is_terminal_operation_error(code, cause),
        },
        _ => UnsealAttempt::Failed { stop_wait: false },
    }
}

/// The PAM code a delivery outcome earns.
///
/// Exhaustive with no catch-all (#365). The arm this replaces was
/// `delivered => PamError::SUCCESS`, which enumerated exactly one way to fail
/// and read every other variant, including any added later, as "the secret
/// reached its consumer". On a `kr` cold-login stack that answer short-circuits
/// `auth sufficient`, so `pam_unix` never runs and nothing puts a password in
/// `PAM_AUTHTOK`: the user is logged in with a keyring nothing can open, and no
/// diagnostic anywhere says why. A new variant now fails to compile until
/// someone states which of the two it is.
fn code_for(delivered: Released) -> PamError {
    match delivered {
        Released::AuthtokSet(_)
        | Released::WalletStarted
        | Released::WalletStashed
        | Released::TokenStashed => PamError::SUCCESS,
        Released::Failed => PamError::IGNORE,
    }
}

/// How a released secret was delivered, which the `kr` cold-login decision
/// routes on: only [`Released::AuthtokSet`] leaves something `pam_unix` can
/// authenticate with, so only it may continue the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Released {
    /// The login password is in `PAM_AUTHTOK`, carrying the daemon-resolved
    /// numeric UID when the daemon supplied one.
    AuthtokSet(Option<u32>),
    /// The KDE wallet daemon was started with the wallet key.
    WalletStarted,
    /// A KDE wallet key was stashed for this login's reseal session hook.
    WalletStashed,
    /// A GNOME keyring token was stashed for `open_session` to deliver.
    TokenStashed,
    Failed,
}

/// Deliver a released keyring secret to whatever actually consumes it.
///
/// The kinds are not interchangeable. A login password becomes `PAM_AUTHTOK`,
/// which `pam_gnome_keyring` reads. A KDE wallet key would be meaningless as an
/// `AUTHTOK`: `pam_kwallet5` would run PBKDF2 over it a second time and hand
/// `ksecretd` the wrong bytes; it goes to `ksecretd` on its startup pipe. A
/// GNOME keyring token is not the Unix password, so it must never sit where
/// `pam_unix` might read it; it is stashed in PAM data and `open_session`
/// sends it to the keyring daemon's control socket via the unlock helper.
fn release_secret(
    pamh: &Pam,
    user: &str,
    secret: &irlume_common::SecretBytes,
    kind: irlume_common::KeyringSecretKind,
    uid: Option<u32>,
    defer_wallet: bool,
) -> Released {
    use irlume_common::KeyringSecretKind as K;
    match kind {
        K::LoginPassword => {
            // PAM copies the token into its own store; the copy made here is
            // wiped when `tok` drops. A login password cannot contain a NUL,
            // so one that does is a malformed secret; treat it as a decline.
            // Keep the conversion in `secret_cstring`: its test covers both
            // paths.
            let Some(tok) = secret_cstring(secret.expose()) else {
                return Released::Failed;
            };
            if pamh.ctx.borrow_mut().set_token(&tok).is_ok() {
                Released::AuthtokSet(uid)
            } else {
                Released::Failed
            }
        }
        K::KdeWalletKey => {
            if secret.len() != irlume_common::kwallet_wire::KEY_LEN {
                return Released::Failed;
            }
            let outcome = hand_key_to_wallet_daemon(pamh, user, secret.expose(), defer_wallet);
            match outcome {
                WalletHandoff::Started => Released::WalletStarted,
                WalletHandoff::AlreadyRunning => Released::Failed,
                WalletHandoff::NotReady
                    if defer_wallet && session_state::store_released(pamh, user, secret, kind) =>
                {
                    Released::WalletStashed
                }
                WalletHandoff::NotReady | WalletHandoff::Failed(_) => {
                    if let Some(failure) = wallet_handoff_warning(outcome, false) {
                        log_wallet_handoff_failure(pamh, failure);
                    }
                    Released::Failed
                }
            }
        }
        K::GnomeKeyringToken => {
            if session_state::store_released(pamh, user, secret, kind) {
                Released::TokenStashed
            } else {
                Released::Failed
            }
        }
    }
}

/// A released secret as the C string `set_token` takes, wiped when dropped.
///
/// `CString::new` copies the secret into one new buffer, which the result
/// owns and zeroizes on drop. A secret with an interior NUL cannot be a C
/// string: `CString::new` then returns that copy inside its `NulError`, so it
/// is taken back with `into_vec` straight into `Zeroizing`, which wipes it
/// when it drops here (also on unwind), and the result is `None`.
fn secret_cstring(secret: &[u8]) -> Option<zeroize::Zeroizing<CString>> {
    match CString::new(secret) {
        Ok(tok) => Some(zeroize::Zeroizing::new(tok)),
        Err(rejected) => {
            drop(zeroize::Zeroizing::new(rejected.into_vec()));
            None
        }
    }
}

/// Why [`hand_key_to_wallet_daemon`] failed. Holds only the fixed failure
/// category and at most one exit code or signal number, never helper stderr
/// prose, key bytes, or socket paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalletHandoffFailure {
    Missing,
    Spawn,
    Input,
    Exit(i32),
    Signal(i32),
    TimedOut,
    OutputLimit,
    EmptyOutput,
    InvalidOutput,
    Environment,
    NotReady,
    Unknown,
}

impl WalletHandoffFailure {
    /// Fixed-category journal text carrying at most one number.
    fn message(self) -> String {
        const HELPER: &str = "irlume-kwallet-init";
        let what = match self {
            Self::Missing => format!("{HELPER} not found"),
            Self::Spawn => format!("{HELPER} could not be started"),
            Self::Input => format!("{HELPER} closed its input early"),
            Self::Exit(code) => format!("{HELPER} exited with code {code}"),
            Self::Signal(signal) => format!("{HELPER} was ended by signal {signal}"),
            Self::TimedOut => format!(
                "{HELPER} was still running after {} s and was killed",
                HELPER_BUDGET.as_secs()
            ),
            Self::OutputLimit => format!("{HELPER} exceeded its output limit"),
            Self::EmptyOutput => format!("{HELPER} returned no socket path"),
            Self::InvalidOutput => format!("{HELPER} returned an invalid socket path"),
            Self::Environment => "could not publish KDE wallet socket in PAM environment".into(),
            Self::NotReady => format!("{HELPER} reported session runtime directory not ready"),
            Self::Unknown => format!("{HELPER} could not be waited for"),
        };
        format!("KDE wallet key hand-off failed: {what}")
    }
}

fn log_wallet_handoff_failure(pamh: &Pam, failure: WalletHandoffFailure) {
    if let Ok(message) = CString::new(failure.message()) {
        pamh.ctx.borrow_mut().warning(&message);
    }
}

/// The outcome of one `irlume-kwallet-init` attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalletHandoff {
    /// The daemon is running; `PAM_KWALLET5_LOGIN` names its socket.
    Started,
    /// `PAM_KWALLET5_LOGIN` was already set in the PAM environment; this
    /// attempt stood down without launching a second daemon.
    AlreadyRunning,
    /// `/run/user/<uid>` did not exist yet ([`SESSION_NOT_READY_EXIT`]). Only
    /// meaningful from the auth phase; retrying later (`open_session`) may
    /// succeed once the session exists.
    ///
    /// [`SESSION_NOT_READY_EXIT`]: irlume_common::kwallet_wire::SESSION_NOT_READY_EXIT
    NotReady,
    /// An actual hand-off failure occurred.
    Failed(WalletHandoffFailure),
}

/// Decide whether a [`WalletHandoff`] outcome should emit a PAM warning.
///
/// Expected already-running interlocks and deferred auth-phase stashes stay
/// quiet; actual failures emit one fixed-category warning.
const fn wallet_handoff_warning(
    outcome: WalletHandoff,
    deferred_stashed: bool,
) -> Option<WalletHandoffFailure> {
    match outcome {
        WalletHandoff::Started | WalletHandoff::AlreadyRunning => None,
        WalletHandoff::NotReady if deferred_stashed => None,
        WalletHandoff::NotReady => Some(WalletHandoffFailure::NotReady),
        WalletHandoff::Failed(failure) => Some(failure),
    }
}

/// Whether `PAM_KWALLET5_LOGIN` in the PAM environment already names a wallet
/// daemon for this login: the variable `pam_kwallet5` checks before it starts
/// one, and the one [`hand_key_to_wallet_daemon`] exports. `pam_kwallet5`
/// also falls back to the process environment, which a greeter does not
/// carry, so only the PAM environment is read here.
fn kwallet_login_set(pamh: &Pam) -> bool {
    let Ok(name) = CString::new(irlume_common::kwallet_wire::LOGIN_ENV) else {
        return false;
    };
    matches!(
        pamh.ctx.borrow_mut().env_var(&name),
        Ok(Some(sock)) if !sock.to_bytes().is_empty()
    )
}

/// Attempt to start the KDE wallet daemon with `key`, via `irlume-kwallet-init`.
///
/// The key goes on the helper's stdin, never in argv, which is world-readable
/// through `/proc`. On success the helper prints the socket it created, and
/// that path is exported into the PAM environment under the name Plasma's
/// `plasma-kwallet-pam.service` reads, so Plasma delivers the session
/// environment to our daemon with no change on its side. When that variable
/// is already set in the PAM environment, this stands down, as `pam_kwallet5`
/// does on the same variable (see [`kwallet_login_set`]).
fn hand_key_to_wallet_daemon(
    pamh: &Pam,
    user: &str,
    key: &[u8],
    strict_runtime: bool,
) -> WalletHandoff {
    let already_running = kwallet_login_set(pamh);
    let helper = secure_helper_path("IRLUME_KWALLET_INIT", irlume_common::KWALLET_INIT_PATH);
    hand_key_to_wallet_daemon_with(
        already_running,
        &helper,
        user,
        key,
        strict_runtime,
        HELPER_BUDGET,
        |name, value| pamh.ctx.borrow_mut().set_env(name, value).is_ok(),
    )
}

fn hand_key_to_wallet_daemon_with(
    already_running: bool,
    helper: &str,
    user: &str,
    key: &[u8],
    strict_runtime: bool,
    budget: Duration,
    set_env: impl FnOnce(&CString, &CString) -> bool,
) -> WalletHandoff {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Stdio};

    // pam_kwallet5's own interlock, honoured here too. A set variable means a
    // wallet daemon already runs for this login: pam_kwallet5's session hook
    // started it, which runs before irlume's `reseal` session line on the
    // Arch include layout, or an earlier irlume line did. For the latter the
    // `reseal` session line tells irlumed a wallet runs, so after a warm face
    // `unseal` it normally gets no second key; this check is the
    // defence in depth for an irlumed that releases one anyway (one older
    // than `have_password`, or a concurrent re-arm). A second helper would
    // unlink that daemon's socket and leave it orphaned with the key in
    // memory. Nothing is delivered, so on the face `unseal` path this stays a
    // non-grant while remaining quiet as an expected interlock.
    if already_running {
        return WalletHandoff::AlreadyRunning;
    }
    if !std::path::Path::new(helper).is_file() {
        return WalletHandoff::Failed(WalletHandoffFailure::Missing);
    }
    let (stdin_writer, child_stdin) = match UnixStream::pair() {
        Ok(pair) => pair,
        Err(_) => return WalletHandoff::Failed(WalletHandoffFailure::Spawn),
    };
    let mut child = {
        let mut command = Command::new(helper);
        command.arg(user);
        if strict_runtime {
            command.arg("--strict-runtime");
        }
        match command
            .stdin(Stdio::from(OwnedFd::from(child_stdin)))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return WalletHandoff::Failed(WalletHandoffFailure::Spawn),
        }
    };
    // `command` has dropped, closing the parent end of `child_stdin`. Sending
    // with `MSG_NOSIGNAL` turns an early helper exit into EPIPE without
    // mutating the PAM host's process-wide signal handlers.
    let _ = stdin_writer.set_write_timeout(Some(budget));
    if let Err(err) = send_all_nosigpipe(&stdin_writer, key) {
        drop(stdin_writer);
        if matches!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
        ) {
            // A helper that exited with SESSION_NOT_READY_EXIT before reading
            // stdin (or closed stdin and exited immediately) still reports
            // NotReady rather than flaking into Failed(Input).
            let status = reap_by(&mut child, Instant::now() + HELPER_KILL_REAP_TIMEOUT);
            if status.and_then(|s| s.code())
                == Some(irlume_common::kwallet_wire::SESSION_NOT_READY_EXIT)
            {
                return WalletHandoff::NotReady;
            }
        } else {
            irlume_common::client::kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
        }
        return WalletHandoff::Failed(WalletHandoffFailure::Input);
    }
    // Dropping the handle sends EOF; the helper reads a fixed length and would
    // otherwise sit waiting for more.
    drop(stdin_writer);
    // Bounded, for the same reason as the GNOME helper above: this call can
    // run in the PAM auth phase, and the login blocks on it either way.
    // `wait_with_output` would wait and read without a ceiling, and the read
    // is the riskier half here, so both carry the deadline (#257).
    let (status, stdout) = match read_stdout_bounded_detailed(&mut child, budget) {
        Ok(pair) => pair,
        Err(StdoutReadFailure::TimedOut) => {
            return WalletHandoff::Failed(WalletHandoffFailure::TimedOut);
        }
        Err(StdoutReadFailure::OutputLimit) => {
            return WalletHandoff::Failed(WalletHandoffFailure::OutputLimit);
        }
        Err(StdoutReadFailure::Io) => {
            return WalletHandoff::Failed(WalletHandoffFailure::Unknown);
        }
    };
    if !status.success() {
        if status.code() == Some(irlume_common::kwallet_wire::SESSION_NOT_READY_EXIT) {
            return WalletHandoff::NotReady;
        }
        let failure = match (status.code(), status.signal()) {
            (Some(code), _) => WalletHandoffFailure::Exit(code),
            (None, Some(signal)) => WalletHandoffFailure::Signal(signal),
            (None, None) => WalletHandoffFailure::Unknown,
        };
        return WalletHandoff::Failed(failure);
    }
    let sock = String::from_utf8_lossy(&stdout).trim().to_string();
    if sock.is_empty() {
        return WalletHandoff::Failed(WalletHandoffFailure::EmptyOutput);
    }
    // This variable does two jobs, and both are load-bearing.
    //
    // Plasma's plasma-kwallet-pam.service only connects to the socket when it
    // is set, and until something connects, the wallet daemon sits in
    // waitForEnvironment() with the wallet still shut.
    //
    // It is also the interlock with pam_kwallet5. Both its pam_sm_authenticate
    // and its pam_sm_open_session begin by checking this exact variable and
    // returning early with "we were already executed" when it is present. So
    // setting it here stops pam_kwallet5's own hooks that run after this one
    // in the stack from launching a second wallet daemon or prompting for a
    // password a face or fingerprint login never had. On the deferred path
    // pam_kwallet5's auth hook has already run without this variable, and
    // what its session hook does depends on the stack order. Where irlume's
    // `reseal` session line comes first (the Fedora and Debian layouts), it
    // finds this variable and logs "we were already executed". Where
    // irlume's line runs after it (the Arch include layout, or an openSUSE
    // stack with pam_kwallet5 added to common-session, whose substack runs
    // before irlume's line; the stock openSUSE stack has no pam_kwallet5
    // line), it has already run: with no password from its own prompt it logs
    // "open_session called without kwallet5_key" and does nothing (observed
    // on plasma-login-manager 6.7.4 / kwallet-pam 6.7.5); with one, it started
    // its own daemon and set this variable, and the check at the top of this
    // function stood down.
    let Ok(name) = CString::new(irlume_common::kwallet_wire::LOGIN_ENV) else {
        return WalletHandoff::Failed(WalletHandoffFailure::Environment);
    };
    let Ok(value) = CString::new(sock) else {
        return WalletHandoff::Failed(WalletHandoffFailure::InvalidOutput);
    };
    if set_env(&name, &value) {
        WalletHandoff::Started
    } else {
        WalletHandoff::Failed(WalletHandoffFailure::Environment)
    }
}

/// Budget for one request to a daemon that accepted the connection, covering
/// the write of the request and the read of its reply together under one
/// monotonic deadline that starts once the connection is open: the only wait
/// left when the daemon never answers (a closed, reset or stopped socket
/// returns to the password at once). The connect keeps its own separate 5 s
/// cap in the shared client. One value for every install and engine, since the
/// module cannot know the engine without the socket. It changes only with a
/// recorded measurement; the method and the record are in
/// `docs/security/PAM_REPLY_BUDGET.md`.
const DAEMON_REPLY_BUDGET: Duration = Duration::from_secs(25);

/// Round-trip one request to `irlumed` and return its reply. Delegates to the
/// shared client (bounded connect timeout so a stalled daemon never hangs the
/// auth prompt; wire buffers zeroized). The reply budget
/// (`DAEMON_REPLY_BUDGET`), shared by the write and the read, covers a full
/// camera capture + liveness + match before the TPM unseal.
fn request(req: &Request) -> std::io::Result<Response> {
    irlume_common::client::request_with_reply_budget(req, DAEMON_REPLY_BUDGET)
}

/// Round-trip one request bounded by an optional shared wait deadline, or use
/// the ordinary [`request`] budget when no wait deadline applies.
fn request_with_deadline(req: &Request, deadline: Option<Instant>) -> std::io::Result<Response> {
    match deadline {
        Some(wait_deadline) => {
            let bounded =
                bounded_fallback_deadline(Instant::now(), wait_deadline, DAEMON_REPLY_BUDGET);
            irlume_common::client::request_before_deadline(req, bounded)
        }
        None => request(req),
    }
}

// This DSO owns the six pam_sm_* symbols and the sole registration.
export_module!(IrlumePam: Authentication, Account, Password, Session);

#[cfg(test)]
mod tests {
    use super::*;

    /// The budget for a daemon that accepts and never replies is the
    /// recorded bound (docs/security/PAM_REPLY_BUDGET.md), and `request`
    /// spends it once across the write and the read (#1466). Changing either
    /// is a measured decision, not an edit.
    #[test]
    fn daemon_reply_budget_is_the_recorded_bound() {
        use super::DAEMON_REPLY_BUDGET;
        use std::time::Duration;
        assert_eq!(DAEMON_REPLY_BUDGET, Duration::from_secs(25));
        // Assembled from pieces so this test's own source cannot satisfy the
        // needle it searches for.
        let call = ["request_with_reply_budget(req, ", "DAEMON_REPLY_BUDGET)"].concat();
        let separate = ["request_with_timeout(req, ", "DAEMON_REPLY_BUDGET)"].concat();
        let source = include_str!("lib.rs");
        assert!(
            source.contains(&call),
            "request spends DAEMON_REPLY_BUDGET across the write and the read"
        );
        assert!(
            !source.contains(&separate),
            "request must not give the write and the read separate budgets"
        );
    }

    /// A display on another host is remote; the local display, the local
    /// socket, a tty device and anything that is not a display are not.
    #[test]
    fn only_a_display_on_another_host_is_remote() {
        use super::names_remote_x_display;
        for remote in [
            "remote.example:0",
            "192.0.2.7:1",
            "host:0.1",
            "localhost:10.0",
            "127.0.0.1:0",
            " remote:0 ",
            "tcp/remote.example:0",
            "inet6/[::1]:0",
            "tcp/:0",
        ] {
            assert!(names_remote_x_display(remote), "{remote}");
        }
        for local in [
            ":0",
            ":1.0",
            "unix:0",
            "unix/:0",
            "local/:1.0",
            "UNIX/:0",
            "Local/:1",
            "UNIX:0",
            "/dev/tty1",
            "tty7",
            "ssh",
            "",
            "wayland-0",
            "host:",
            "host:x",
        ] {
            assert!(!names_remote_x_display(local), "{local}");
        }
    }

    /// The cgroup path names the session, or the user manager, of the agent
    /// behind a consent prompt or of an elevation command; anything else (a
    /// system service, a malformed session id that would become a path)
    /// names no owner.
    #[test]
    fn cgroup_paths_name_the_session_or_the_user_manager() {
        use super::{cgroup_owner, CgroupOwner};
        assert_eq!(
            cgroup_owner("0::/user.slice/user-1000.slice/session-3.scope\n"),
            Some(CgroupOwner::Session {
                id: "3".into(),
                uid: 1000
            })
        );
        // A scope the user names like a session, below their own service
        // manager, is the service manager's.
        assert_eq!(
            cgroup_owner(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/session-3.scope\n"
            ),
            Some(CgroupOwner::UserManager(1000))
        );
        assert_eq!(
            cgroup_owner(
                "0::/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@wayland.service\n"
            ),
            Some(CgroupOwner::UserManager(1000))
        );
        // cgroup v1 (legacy or hybrid): systemd's named hierarchy.
        assert_eq!(
            cgroup_owner(
                "12:pids:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/session-c2.scope\n"
            ),
            Some(CgroupOwner::Session {
                id: "c2".into(),
                uid: 1000
            })
        );
        for text in [
            "0::/system.slice/polkit-agent-helper@1.service\n",
            "0::/init.scope\n",
            "0::/user.slice/user-1000.slice/session-..%2f.scope\n",
            "12:pids:/user.slice/user-1000.slice/session-3.scope\n",
            // Not where logind puts a session, nor a matching service manager.
            "0::/system.slice/x.service/session-3.scope\n",
            "0::/user.slice/user-1000.slice/session-3.scope/sub\n",
            "0::/user.slice/user-1000.slice/user@1001.service/app.slice\n",
            "0::/session-3.scope\n",
            "",
        ] {
            assert_eq!(cgroup_owner(text), None, "{text:?}");
        }
    }

    #[test]
    fn logind_state_files_are_read_by_exact_key() {
        use super::logind_value;
        let session = "UID=1000\nREMOTE_HOST=example\nREMOTE=1\nTYPE=tty\n";
        assert_eq!(logind_value(session, "REMOTE"), Some("1"));
        assert_eq!(logind_value("NAME=a\nDISPLAY=2\n", "DISPLAY"), Some("2"));
        assert_eq!(logind_value("REMOTE_HOST=h\n", "REMOTE"), None);
    }

    /// A throwaway `/proc` and logind tree for `session_is_local`, removed on
    /// drop.
    struct SessionTree {
        root: std::path::PathBuf,
    }

    impl SessionTree {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("irlume-pam-session-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for dir in ["proc", "logind/sessions", "logind/users"] {
                std::fs::create_dir_all(root.join(dir)).unwrap();
            }
            SessionTree { root }
        }

        /// Write `/proc/<entry>/cgroup`; `None` removes the entry.
        fn cgroup(&self, entry: &str, text: Option<&str>) {
            let dir = self.root.join("proc").join(entry);
            match text {
                Some(text) => {
                    std::fs::create_dir_all(&dir).unwrap();
                    std::fs::write(dir.join("cgroup"), text).unwrap();
                }
                None => {
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
        }

        /// Write logind's state file `kind/name` (`sessions/<id>` or
        /// `users/<uid>`); `None` removes it.
        fn logind(&self, kind: &str, name: &str, text: Option<&str>) {
            let path = self.root.join("logind").join(kind).join(name);
            match text {
                Some(text) => std::fs::write(path, text).unwrap(),
                None => {
                    let _ = std::fs::remove_file(path);
                }
            }
        }

        fn local(&self, process: super::Process) -> bool {
            super::session_is_local(&self.root.join("proc"), &self.root.join("logind"), process)
        }
    }

    impl Drop for SessionTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    const SESSION_SCOPE: &str = "0::/user.slice/user-1000.slice/session-3.scope\n";
    /// A shell in a KDE Plasma terminal tab, which the user's service manager
    /// runs.
    const TERMINAL_UNDER_USER_MANAGER: &str = "1:net_cls:/\n0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole-4929.scope/tab(6712).scope\n";

    /// An elevation command typed in a session is judged by that session: a
    /// local one of the same user is local; a remote one, one without a
    /// `REMOTE=` line, another user's, or one logind does not know is not.
    #[test]
    fn an_elevation_caller_is_judged_by_its_own_session() {
        use super::Process;
        let tree = SessionTree::new("own-session");
        tree.cgroup("self", Some(SESSION_SCOPE));
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\nTYPE=tty\n"));
        assert!(tree.local(Process::Current));
        for (why, session) in [
            ("a remote session", Some("UID=1000\nREMOTE=1\nTYPE=tty\n")),
            ("no REMOTE= line", Some("UID=1000\nTYPE=tty\n")),
            ("another user's session", Some("UID=1001\nREMOTE=0\n")),
            ("a session logind does not know", None),
        ] {
            tree.logind("sessions", "3", session);
            assert!(!tree.local(Process::Current), "{why}");
        }
    }

    /// A terminal under the user's service manager, as KDE Plasma and GNOME
    /// start them, belongs to no session: it takes the user's display
    /// session, which must be local and the same user's.
    #[test]
    fn a_terminal_under_the_user_manager_takes_the_display_session() {
        use super::Process;
        let tree = SessionTree::new("display-session");
        tree.cgroup("self", Some(TERMINAL_UNDER_USER_MANAGER));
        tree.logind(
            "users",
            "1000",
            Some("NAME=tester\nSTATE=active\nDISPLAY=3\n"),
        );
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"));
        assert!(tree.local(Process::Current));
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=1\nTYPE=tty\n"));
        assert!(!tree.local(Process::Current), "a remote display session");
        tree.logind("sessions", "3", Some("UID=1001\nREMOTE=0\nTYPE=wayland\n"));
        assert!(!tree.local(Process::Current), "another user's session");
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"));
        for (why, user) in [
            ("no display session", Some("NAME=tester\nSTATE=online\n")),
            (
                "a display id that is not a file name",
                Some("DISPLAY=../3\n"),
            ),
            ("no user state file", None),
        ] {
            tree.logind("users", "1000", user);
            assert!(!tree.local(Process::Current), "{why}");
        }
    }

    /// A caller outside any login session, or whose cgroup cannot be read,
    /// is never local: a command run from cron or a system service, one in
    /// a container's own cgroup namespace, and a missing `/proc` entry.
    #[test]
    fn an_unresolvable_caller_is_not_local() {
        use super::Process;
        let tree = SessionTree::new("unresolvable");
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\nTYPE=tty\n"));
        tree.logind("users", "1000", Some("DISPLAY=3\n"));
        tree.logind("users", "0", Some("DISPLAY=3\n"));
        for cgroup in [
            "0::/system.slice/cron.service\n",
            "0::/system.slice/some.service\n",
            "0::/init.scope\n",
            "0::/\n",
            "",
        ] {
            tree.cgroup("self", Some(cgroup));
            assert!(!tree.local(Process::Current), "{cgroup:?}");
        }
        tree.cgroup("self", None);
        assert!(!tree.local(Process::Current), "no /proc entry");
    }

    /// Screen lockers (`ServiceKind::ScreenUnlock`) must check the calling
    /// process's logind session so a remote graphical session (`REMOTE=1`)
    /// cannot be unlocked from the physical camera even when `PAM_RHOST` is
    /// unset and `PAM_XDISPLAY` is local-shaped (`:10`), while local lockers
    /// in either `session-<id>.scope` or `user@<uid>.service` stay allowed.
    #[test]
    fn screen_unlock_checks_calling_process_logind_session() {
        use super::{service_session_is_remote, Process};
        let tree = SessionTree::new("screen-unlock");
        let services = [
            "kde",
            "swaylock",
            "hyprlock",
            "gtklock",
            "waylock",
            "cinnamon-screensaver",
        ];

        // Remote graphical session in session-<id>.scope -> blocked (remote = true).
        tree.cgroup("self", Some(SESSION_SCOPE));
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=1\nTYPE=x11\n"));
        for svc in services {
            assert!(
                service_session_is_remote(
                    irlume_common::pam_service::classify(svc),
                    || true,
                    || tree.local(Process::Current),
                    || tree.local(Process::Current),
                ),
                "{svc}: remote session-<id>.scope must be blocked"
            );
        }

        // Local graphical session in session-<id>.scope -> allowed (remote = false).
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"));
        for svc in services {
            assert!(
                !service_session_is_remote(
                    irlume_common::pam_service::classify(svc),
                    || false,
                    || tree.local(Process::Current),
                    || tree.local(Process::Current),
                ),
                "{svc}: local session-<id>.scope must be allowed"
            );
        }

        // User-manager locker (e.g. systemd-managed Plasma/Wayland locker):
        // local DISPLAY session is allowed, remote DISPLAY session is blocked.
        tree.cgroup("self", Some(TERMINAL_UNDER_USER_MANAGER));
        tree.logind(
            "users",
            "1000",
            Some("NAME=tester\nSTATE=active\nDISPLAY=3\n"),
        );
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\nTYPE=wayland\n"));
        for svc in services {
            assert!(
                !service_session_is_remote(
                    irlume_common::pam_service::classify(svc),
                    || false,
                    || tree.local(Process::Current),
                    || tree.local(Process::Current),
                ),
                "{svc}: local user-manager display session must be allowed"
            );
        }
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=1\nTYPE=wayland\n"));
        for svc in services {
            assert!(
                service_session_is_remote(
                    irlume_common::pam_service::classify(svc),
                    || true,
                    || tree.local(Process::Current),
                    || tree.local(Process::Current),
                ),
                "{svc}: remote user-manager display session must be blocked"
            );
        }
    }

    /// The current process is read from `/proc/self`, another one from
    /// `/proc/<pid>`, so an elevation command and a consent agent are each
    /// judged by their own session.
    #[test]
    fn each_process_is_read_from_its_own_proc_entry() {
        use super::Process;
        let tree = SessionTree::new("entries");
        tree.cgroup("self", Some(SESSION_SCOPE));
        tree.cgroup(
            "4242",
            Some("0::/user.slice/user-1000.slice/session-4.scope\n"),
        );
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=0\n"));
        tree.logind("sessions", "4", Some("UID=1000\nREMOTE=1\n"));
        assert!(tree.local(Process::Current));
        assert!(!tree.local(Process::Pid(4242)));
        tree.logind("sessions", "3", Some("UID=1000\nREMOTE=1\n"));
        tree.logind("sessions", "4", Some("UID=1000\nREMOTE=0\n"));
        assert!(!tree.local(Process::Current));
        assert!(tree.local(Process::Pid(4242)));
    }

    /// Only a delivery that actually reached a consumer may continue the stack.
    ///
    /// The catch-all this replaced answered SUCCESS for anything that was not
    /// `Failed`, so a variant added later would silently short-circuit
    /// `auth sufficient` and leave the login with no password in PAM_AUTHTOK
    /// (#365). Exhaustiveness is the compiler's job now; this pins what each
    /// existing variant MEANS, which the compiler cannot.
    #[test]
    fn only_a_real_delivery_continues_the_stack() {
        use super::{code_for, Released};
        for delivered in [
            Released::AuthtokSet(None),
            Released::AuthtokSet(Some(1000)),
            Released::WalletStarted,
            Released::WalletStashed,
            Released::TokenStashed,
        ] {
            assert_eq!(
                code_for(delivered),
                PamError::SUCCESS,
                "{delivered:?} did reach its consumer"
            );
        }
        assert_eq!(
            code_for(Released::Failed),
            PamError::IGNORE,
            "a failed release must cascade to the password, never grant"
        );
    }

    #[test]
    fn wait_mode_clips_final_sleep_and_does_not_start_request_after_deadline() {
        use std::cell::Cell;

        let budget = Duration::from_secs(20);
        let gap = Duration::from_millis(400);

        // 1. Nonterminal response arriving < 400 ms before the 20 s deadline:
        //    no retry can follow before the deadline, so wait cascades
        //    immediately to PAM_IGNORE with zero dead sleep and no second
        //    request.
        {
            let clock = Cell::new(Instant::now());
            let attempts = Cell::new(0usize);
            let mut sleeps = Vec::new();
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |d| {
                    sleeps.push(d);
                    clock.set(clock.get() + d);
                },
                |_| {
                    attempts.set(attempts.get() + 1);
                    clock.set(clock.get() + Duration::from_millis(19_700));
                    (PamError::IGNORE, Released::Failed, false)
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(attempts.get(), 1, "must not start a request after deadline");
            assert!(sleeps.is_empty(), "must not sleep dead time: {sleeps:?}");
        }

        // 2. Nonterminal response arriving > 400 ms before the deadline:
        //    sleeps the full 400 ms gap, retries once before the deadline, and
        //    stops immediately without sleeping once the second attempt leaves
        //    <= 400 ms remaining.
        {
            let clock = Cell::new(Instant::now());
            let attempts = Cell::new(0usize);
            let mut sleeps = Vec::new();
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |d| {
                    sleeps.push(d);
                    clock.set(clock.get() + d);
                },
                |_| {
                    let n = attempts.get() + 1;
                    attempts.set(n);
                    let took = if n == 1 {
                        Duration::from_millis(19_500)
                    } else {
                        Duration::from_millis(300)
                    };
                    clock.set(clock.get() + took);
                    (PamError::IGNORE, Released::Failed, false)
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(attempts.get(), 2);
            assert_eq!(sleeps, vec![gap]);
        }

        // 3. Scheduler oversleep during the retry gap crosses the deadline:
        //    the post-sleep deadline recheck prevents starting a new request.
        {
            let clock = Cell::new(Instant::now());
            let attempts = Cell::new(0usize);
            let mut sleeps = Vec::new();
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |d| {
                    sleeps.push(d);
                    // Simulate scheduler delay pushing wake-up past deadline.
                    clock.set(clock.get() + d + Duration::from_millis(200));
                },
                |_| {
                    attempts.set(attempts.get() + 1);
                    clock.set(clock.get() + Duration::from_millis(19_500));
                    (PamError::IGNORE, Released::Failed, false)
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(attempts.get(), 1);
            assert_eq!(sleeps, vec![gap]);
        }

        // 4. Response arriving exactly 400 ms before deadline: remaining equals
        //    retry_gap, so no retry can fit before deadline; cascades
        //    immediately with zero dead sleep and no second request.
        {
            let clock = Cell::new(Instant::now());
            let attempts = Cell::new(0usize);
            let mut sleeps = Vec::new();
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |d| {
                    sleeps.push(d);
                    clock.set(clock.get() + d);
                },
                |_| {
                    attempts.set(attempts.get() + 1);
                    clock.set(clock.get() + Duration::from_millis(19_600));
                    (PamError::IGNORE, Released::Failed, false)
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(attempts.get(), 1);
            assert!(sleeps.is_empty(), "must not sleep dead time: {sleeps:?}");
        }

        // 5. Response already past deadline, non-wait mode, terminal stop_wait,
        //    explicit ABORT, and SUCCESS outcomes behave as specified.
        {
            let clock = Cell::new(Instant::now());
            let mut slept = false;
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |_| slept = true,
                |_| {
                    clock.set(clock.get() + Duration::from_secs(21));
                    (PamError::IGNORE, Released::Failed, false)
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert!(!slept);
        }
        {
            let t0 = Instant::now();
            assert_eq!(wait_retry_sleep(t0 + budget, t0 + budget, gap), None);
            assert_eq!(
                wait_retry_sleep(t0 + Duration::from_secs(25), t0 + budget, gap),
                None
            );
            assert_eq!(
                wait_retry_sleep(t0 + Duration::from_millis(19_600), t0 + budget, gap),
                None
            );
            assert_eq!(
                wait_retry_sleep(t0 + Duration::from_millis(19_750), t0 + budget, gap),
                None
            );
            assert_eq!(
                wait_retry_sleep(t0 + Duration::from_millis(19_599), t0 + budget, gap),
                Some(gap)
            );
            assert_eq!(
                wait_retry_sleep(t0 + Duration::from_millis(19_000), t0 + budget, gap),
                Some(gap)
            );
        }
        {
            let t0 = Instant::now();
            let mut slept = false;
            assert_eq!(
                run_wait_loop(
                    true,
                    budget,
                    gap,
                    || t0,
                    |_| slept = true,
                    |_| (PamError::ABORT, Released::Failed, false),
                    |_| panic!("unexpected success"),
                ),
                PamError::ABORT
            );
            assert!(!slept);
            assert_eq!(
                run_wait_loop(
                    true,
                    budget,
                    gap,
                    || t0,
                    |_| slept = true,
                    |_| (PamError::IGNORE, Released::Failed, true),
                    |_| panic!("unexpected success"),
                ),
                PamError::IGNORE
            );
            assert!(!slept);
            assert_eq!(
                run_wait_loop(
                    true,
                    budget,
                    gap,
                    || t0,
                    |_| slept = true,
                    |_| (PamError::SUCCESS, Released::AuthtokSet(Some(1000)), false),
                    |delivered| {
                        assert_eq!(delivered, Released::AuthtokSet(Some(1000)));
                        PamError::SUCCESS
                    },
                ),
                PamError::SUCCESS
            );
            assert!(!slept);
        }
    }

    #[test]
    fn unseal_wait_fallback_respects_shared_deadline_and_preserves_non_wait() {
        use std::cell::Cell;

        let budget = Duration::from_secs(20);
        let gap = Duration::from_millis(400);

        // 1. In wait mode, if UnsealUnavailable arrives at or past the shared
        //    wait deadline, the fallback identity verification must not run.
        {
            let t0 = Instant::now();
            let clock = Cell::new(t0);
            let verify_calls = Cell::new(0usize);
            let slept = Cell::new(false);
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |_| slept.set(true),
                |wait_deadline| {
                    unseal_or_fallback(
                        true,
                        wait_deadline,
                        || clock.get(),
                        |unseal_deadline| {
                            assert_eq!(unseal_deadline, Some(t0 + budget));
                            clock.set(clock.get() + budget);
                            UnsealAttempt::Unavailable
                        },
                        |_| {
                            verify_calls.set(verify_calls.get() + 1);
                            VerifyOutcome {
                                code: PamError::SUCCESS,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(
                verify_calls.get(),
                0,
                "fallback verify must not launch after the wait deadline expired"
            );
            assert!(!slept.get(), "expired fallback must stop without sleeping");
        }

        // 2. In wait mode, when budget remains after UnsealUnavailable, both
        //    unseal and fallback identity verification receive that exact shared deadline.
        {
            let t0 = Instant::now();
            let expected_deadline = t0 + budget;
            let clock = Cell::new(t0);
            let seen_unseal_deadline = Cell::new(None);
            let seen_deadline = Cell::new(None);
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |d| clock.set(clock.get() + d),
                |wait_deadline| {
                    unseal_or_fallback(
                        true,
                        wait_deadline,
                        || clock.get(),
                        |unseal_deadline| {
                            seen_unseal_deadline.set(unseal_deadline);
                            clock.set(clock.get() + Duration::from_secs(12));
                            UnsealAttempt::Unavailable
                        },
                        |fallback_deadline| {
                            seen_deadline.set(fallback_deadline);
                            VerifyOutcome {
                                code: PamError::SUCCESS,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |delivered| {
                    assert_eq!(delivered, Released::Failed);
                    PamError::SUCCESS
                },
            );
            assert_eq!(code, PamError::SUCCESS);
            assert_eq!(seen_unseal_deadline.get(), Some(expected_deadline));
            assert_eq!(seen_deadline.get(), Some(expected_deadline));
        }

        // 3. In non-wait mode, UnsealUnavailable still falls back to verify
        //    with no wait deadline (full DAEMON_REPLY_BUDGET).
        {
            let t0 = Instant::now();
            let clock = Cell::new(t0);
            let seen_unseal_deadline = Cell::new(Some(t0));
            let seen_deadline = Cell::new(Some(t0));
            let verify_calls = Cell::new(0usize);
            let code = run_wait_loop(
                false,
                budget,
                gap,
                || clock.get(),
                |_| panic!("non-wait mode must not sleep"),
                |wait_deadline| {
                    unseal_or_fallback(
                        true,
                        wait_deadline,
                        || clock.get(),
                        |unseal_deadline| {
                            seen_unseal_deadline.set(unseal_deadline);
                            clock.set(clock.get() + Duration::from_secs(21));
                            UnsealAttempt::Unavailable
                        },
                        |fallback_deadline| {
                            verify_calls.set(verify_calls.get() + 1);
                            seen_deadline.set(fallback_deadline);
                            VerifyOutcome {
                                code: PamError::SUCCESS,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |_| PamError::SUCCESS,
            );
            assert_eq!(code, PamError::SUCCESS);
            assert_eq!(verify_calls.get(), 1);
            assert_eq!(seen_unseal_deadline.get(), None);
            assert_eq!(seen_deadline.get(), None);
        }

        // 4. UnsealAttempt::Failed propagates `stop_wait` so `unseal wait`
        //    stops immediately on terminal causes without retrying or falling
        //    back to Authenticate, while non-terminal failures still retry.
        {
            let t0 = Instant::now();
            let clock = Cell::new(t0);
            let calls = Cell::new(0usize);
            let verify_calls = Cell::new(0usize);
            let slept = Cell::new(false);
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |_| slept.set(true),
                |wait_deadline| {
                    unseal_or_fallback(
                        true,
                        wait_deadline,
                        || clock.get(),
                        |_| {
                            calls.set(calls.get() + 1);
                            UnsealAttempt::Failed { stop_wait: true }
                        },
                        |_| {
                            verify_calls.set(verify_calls.get() + 1);
                            VerifyOutcome {
                                code: PamError::SUCCESS,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(calls.get(), 1, "terminal unseal failure must stop wait");
            assert_eq!(
                verify_calls.get(),
                0,
                "unseal failure must never fall back to verify"
            );
            assert!(!slept.get(), "terminal unseal failure must not sleep");
        }

        // 4b. Without verify fallback (`unseal wait` alone), UnsealUnavailable
        //     must stop waiting immediately instead of looping across WAIT_BUDGET.
        {
            let t0 = Instant::now();
            let clock = Cell::new(t0);
            let calls = Cell::new(0usize);
            let verify_calls = Cell::new(0usize);
            let slept = Cell::new(false);
            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |_| slept.set(true),
                |wait_deadline| {
                    unseal_or_fallback(
                        false,
                        wait_deadline,
                        || clock.get(),
                        |_| {
                            calls.set(calls.get() + 1);
                            UnsealAttempt::Unavailable
                        },
                        |_| {
                            verify_calls.set(verify_calls.get() + 1);
                            VerifyOutcome {
                                code: PamError::SUCCESS,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(
                calls.get(),
                1,
                "unseal wait must stop immediately on UnsealUnavailable"
            );
            assert_eq!(verify_calls.get(), 0);
            assert!(
                !slept.get(),
                "unseal wait must not sleep after UnsealUnavailable"
            );
        }

        // 5. bounded_fallback_deadline caps against both wait_deadline and
        //    DAEMON_REPLY_BUDGET, and request_with_deadline returns TimedOut
        //    immediately for an already-expired deadline without connecting.
        {
            let now = Instant::now();
            assert_eq!(
                bounded_fallback_deadline(now, now + Duration::from_secs(5), DAEMON_REPLY_BUDGET),
                now + Duration::from_secs(5)
            );
            assert_eq!(
                bounded_fallback_deadline(now, now + Duration::from_secs(60), DAEMON_REPLY_BUDGET),
                now + DAEMON_REPLY_BUDGET
            );
            let err = request_with_deadline(
                &Request::Health,
                Some(now.checked_sub(Duration::from_millis(1)).unwrap_or(now)),
            )
            .expect_err("expired wait deadline must time out without connecting");
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        }
    }

    #[test]
    fn primary_wait_routes_bound_slow_replies_to_shared_deadline() {
        use std::cell::{Cell, RefCell};

        let budget = Duration::from_secs(20);
        let gap = Duration::from_millis(400);
        let slow_reply = Duration::from_secs(16);

        // Both primary routes (verify-only and unseal) receive the shared wait
        // deadline on every attempt so a slow second reply stops at the 20 s
        // budget instead of stretching to 32.4 s.
        for unseal in [false, true] {
            let t0 = Instant::now();
            let expected_deadline = t0 + budget;
            let clock = Cell::new(t0);
            let deadlines = RefCell::new(Vec::new());
            let sleeps = RefCell::new(Vec::new());

            let code = run_wait_loop(
                true,
                budget,
                gap,
                || clock.get(),
                |d| {
                    sleeps.borrow_mut().push(d);
                    clock.set(clock.get() + d);
                },
                |wait_deadline| {
                    run_primary_attempt(
                        unseal,
                        false,
                        wait_deadline,
                        || clock.get(),
                        |deadline| {
                            assert!(unseal, "verify-only route must not call unseal");
                            deadlines.borrow_mut().push(deadline);
                            let cap = deadline
                                .map(|d| {
                                    bounded_fallback_deadline(clock.get(), d, DAEMON_REPLY_BUDGET)
                                })
                                .unwrap_or_else(|| clock.get() + DAEMON_REPLY_BUDGET);
                            clock.set((clock.get() + slow_reply).min(cap));
                            UnsealAttempt::Failed { stop_wait: false }
                        },
                        |deadline| {
                            assert!(
                                !unseal,
                                "unseal route without fallback must not call verify"
                            );
                            deadlines.borrow_mut().push(deadline);
                            let cap = deadline
                                .map(|d| {
                                    bounded_fallback_deadline(clock.get(), d, DAEMON_REPLY_BUDGET)
                                })
                                .unwrap_or_else(|| clock.get() + DAEMON_REPLY_BUDGET);
                            clock.set((clock.get() + slow_reply).min(cap));
                            VerifyOutcome {
                                code: PamError::IGNORE,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |_| panic!("slow retryable denials must not succeed"),
            );

            assert_eq!(code, PamError::IGNORE);
            assert_eq!(
                clock.get() - t0,
                budget,
                "unseal={unseal}: slow second reply must stop at the shared budget"
            );
            assert_eq!(
                *deadlines.borrow(),
                vec![Some(expected_deadline), Some(expected_deadline)],
                "unseal={unseal}: expected exactly two bounded attempts and no third request"
            );
            assert_eq!(*sleeps.borrow(), vec![gap]);
        }

        // Non-wait mode keeps `None` (the full DAEMON_REPLY_BUDGET) on both routes,
        // and terminal outcomes still stop immediately.
        for unseal in [false, true] {
            let t0 = Instant::now();
            let seen = Cell::new(Some(t0));
            let code = run_wait_loop(
                false,
                budget,
                gap,
                || t0,
                |_| panic!("non-wait mode must not sleep"),
                |wait_deadline| {
                    run_primary_attempt(
                        unseal,
                        false,
                        wait_deadline,
                        || t0,
                        |deadline| {
                            seen.set(deadline);
                            UnsealAttempt::Failed { stop_wait: false }
                        },
                        |deadline| {
                            seen.set(deadline);
                            VerifyOutcome {
                                code: PamError::IGNORE,
                                stop_wait: false,
                            }
                        },
                    )
                },
                |_| panic!("unexpected success"),
            );
            assert_eq!(code, PamError::IGNORE);
            assert_eq!(seen.get(), None, "unseal={unseal}: non-wait must pass None");
        }

        let t0 = Instant::now();
        let attempts = Cell::new(0usize);
        let code = run_wait_loop(
            true,
            budget,
            gap,
            || t0,
            |_| panic!("terminal outcome must not sleep"),
            |wait_deadline| {
                run_primary_attempt(
                    false,
                    false,
                    wait_deadline,
                    || t0,
                    |_| panic!("unexpected unseal"),
                    |deadline| {
                        assert_eq!(deadline, Some(t0 + budget));
                        attempts.set(attempts.get() + 1);
                        VerifyOutcome {
                            code: PamError::IGNORE,
                            stop_wait: true,
                        }
                    },
                )
            },
            |_| panic!("unexpected success"),
        );
        assert_eq!(code, PamError::IGNORE);
        assert_eq!(attempts.get(), 1);
    }

    /// Compile-only contract: the pinned pamlume interface must expose token
    /// clearing, response-free informational text, scoped token reads, and
    /// typed module-data storage without leaking the opaque raw PAM handle into
    /// this module. The function is coerced to a fn pointer and never runs;
    /// runtime behavior of these APIs is pinned by the pam_wrapper
    /// integration cases (see tests/pamwrap.rs).
    #[test]
    fn pamlume_exposes_safe_auth_token_clearing_and_scoped_data() {
        fn require_api(ctx: &mut Context<'_>) -> Result<(), pamlume::Error> {
            let _ = ctx.clear_token();
            let _ = ctx.info(c"pamlume test info");
            let _ = ctx.acquire_token(None, |tok| tok.expose_bytes().is_empty());
            let _ = ctx.with_cached_token(|tok| tok.expose_bytes().is_empty());
            let _ = ctx.set_token(c"pamlume-test");
            // SAFETY: compile-only; never called at runtime, and checks the
            // scoped data contract compiles without exposing raw handles.
            unsafe {
                ctx.set_data(c"pamlume.test.secret", SecretBytes::new(Vec::new()))?;
                let _ = ctx.with_data(c"pamlume.test.secret", |s: &SecretBytes| {
                    s.expose().is_empty()
                })?;
            }
            Ok(())
        }
        let _: fn(&mut Context<'_>) -> Result<(), pamlume::Error> = require_api;
    }

    /// The copy `secret_cstring` makes of a released password is zeroized
    /// before its memory is freed, on both paths: the C string handed to
    /// `set_token`, and the copy `CString::new` keeps inside the
    /// `NulError` it returns for a secret with an interior NUL.
    #[test]
    fn secret_cstring_wipes_its_copy_on_both_paths() {
        // Not at offset 0: dropping a `CString` clears its first byte, which
        // would hide a copy that was otherwise freed as is.
        const MARKER: &[u8] = b"irlume-wipe-check-5c1e";
        const SECRET: &[u8] = b"pw-irlume-wipe-check-5c1e";
        const WITH_NUL: &[u8] = b"pw-irlume-wipe-check-5c1e\0tail";

        // The check itself sees an unwiped copy freed as is.
        let unwiped = freed_blocks::count_unwiped(MARKER, || {
            drop(std::hint::black_box(SECRET.to_vec()));
        });
        assert_eq!(unwiped, 1, "the freed-block check is not installed");

        let unwiped = freed_blocks::count_unwiped(MARKER, || {
            let tok = secret_cstring(SECRET).expect("no interior NUL");
            assert_eq!(tok.as_bytes(), SECRET);
        });
        assert_eq!(unwiped, 0, "the C string was freed without a wipe");

        let unwiped = freed_blocks::count_unwiped(MARKER, || {
            assert!(secret_cstring(WITH_NUL).is_none());
        });
        assert_eq!(unwiped, 0, "the rejected copy was freed without a wipe");
    }

    #[test]
    fn firewall_passes_normal_returns_through() {
        assert_eq!(firewall(|| PamError::SUCCESS), PamError::SUCCESS);
        assert_eq!(firewall(|| PamError::IGNORE), PamError::IGNORE);
    }

    /// Only the existing bounded ASCII `yes` spellings are face intent. Empty
    /// input and password-shaped bytes take separate, camera-free branches.
    #[test]
    fn intent_input_separates_confirmation_empty_and_password() {
        for accepted in [
            b"yes".as_slice(),
            b" YES ",
            b"\tyEs\r\n",
            b"      yes       ",
        ] {
            assert!(matches!(
                classify_intent_input(Some(accepted)),
                IntentInput::Confirmed
            ));
        }
        assert!(matches!(classify_intent_input(None), IntentInput::Empty));
        assert!(matches!(
            classify_intent_input(Some(b"")),
            IntentInput::Empty
        ));
        for password in [
            b"no".as_slice(),
            b"long-local-credential-value",
            &[0xff, 0xfe],
            b"yes\0",
            b"yes             x",
            b"                 ",
        ] {
            assert!(matches!(
                classify_intent_input(Some(password)),
                IntentInput::Password
            ));
        }
    }

    #[test]
    fn empty_and_yes_require_successful_token_clearing() {
        for input in [IntentInput::Empty, IntentInput::Confirmed] {
            assert!(matches!(
                resolve_intent_input(input, || Err(PamError::SYSTEM_ERR)),
                IntentConfirmation::Abort
            ));
        }
        assert!(matches!(
            resolve_intent_input(IntentInput::Password, || panic!(
                "must not clear password input"
            )),
            IntentConfirmation::Fallback
        ));
    }

    #[test]
    fn conversation_errors_never_confirm_or_clear() {
        let token = CString::new("yes").unwrap();
        let kind = ServiceKind::Elevation;
        assert!(matches!(
            confirm_face_intent_with(
                kind,
                || Err(PamError::CONV_ERR),
                || Ok(classify_intent_input(Some(token.as_bytes()))),
                || panic!("must not clear after info error"),
            ),
            IntentConfirmation::Fallback
        ));
        assert!(matches!(
            confirm_face_intent_with(
                kind,
                || Ok(()),
                || Err(PamError::CONV_ERR),
                || panic!("must not clear after token error"),
            ),
            IntentConfirmation::Fallback
        ));
    }

    #[test]
    fn remote_desktop_services_are_denied_local_greeters_are_not() {
        // Remote-desktop / remote-shell services stand down (face must not fire
        // for a session the camera-side person isn't driving).
        for svc in [
            "xrdp",
            "xrdp-sesman",
            "tigervnc",
            "x11vnc",
            "vncserver",
            "xpra",
            "nx",
            "nxagent",
            "sshd",
            "XRDP-SESMAN", // case-insensitive
            // The shared table's remote rows.
            "remote",
            "cockpit",
            " Cockpit ",
        ] {
            assert!(is_remote_desktop_service(svc), "{svc} must be remote");
        }
        // Real local greeters / console / sudo must NOT be classified remote, or
        // face login would never engage there.
        for svc in [
            "gdm-password",
            "sddm",
            "lightdm",
            "plasmalogin",
            "cosmic-greeter",
            "greetd",
            "kde",
            "login",
            "sudo",
            "polkit-1",
        ] {
            assert!(!is_remote_desktop_service(svc), "{svc} must be local");
        }
    }

    #[test]
    fn firewall_maps_a_panic_to_ignore() {
        // A panic must become IGNORE (password fallback), never escape to
        // pamlume's export_module! dispatcher (which catches ordinary unwinds
        // as PAM_SYSTEM_ERR instead of cascading cleanly) or cross the C FFI
        // boundary (which aborts the calling process since Rust 1.81).
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {})); // keep the test log clean
        let got = firewall(|| panic!("boom"));
        std::panic::set_hook(prev);
        assert_eq!(got, PamError::IGNORE);
    }

    /// Spawn `sh -c script` with stdout piped, the way the kwallet helper is
    /// spawned.
    fn sh(script: &str) -> std::process::Child {
        std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn /bin/sh")
    }

    #[test]
    fn bounded_read_returns_the_helpers_output_and_status() {
        let mut child = sh("printf '/run/user/1000/kwallet5.socket\\n'");
        let (status, out) =
            read_stdout_bounded(&mut child, Duration::from_secs(10)).expect("child exited");
        assert!(status.success());
        assert_eq!(
            String::from_utf8_lossy(&out).trim(),
            "/run/user/1000/kwallet5.socket"
        );
    }

    #[test]
    fn bounded_read_reports_a_nonzero_exit() {
        let mut child = sh("exit 3");
        let (status, _) =
            read_stdout_bounded(&mut child, Duration::from_secs(10)).expect("child exited");
        assert!(!status.success());
    }

    #[test]
    fn a_wedged_helper_is_killed_at_the_deadline() {
        // The wedge #257 describes: a child that produces nothing and never
        // exits. The old `wait_with_output` would sit here for the life of the
        // child, holding the login open.
        let started = Instant::now();
        let mut child = sh("sleep 30");
        let got = read_stdout_bounded(&mut child, Duration::from_millis(300));
        assert!(got.is_none(), "a wedged child must read as failure");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the deadline did not bound the wait: {:?}",
            started.elapsed()
        );
        // Killed and reaped, not abandoned: a leftover child would hold the
        // stdin pipe (and the key on it) alive.
        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }

    #[test]
    fn a_leaked_write_end_does_not_hold_the_login_after_exit() {
        // The helper's grandchild (the exec'd wallet daemon) inherits our pipe
        // when the helper's /dev/null redirect fails. Reading to EOF would then
        // block until the daemon dies; the bounded read must return with what
        // the helper printed once the helper itself is gone.
        let started = Instant::now();
        let mut child = sh("printf 'sockpath\\n'; sleep 30 & exit 0");
        let (status, out) =
            read_stdout_bounded(&mut child, Duration::from_secs(10)).expect("helper exited");
        assert!(status.success());
        assert_eq!(String::from_utf8_lossy(&out).trim(), "sockpath");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "waited on the leaked write end: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_helper_spewing_output_is_killed_at_the_cap() {
        // `yes` never exits and never stops writing, so neither the deadline
        // branch nor EOF would end this; only the output cap can.
        let started = Instant::now();
        let mut child = sh("yes x");
        let got = read_stdout_bounded(&mut child, Duration::from_secs(10));
        assert!(got.is_none(), "output past the cap must read as failure");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }

    #[test]
    fn wallet_handoff_logs_fixed_category_warnings_and_stays_quiet_on_expected_skips() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "irlume-pam-wallet-handoff-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let write_helper = |name: &str, script: &str, executable: bool| -> String {
            let path = dir.join(name);
            std::fs::write(&path, script).expect("write fake helper");
            let mode = if executable { 0o755 } else { 0o644 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("chmod fake helper");
            path.to_str().expect("utf8 path").to_owned()
        };

        let key_canary = b"SECRET_WALLET_KEY_CANARY_DO_NOT_LOG_00000000000000000000";
        let stderr_canary = "HELPER_STDERR_CANARY_DO_NOT_FORWARD";
        let socket_canary = "/run/user/1000/SECRET_SOCKET_CANARY.sock";

        // 1. Expected skip: wallet daemon already running -> quiet.
        let already = hand_key_to_wallet_daemon_with(
            true,
            "/nonexistent/helper",
            "alice",
            key_canary,
            false,
            Duration::from_secs(2),
            |_, _| panic!("must not set env when already running"),
        );
        assert_eq!(already, WalletHandoff::AlreadyRunning);
        assert_eq!(wallet_handoff_warning(already, false), None);

        // 2. Expected skip: deferred auth-phase NotReady -> quiet when stashed,
        //    fixed-category warning when not deferred (e.g. open_session).
        let not_ready_helper = write_helper(
            "not-ready.sh",
            &format!(
                "#!/bin/sh\necho '{stderr_canary}' >&2\nexit {}\n",
                irlume_common::kwallet_wire::SESSION_NOT_READY_EXIT
            ),
            true,
        );
        let deferred = hand_key_to_wallet_daemon_with(
            false,
            &not_ready_helper,
            "alice",
            key_canary,
            true,
            Duration::from_secs(2),
            |_, _| true,
        );
        assert_eq!(deferred, WalletHandoff::NotReady);
        assert_eq!(wallet_handoff_warning(deferred, true), None);
        let not_deferred_warn = wallet_handoff_warning(deferred, false)
            .expect("un-deferred NotReady must warn")
            .message();
        assert!(
            not_deferred_warn.contains("not ready"),
            "{not_deferred_warn}"
        );
        assert!(!not_deferred_warn.contains(stderr_canary));

        // 3. Success -> Started, quiet.
        let ok_helper = write_helper(
            "ok.sh",
            &format!("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{socket_canary}'\n"),
            true,
        );
        let mut published_env = None;
        let started = hand_key_to_wallet_daemon_with(
            false,
            &ok_helper,
            "alice",
            key_canary,
            false,
            Duration::from_secs(2),
            |name, value| {
                published_env = Some((
                    name.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                ));
                true
            },
        );
        assert_eq!(started, WalletHandoff::Started);
        assert_eq!(wallet_handoff_warning(started, false), None);
        assert_eq!(
            published_env,
            Some((
                irlume_common::kwallet_wire::LOGIN_ENV.to_owned(),
                socket_canary.to_owned()
            ))
        );

        // 4. Actual failures -> each produces one fixed-category warning with
        //    zero stderr prose, zero key bytes, and zero socket paths.
        let nonexec_helper = write_helper("nonexec.sh", "#!/bin/sh\nexit 0\n", false);
        let fail_exit_helper = write_helper(
            "fail-exit.sh",
            &format!("#!/bin/sh\ncat >/dev/null\necho '{stderr_canary}' >&2\nexit 7\n"),
            true,
        );
        let timeout_helper = write_helper("timeout.sh", "#!/bin/sh\nsleep 30\n", true);
        let empty_helper = write_helper(
            "empty.sh",
            &format!("#!/bin/sh\ncat >/dev/null\necho '{stderr_canary}' >&2\nexit 0\n"),
            true,
        );

        let missing_path = dir.join("missing.sh");
        let cases = [
            (
                hand_key_to_wallet_daemon_with(
                    false,
                    missing_path.to_str().unwrap(),
                    "alice",
                    key_canary,
                    false,
                    Duration::from_secs(2),
                    |_, _| true,
                ),
                WalletHandoffFailure::Missing,
                "not found",
            ),
            (
                hand_key_to_wallet_daemon_with(
                    false,
                    &nonexec_helper,
                    "alice",
                    key_canary,
                    false,
                    Duration::from_secs(2),
                    |_, _| true,
                ),
                WalletHandoffFailure::Spawn,
                "could not be started",
            ),
            (
                hand_key_to_wallet_daemon_with(
                    false,
                    &fail_exit_helper,
                    "alice",
                    key_canary,
                    false,
                    Duration::from_secs(2),
                    |_, _| true,
                ),
                WalletHandoffFailure::Exit(7),
                "exited with code 7",
            ),
            (
                hand_key_to_wallet_daemon_with(
                    false,
                    &timeout_helper,
                    "alice",
                    key_canary,
                    false,
                    Duration::from_millis(200),
                    |_, _| true,
                ),
                WalletHandoffFailure::TimedOut,
                "was killed",
            ),
            (
                hand_key_to_wallet_daemon_with(
                    false,
                    &empty_helper,
                    "alice",
                    key_canary,
                    false,
                    Duration::from_secs(2),
                    |_, _| true,
                ),
                WalletHandoffFailure::EmptyOutput,
                "returned no socket path",
            ),
            (
                hand_key_to_wallet_daemon_with(
                    false,
                    &ok_helper,
                    "alice",
                    key_canary,
                    false,
                    Duration::from_secs(2),
                    |_, _| false,
                ),
                WalletHandoffFailure::Environment,
                "PAM environment",
            ),
        ];

        for (outcome, expected_failure, needle) in cases {
            assert_eq!(outcome, WalletHandoff::Failed(expected_failure));
            let warn = wallet_handoff_warning(outcome, false)
                .expect("failure must produce one warning")
                .message();
            assert!(warn.contains("KDE wallet key hand-off failed:"), "{warn}");
            assert!(warn.contains(needle), "{warn}");
            assert!(!warn.contains(stderr_canary), "leaked stderr: {warn}");
            assert!(
                !warn.contains("SECRET_WALLET_KEY_CANARY"),
                "leaked key: {warn}"
            );
            assert!(!warn.contains(socket_canary), "leaked socket: {warn}");
            assert!(!warn.contains("alice"), "leaked account: {warn}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_stdin_handoff_survives_early_exit_under_sigpipe_default() {
        use std::os::unix::fs::PermissionsExt as _;
        const CHILD_ENV: &str = "IRLUME_TEST_PAM_SIGPIPE_CHILD";
        const CHECKED: &str = "pam-sigpipe-default-assertions-complete";

        if std::env::var_os(CHILD_ENV).is_some() {
            // SAFETY: restoring SIGPIPE to SIG_DFL in this isolated child
            // process mirrors a C PAM host without affecting the parent runner.
            let prev = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
            assert_ne!(prev, libc::SIG_ERR, "failed to reset SIGPIPE to SIG_DFL");

            let dir = std::env::temp_dir().join(format!(
                "irlume-pam-sigpipe-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            struct CleanDir(std::path::PathBuf);
            impl Drop for CleanDir {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            let _clean = CleanDir(dir.clone());

            let write_helper = |name: &str, body: &str| -> String {
                let p = dir.join(name);
                std::fs::write(&p, body).expect("write helper");
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod helper");
                p.to_str().expect("utf8 path").to_owned()
            };

            let early_exit = write_helper("early-exit.sh", "#!/bin/sh\nexit 1\n");
            let early_not_ready = write_helper(
                "early-not-ready.sh",
                &format!(
                    "#!/bin/sh\nexit {}\n",
                    irlume_common::kwallet_wire::SESSION_NOT_READY_EXIT
                ),
            );
            let read_ok = write_helper(
                "read-ok.sh",
                "#!/bin/sh\nbytes=$(wc -c)\ntest \"$bytes\" -eq 64\n",
            );
            let wallet_ok = write_helper(
                "wallet-ok.sh",
                "#!/bin/sh\nbytes=$(wc -c)\ntest \"$bytes\" -eq 56 || exit 9\nprintf '/run/user/1000/kwallet5.socket\\n'\n",
            );

            // Exceed the Linux AF_UNIX default socket buffer so write_all is
            // guaranteed to observe the closed peer after the helper exits.
            let oversized = vec![b's'; 4 * 1024 * 1024];

            assert_eq!(
                hand_token_to_keyring_daemon_with(
                    &early_exit,
                    "alice",
                    &oversized,
                    false,
                    Duration::from_secs(5),
                ),
                Err(HandOffFailure::Input),
                "keyring helper early exit must return Input without SIGPIPE death"
            );
            assert_eq!(
                hand_key_to_wallet_daemon_with(
                    false,
                    &early_exit,
                    "alice",
                    &oversized,
                    false,
                    Duration::from_secs(5),
                    |_, _| panic!("must not set env on Input failure"),
                ),
                WalletHandoff::Failed(WalletHandoffFailure::Input),
                "wallet helper early exit must return Input without SIGPIPE death"
            );
            assert_eq!(
                hand_key_to_wallet_daemon_with(
                    false,
                    &early_not_ready,
                    "alice",
                    &oversized,
                    true,
                    Duration::from_secs(5),
                    |_, _| panic!("must not set env on NotReady"),
                ),
                WalletHandoff::NotReady,
                "wallet helper exiting SESSION_NOT_READY_EXIT before reading stdin must report NotReady even on EPIPE"
            );

            // Positive delivery checks verify helpers read the full payload
            // cleanly to EOF over the UnixStream stdin descriptor.
            let token = vec![b'a'; 64];
            assert_eq!(
                hand_token_to_keyring_daemon_with(
                    &read_ok,
                    "alice",
                    &token,
                    false,
                    Duration::from_secs(5),
                ),
                Ok(()),
                "keyring helper must read full token over UnixStream stdin"
            );
            let wallet_key = vec![b'k'; 56];
            assert_eq!(
                hand_key_to_wallet_daemon_with(
                    false,
                    &wallet_ok,
                    "alice",
                    &wallet_key,
                    false,
                    Duration::from_secs(5),
                    |_, _| true,
                ),
                WalletHandoff::Started,
                "wallet helper must read full key over UnixStream stdin"
            );

            println!("{CHECKED}");
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::helper_stdin_handoff_survives_early_exit_under_sigpipe_default",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .expect("spawn isolated SIGPIPE child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains(CHECKED),
            "SIGPIPE=SIG_DFL child failed: {}\nstdout: {stdout}\nstderr: {stderr}",
            output.status
        );
    }

    /// #616 step 3: usability situations get one action-oriented line at the
    /// prompt; attack-shaped situations stay SILENT (wording that names the
    /// cue that fired is a free oracle for a presentation attacker tuning a
    /// spoof). Hand-written expectations: the table IS the contract.
    #[test]
    fn usability_situations_get_action_wording_attack_signals_stay_silent() {
        use super::situation_prompt;
        assert_eq!(situation_prompt("no face"), Some("look at the camera"));
        assert_eq!(
            situation_prompt("timed out"),
            Some("authentication timed out; use your password")
        );
        assert_eq!(situation_prompt("too far"), Some("come closer"));
        assert_eq!(
            situation_prompt("off-center"),
            Some("center your face in the frame")
        );
        assert_eq!(
            situation_prompt("looking away"),
            Some("look directly at the camera")
        );
        assert_eq!(
            situation_prompt("too dark"),
            Some("it is too dark to see your face; add light")
        );
        assert_eq!(
            situation_prompt("soft lighting"),
            Some("lighting is too dim or soft; add light on your face or use your password")
        );
        assert_eq!(
            situation_prompt("high backlighting"),
            Some("too much backlight")
        );
        for silent in [
            "spoof",
            "glint below",
            "below score",
            "declined",
            "other",
            "",
            "too farfetched",
        ] {
            assert_eq!(
                situation_prompt(silent),
                None,
                "{silent:?} must stay silent at the prompt"
            );
        }
    }

    #[test]
    #[allow(non_snake_case)]
    fn IR_source_situation_gets_action_wording() {
        use super::situation_prompt;
        assert_eq!(
            situation_prompt("IR source"),
            Some("an IR-bright source is overwhelming the camera; reposition or use your password")
        );
    }

    /// The #616 step 3 split: rich numbers live in the journal and the
    /// diagnostic trace, NEVER at a prompt surface. No mapped wording may
    /// carry a digit, so no threshold value can leak through a label.
    #[test]
    fn runtime_unavailable_prompts_password_fallback() {
        assert_eq!(
            super::situation_prompt("unavailable"),
            Some("face authentication unavailable; use your password")
        );
    }

    #[test]
    fn no_situation_prompt_wording_ever_carries_a_number() {
        use super::situation_prompt;
        for label in [
            "timed out",
            "unavailable",
            "no face",
            "too far",
            "off-center",
            "looking away",
            "too dark",
            "soft lighting",
            "high backlighting",
            "IR source",
        ] {
            if let Some(text) = situation_prompt(label) {
                assert!(
                    !text.bytes().any(|b| b.is_ascii_digit()),
                    "prompt wording must carry no numbers: {text}"
                );
            }
        }
    }

    /// #616 step 3 wiring: `try_verify` turns the daemon's situation label
    /// into ONE best-effort info line before cascading to the password.
    /// Pinned against the source the way the auth crate pins its seams: no
    /// camera-less test can drive a full reply through the PAM stack.
    #[test]
    fn try_verify_prompts_one_action_line_from_the_reply_situation() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
        let text = std::fs::read_to_string(&src).expect("read irlume-pam/src/lib.rs");
        let fn_start = text.find("fn try_verify(").expect("try_verify exists");
        let fn_end = text[fn_start..]
            .find("\n/// One unseal attempt")
            .map(|offset| fn_start + offset)
            .expect("the unseal helper follows try_verify");
        let body = &text[fn_start..fn_end];
        // Assembled from pieces so this test's own source cannot satisfy the
        // needle it searches for (the auth crate's tripwire idiom).
        let info_call = ["pamh.info(&format!(\"irlume: {", "action}\"))"].concat();
        let arm = body
            .find("situation,")
            .expect("try_verify binds the reply's situation");
        let consult = body[arm..]
            .find("situation_prompt(&situation)")
            .expect("the situation is mapped through the prompt table");
        let emit = body[arm..]
            .find(&info_call)
            .expect("the action line is emitted once, best-effort");
        assert!(
            consult < emit,
            "the mapping is consulted before the emission"
        );
        // And the mapping is best-effort: an info failure never changes the
        // return code (the emission's result is discarded).
        assert!(
            body[arm..].contains("let _ = "),
            "the info emission must be best-effort"
        );
    }

    #[test]
    fn terminal_verify_outcomes_stop_wait_while_camera_contention_retries() {
        use super::{is_terminal_operation_error, is_terminal_verify_cause};
        use irlume_common::{OperationErrorCode, OutcomeCause};

        for terminal in [
            OutcomeCause::LidClosed,
            OutcomeCause::PrivacyShutter,
            OutcomeCause::StartupTimedOut,
        ] {
            assert!(
                is_terminal_verify_cause(Some(terminal)),
                "{terminal:?} must stop wait mode"
            );
        }

        for non_terminal in [
            None,
            Some(OutcomeCause::CameraInUse),
            Some(OutcomeCause::CameraUnavailable),
            Some(OutcomeCause::NoFace),
            Some(OutcomeCause::LivenessRefused),
            Some(OutcomeCause::BelowThreshold),
            Some(OutcomeCause::TimedOut),
            Some(OutcomeCause::Cancelled),
            Some(OutcomeCause::Policy),
            Some(OutcomeCause::DaemonStarting),
            Some(OutcomeCause::Other),
            Some(OutcomeCause::SetupUnavailable),
            Some(OutcomeCause::Unknown),
        ] {
            assert!(
                !is_terminal_verify_cause(non_terminal),
                "{non_terminal:?} must not stop wait mode"
            );
        }

        for (code, cause) in [
            (
                OperationErrorCode::StartupTimedOut,
                Some(OutcomeCause::StartupTimedOut),
            ),
            (OperationErrorCode::StartupTimedOut, None),
            (
                OperationErrorCode::DeadlineExpired,
                Some(OutcomeCause::TimedOut),
            ),
            (OperationErrorCode::DeadlineExpired, None),
            (
                OperationErrorCode::OperationFailed,
                Some(OutcomeCause::PrivacyShutter),
            ),
            (
                OperationErrorCode::OperationFailed,
                Some(OutcomeCause::LidClosed),
            ),
            (
                OperationErrorCode::OperationFailed,
                Some(OutcomeCause::StartupTimedOut),
            ),
            (
                OperationErrorCode::EnrollmentWaitExhausted,
                Some(OutcomeCause::SetupUnavailable),
            ),
            (OperationErrorCode::EnrollmentWaitExhausted, None),
        ] {
            assert!(
                is_terminal_operation_error(code, cause),
                "({code:?}, {cause:?}) must stop wait mode"
            );
        }

        for (code, cause) in [
            (
                OperationErrorCode::CameraBusy,
                Some(OutcomeCause::CameraInUse),
            ),
            (OperationErrorCode::CameraBusy, None),
            (
                OperationErrorCode::OperationFailed,
                Some(OutcomeCause::CameraUnavailable),
            ),
            (OperationErrorCode::OperationFailed, None),
            // An unreadable enrollment, or a code this build does not know
            // (a newer daemon's), is not the exhausted wait.
            (
                OperationErrorCode::OperationFailed,
                Some(OutcomeCause::SetupUnavailable),
            ),
            (
                OperationErrorCode::Unknown,
                Some(OutcomeCause::SetupUnavailable),
            ),
            (
                OperationErrorCode::NotAuthorized,
                Some(OutcomeCause::Policy),
            ),
            (OperationErrorCode::Unknown, None),
        ] {
            assert!(
                !is_terminal_operation_error(code, cause),
                "({code:?}, {cause:?}) must continue waiting in wait mode"
            );
        }
    }

    /// The journal lines for a failed GNOME keyring token hand-off are fixed
    /// text plus at most one number (an exit code, a signal or the budget),
    /// never anything derived from the token. Hand-written expectations: the
    /// table is the contract.
    #[test]
    fn keyring_hand_off_failures_log_fixed_text_and_at_most_one_number() {
        use super::HandOffFailure;
        let prefix = "GNOME keyring token hand-off failed: irlume-gkr-unlock ";
        for (failure, rest) in [
            (HandOffFailure::Missing, "not found"),
            (HandOffFailure::Spawn, "could not be started"),
            (HandOffFailure::Input, "closed its input early"),
            (HandOffFailure::Exit(1), "exited with code 1"),
            (HandOffFailure::Exit(-3), "exited with code -3"),
            (HandOffFailure::Signal(9), "was ended by signal 9"),
            (
                HandOffFailure::TimedOut,
                "was still running after 15 s and was killed",
            ),
            (HandOffFailure::Unknown, "could not be waited for"),
        ] {
            assert_eq!(failure.message(), format!("{prefix}{rest}"), "{failure:?}");
        }
    }

    #[test]
    fn login_password_delivery_unlocks_dual_kde_gnome_and_delegates_gkr_probe() {
        let salt_bytes: Vec<u8> = (0..irlume_common::kwallet_wire::SALT_LEN as u8).collect();
        let expected_key =
            irlume_common::client::derive_kwallet_key(b"kw-orig-pass-5518", &salt_bytes).unwrap();
        let pw = SecretBytes::new(b"kw-orig-pass-5518".to_vec());

        // 1. Dual KDE + GNOME: derives the KDE wallet key and delegates GNOME
        //    unlock (and its post-drop oo7/absent probe) to irlume-gkr-unlock.
        let mut got_kwallet: Option<Vec<u8>> = None;
        let mut ran_gkr = false;
        deliver_login_password_with(
            &pw,
            false,
            || irlume_common::WalletSalt::new(salt_bytes.clone()),
            |key| got_kwallet = Some(key.to_vec()),
            || ran_gkr = true,
        );
        assert_eq!(got_kwallet.as_deref(), Some(expected_key.as_slice()));
        assert!(ran_gkr, "irlume-gkr-unlock --password must be delegated");

        // 2. No KDE salt: skips KWallet and still delegates GNOME delivery.
        let mut kwallet_ran = false;
        let mut gkr_ran = false;
        deliver_login_password_with(
            &pw,
            false,
            || None,
            |_| kwallet_ran = true,
            || gkr_ran = true,
        );
        assert!(!kwallet_ran);
        assert!(gkr_ran);

        // 3. PAM_KWALLET5_LOGIN already set: stands down KWallet while still
        //    delegating GNOME delivery.
        let mut salt_read = false;
        let mut kwallet_ran = false;
        let mut gkr_ran = false;
        deliver_login_password_with(
            &pw,
            true,
            || {
                salt_read = true;
                irlume_common::WalletSalt::new(salt_bytes.clone())
            },
            |_| kwallet_ran = true,
            || gkr_ran = true,
        );
        assert!(!salt_read, "interlock must skip salt helper too");
        assert!(!kwallet_ran);
        assert!(gkr_ran);

        // 4. Production PAM code must never call NSS user lookup or walk user
        //    homes directly (a stalled NSS/NFS/FUSE mount would hang
        //    open_session outside HELPER_BUDGET).
        let src = include_str!("lib.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains(concat!("helper_priv::", "lookup_user")),
            "PAM production code must not call helper_priv::lookup_user directly"
        );
        assert!(
            !prod.contains(concat!("probe_home_", "keyrings")),
            "PAM production code must not probe home keyrings directly"
        );

        // 5. `open_session` enforces `is_remote_session` once before calling
        //    `deliver_keyring_secret`, which must not duplicate that probe.
        let deliver_body = prod
            .split("fn deliver_keyring_secret(")
            .nth(1)
            .expect("deliver_keyring_secret definition")
            .split("fn deliver_login_password(")
            .next()
            .expect("deliver_keyring_secret body");
        assert!(
            !deliver_body.contains("is_remote_session("),
            "deliver_keyring_secret must not duplicate open_session's remote check"
        );
        let open_body = prod
            .split("fn open_session(")
            .nth(1)
            .expect("open_session definition")
            .split("fn close_session(")
            .next()
            .expect("open_session body");
        let remote_pos = open_body
            .find("is_remote_session(&pamh)")
            .expect("open_session must enforce is_remote_session");
        let deliver_pos = open_body
            .find("deliver_keyring_secret(")
            .expect("open_session must call deliver_keyring_secret");
        assert!(
            remote_pos < deliver_pos,
            "open_session must check is_remote_session before deliver_keyring_secret"
        );
    }

    /// The allocator of this test binary, which can find a secret in freed
    /// memory.
    ///
    /// It zero-fills every block it hands out. While [`count_unwiped`] runs
    /// on a thread, each block that thread frees is read as bytes and
    /// searched for a marker first; other threads and other times forward to
    /// `System` unchanged. Use `count_unwiped` only around code that frees
    /// byte buffers (`Vec<u8>`, `CString`): a typed write can leave padding
    /// bytes uninitialized, and those must not be read as `u8`.
    mod freed_blocks {
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::cell::Cell;

        struct CheckFreed;

        #[global_allocator]
        static CHECK_FREED: CheckFreed = CheckFreed;

        thread_local! {
            static MARKER: Cell<Option<&'static [u8]>> = const { Cell::new(None) };
            static UNWIPED: Cell<usize> = const { Cell::new(0) };
        }

        /// Run `f` and count the blocks it frees that still hold `marker`.
        /// `f` must free only byte buffers (see the module doc).
        pub(super) fn count_unwiped(marker: &'static [u8], f: impl FnOnce()) -> usize {
            struct Disarm;
            impl Drop for Disarm {
                fn drop(&mut self) {
                    let _ = MARKER.try_with(|m| m.set(None));
                }
            }
            assert!(!marker.is_empty());
            UNWIPED.with(|n| n.set(0));
            MARKER.with(|m| m.set(Some(marker)));
            let disarm = Disarm;
            f();
            drop(disarm);
            UNWIPED.with(Cell::get)
        }

        // SAFETY: `alloc` returns `System.alloc_zeroed` for the same layout,
        // and `dealloc` returns the caller's pointer and layout to `System`
        // after reading the block, so `System`'s guarantees carry over. The
        // default `realloc` and `alloc_zeroed` go through these two.
        unsafe impl GlobalAlloc for CheckFreed {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                // SAFETY: `alloc_zeroed` has the contract the caller keeps
                // for `alloc`: a layout of non-zero size.
                unsafe { System.alloc_zeroed(layout) }
            }

            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                if let Some(marker) = MARKER.try_with(Cell::get).ok().flatten() {
                    // SAFETY: `ptr` is a live block of `layout.size()` bytes
                    // from `alloc` above, read before it is freed. Every byte
                    // is initialized: `alloc` zero-filled the block, and while
                    // a marker is set the only blocks freed are byte buffers
                    // (see the module doc), whose writes are bytes with no
                    // padding.
                    let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
                    if block.windows(marker.len()).any(|w| w == marker) {
                        let _ = UNWIPED.try_with(|n| n.set(n.get() + 1));
                    }
                }
                // SAFETY: the caller passes a block from `alloc` above, which
                // came from `System`, with the layout it was allocated with.
                unsafe { System.dealloc(ptr, layout) }
            }
        }
    }
}
