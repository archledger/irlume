# ADR-0046: Tier-aware verification self-test (`Request::VerifyTest`)

## Status

Proposed 2026-12-16. Depends on ADR-0030 (daemon authorization posture and
typed causes); amends nothing.

## Context

`irlume auth test --events=jsonl` (consumed by desktop settings panels and the
TUI's "Test authentication for this account" action) previously sent
`Request::Authenticate { service: None, intent_confirmation: None, .. }`.

`pam_irlume.so` also calls `Request::Authenticate`. To keep PAM fail-closed,
`irlumed` classifies an absent or unrecognized PAM service name as
`OperationClass::Unknown` and denies it before opening the camera on:

1. RGB-only Convenience Tier hardware (where face verification is restricted to
   `OperationClass::ScreenUnlock` services such as `kde`, `gnome-screensaver`,
   `swaylock`, and `hyprlock`), and
2. Secure Tier (RGB+IR) hardware when opt-in `biopolicy` enforcement is enabled
   (`OperationClass::Unknown` maps to `Action::Deny`).

Live verification on an RGB-only laptop (ThinkPad Fedora, Chicony `04f2:b7bf`)
confirmed that `irlume enroll`, `irlume identify` (3/3), and real PAM screen
unlock (`service="kde"`, 5/5) all succeeded, while `irlume auth test` refused
every run in 12-14 ms with `refusal: "policy"`. Loosening
`Request::Authenticate { service: None }` would weaken PAM's fail-closed rule
for unnamed or unknown PAM services.

Separately, `irlume auth test` serialized `"refusal": null` on `granted: true`
results despite `schemas/machine-api-v1.schema.json` and
`docs/reference/MACHINE-API.md` specifying that `refusal` is absent when
granted, and did not report which assurance tier evaluated the capture.

## Decision

### 1. Dedicated self-test request (`Request::VerifyTest`)

Add `Request::VerifyTest { guidance: bool, structured_errors: bool, user: String }`
to `irlume-common`. It carries no `service` and no `intent_confirmation`, is
never called by `pam_irlume.so`, and never releases a sealed credential.

`Request::Authenticate` and `Request::UnsealPassword` keep their exact existing
Convenience Tier and `biopolicy` gates unchanged.

### 2. Authorization posture and queue scheduling

1. **Posture:** `Privilege::RootOrTarget { verb: "verify" }`,
   `EnrollmentEffect::Reads`, `CameraUse::Captures`, `approval_operation: None`.
   Non-root peers require an active local seat (`camera_seat_gate`).
   Cross-account and seat refusals return typed
   `OperationError { code: NotAuthorized, retryable: false, cause: Some(Policy) }`
   when `structured_errors: true`.
2. **Non-PAM gates preserved:** `VerifyTest` still enforces unlock-method policy
   (fingerprint-only refuses with `refused_by_policy: true`), sensor-policy
   resolution (`Dual` vs `IrOnlyExperimental`), external-camera prohibition,
   and per-account `retry_throttle` accounting.
3. **PAM service-class gates skipped only for `VerifyTest`:** `VerifyTest`
   shares the `Authenticate` execution and reply path in `irlumed`, skipping
   only the Convenience Tier `ScreenUnlock` service check and opt-in
   `biopolicy` service check so the engine runs the verification pipeline
   matching the daemon-authoritative tier of the active or selected camera
   (RGB+IR, experimental IR-only, or 5-sample RGB+ViT PAD).
4. **Queue-level `Class::Camera` scheduling:** `arbiter::classify` places
   `Request::VerifyTest` in `Class::Camera` rather than `Class::Auth`. A
   pending PAM authentication refuses new `VerifyTest` requests immediately
   (returning retryable `OperationError { OperationFailed, CameraUnavailable }`
   when `structured_errors: true`, never falsely reporting external-app
   `camera-busy`), and non-root accounts are capped at one camera slot.
   Withdrawing an abandoned queued `Class::Camera` verification frees that
   account's camera slot (`Arbiter::withdraw_camera`). An already-running
   `VerifyTest` finishes within its normal verification window or cancels on
   caller disconnect; `irlume-auth` and `live.rs` stop-signal rules are
   unchanged.

### 3. Truthful additive `AuthTier` wire field and Contract 1 schema

1. Add `AuthTier::{ Secure, Convenience, Unknown }` (`#[serde(other)] Unknown`)
   and optional `#[serde(default, skip_serializing_if = "Option::is_none")]
   tier: Option<AuthTier>` to `Response::AuthResult`.
2. `verify_reply` populates `tier: Some(...)` only when the camera route's tier
   was resolved and the engine returned a camera-evaluated verdict (`Granted`,
   `NoFace`, `Uncertain`, `RgbPadPending`, `SpoofNoIrFace`, `Spoof`,
   `BelowThreshold`, or `DeadlineExpired`). Pre-camera refusals (policy,
   `SetupUnavailable`, `RuntimeUnavailable`, `OtherDeny`, or un-admitted
   automatic selection) emit `tier: None`.
3. `irlume auth test --events=jsonl` omits `"refusal"` on grants and omits
   `"tier"` when `None` or `AuthTier::Unknown`, adding optional `"tier"`
   (`"secure"` or `"convenience"`) to `#/$defs/authTestResultData` in
   `schemas/machine-api-v1.schema.json`.
4. The TUI's `auth_test_feedback` summarizes tier scope on grants (stating
   screen-unlock scope and password fallback for `convenience`) and
   distinguishes `policy`, `not-live`, and `no-match` refusals without
   displaying scores or raw daemon prose.

### 4. Rolling-upgrade compatibility

Both `auth_test_request` and `irlume_common::client::verify_with_guidance` send
`Request::VerifyTest` first and fall back once to legacy
`Request::Authenticate { service: None, .. }` only when an older daemon answers
`Response::Error("bad request")` before any `AuthGuidance` frame has arrived.

## Consequences

- `irlume auth test --events=jsonl` (with or without `--guidance`) works
  consistently across RGB+IR, experimental IR-only, RGB-only Convenience Tier,
  and `biopolicy`-enabled hosts without weakening PAM's fail-closed boundary.
- Desktop integrations (TUI, KDE KCM) can tell whether a passing test verified
  full Secure (IR) authentication or RGB-only screen-unlock scope.
- `granted: true` `auth.test` events now strictly validate against
  `schemas/machine-api-v1.schema.json`.
- `schemas/fixtures/v1/auth-test-events.ndjson` retains its existing v0.7.1
  denial capture until release fixture recapture.

## Acceptance tests

- `irlume-common`: `verify_test_wire_shape_omits_false_flags_and_is_unknown_to_legacy_decoders`,
  `auth_result_tier_is_additive_and_unknown_tier_decodes_safely`,
  `verify_with_guidance_falls_back_to_authenticate_on_bad_request`,
  `verify_with_guidance_does_not_retry_other_errors_or_after_guidance`.
- `irlume-daemon`: `withdraw_camera_removes_job_and_releases_non_root_slot`,
  `verify_test_on_convenience_tier_reaches_engine_while_authenticate_stays_refused`,
  `verify_test_under_biopolicy_reaches_engine_while_authenticate_none_stays_refused`,
  `verify_test_respects_fingerprint_only_method`,
  `verify_test_refuses_other_user_with_structured_not_authorized`,
  `verify_test_refused_by_arbiter_returns_retryable_operation_failed`,
  `verify_test_before_engine_ready_files_daemon_starting`,
  `tier_for_outcome_emits_tier_only_on_camera_evaluated_outcomes`, plus the
  exhaustive `request_catalog!` posture and label tests.
- `irlume-cli` and schema conformance:
  `auth_test_result_data_omits_refusal_on_grant_and_forwards_known_tiers`,
  `auth_test_request_falls_back_to_authenticate_on_bad_request`,
  `auth_feedback_reports_tier_scope_and_refusal_reasons`,
  `auth_test_streams_tier_omits_refusal_on_grant_and_falls_back_on_old_daemon`,
  and `test_auth_test_result_tier_and_omitted_refusal` in
  `scripts/test-machine-api-conformance.py`.
