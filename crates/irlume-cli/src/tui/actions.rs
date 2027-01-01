// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Guided access to less frequent CLI tasks. Argument vectors go straight to
//! the running executable, never through a shell. CLI validation and daemon
//! authorization remain authoritative.

#[derive(Clone, Copy)]
pub(super) struct Field {
    pub label: &'static str,
    pub flag: Option<&'static str>,
    pub optional: bool,
}

pub(super) struct Action {
    pub label: &'static str,
    pub description: &'static str,
    pub args: &'static [&'static str],
    pub root: bool,
    pub per_user: bool,
    pub fields: &'static [Field],
}

#[derive(Clone)]
pub(super) struct Invocation {
    pub action: &'static Action,
    pub values: Vec<String>,
}

pub(super) fn backend_set_args(target: irlume_common::backend::Backend) -> [&'static str; 6] {
    use irlume_common::backend::Backend;
    [
        "irlume",
        "auth",
        "backend",
        "set",
        match target {
            Backend::Hybrid => "hybrid",
            Backend::LiteRt => "litert",
        },
        "--yes",
    ]
}

impl Invocation {
    pub(super) fn uses_camera(&self) -> bool {
        matches!(
            self.action.args,
            ["auth", "test", ..]
                | ["enroll", ..]
                | ["profiles", "add-scan", ..]
                | ["camera", "diagnostics", ..]
                | ["camera", "census", ..]
                | ["camera-mode", ..]
                | ["camera-tune", ..]
                | ["support-report", "--probe", ..]
        )
    }

    pub fn args(&self, user: &str) -> Vec<String> {
        let mut args: Vec<String> = self.action.args.iter().map(|v| (*v).into()).collect();
        for (field, value) in self.action.fields.iter().zip(&self.values) {
            if value.is_empty() && field.optional {
                continue;
            }
            if let Some(flag) = field.flag {
                args.push(flag.into());
            }
            args.push(value.clone());
        }
        if self.action.per_user {
            args.extend(["--user".into(), user.into()]);
        }
        args
    }
}

impl Field {
    /// Strictly parse a negative duration offset (such as `-90s`, `-10m`, `-2h`,
    /// `-1d`) for the `logs --since` field only, normalizing to the positive
    /// relative form (`90s`, `10m`, `2h`, `1d`) that `irlume logs` converts to
    /// `"<N> <unit> ago"` (`R2-PARITY-029`). Option-shaped tokens like `--foo`,
    /// `-f`, `-0s`, or `-90x` are rejected.
    fn normalize_logs_negative_since(value: &str) -> Option<String> {
        let rest = value.strip_prefix('-')?;
        let unit_pos = rest.find(|c: char| !c.is_ascii_digit())?;
        let digits = &rest[..unit_pos];
        let unit = &rest[unit_pos..];
        if digits.is_empty() || !digits.parse::<u64>().is_ok_and(|n| n > 0) {
            return None;
        }
        let valid_unit = matches!(
            unit,
            "s" | "sec" | "m" | "min" | "h" | "hr" | "d" | "day" | "w" | "week"
        );
        valid_unit.then(|| format!("{digits}{unit}"))
    }

    pub fn validate_and_normalize_for(
        &self,
        action: Option<&Action>,
        value: &str,
    ) -> Result<String, &'static str> {
        if value.is_empty() {
            return if self.optional {
                Ok(String::new())
            } else {
                Err("Enter a value or press Esc to cancel.")
            };
        }
        if value.chars().any(char::is_control) || value.len() > 1024 {
            return Err(
                "Use a value without control characters or a leading '-'; paths can start with ./.",
            );
        }
        // Only `logs` `--since` accepts strictly parsed negative duration offsets (`R2-PARITY-029`).
        let is_logs_since =
            self.flag == Some("--since") && action.is_some_and(|a| a.args.first() == Some(&"logs"));
        if value.starts_with('-') {
            if is_logs_since {
                if let Some(normalized) = Self::normalize_logs_negative_since(value) {
                    return Ok(normalized);
                }
            }
            return Err(
                "Use a value without control characters or a leading '-'; paths can start with ./.",
            );
        }
        if matches!(self.flag, Some("--scans" | "--rounds"))
            && !value.parse::<usize>().is_ok_and(|n| n > 0)
        {
            return Err("Enter a positive whole number.");
        }
        if self.flag == Some("--rgb-format") {
            let lower = value.to_ascii_lowercase();
            if !matches!(lower.as_str(), "auto" | "yuyv" | "nv12" | "mjpg") {
                return Err("Enter one of: auto, yuyv, nv12, or mjpg.");
            }
            return Ok(lower);
        }
        Ok(value.to_string())
    }
}

const NAME: Field = Field {
    label: "Profile name (blank uses the CLI default)",
    flag: Some("--name"),
    optional: true,
};
const SCANS: Field = Field {
    label: "Number of scans (blank uses the CLI default)",
    flag: Some("--scans"),
    optional: true,
};
const PROFILE: Field = Field {
    label: "Existing profile name",
    flag: Some("--profile"),
    optional: false,
};
const PROFILE_OPT: Field = Field {
    label: "Profile name (blank uses the CLI default)",
    flag: Some("--profile"),
    optional: true,
};
const OUTPUT: Field = Field {
    label: "Output file (blank uses the CLI default)",
    flag: Some("--output"),
    optional: true,
};
const SINCE: Field = Field {
    label: "History window, e.g. 10m (blank uses 10m)",
    flag: Some("--since"),
    optional: true,
};
const TRANSACTION: Field = Field {
    label: "Login transaction ID",
    flag: Some("--transaction-id"),
    optional: false,
};
const TRACE_FILE: Field = Field {
    label: "Trace file (.jsonl)",
    flag: None,
    optional: false,
};

pub(super) const FINGERPRINT_ONLY: Action = Action { label: "Enable fingerprint-only login", description: "Changes system login to fingerprint with password fallback, disabling face authentication. Existing CLI checks must pass.", args: &["fingerprint", "enable", "--fingerprint-only"], root: true, per_user: true, fields: &[] };
pub(super) const SELINUX_STATUS: Action = Action {
    label: "Show SELinux status",
    description: "Shows the installed policy and labeling status; no change.",
    args: &["selinux", "status"],
    root: false,
    per_user: false,
    fields: &[],
};
pub(super) const SENSOR_PREFLIGHT: Action = Action { label: "Check IR-only readiness", description: "Checks this account's IR-only prerequisites when IR-only is selected (exits non-zero under Dual) without opening the camera or attempting authentication.", args: &["auth", "sensor", "preflight"], root: false, per_user: true, fields: &[] };
pub(super) const WALLET_FORGET: Action = Action { label: "Forget wallet secret safely", description: "Removes a sealed login password or KDE wallet key. GNOME token disarm is unavailable; its envelope is retained.", args: &["keyring", "forget"], root: false, per_user: true, fields: &[] };
pub(super) const WALLET_RESEAL: Action = Action { label: "Reseal wallet secret", description: "Uses the existing seal type to choose the safe recovery path after boot measurements change; may ask for your password privately.", args: &["reseal"], root: false, per_user: true, fields: &[] };
pub(super) const CLEAR_EYES_OPEN: Action = Action {
    label: "Clear legacy eyes-open blocker",
    description:
        "Clears the retired eyes-open requirement on this account. It cannot be enabled again.",
    args: &["profiles", "eyes-open", "off"],
    root: false,
    per_user: true,
    fields: &[],
};

pub(super) static ACTIONS: &[Action] = &[
    Action { label: "Test authentication for this account", description: "Engages the camera. Verifies this account without releasing a password; shows whether this account was recognized. This does not test a system approval dialog.", args: &["auth", "test", "--events=jsonl", "--guidance=detailed"], root: false, per_user: true, fields: &[] },
    Action { label: "Enroll with a chosen scan count", description: "Captures a face profile. Approve the OS authorization prompt when asked.", args: &["enroll"], root: false, per_user: true, fields: &[NAME, SCANS] },
    Action { label: "Replace face enrollment", description: "Captures a replacement, then replaces existing profiles and camera binding only after success. Keeps the template key and recovery setup. Requires OS authorization.", args: &["enroll", "--reset"], root: false, per_user: true, fields: &[NAME, SCANS] },
    Action { label: "Add a chosen number of scans", description: "Captures additional scans for an existing profile. Requires OS authorization.", args: &["profiles", "add-scan"], root: false, per_user: true, fields: &[PROFILE, SCANS] },
    Action { label: "Refresh oldest scans (improve)", description: "Engages the camera. Generational refresh on the primary profile only: appends while under 30 scans, or replaces the oldest eligible scans while keeping the protected baseline. Requires OS authorization.", args: &["enroll", "--improve", "--refresh"], root: false, per_user: true, fields: &[PROFILE_OPT, SCANS] },
    Action { label: "Refresh oldest scans on a profile", description: "Engages the camera. Generational refresh on the primary profile only: appends while under the 30-scan limit, or replaces the oldest eligible scans while keeping the protected baseline. Requires OS authorization.", args: &["profiles", "add-scan", "--refresh"], root: false, per_user: true, fields: &[PROFILE, SCANS] },
    Action { label: "Enroll secondary camera pair", description: "Engages the camera. Enrolls the active secondary camera pair for this account after OS authorization (primary enrollment is preserved; remove any stale secondary camera groups first).", args: &["enroll", "--add-camera"], root: false, per_user: true, fields: &[NAME, SCANS] },
    Action { label: "Remove scans for a recognizer", description: "Requires OS approval. Deletes that recognizer's scans and calibrations across this account. Empty profiles are deleted; removing the last profile also retires the template key, recovery passphrase, and added cameras' scans. Account password, password wallet, and retry state stay untouched. This cannot be undone.", args: &["profiles", "forget-model"], root: false, per_user: true, fields: &[Field { label: "Recognizer tag: shipped or embed:<sha256> (see profile listing)", flag: None, optional: false }] },
    CLEAR_EYES_OPEN,
    Action { label: "List profiles and recognizer tags", description: "Shows profiles and scans for the selected account, including recognizer ownership.", args: &["profiles", "list"], root: false, per_user: true, fields: &[] },
    Action { label: "List all camera devices", description: "Read-only camera census, including unsupported devices and classification evidence.", args: &["camera", "census"], root: false, per_user: false, fields: &[] },
    Action { label: "Show full capture qualification", description: "Shows the daemon's active schedule, qualification reason and exact camera context.", args: &["camera-mode"], root: false, per_user: false, fields: &[] },
    Action { label: "Run camera diagnostics", description: "Opens the camera and captures gated samples to measure delivered-rate, negotiated format, skew, and stream evidence in a human-readable report.", args: &["camera", "diagnostics"], root: false, per_user: false, fields: &[] },
    Action { label: "Run camera diagnostics (chosen RGB format)", description: "Opens the camera and measures diagnostics with a specific decodable RGB format (auto, yuyv, nv12, or mjpg) without changing saved qualifications.", args: &["camera", "diagnostics"], root: false, per_user: false, fields: &[Field { label: "RGB format: auto, yuyv, nv12, or mjpg", flag: Some("--rgb-format"), optional: false }] },
    Action { label: "Run concurrent camera diagnostics", description: "Opens RGB and IR cameras together and captures gated samples under one paired diagnostic lease (refused on RGB-only or split pairs).", args: &["camera", "diagnostics", "--concurrent"], root: false, per_user: false, fields: &[] },
    Action { label: "Compare camera RGB formats", description: "Opens the camera and measures every advertised decodable RGB format (YUYV, NV12, MJPG) in order without changing saved qualifications.", args: &["camera", "diagnostics", "--compare-formats"], root: false, per_user: false, fields: &[] },
    Action { label: "Compare camera RGB formats concurrently", description: "Opens RGB and IR cameras together and compares every advertised decodable RGB format under one paired diagnostic lease (refused on RGB-only or split pairs).", args: &["camera", "diagnostics", "--concurrent", "--compare-formats"], root: false, per_user: false, fields: &[] },
    Action { label: "List split camera authorizations", description: "Read-only listing of authorized split RGB + IR camera pairs and current candidates.", args: &["split", "list"], root: false, per_user: false, fields: &[] },
    Action { label: "Compare saved vs running split-camera status", description: "Compares the saved split-camera opt-in in settings.conf against the running daemon latch. Reading settings.conf may require administrator access.", args: &["split", "experimental", "status"], root: true, per_user: false, fields: &[] },
    Action { label: "Split camera authorization status", description: "Shows the split camera authorization store state, record count, and selection status. Requires administrator access.", args: &["split", "status"], root: true, per_user: false, fields: &[] },
    Action { label: "Tune capture with a chosen round count", description: "Engages RGB and IR cameras and stores qualification for the exact device context. Requires administrator access.", args: &["camera-tune"], root: true, per_user: false, fields: &[Field { label: "Measurement rounds (blank uses the CLI default)", flag: Some("--rounds"), optional: true }] },
    Action { label: "Tune capture and emit qualification record", description: "Engages RGB and IR cameras, stores qualification, and writes a qualification measurement record JSON file. Requires administrator access.", args: &["camera-tune"], root: true, per_user: false, fields: &[Field { label: "Record file path (.json)", flag: Some("--emit-record"), optional: false }, Field { label: "Measurement rounds (blank uses the CLI default)", flag: Some("--rounds"), optional: true }] },
    Action { label: "Replay and verify a qualification record", description: "Engages RGB and IR cameras using the reference record's round count and compares against the saved qualification record. Requires administrator access.", args: &["camera-tune"], root: true, per_user: false, fields: &[Field { label: "Reference record file path (.json)", flag: Some("--verify-record"), optional: false }] },
    Action { label: "Record a diagnostic trace", description: "Requires administrator access. Writes a root-owned 0600 raw trace file containing sensitive diagnostic measurements (no frames, embeddings, or credentials). Keep raw traces local and private; only share a reviewed trace summary.", args: &["trace", "record"], root: true, per_user: false, fields: &[Field { label: "Duration, e.g. 60s (blank uses 60s; maximum 5m)", flag: Some("--duration"), optional: true }, OUTPUT] },
    Action { label: "Summarize a recorded trace (admin, share-safe)", description: "Requires administrator access to read root-owned 0600 trace files without relaxing permissions. Produces a share-safe summary; review before sharing.", args: &["trace", "summary"], root: true, per_user: false, fields: &[TRACE_FILE, OUTPUT] },
    Action { label: "Summarize a recorded trace (readable file)", description: "Produces a share-safe summary from a user-readable .jsonl trace file without opening the camera. Default recorded traces are root-owned 0600; use the admin summary route for those.", args: &["trace", "summary"], root: false, per_user: false, fields: &[TRACE_FILE, OUTPUT] },
    Action { label: "Explain a recorded trace", description: "Validates a user-readable trace file and displays its timeline (private; do not share raw timelines). Default recorded traces are root-owned 0600 and need `sudo irlume trace explain <file>` in a terminal; use the share-safe summary for reports.", args: &["trace", "explain"], root: false, per_user: false, fields: &[TRACE_FILE, OUTPUT] },
    Action { label: "Analyze a recorded trace", description: "Analyzes a user-readable .jsonl trace file (schema 5+) for stage timings and stream diagnostics (private; do not share raw output). Default recorded traces are root-owned 0600 and need `sudo irlume trace analyze <file>` in a terminal.", args: &["trace", "analyze"], root: false, per_user: false, fields: &[TRACE_FILE, OUTPUT] },
    Action { label: "Create a support report with options", description: "Read-only report from share-safe facts. No camera capture. Output must end in .txt; existing files are preserved.", args: &["support-report"], root: false, per_user: false, fields: &[OUTPUT, SINCE] },
    Action { label: "Create a support report with camera probe", description: "Engages the camera for one bounded probe. Requires administrator access. Review the report before sharing.", args: &["support-report", "--probe"], root: true, per_user: false, fields: &[OUTPUT, SINCE] },
    Action { label: "Follow authentication logs", description: "Shows live system logs until Ctrl-C. Debug logs may contain sensitive measurements. Returns to the TUI afterward.", args: &["logs", "-f"], root: true, per_user: false, fields: &[Field { label: "Since, e.g. -90s or 10 min ago (blank uses the CLI default)", flag: Some("--since"), optional: true }] },
    FINGERPRINT_ONLY,
    Action { label: "Reconcile login wiring", description: "Reapplies saved system login wiring after distribution PAM regeneration. Requires administrator access.", args: &["login", "reconcile"], root: true, per_user: false, fields: &[] },
    Action { label: "Preview login wiring", description: "Read-only preview of the default login integration, without applying it.", args: &["login", "enable"], root: true, per_user: false, fields: &[] },
    Action { label: "Verify a login transaction", description: "Checks whether a recorded login transaction still matches the system. Displays a JSON report.", args: &["login", "verify", "--json"], root: true, per_user: false, fields: &[TRANSACTION] },
    Action { label: "Preview login transaction rollback", description: "Read-only dry run of rolling back a recorded login transaction without applying changes. Displays a JSON report.", args: &["login", "rollback", "--json"], root: true, per_user: false, fields: &[TRANSACTION] },
    Action { label: "Roll back a login transaction", description: "Restores the recorded login configuration using the CLI's transaction checks. Requires administrator access. Displays a JSON report.", args: &["login", "rollback", "--apply", "--json"], root: true, per_user: false, fields: &[TRANSACTION] },
    Action { label: "Show runtime dependencies", description: "Checks installed runtime libraries and model files.", args: &["deps"], root: false, per_user: false, fields: &[] },
    Action { label: "Show installed model inventory", description: "Shows the machine-readable shipped model inventory. Third-party model loading is retired.", args: &["models", "list", "--json"], root: false, per_user: false, fields: &[] },
    Action { label: "Check for updates", description: "Checks the installation channel and available version without installing an update. Uses the network.", args: &["update", "--check"], root: false, per_user: false, fields: &[] },
    Action { label: "Show version", description: "Shows the version of the executable running this TUI.", args: &["version"], root: false, per_user: false, fields: &[] },
    Action { label: "Uninstall while keeping enrollment data", description: "Removes system integration while preserving enrollment data. The CLI asks its own uninstall confirmations in the terminal. Requires administrator access.", args: &["uninstall", "--keep-data"], root: true, per_user: false, fields: &[] },
    Action { label: "Show log history", description: "Shows system authentication logs for a chosen time window. Debug logs may include sensitive measurements.", args: &["logs"], root: true, per_user: false, fields: &[Field { label: "Since, e.g. -90s or 10 min ago (blank uses the CLI default)", flag: Some("--since"), optional: true }] },
    Action { label: "Connect login, sudo and app prompts", description: "Applies login wiring with both optional sudo and polkit integration. Requires administrator access; retains password fallback.", args: &["login", "enable", "--with-sudo", "--with-polkit", "--apply"], root: true, per_user: false, fields: &[] },
    Action { label: "Preview a login transaction", description: "Produces a machine-readable plan ID without applying a change.", args: &["login", "plan", "--json"], root: true, per_user: false, fields: &[Field { label: "Action: enable or disable", flag: Some("--action"), optional: false }] },
    Action { label: "Apply a prepared login transaction", description: "Applies a previously reviewed plan with the CLI's freshness and rollback checks. Requires administrator access.", args: &["login", "apply", "--json"], root: true, per_user: false, fields: &[Field { label: "Action: enable or disable", flag: Some("--action"), optional: false }, Field { label: "Plan ID from login plan", flag: Some("--plan-id"), optional: false }] },
    SELINUX_STATUS,
    Action { label: "Show recovery status", description: "Shows this account's template encryption and recovery state. Available even when a camera is disconnected.", args: &["recovery", "status"], root: false, per_user: true, fields: &[] },
    Action { label: "Set a recovery passphrase", description: "Asks for the passphrase privately in the terminal and creates a recovery wrap for this account.", args: &["recovery", "setup"], root: false, per_user: true, fields: &[] },
    Action { label: "Restore the enrollment key", description: "Asks for the recovery passphrase privately in the terminal and restores this account's template key.", args: &["recovery", "restore"], root: false, per_user: true, fields: &[] },
    Action { label: "Forget recovery setup", description: "Deletes this account's recovery wrap. Stored face profiles are retained. This removes the recovery route.", args: &["recovery", "forget"], root: false, per_user: true, fields: &[] },
    Action { label: "Rename a profile or scan", description: "Renames the selected account's profile, or the named scan within it. No camera required.", args: &["profiles", "rename"], root: false, per_user: true, fields: &[PROFILE, Field { label: "Scan name (blank renames the whole profile)", flag: Some("--scan"), optional: true }, Field { label: "New name", flag: Some("--name"), optional: false }] },
    Action { label: "Delete a profile or scan", description: "Permanently deletes the specified profile or scan for this account (requires OS approval). A blank scan field deletes the WHOLE profile and all its scans; removing the last profile also retires the template key, recovery passphrase, and added cameras' scans. Account password, password wallet, and retry state stay untouched.", args: &["profiles", "delete"], root: false, per_user: true, fields: &[PROFILE, Field { label: "Scan name (blank deletes the WHOLE profile)", flag: Some("--scan"), optional: true }] },
    Action { label: "Delete ALL face profiles and scans", description: "DESTRUCTIVE: permanently deletes all face profiles and scans across both backends (Hybrid and LiteRT), added cameras, template keys, and recovery; cannot be undone. Password remains available; wallet and retry state stay untouched. Requires OS authorization.", args: &["profiles", "delete", "--all"], root: false, per_user: true, fields: &[] },

    SENSOR_PREFLIGHT,
    WALLET_FORGET,
    WALLET_RESEAL,
    Action { label: "Inference backend status", description: "Shows the configured and active machine-wide inference backend (Hybrid or LiteRT). Does not open cameras.", args: &["auth", "backend", "status"], root: false, per_user: false, fields: &[] },
    Action { label: "Preflight LiteRT inference backend", description: "Checks LiteRT readiness, packaging, and policy without modifying systemd units or switching backends. Requires administrator access.", args: &["auth", "backend", "preflight", "litert"], root: true, per_user: false, fields: &[] },
    Action { label: "Face sensor policy status", description: "Show the sensor policy observed by the daemon. Does not open cameras.", args: &["auth", "sensor", "status"], root: false, per_user: false, fields: &[] },
    Action { label: "Privileged face confirmation status", description: "Show whether configured privileged services require confirmation and whether an environment override applies.", args: &["auth", "consent", "status"], root: false, per_user: false, fields: &[] },
    Action { label: "Face retry status", description: "Inspect the selected account's face retry budget and cooldown. Does not authenticate or reset state.", args: &["retry", "status"], root: false, per_user: true, fields: &[] },
    Action { label: "Reset face retries with password", description: "Verifies the selected account's current local login password privately. An administrator running this TUI as root performs an administrator reset.", args: &["retry", "reset"], root: false, per_user: true, fields: &[] },
    Action { label: "Administrator reset of face retries", description: "Requires administrator approval. Resets the selected account's retry state, including when password-verified recovery requires administrator repair. Does not change enrollment or the login password.", args: &["retry", "reset"], root: true, per_user: true, fields: &[] },

];

pub(super) fn matching(query: &str) -> Vec<&'static Action> {
    let words: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
    ACTIONS
        .iter()
        .filter(|a| {
            let text = format!("{} {}", a.label, a.args.join(" ")).to_lowercase();
            words.iter().all(|w| text.contains(w))
        })
        .collect()
}

/// Terminal verdict summarized for the TUI without rendering raw daemon prose
/// or similarity scores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AuthTestOutcome {
    pub granted: bool,
    pub message: &'static str,
}

/// Map one NDJSON `guidance` line from `irlume auth test --events=jsonl` to a
/// concise live coaching message. Returns `None` for clears (`null`), unknown
/// coaching codes, non-guidance events, or invalid JSON.
pub(super) fn guidance_line_for_event(line: &str) -> Option<&'static str> {
    let event: serde_json::Value = serde_json::from_str(line).ok()?;
    if event["command"] != "auth.test" || event["event"] != "guidance" {
        return None;
    }
    let data = event.get("data")?;
    if let Some(coaching) = data.get("coaching") {
        return match coaching.as_str() {
            Some("single-face-only") => Some("Only one face in frame."),
            Some("too-bright") => Some("Too bright or backlit."),
            Some("too-dark") => Some("Too dark."),
            Some("move-farther") => Some("Move slightly farther back."),
            Some("move-closer") => Some("Move a little closer."),
            Some("center-face") => Some("Center your face."),
            Some("look-toward-camera") => Some("Look toward the camera."),
            Some("hold-still") => Some("Hold still."),
            _ => None,
        };
    }
    match data.get("hint").and_then(serde_json::Value::as_str) {
        Some("look-toward-camera") => Some("Look toward the camera."),
        _ => None,
    }
}

/// True when `line` is an explicit `guidance` clear event (`hint: null`).
pub(super) fn is_guidance_clear_event(line: &str) -> bool {
    let Ok(event) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    event["command"] == "auth.test"
        && event["event"] == "guidance"
        && event
            .get("data")
            .and_then(|d| d.get("hint"))
            .is_some_and(serde_json::Value::is_null)
}

/// Summarize the current CLI's terminal event. Keep its session lock, request
/// validation and single-capture semantics; never display arbitrary error prose.
#[cfg(test)]
pub(super) fn auth_test_feedback(
    output: std::io::Result<std::process::Output>,
) -> Result<AuthTestOutcome, &'static str> {
    let output = output.map_err(|_| "Could not start the authentication test.")?;
    let last = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|text| text.lines().last());
    auth_test_feedback_from_stream(output.status, last)
}

/// Summarize a streamed `irlume auth test --events=jsonl` child process from
/// its exit status and last non-empty JSON event line.
pub(super) fn auth_test_feedback_from_stream(
    status: std::process::ExitStatus,
    last: Option<&str>,
) -> Result<AuthTestOutcome, &'static str> {
    let event: serde_json::Value = last
        .and_then(|line| serde_json::from_str(line).ok())
        .ok_or("Authentication test returned an unreadable result.")?;
    if event["command"] != "auth.test" {
        return Err("Authentication test returned an unexpected result.");
    }
    if status.success() && event["terminal"] == true && event["event"] == "result" {
        let granted = event["data"]["granted"]
            .as_bool()
            .ok_or("Authentication test returned an incomplete result.")?;
        let message = if granted {
            match event["data"]["tier"].as_str() {
                Some("convenience") => {
                    "Screen-unlock face test succeeded (RGB-only convenience tier; login, sudo, and app prompts still use your password)."
                }
                _ => "Face authentication succeeded.",
            }
        } else {
            match event["data"]["refusal"].as_str() {
                Some("policy") => {
                    "Face authentication is blocked by policy (check unlock method, retry limit, or restart irlumed after an upgrade)."
                }
                Some("declined") => {
                    "Face authentication was declined before completion. You can retry the test."
                }
                Some("not-live") => {
                    "Face authentication did not pass liveness. Look at the camera in clear light and retry."
                }
                Some("no-match") => {
                    "Face was detected, but it did not match this account. You can retry the test."
                }
                _ => "Face authentication did not succeed. You can retry the test.",
            }
        };
        return Ok(AuthTestOutcome { granted, message });
    }
    if !status.success() && (event["terminal"] == true || event["ok"] == false) {
        return Err(match event["error"]["code"].as_str() {
            Some("camera-busy") => crate::machine::CAMERA_BUSY_MESSAGE,
            Some("session-busy") => {
                "Another Irlume operation is running. Wait for it to finish, then retry."
            }
            Some("daemon-unavailable") => {
                "Could not reach Irlume. Check the daemon status and retry."
            }
            Some("not-authorized") => {
                "You are not authorized to run this authentication test from this session."
            }
            Some("deadline-expired") => {
                "Authentication test timed out before a face was verified. Look at the camera and retry."
            }
            Some("startup-timed-out") => {
                "Camera did not deliver a first frame before startup timed out. Check the camera and retry, or inspect Diagnostics."
            }
            _ => "Authentication test failed. Check Irlume diagnostics for details.",
        });
    }
    Err("Authentication test ended without a final result.")
}

#[cfg(test)]
mod auth_feedback_tests {
    use super::auth_test_feedback;
    use std::os::unix::process::ExitStatusExt;
    #[test]
    fn camera_diagnostics_action_discloses_capture_before_confirmation() {
        for expected in [
            &["camera", "diagnostics"][..],
            &["camera", "diagnostics", "--concurrent"][..],
            &["camera", "diagnostics", "--compare-formats"][..],
        ] {
            let action = super::matching("camera")
                .into_iter()
                .find(|action| action.args == expected)
                .expect("camera diagnostics F2 entry must exist");
            assert!(!action.description.contains("does not start a capture"));
            assert!(
                action.description.contains("captures") || action.description.contains("measures"),
                "{}",
                action.description
            );
            assert!(
                action.description.contains("camera") || action.description.contains("cameras")
            );
        }
    }

    fn output(code: i32, value: serde_json::Value) -> std::io::Result<std::process::Output> {
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: format!("{value}\n").into_bytes(),
            stderr: Vec::new(),
        })
    }

    #[test]
    fn camera_busy_feedback_is_actionable_without_rendering_daemon_prose() {
        let event = |code| {
            serde_json::json!({"command":"auth.test","terminal":true,"event":"error", "error":{
                "code":code,"retryable":true,"message":"private fixture"
            }})
        };
        let message = auth_test_feedback(output(1, event("camera-busy"))).unwrap_err();
        assert!(message.contains("Close any app"));
        assert!(message.contains("retry"));
        let generic = auth_test_feedback(output(1, event("operation-failed"))).unwrap_err();
        assert!(!generic.contains("private fixture"));
        assert!(!generic.contains("Close any app"));
        let session = serde_json::json!({"command":"auth.test","ok":false,"error":{"code":"session-busy","retryable":true}});
        assert!(auth_test_feedback(output(2, session))
            .unwrap_err()
            .contains("Another Irlume operation"));
        assert!(auth_test_feedback(output(1, event("daemon-unavailable")))
            .unwrap_err()
            .contains("daemon status"));
    }

    #[test]
    fn auth_feedback_distinguishes_denial_and_grant_and_requires_completion() {
        for granted in [true, false] {
            // Accepts both legacy `"refusal": null` and omitted `"refusal"`.
            let legacy = serde_json::json!({"command":"auth.test","terminal":true,"event":"result","data":{
                "granted":granted,"live":true,"reason":"private fixture","refusal":null
            }});
            let outcome = auth_test_feedback(output(0, legacy.clone())).unwrap();
            assert_eq!(outcome.granted, granted);
            assert!(!outcome.message.contains("private fixture"));
            assert!(auth_test_feedback(output(1, legacy)).is_err());

            let omitted = serde_json::json!({"command":"auth.test","terminal":true,"event":"result","data":{
                "granted":granted,"live":true,"reason":"granted"
            }});
            assert_eq!(
                auth_test_feedback(output(0, omitted)).unwrap().granted,
                granted
            );
        }
        assert!(auth_test_feedback(output(
            0,
            serde_json::json!({"command":"auth.test","event":"capturing","terminal":false})
        ))
        .is_err());
        assert!(auth_test_feedback(output(
            0,
            serde_json::json!({"command":"auth.test","terminal":true,"event":"result","data":{}})
        ))
        .is_err());
    }

    #[test]
    fn auth_feedback_reports_tier_scope_and_refusal_reasons() {
        let result_event = |data| serde_json::json!({"command":"auth.test","terminal":true,"event":"result","data":data});
        let secure = auth_test_feedback(output(
            0,
            result_event(serde_json::json!({
                "granted": true, "live": true, "reason": "granted", "tier": "secure"
            })),
        ))
        .unwrap();
        assert!(secure.granted);
        assert_eq!(secure.message, "Face authentication succeeded.");

        let convenience = auth_test_feedback(output(
            0,
            result_event(serde_json::json!({
                "granted": true, "live": true, "reason": "granted", "tier": "convenience"
            })),
        ))
        .unwrap();
        assert!(convenience.granted);
        assert!(convenience.message.contains("Screen-unlock"));
        assert!(convenience.message.contains("RGB-only"));
        assert!(convenience.message.contains("password"));

        let policy = auth_test_feedback(output(
            0,
            result_event(serde_json::json!({
                "granted": false, "live": false, "reason": "not-live", "refusal": "policy"
            })),
        ))
        .unwrap();
        assert!(!policy.granted);
        assert!(policy.message.contains("blocked by policy"));
        assert!(!policy.message.contains("retry the test"));

        let not_live = auth_test_feedback(output(
            0,
            result_event(serde_json::json!({
                "granted": false, "live": false, "reason": "not-live", "refusal": "not-live"
            })),
        ))
        .unwrap();
        assert!(!not_live.granted);
        assert!(not_live.message.contains("liveness"));

        let no_match = auth_test_feedback(output(
            0,
            result_event(serde_json::json!({
                "granted": false, "live": true, "reason": "no-match", "refusal": "no-match"
            })),
        ))
        .unwrap();
        assert!(!no_match.granted);
        assert!(no_match.message.contains("did not match"));

        let err_event = |code| {
            serde_json::json!({"command":"auth.test","terminal":true,"event":"error","error":{
                "code": code, "retryable": false
            }})
        };
        assert!(auth_test_feedback(output(1, err_event("not-authorized")))
            .unwrap_err()
            .contains("not authorized"));
        assert!(auth_test_feedback(output(1, err_event("deadline-expired")))
            .unwrap_err()
            .contains("timed out"));
    }

    #[test]
    fn guidance_line_for_event_maps_all_coaching_codes_and_ignores_clears_or_unknown() {
        let guidance_line = |data: serde_json::Value| {
            serde_json::json!({
                "command": "auth.test",
                "event": "guidance",
                "terminal": false,
                "data": data
            })
            .to_string()
        };
        for (code, expected) in [
            ("single-face-only", "Only one face in frame."),
            ("too-bright", "Too bright or backlit."),
            ("too-dark", "Too dark."),
            ("move-farther", "Move slightly farther back."),
            ("move-closer", "Move a little closer."),
            ("center-face", "Center your face."),
            ("look-toward-camera", "Look toward the camera."),
            ("hold-still", "Hold still."),
        ] {
            let line = guidance_line(serde_json::json!({
                "hint": "look-toward-camera",
                "coaching": code
            }));
            assert_eq!(super::guidance_line_for_event(&line), Some(expected));
        }

        // Legacy plain --guidance event without "coaching" maps look-toward-camera cleanly.
        let legacy = guidance_line(serde_json::json!({"hint": "look-toward-camera"}));
        assert_eq!(
            super::guidance_line_for_event(&legacy),
            Some("Look toward the camera.")
        );

        // Clear, unknown coaching codes, non-guidance events, and invalid JSON return None.
        let clear_detailed = guidance_line(serde_json::json!({"hint": null, "coaching": null}));
        let clear_plain = guidance_line(serde_json::json!({"hint": null}));
        assert!(super::is_guidance_clear_event(&clear_detailed));
        assert!(super::is_guidance_clear_event(&clear_plain));
        assert!(!super::is_guidance_clear_event(&legacy));
        assert!(!super::is_guidance_clear_event("not-json"));
        for ignored in [
            clear_detailed,
            clear_plain,
            guidance_line(serde_json::json!({"hint": "look-toward-camera", "coaching": "future-code"})),
            serde_json::json!({"command": "auth.test", "event": "capturing", "terminal": false, "data": {}}).to_string(),
            "not-json".to_string(),
        ] {
            assert_eq!(super::guidance_line_for_event(&ignored), None, "{ignored}");
        }

        // Multi-event NDJSON stream with guidance events parses terminal result cleanly.
        let ndjson = [
            serde_json::json!({"command":"auth.test","event":"started","terminal":false,"data":{"operation":"auth-test"}}).to_string(),
            serde_json::json!({"command":"auth.test","event":"capturing","terminal":false,"data":{}}).to_string(),
            guidance_line(serde_json::json!({"hint":"look-toward-camera","coaching":"move-closer"})),
            guidance_line(serde_json::json!({"hint":null,"coaching":null})),
            serde_json::json!({"command":"auth.test","event":"result","terminal":true,"data":{"granted":true,"live":true,"reason":"granted","tier":"secure"}}).to_string(),
        ]
        .join("\n")
            + "\n";
        let outcome = auth_test_feedback(Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: ndjson.into_bytes(),
            stderr: Vec::new(),
        }))
        .unwrap();
        assert!(outcome.granted);
        assert_eq!(outcome.message, "Face authentication succeeded.");
    }
}
